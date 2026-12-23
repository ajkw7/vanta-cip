#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )
)]

//! OpenTelemetry tracing, W3C `traceparent` propagation, and Prometheus
//! metrics shared across `cip-api`, `cip-worker`, `cip-graphql`, `cip-grpc`,
//! and `cip-ws`.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Instant;

use axum::extract::{MatchedPath, Request, State};
use axum::middleware::Next;
use axum::response::Response;
use opentelemetry::propagation::{Extractor, Injector, TextMapPropagator};
use opentelemetry::trace::TracerProvider as _;
use opentelemetry::{global, Context, KeyValue};
use opentelemetry_otlp::WithExportConfig;
use opentelemetry_sdk::propagation::TraceContextPropagator;
use opentelemetry_sdk::trace::TracerProvider as SdkTracerProvider;
use opentelemetry_sdk::Resource;
use prometheus::{
    Encoder, HistogramOpts, HistogramVec, IntCounterVec, IntGaugeVec, Opts, Registry, TextEncoder,
};
use thiserror::Error;
use tracing_opentelemetry::OpenTelemetrySpanExt;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;
use tracing_subscriber::EnvFilter;

#[derive(Debug, Error)]
pub enum TelemetryError {
    #[error("failed to initialize OpenTelemetry exporter: {0}")]
    OtelInit(String),
    #[error("failed to initialize tracing subscriber: {0}")]
    SubscriberInit(String),
    #[error("prometheus error: {0}")]
    Prometheus(#[from] prometheus::Error),
    #[error("metrics encoding error: {0}")]
    Utf8(#[from] std::string::FromUtf8Error),
}

#[derive(Debug, Clone)]
pub struct TelemetryConfig {
    pub service_name: String,
    pub otlp_endpoint: Option<String>,
    pub json_logs: bool,
}

impl TelemetryConfig {
    pub fn from_env(service_name: impl Into<String>) -> Self {
        let otlp_endpoint = std::env::var("OTEL_EXPORTER_OTLP_ENDPOINT")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let json_logs = std::env::var("CIP_LOG_FORMAT")
            .map(|v| v.eq_ignore_ascii_case("json"))
            .unwrap_or(false);
        Self {
            service_name: service_name.into(),
            otlp_endpoint,
            json_logs,
        }
    }
}

/// Holds the OpenTelemetry tracer provider and flushes spans on drop.
pub struct TelemetryGuard {
    provider: Option<SdkTracerProvider>,
}

impl TelemetryGuard {
    pub fn shutdown(mut self) {
        if let Some(provider) = self.provider.take() {
            let _ = provider.shutdown();
        }
    }
}

impl Drop for TelemetryGuard {
    fn drop(&mut self) {
        if let Some(provider) = self.provider.take() {
            let _ = provider.shutdown();
        }
    }
}

/// Initializes global W3C trace propagation, `tracing_subscriber`, and optional OTLP export.
pub fn init_telemetry(config: TelemetryConfig) -> Result<TelemetryGuard, TelemetryError> {
    global::set_text_map_propagator(TraceContextPropagator::new());

    let env_filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new("info,sqlx=warn,hyper=warn,tower_http=info"));

    let mut provider_guard = None;

    let otel_layer = if let Some(endpoint) = &config.otlp_endpoint {
        let exporter = opentelemetry_otlp::SpanExporter::builder()
            .with_http()
            .with_endpoint(endpoint.clone())
            .build()
            .map_err(|e| TelemetryError::OtelInit(e.to_string()))?;

        let resource = Resource::new(vec![KeyValue::new(
            "service.name",
            config.service_name.clone(),
        )]);

        let provider = SdkTracerProvider::builder()
            .with_batch_exporter(exporter, opentelemetry_sdk::runtime::Tokio)
            .with_resource(resource)
            .build();

        let tracer = provider.tracer(config.service_name.clone());
        global::set_tracer_provider(provider.clone());
        provider_guard = Some(provider);
        Some(tracing_opentelemetry::layer().with_tracer(tracer))
    } else {
        None
    };

    if config.json_logs {
        let fmt_layer = tracing_subscriber::fmt::layer().json();
        tracing_subscriber::registry()
            .with(env_filter)
            .with(otel_layer)
            .with(fmt_layer)
            .try_init()
            .map_err(|e| TelemetryError::SubscriberInit(e.to_string()))?;
    } else {
        let fmt_layer = tracing_subscriber::fmt::layer().compact();
        tracing_subscriber::registry()
            .with(env_filter)
            .with(otel_layer)
            .with(fmt_layer)
            .try_init()
            .map_err(|e| TelemetryError::SubscriberInit(e.to_string()))?;
    }

    Ok(TelemetryGuard {
        provider: provider_guard,
    })
}

struct MapCarrier<'a>(&'a mut HashMap<String, String>);

impl Injector for MapCarrier<'_> {
    fn set(&mut self, key: &str, value: String) {
        self.0.insert(key.to_ascii_lowercase(), value);
    }
}

struct MapExtractor<'a>(&'a HashMap<String, String>);

impl Extractor for MapExtractor<'_> {
    fn get(&self, key: &str) -> Option<&str> {
        self.0.get(&key.to_ascii_lowercase()).map(String::as_str)
    }

    fn keys(&self) -> Vec<&str> {
        self.0.keys().map(String::as_str).collect()
    }
}

/// Extracts a W3C `traceparent` header from the active `tracing::Span`, if any.
pub fn current_traceparent() -> Option<String> {
    let ctx = tracing::Span::current().context();
    let mut headers = HashMap::new();
    global::get_text_map_propagator(|propagator| {
        propagator.inject_context(&ctx, &mut MapCarrier(&mut headers));
    });
    headers.remove("traceparent")
}

/// Reconstructs an OpenTelemetry `Context` from a W3C `traceparent` string.
pub fn parent_context_from_traceparent(traceparent: Option<&str>) -> Context {
    let Some(tp) = traceparent.filter(|s| !s.trim().is_empty()) else {
        return Context::new();
    };
    let mut headers = HashMap::new();
    headers.insert("traceparent".to_string(), tp.to_string());
    let extractor = MapExtractor(&headers);
    let propagator = TraceContextPropagator::new();
    propagator.extract(&extractor)
}

/// Prometheus metric registry for a Vanta CIP service.
#[derive(Clone)]
pub struct CipMetrics {
    registry: Registry,
    pub service_name: String,
    pub http_requests_total: IntCounterVec,
    pub http_request_duration_seconds: HistogramVec,
    pub scans_total: IntCounterVec,
    pub scan_duration_seconds: HistogramVec,
    pub alerts_emitted_total: IntCounterVec,
    pub queue_jobs_total: IntCounterVec,
    pub certificates_tracked: IntGaugeVec,
    pub high_risk_certificates: IntGaugeVec,
}

impl CipMetrics {
    pub fn new(service_name: impl Into<String>) -> Result<Self, TelemetryError> {
        let service_name = service_name.into();
        let registry = Registry::new();

        let http_requests_total = IntCounterVec::new(
            Opts::new("cip_http_requests_total", "Total HTTP requests handled"),
            &["service", "method", "route", "status"],
        )?;
        let http_request_duration_seconds = HistogramVec::new(
            HistogramOpts::new(
                "cip_http_request_duration_seconds",
                "HTTP request latency in seconds",
            )
            .buckets(vec![
                0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0,
            ]),
            &["service", "method", "route"],
        )?;
        let scans_total = IntCounterVec::new(
            Opts::new("cip_scans_total", "Total cryptographic scans executed"),
            &["kind", "status", "tenant"],
        )?;
        let scan_duration_seconds = HistogramVec::new(
            HistogramOpts::new("cip_scan_duration_seconds", "Scan job duration in seconds")
                .buckets(vec![0.01, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 15.0, 30.0]),
            &["kind"],
        )?;
        let alerts_emitted_total = IntCounterVec::new(
            Opts::new("cip_alerts_emitted_total", "Total alerts emitted"),
            &["severity", "source"],
        )?;
        let queue_jobs_total = IntCounterVec::new(
            Opts::new(
                "cip_queue_jobs_total",
                "Total queue job deliveries processed",
            ),
            &["backend", "outcome"],
        )?;
        let certificates_tracked = IntGaugeVec::new(
            Opts::new(
                "cip_certificates_tracked",
                "Number of tracked certificates by tenant and compliance status",
            ),
            &["tenant", "compliance"],
        )?;
        let high_risk_certificates = IntGaugeVec::new(
            Opts::new(
                "cip_high_risk_certificates",
                "Number of high-risk certificates (score >= 70) per tenant",
            ),
            &["tenant"],
        )?;

        registry.register(Box::new(http_requests_total.clone()))?;
        registry.register(Box::new(http_request_duration_seconds.clone()))?;
        registry.register(Box::new(scans_total.clone()))?;
        registry.register(Box::new(scan_duration_seconds.clone()))?;
        registry.register(Box::new(alerts_emitted_total.clone()))?;
        registry.register(Box::new(queue_jobs_total.clone()))?;
        registry.register(Box::new(certificates_tracked.clone()))?;
        registry.register(Box::new(high_risk_certificates.clone()))?;

        Ok(Self {
            registry,
            service_name,
            http_requests_total,
            http_request_duration_seconds,
            scans_total,
            scan_duration_seconds,
            alerts_emitted_total,
            queue_jobs_total,
            certificates_tracked,
            high_risk_certificates,
        })
    }

    pub fn render_text(&self) -> Result<String, TelemetryError> {
        let metric_families = self.registry.gather();
        let encoder = TextEncoder::new();
        let mut buffer = Vec::new();
        encoder.encode(&metric_families, &mut buffer)?;
        Ok(String::from_utf8(buffer)?)
    }
}

/// Axum middleware that records HTTP request count and duration into [`CipMetrics`].
pub async fn track_http_metrics(
    State(metrics): State<Arc<CipMetrics>>,
    request: Request,
    next: Next,
) -> Response {
    let start = Instant::now();
    let method = request.method().as_str().to_string();
    let route = request
        .extensions()
        .get::<MatchedPath>()
        .map(|p| p.as_str().to_string())
        .unwrap_or_else(|| "unmatched".to_string());

    let response = next.run(request).await;
    let status = response.status().as_u16().to_string();
    let elapsed = start.elapsed().as_secs_f64();

    metrics
        .http_requests_total
        .with_label_values(&[metrics.service_name.as_str(), &method, &route, &status])
        .inc();
    metrics
        .http_request_duration_seconds
        .with_label_values(&[metrics.service_name.as_str(), &method, &route])
        .observe(elapsed);

    response
}

#[cfg(test)]
mod tests {
    use super::*;
    use opentelemetry::trace::TracerProvider;
    use opentelemetry_sdk::trace::TracerProvider as SdkTracerProvider;
    use tracing_subscriber::layer::SubscriberExt;

    #[test]
    fn metrics_increment_and_render_prometheus_text() {
        let metrics = CipMetrics::new("cip-api").unwrap();
        metrics
            .http_requests_total
            .with_label_values(&["cip-api", "GET", "/healthz", "200"])
            .inc();
        metrics
            .scans_total
            .with_label_values(&["tls", "succeeded", "demo"])
            .inc_by(3);
        metrics
            .high_risk_certificates
            .with_label_values(&["demo"])
            .set(2);

        let rendered = metrics.render_text().unwrap();
        assert!(rendered.contains("cip_http_requests_total"));
        assert!(rendered.contains("cip_scans_total"));
        assert!(rendered.contains("cip_high_risk_certificates"));
    }

    #[test]
    fn traceparent_round_trip_preserves_trace_id() {
        global::set_text_map_propagator(TraceContextPropagator::new());
        let provider = SdkTracerProvider::builder().build();
        let tracer = provider.tracer("test");
        let layer = tracing_opentelemetry::layer().with_tracer(tracer);
        let subscriber = tracing_subscriber::registry().with(layer);

        tracing::subscriber::with_default(subscriber, || {
            let span = tracing::info_span!("parent_op");
            let _entered = span.enter();
            let tp = current_traceparent();
            assert!(tp.is_some(), "expected traceparent from active otel span");
            let tp_str = tp.unwrap();
            let parts: Vec<&str> = tp_str.split('-').collect();
            assert_eq!(parts.len(), 4);

            let extracted = parent_context_from_traceparent(Some(&tp_str));
            use opentelemetry::trace::TraceContextExt;
            let span_ctx = extracted.span().span_context().clone();
            assert!(span_ctx.is_valid());
            assert_eq!(span_ctx.trace_id().to_string(), parts[1]);
        });
    }
}
