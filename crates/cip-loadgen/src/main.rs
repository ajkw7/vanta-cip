#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )
)]

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::Serialize;
use tokio::sync::Mutex;

#[derive(Clone, Copy)]
enum Mode {
    Read,
    Mixed,
    Enqueue,
}

struct Config {
    base_url: String,
    concurrency: usize,
    duration_secs: u64,
    api_key: Option<String>,
    mode: Mode,
}

#[derive(Serialize)]
struct LoadReport {
    base_url: String,
    mode: String,
    concurrency: usize,
    duration_secs: u64,
    total_requests: u64,
    errors: u64,
    rps: f64,
    p50_ms: f64,
    p95_ms: f64,
    p99_ms: f64,
    max_ms: f64,
}

fn parse_args() -> Result<Config, String> {
    let mut base_url = "http://127.0.0.1:8080".to_string();
    let mut concurrency = 16usize;
    let mut duration_secs = 10u64;
    let mut api_key = None;
    let mut mode = Mode::Read;

    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--base-url" => {
                base_url = args.next().ok_or("--base-url requires a value")?;
            }
            "--concurrency" => {
                let v = args.next().ok_or("--concurrency requires a value")?;
                concurrency = v.parse().map_err(|_| "invalid --concurrency")?;
            }
            "--duration-secs" => {
                let v = args.next().ok_or("--duration-secs requires a value")?;
                duration_secs = v.parse().map_err(|_| "invalid --duration-secs")?;
            }
            "--api-key" => {
                api_key = Some(args.next().ok_or("--api-key requires a value")?);
            }
            "--mode" => {
                let v = args.next().ok_or("--mode requires a value")?;
                mode = match v.as_str() {
                    "read" => Mode::Read,
                    "mixed" => Mode::Mixed,
                    "enqueue" => Mode::Enqueue,
                    _ => return Err(format!("unknown mode '{v}'")),
                };
            }
            other => return Err(format!("unknown argument '{other}'")),
        }
    }

    while base_url.ends_with('/') {
        base_url.pop();
    }

    Ok(Config {
        base_url,
        concurrency,
        duration_secs,
        api_key,
        mode,
    })
}

fn percentile(sorted: &[f64], pct: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = ((sorted.len().saturating_sub(1)) as f64 * pct).round() as usize;
    sorted.get(idx).copied().unwrap_or(0.0)
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cfg = parse_args().map_err(std::io::Error::other)?;
    let client = reqwest::Client::builder()
        .pool_max_idle_per_host(cfg.concurrency)
        .timeout(Duration::from_secs(10))
        .build()?;

    let total_requests = Arc::new(AtomicU64::new(0));
    let errors = Arc::new(AtomicU64::new(0));
    let latencies = Arc::new(Mutex::new(Vec::<f64>::with_capacity(4096)));

    let start = Instant::now();
    let deadline = start + Duration::from_secs(cfg.duration_secs);
    let mut handles = Vec::with_capacity(cfg.concurrency);

    for worker_idx in 0..cfg.concurrency {
        let client_c = client.clone();
        let base_c = cfg.base_url.clone();
        let key_c = cfg.api_key.clone();
        let total_c = Arc::clone(&total_requests);
        let err_c = Arc::clone(&errors);
        let lat_c = Arc::clone(&latencies);
        let mode = cfg.mode;

        handles.push(tokio::spawn(async move {
            let mut local_lats = Vec::with_capacity(512);
            let mut iter = 0usize;
            while Instant::now() < deadline {
                let req_start = Instant::now();
                let res = match mode {
                    Mode::Read => {
                        let path = match (worker_idx + iter) % 4 {
                            0 => "/api/v1/overview",
                            1 => "/api/v1/certificates",
                            2 => "/api/v1/alerts",
                            _ => "/api/v1/blast-radius?algorithm=rsa",
                        };
                        let mut rb = client_c.get(format!("{base_c}{path}"));
                        if let Some(k) = &key_c {
                            rb = rb.header("X-API-Key", k);
                        }
                        rb.send().await
                    }
                    Mode::Enqueue => {
                        let mut rb = client_c.post(format!("{base_c}/api/v1/scans/tls")).json(
                            &serde_json::json!({
                                "targets": ["127.0.0.1:1"],
                                "async": true
                            }),
                        );
                        if let Some(k) = &key_c {
                            rb = rb.header("X-API-Key", k);
                        }
                        rb.send().await
                    }
                    Mode::Mixed => {
                        if iter.is_multiple_of(5) {
                            let mut rb = client_c.post(format!("{base_c}/api/v1/scans/tls")).json(
                                &serde_json::json!({
                                    "targets": ["127.0.0.1:1"],
                                    "async": true
                                }),
                            );
                            if let Some(k) = &key_c {
                                rb = rb.header("X-API-Key", k);
                            }
                            rb.send().await
                        } else {
                            let mut rb = client_c.get(format!("{base_c}/api/v1/overview"));
                            if let Some(k) = &key_c {
                                rb = rb.header("X-API-Key", k);
                            }
                            rb.send().await
                        }
                    }
                };
                iter += 1;
                total_c.fetch_add(1, Ordering::Relaxed);
                match res {
                    Ok(resp) if resp.status().is_success() => {
                        let _ = resp.bytes().await;
                        local_lats.push(req_start.elapsed().as_secs_f64() * 1000.0);
                    }
                    _ => {
                        err_c.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
            let mut guard = lat_c.lock().await;
            guard.extend(local_lats);
        }));
    }

    for h in handles {
        let _ = h.await;
    }

    let elapsed = start.elapsed().as_secs_f64();
    let total = total_requests.load(Ordering::Relaxed);
    let err_count = errors.load(Ordering::Relaxed);
    let mut lats = latencies.lock().await;
    lats.sort_by(|a, b| a.total_cmp(b));

    let mode_name = match cfg.mode {
        Mode::Read => "read",
        Mode::Mixed => "mixed",
        Mode::Enqueue => "enqueue",
    };

    let report = LoadReport {
        base_url: cfg.base_url,
        mode: mode_name.to_string(),
        concurrency: cfg.concurrency,
        duration_secs: cfg.duration_secs,
        total_requests: total,
        errors: err_count,
        rps: if elapsed > 0.0 {
            total as f64 / elapsed
        } else {
            0.0
        },
        p50_ms: percentile(&lats, 0.50),
        p95_ms: percentile(&lats, 0.95),
        p99_ms: percentile(&lats, 0.99),
        max_ms: lats.last().copied().unwrap_or(0.0),
    };

    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(())
}
