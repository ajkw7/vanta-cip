#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )
)]

//! `cip` command-line interface for cryptographic discovery, analysis,
//! risk scoring, policy evaluation, alerting, forecasting, simulation,
//! benchmarking, and digital twin export.

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use cip_alert::{
    alerts_from_compliance, alerts_from_forecasts, alerts_from_risk, alerts_from_trust, AlertEngine,
};
use cip_analysis::AnalysisEngine;
use cip_analysis_tls::{TlsPostureAnalyzer, TlsRiskModel};
use cip_analysis_trust::{TrustChainAnalyzer, TrustChainRiskModel};
use cip_analysis_x509::{CertPostureAnalyzer, CertRiskModel};
use cip_benchmark::BenchmarkEngine;
use cip_core::{
    Algorithm, AlgorithmFamily, CertificateValidation, ComplianceStatus, DigitalTwin, NodeId,
    NodeMeta,
};
use cip_discovery::DiscoveryEngine;
use cip_discovery_tls::{TlsHandshakeDiscovery, TlsTarget};
use cip_discovery_x509::X509PathDiscovery;
use cip_monitor::diff_twins;
use cip_plugin::{SimulationEngine, Skipped};
use cip_policy::{Policy, PolicyEngine};
use cip_predict::{CertExpiryPredictor, Predictor};
use cip_risk::{organization_summary, RiskEngine};
use cip_simulate::{AlgorithmMigrationSimulator, FailureSimulator};

/// Set when a scan may lack certificates that it should have found.
static INCOMPLETE_SCAN: AtomicBool = AtomicBool::new(false);

fn main() -> ExitCode {
    let code = run();
    if INCOMPLETE_SCAN.load(Ordering::Relaxed) {
        // Last, where it is seen after a long report.
        eprintln!("cip: the scan was incomplete, see the skipped items above");
        return ExitCode::FAILURE;
    }
    code
}

fn run() -> ExitCode {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        print_usage();
        return ExitCode::SUCCESS;
    }
    let subcommand = args.remove(0);
    match subcommand.as_str() {
        "-h" | "--help" | "help" => {
            print_usage();
            ExitCode::SUCCESS
        }
        "-V" | "--version" => {
            println!("cip {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        "scan-certs" => scan_certs(args),
        "scan-tls" => scan_tls(args),
        "benchmark" => benchmark(args),
        "predict" => predict(args),
        "simulate" => simulate(args),
        "diff" => diff(args),
        "observatory" => observatory(args),
        "policy" => policy(args),
        "alerts" => alerts(args),
        "blast-radius" => blast_radius(args),
        "fail" => fail(args),
        "export" => export(args),
        other => {
            eprintln!("cip: unknown subcommand '{other}'");
            print_usage();
            ExitCode::FAILURE
        }
    }
}

fn print_usage() {
    println!(
        "cip {} - Cryptographic Intelligence Platform CLI",
        env!("CARGO_PKG_VERSION")
    );
    println!("Unusable files in directories and failed TLS targets are listed on stderr. The");
    println!("exit code is 1 if a certificate may be missing because of them.");
    println!("usage:");
    println!("  cip scan-certs <cert-file-or-dir>...");
    println!("  cip scan-tls <host[:port]>...              live TLS handshake (default port 443)");
    println!(
        "  cip benchmark <algorithm-name | all>       benchmark one algorithm or all providers"
    );
    println!("  cip predict [--days N] <cert-file-or-dir>...");
    println!("  cip simulate <from-algorithm> <to-algorithm> [cert-file-or-dir]...");
    println!("  cip diff <before-dir-or-file> <after-dir-or-file>");
    println!("  cip observatory <cert-file-or-dir>...");
    println!("  cip policy <cert-file-or-dir>...           evaluate against baseline policy");
    println!("  cip alerts <cert-file-or-dir>...            severity-ranked alerts");
    println!("  cip blast-radius <algorithm-name> <cert-file-or-dir>...");
    println!("  cip fail <node-label> <cert-file-or-dir>...           simulate a node failure");
    println!("  cip export [--tls <host[:port]>]... [cert-file-or-dir]...  export twin JSON");
}

fn discover(paths: &[String]) -> Result<DigitalTwin, String> {
    let mut twin = DigitalTwin::new();
    let mut engine = DiscoveryEngine::new();
    let path_bufs: Vec<PathBuf> = paths.iter().map(PathBuf::from).collect();
    engine.register(Box::new(X509PathDiscovery::new(path_bufs)));
    run_discovery(&engine, &mut twin)?;
    Ok(twin)
}

/// Prints what was skipped, to stderr because stdout may be read by a program.
fn run_discovery(engine: &DiscoveryEngine, twin: &mut DigitalTwin) -> Result<Vec<NodeId>, String> {
    let mut skipped = Vec::new();
    let found = engine
        .run_all_reporting(twin, &mut skipped)
        .map_err(|e| e.0)?;
    for item in &skipped {
        eprintln!("cip: skipped {item}");
    }
    if is_incomplete(found.len(), &skipped) {
        INCOMPLETE_SCAN.store(true, Ordering::Relaxed);
    }
    Ok(found)
}

/// Other files beside certificates are normal, but not if there is nothing else.
fn is_incomplete(found: usize, skipped: &[Skipped]) -> bool {
    skipped.iter().any(|s| s.is_failure) || (found == 0 && !skipped.is_empty())
}

fn sorted_cert_ids(twin: &DigitalTwin) -> Vec<NodeId> {
    let mut certs: Vec<_> = twin.certificates.values().collect();
    certs.sort_by(|a, b| {
        a.subject
            .cmp(&b.subject)
            .then_with(|| a.issuer.cmp(&b.issuer))
    });
    certs.into_iter().map(|c| c.meta.id).collect()
}

fn scan_certs(paths: Vec<String>) -> ExitCode {
    if paths.is_empty() {
        eprintln!("cip scan-certs: expected at least one certificate file or directory");
        return ExitCode::FAILURE;
    }
    let mut twin = match discover(&paths) {
        Ok(twin) => twin,
        Err(e) => {
            eprintln!("cip scan-certs: discovery failed: {e}");
            return ExitCode::FAILURE;
        }
    };

    let ids = sorted_cert_ids(&twin);
    let mut had_warning = false;
    for id in ids {
        had_warning |= analyze_and_print(&mut twin, id);
    }

    let summary = organization_summary(&twin);
    println!(
        "\norganization summary: {} scored, {} unscored, average {:.0}/100, {} high-risk",
        summary.certificates_scored,
        summary.certificates_unscored,
        summary.average_score,
        summary.high_risk_count
    );

    if had_warning {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}

fn analyze_and_print(twin: &mut DigitalTwin, id: NodeId) -> bool {
    let Some(cert) = twin.certificates.get(&id) else {
        return false;
    };
    println!("\n{}", cert.subject);
    println!("  issuer: {}", cert.issuer);

    let mut analysis = AnalysisEngine::new();
    analysis.register(Box::new(CertPostureAnalyzer));
    let mut had_warning = false;
    match analysis.analyze(twin, id) {
        Ok(report) => {
            for finding in &report.findings {
                println!("  info:    {finding}");
            }
            for warning in &report.warnings {
                println!("  warning: {warning}");
                had_warning = true;
            }
        }
        Err(e) => eprintln!("  analysis failed: {}", e.0),
    }

    let mut risk = RiskEngine::new();
    risk.register(Box::new(CertRiskModel));
    match risk.assess(twin, id) {
        Ok(assessment) => {
            println!("  risk score: {:.0}/100", assessment.score.0);
            if let Some(cert) = twin.certificates.get_mut(&id) {
                cert.meta.risk_score = Some(assessment.score);
            }
        }
        Err(e) => eprintln!("  risk assessment failed: {}", e.0),
    }
    had_warning
}

/// Parses `[ipv6]:port`, `host:port`, or bare `host` (defaulting to port 443).
fn parse_tls_target(spec: &str) -> Result<TlsTarget, String> {
    if spec.is_empty() {
        return Err("empty TLS target".to_string());
    }
    if let Some(rest) = spec.strip_prefix('[') {
        let (host, port_part) = rest
            .split_once(']')
            .ok_or_else(|| format!("unclosed '[' in '{spec}'"))?;
        if host.is_empty() {
            return Err(format!("empty host in '{spec}'"));
        }
        let port = match port_part.strip_prefix(':') {
            Some(p) => p
                .parse::<u16>()
                .map_err(|_| format!("invalid port in '{spec}'"))?,
            None if port_part.is_empty() => 443,
            None => return Err(format!("expected [host]:port, got '{spec}'")),
        };
        return Ok(TlsTarget::new(host, port));
    }
    if spec.parse::<std::net::IpAddr>().is_ok() {
        return Ok(TlsTarget::new(spec, 443));
    }
    if let Some((host, port)) = spec.rsplit_once(':') {
        if host.is_empty() {
            return Err(format!("empty host in '{spec}'"));
        }
        let port: u16 = port
            .parse()
            .map_err(|_| format!("invalid port in '{spec}'"))?;
        return Ok(TlsTarget::new(host, port));
    }
    Ok(TlsTarget::new(spec, 443))
}

fn scan_tls(args: Vec<String>) -> ExitCode {
    if args.is_empty() {
        eprintln!("cip scan-tls: expected at least one host[:port]");
        return ExitCode::FAILURE;
    }
    let mut targets = Vec::with_capacity(args.len());
    for spec in &args {
        match parse_tls_target(spec) {
            Ok(t) => targets.push(t),
            Err(e) => {
                eprintln!("cip scan-tls: {e}");
                return ExitCode::FAILURE;
            }
        }
    }

    let mut twin = DigitalTwin::new();
    let mut engine = DiscoveryEngine::new();
    engine.register(Box::new(TlsHandshakeDiscovery::new(targets)));
    let leaf_ids = match run_discovery(&engine, &mut twin) {
        Ok(ids) => ids,
        Err(e) => {
            eprintln!("cip scan-tls: handshake failed: {e}");
            return ExitCode::FAILURE;
        }
    };

    let mut service_ids: Vec<_> = twin.services.keys().copied().collect();
    service_ids.sort_by_key(|id| {
        twin.services
            .get(id)
            .map(|s| s.meta.label.clone())
            .unwrap_or_default()
    });
    let mut had_warning = false;
    for id in service_ids {
        had_warning |= analyze_tls_and_print(&mut twin, id);
    }
    for id in leaf_ids {
        had_warning |= analyze_and_print(&mut twin, id);
        had_warning |= analyze_trust_chain_and_print(&mut twin, id);
    }
    if had_warning {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}

fn analyze_trust_chain_and_print(twin: &mut DigitalTwin, leaf_cert_id: NodeId) -> bool {
    let Some(cert) = twin.certificates.get(&leaf_cert_id) else {
        return false;
    };
    println!("\n{} (trust chain)", cert.subject);

    let mut analysis = AnalysisEngine::new();
    analysis.register(Box::new(TrustChainAnalyzer));
    let mut had_warning = false;
    match analysis.analyze(twin, leaf_cert_id) {
        Ok(report) => {
            for finding in &report.findings {
                println!("  info:    {finding}");
            }
            for warning in &report.warnings {
                println!("  warning: {warning}");
                had_warning = true;
            }
        }
        Err(e) => eprintln!("  analysis failed: {}", e.0),
    }

    let mut risk = RiskEngine::new();
    risk.register(Box::new(TrustChainRiskModel));
    match risk.assess(twin, leaf_cert_id) {
        Ok(assessment) => println!("  chain risk score: {:.0}/100", assessment.score.0),
        Err(e) => eprintln!("  risk assessment failed: {}", e.0),
    }
    had_warning
}

fn analyze_tls_and_print(twin: &mut DigitalTwin, id: NodeId) -> bool {
    let Some(service) = twin.services.get(&id) else {
        return false;
    };
    println!("\n{}", service.meta.label);
    if let Some(v) = &service.negotiated_protocol_version {
        println!("  protocol:     {v}");
    }
    if let Some(c) = &service.negotiated_cipher_suite {
        println!("  cipher suite: {c}");
    }
    let mut had_warning = false;
    if let Some(CertificateValidation::Untrusted(reason)) = &service.certificate_validation {
        println!("  warning: certificate is not trusted: {reason}");
        had_warning = true;
    }

    let mut analysis = AnalysisEngine::new();
    analysis.register(Box::new(TlsPostureAnalyzer));
    match analysis.analyze(twin, id) {
        Ok(report) => {
            for finding in &report.findings {
                println!("  info:    {finding}");
            }
            for warning in &report.warnings {
                println!("  warning: {warning}");
                had_warning = true;
            }
        }
        Err(e) => eprintln!("  analysis failed: {}", e.0),
    }

    let mut risk = RiskEngine::new();
    risk.register(Box::new(TlsRiskModel));
    match risk.assess(twin, id) {
        Ok(assessment) => {
            println!("  risk score: {:.0}/100", assessment.score.0);
            if let Some(service) = twin.services.get_mut(&id) {
                service.meta.risk_score = Some(assessment.score);
            }
        }
        Err(e) => eprintln!("  risk assessment failed: {}", e.0),
    }
    had_warning
}

const BENCHMARK_ALL_NAMES: &[&str] = &[
    "SHA-256",
    "SHA3-256",
    "BLAKE3",
    "AES-256-GCM",
    "ChaCha20-Poly1305",
    "Ed25519",
    "X25519",
    "ML-KEM-768",
    "ML-DSA-65",
    "Argon2id",
];

fn benchmark(args: Vec<String>) -> ExitCode {
    let Some(name) = args.into_iter().next() else {
        eprintln!("cip benchmark: expected an algorithm name (e.g. 'SHA-256') or 'all'");
        return ExitCode::FAILURE;
    };

    let mut engine = BenchmarkEngine::new();
    for provider in cip_benchmark_crypto::all_providers() {
        engine.register(provider);
    }

    if name == "all" || name == "--all" {
        return benchmark_all(&engine);
    }

    let algorithm = Algorithm {
        meta: NodeMeta::new(&name),
        family: AlgorithmFamily::Hash,
        post_quantum: false,
    };
    let results = engine.run_supported(&algorithm);

    if results.is_empty() {
        eprintln!("cip benchmark: no provider supports '{name}'");
        eprintln!("supported: {}", BENCHMARK_ALL_NAMES.join(", "));
        return ExitCode::FAILURE;
    }

    for (provider, result) in results {
        println!("{provider}:");
        if let Some(tp) = result.throughput_ops_per_sec {
            println!("  throughput: {tp:.0} ops/sec");
        }
        if let Some(lat) = result.latency_ns {
            println!("  latency:    {lat:.1} ns/op");
        }
    }
    ExitCode::SUCCESS
}

fn benchmark_all(engine: &BenchmarkEngine) -> ExitCode {
    println!("{:<24} {:>16} {:>16}", "provider", "ops/sec", "ns/op");
    for label in BENCHMARK_ALL_NAMES {
        let algorithm = Algorithm {
            meta: NodeMeta::new(*label),
            family: AlgorithmFamily::Hash,
            post_quantum: false,
        };
        for (provider, result) in engine.run_supported(&algorithm) {
            let tp = result
                .throughput_ops_per_sec
                .map_or_else(|| "-".to_string(), |v| format!("{v:.0}"));
            let lat = result
                .latency_ns
                .map_or_else(|| "-".to_string(), |v| format!("{v:.1}"));
            println!("{provider:<24} {tp:>16} {lat:>16}");
        }
    }
    ExitCode::SUCCESS
}

fn take_days_flag(mut args: Vec<String>, default_days: u64) -> Result<(u64, Vec<String>), String> {
    let Some(flag) = args.first() else {
        return Ok((default_days, args));
    };
    if flag != "--days" {
        return Ok((default_days, args));
    }
    let Some(value) = args.get(1) else {
        return Err("--days expects a number".to_string());
    };
    let days = value
        .parse::<u64>()
        .map_err(|_| "--days expects a number".to_string())?;
    args.drain(0..2);
    Ok((days, args))
}

fn predict(args: Vec<String>) -> ExitCode {
    let (days, args) = match take_days_flag(args, 30) {
        Ok(parsed) => parsed,
        Err(e) => {
            eprintln!("cip predict: {e}");
            return ExitCode::FAILURE;
        }
    };
    if args.is_empty() {
        eprintln!("cip predict: expected at least one certificate file or directory");
        return ExitCode::FAILURE;
    }

    let twin = match discover(&args) {
        Ok(twin) => twin,
        Err(e) => {
            eprintln!("cip predict: discovery failed: {e}");
            return ExitCode::FAILURE;
        }
    };

    let lookahead = Duration::from_secs(days.saturating_mul(24 * 60 * 60));
    let predictor = CertExpiryPredictor::new(lookahead);
    let mut forecasts = predictor.predict(&twin);
    forecasts.sort_by(|a, b| {
        a.predicted_at
            .cmp(&b.predicted_at)
            .then_with(|| a.detail.cmp(&b.detail))
    });
    if forecasts.is_empty() {
        println!("no certificates expire within {days} day(s)");
        return ExitCode::SUCCESS;
    }
    for forecast in &forecasts {
        println!(
            "[{:.0}% confidence] {}",
            forecast.confidence * 100.0,
            forecast.detail
        );
    }
    ExitCode::SUCCESS
}

fn simulate(mut args: Vec<String>) -> ExitCode {
    if args.len() < 2 {
        eprintln!("cip simulate: expected <from-algorithm> <to-algorithm> [cert-file-or-dir]...");
        return ExitCode::FAILURE;
    }
    let to = args.remove(1);
    let from = args.remove(0);
    let paths = args;

    let twin = if paths.is_empty() {
        DigitalTwin::new()
    } else {
        match discover(&paths) {
            Ok(twin) => twin,
            Err(e) => {
                eprintln!("cip simulate: discovery failed: {e}");
                return ExitCode::FAILURE;
            }
        }
    };

    let scenario = cip_plugin::SimulationScenario::algorithm_swap(from, to);
    match (AlgorithmMigrationSimulator).simulate(&twin, &scenario) {
        Ok(outcome) => {
            print_simulation_outcome(&scenario.description, &outcome);
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("cip simulate: {}", e.0);
            ExitCode::FAILURE
        }
    }
}

fn print_simulation_outcome(description: &str, outcome: &cip_plugin::SimulationOutcome) {
    println!("scenario: {description}");
    let fields = [
        ("compatibility impact", &outcome.compatibility_impact),
        ("performance impact", &outcome.performance_impact),
        ("security improvement", &outcome.security_improvement),
        ("operational risk", &outcome.operational_risk),
        ("rollback complexity", &outcome.rollback_complexity),
    ];
    for (label, value) in fields {
        if let Some(v) = value {
            println!("  {label:<21} {v}");
        }
    }
}

fn diff(args: Vec<String>) -> ExitCode {
    let (Some(before_path), Some(after_path), 2) = (args.first(), args.get(1), args.len()) else {
        eprintln!("cip diff: expected exactly <before-dir-or-file> <after-dir-or-file>");
        return ExitCode::FAILURE;
    };

    let before = match discover(std::slice::from_ref(before_path)) {
        Ok(twin) => twin,
        Err(e) => {
            eprintln!("cip diff: discovery of 'before' failed: {e}");
            return ExitCode::FAILURE;
        }
    };
    let after = match discover(std::slice::from_ref(after_path)) {
        Ok(twin) => twin,
        Err(e) => {
            eprintln!("cip diff: discovery of 'after' failed: {e}");
            return ExitCode::FAILURE;
        }
    };

    let mut events = diff_twins(&before, &after);
    events.sort_by(|a, b| a.detail.cmp(&b.detail));
    if events.is_empty() {
        println!("no changes detected");
        return ExitCode::SUCCESS;
    }
    for event in &events {
        println!("[{:?}] {}", event.kind, event.detail);
    }
    ExitCode::SUCCESS
}

fn observatory(paths: Vec<String>) -> ExitCode {
    if paths.is_empty() {
        eprintln!("cip observatory: expected at least one certificate file or directory");
        return ExitCode::FAILURE;
    }
    let twin = match discover(&paths) {
        Ok(twin) => twin,
        Err(e) => {
            eprintln!("cip observatory: discovery failed: {e}");
            return ExitCode::FAILURE;
        }
    };

    let snapshot = cip_observatory::snapshot_from_twin(&twin);
    let mut counts: Vec<_> = snapshot.counts.into_iter().collect();
    counts.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    for (key, count) in counts {
        println!("{count:>4}  {key}");
    }
    ExitCode::SUCCESS
}

fn policy(paths: Vec<String>) -> ExitCode {
    if paths.is_empty() {
        eprintln!("cip policy: expected at least one certificate file or directory");
        return ExitCode::FAILURE;
    }
    let mut twin = match discover(&paths) {
        Ok(twin) => twin,
        Err(e) => {
            eprintln!("cip policy: discovery failed: {e}");
            return ExitCode::FAILURE;
        }
    };

    let policy = Policy::baseline();
    println!("policy: {}", policy.name);
    let mut report = PolicyEngine::new(policy).evaluate(&mut twin);
    report.violations.sort_by_key(|a| node_label(&twin, a.0));
    println!(
        "compliant: {}  non-compliant: {}",
        report.compliant, report.non_compliant
    );
    for (id, violations) in &report.violations {
        println!("\n{}", node_label(&twin, *id));
        for violation in violations {
            println!("  violation: {violation}");
        }
    }
    if report.non_compliant > 0 {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}

fn node_label(twin: &DigitalTwin, id: NodeId) -> String {
    twin.certificates
        .get(&id)
        .map(|c| c.subject.clone())
        .or_else(|| twin.services.get(&id).map(|s| s.meta.label.clone()))
        .unwrap_or_else(|| id.to_string())
}

fn build_alerts(twin: &DigitalTwin) -> Vec<cip_alert::Alert> {
    let predictor = CertExpiryPredictor::new(Duration::from_secs(30 * 24 * 60 * 60));
    let forecasts = predictor.predict(twin);

    let mut engine = AlertEngine::new();
    engine.ingest(alerts_from_forecasts(&forecasts));
    engine.ingest(alerts_from_risk(twin, 50.0));
    engine.ingest(alerts_from_compliance(twin));
    engine.ingest(alerts_from_trust(twin));
    engine.into_sorted()
}

fn alerts(paths: Vec<String>) -> ExitCode {
    if paths.is_empty() {
        eprintln!("cip alerts: expected at least one certificate file or directory");
        return ExitCode::FAILURE;
    }
    let mut twin = match discover(&paths) {
        Ok(twin) => twin,
        Err(e) => {
            eprintln!("cip alerts: discovery failed: {e}");
            return ExitCode::FAILURE;
        }
    };

    score_every_certificate(&mut twin);
    let _ = PolicyEngine::new(Policy::baseline()).evaluate(&mut twin);
    let alerts = build_alerts(&twin);

    if alerts.is_empty() {
        println!("no alerts");
        return ExitCode::SUCCESS;
    }
    for alert in &alerts {
        println!(
            "[{:?}] ({}) {}",
            alert.severity, alert.source, alert.message
        );
    }
    if alerts
        .iter()
        .any(|a| a.severity == cip_alert::AlertSeverity::Critical)
    {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}

fn score_every_certificate(twin: &mut DigitalTwin) {
    let mut risk = RiskEngine::new();
    risk.register(Box::new(CertRiskModel));
    let ids: Vec<_> = twin.certificates.keys().copied().collect();
    for id in ids {
        let Ok(assessment) = risk.assess(twin, id) else {
            continue;
        };
        if let Some(cert) = twin.certificates.get_mut(&id) {
            cert.meta.risk_score = Some(assessment.score);
        }
    }
}

fn score_every_service(twin: &mut DigitalTwin) {
    let mut risk = RiskEngine::new();
    risk.register(Box::new(TlsRiskModel));
    let ids: Vec<_> = twin.services.keys().copied().collect();
    for id in ids {
        let Ok(assessment) = risk.assess(twin, id) else {
            continue;
        };
        if let Some(service) = twin.services.get_mut(&id) {
            service.meta.risk_score = Some(assessment.score);
        }
    }
}

fn blast_radius(mut args: Vec<String>) -> ExitCode {
    if args.is_empty() {
        eprintln!("cip blast-radius: expected <algorithm-name> [cert-file-or-dir]...");
        return ExitCode::FAILURE;
    }
    let algorithm_name = args.remove(0).to_lowercase();
    let paths = args;
    let twin = if paths.is_empty() {
        DigitalTwin::new()
    } else {
        match discover(&paths) {
            Ok(twin) => twin,
            Err(e) => {
                eprintln!("cip blast-radius: discovery failed: {e}");
                return ExitCode::FAILURE;
            }
        }
    };

    let matches: Vec<(NodeId, String)> = twin
        .algorithms
        .iter()
        .filter(|(_, a)| a.meta.label.to_lowercase().contains(&algorithm_name))
        .map(|(id, a)| (*id, a.meta.label.clone()))
        .collect();
    if matches.is_empty() {
        eprintln!("cip blast-radius: no algorithm matching '{algorithm_name}' found");
        return ExitCode::FAILURE;
    }

    for (id, label) in matches {
        println!("\nblast radius of {label}:");
        let impacts = cip_dependency::blast_radius_of_algorithm(&twin, id);
        if impacts.is_empty() {
            println!("  no certificates use this algorithm");
        }
        for impact in impacts {
            println!("  {:<12} {}", impact.kind, impact.label);
        }
    }
    ExitCode::SUCCESS
}

fn find_node_by_label(twin: &DigitalTwin, needle: &str) -> Option<(NodeId, &'static str)> {
    let needle = needle.to_lowercase();
    let contains = |label: &str| label.to_lowercase().contains(&needle);
    if let Some(c) = twin.certificates.values().find(|c| contains(&c.subject)) {
        return Some((c.meta.id, "certificate"));
    }
    if let Some(s) = twin.services.values().find(|s| contains(&s.meta.label)) {
        return Some((s.meta.id, "service"));
    }
    if let Some(a) = twin.applications.values().find(|a| contains(&a.meta.label)) {
        return Some((a.meta.id, "application"));
    }
    if let Some(s) = twin.systems.values().find(|s| contains(&s.meta.label)) {
        return Some((s.meta.id, "system"));
    }
    if let Some(n) = twin.networks.values().find(|n| contains(&n.meta.label)) {
        return Some((n.meta.id, "network"));
    }
    twin.organizations
        .values()
        .find(|o| contains(&o.meta.label))
        .map(|o| (o.meta.id, "organization"))
}

fn fail(mut args: Vec<String>) -> ExitCode {
    if args.is_empty() {
        eprintln!("cip fail: expected <node-label> [cert-file-or-dir]...");
        return ExitCode::FAILURE;
    }
    let label = args.remove(0);
    let paths = args;
    let twin = if paths.is_empty() {
        DigitalTwin::new()
    } else {
        match discover(&paths) {
            Ok(twin) => twin,
            Err(e) => {
                eprintln!("cip fail: discovery failed: {e}");
                return ExitCode::FAILURE;
            }
        }
    };

    let Some((node_id, kind)) = find_node_by_label(&twin, &label) else {
        eprintln!("cip fail: no node matching '{label}' found");
        return ExitCode::FAILURE;
    };
    let scenario =
        cip_plugin::SimulationScenario::node_failure(node_id, format!("{kind} '{label}' fails"));
    match (FailureSimulator).simulate(&twin, &scenario) {
        Ok(outcome) => {
            print_simulation_outcome(&scenario.description, &outcome);
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("cip fail: {}", e.0);
            ExitCode::FAILURE
        }
    }
}

fn to_unix(t: SystemTime) -> i64 {
    match t.duration_since(UNIX_EPOCH) {
        Ok(d) => d.as_secs() as i64,
        Err(e) => -(e.duration().as_secs() as i64),
    }
}

fn parse_export_args(args: Vec<String>) -> Result<(Vec<TlsTarget>, Vec<String>), String> {
    let mut tls_targets = Vec::new();
    let mut paths = Vec::new();
    let mut iter = args.into_iter();
    while let Some(arg) = iter.next() {
        if arg == "--tls" {
            let Some(spec) = iter.next() else {
                return Err("--tls expects a host[:port] argument".to_string());
            };
            tls_targets.push(parse_tls_target(&spec)?);
        } else {
            paths.push(arg);
        }
    }
    Ok((tls_targets, paths))
}

fn export(args: Vec<String>) -> ExitCode {
    let (tls_targets, paths) = match parse_export_args(args) {
        Ok(parsed) => parsed,
        Err(e) => {
            eprintln!("cip export: {e}");
            return ExitCode::FAILURE;
        }
    };
    if tls_targets.is_empty() && paths.is_empty() {
        eprintln!("cip export: expected at least one certificate path or --tls target");
        return ExitCode::FAILURE;
    }

    let mut twin = DigitalTwin::new();
    let mut discovery = DiscoveryEngine::new();
    if !paths.is_empty() {
        discovery.register(Box::new(X509PathDiscovery::new(
            paths.into_iter().map(PathBuf::from).collect(),
        )));
    }
    if !tls_targets.is_empty() {
        discovery.register(Box::new(TlsHandshakeDiscovery::new(tls_targets)));
    }
    if let Err(e) = run_discovery(&discovery, &mut twin) {
        eprintln!("cip export: discovery failed: {e}");
        return ExitCode::FAILURE;
    }

    let output = build_export_json(&mut twin);
    match serde_json::to_string_pretty(&output) {
        Ok(text) => println!("{text}"),
        Err(e) => {
            eprintln!("cip export: failed to serialize twin: {e}");
            return ExitCode::FAILURE;
        }
    }
    ExitCode::SUCCESS
}

fn build_export_json(twin: &mut DigitalTwin) -> serde_json::Value {
    score_every_certificate(twin);
    score_every_service(twin);
    let policy = Policy::baseline();
    let policy_name = policy.name.clone();
    let report = PolicyEngine::new(policy).evaluate(twin);
    let risk_summary = organization_summary(twin);
    let certs = export_certificates(twin);
    let services = export_services(twin);
    let alerts_json: Vec<serde_json::Value> = build_alerts(twin)
        .into_iter()
        .map(|a| {
            serde_json::json!({
                "severity": format!("{:?}", a.severity),
                "source": a.source,
                "message": a.message,
            })
        })
        .collect();
    let pq_ready = certs
        .iter()
        .filter(|c| c["post_quantum"].as_bool().unwrap_or(false))
        .count();

    serde_json::json!({
        "generated_at": to_unix(SystemTime::now()),
        "policy": policy_name,
        "summary": {
            "certificates": certs.len(),
            "services": services.len(),
            "average_risk": risk_summary.average_score,
            "high_risk": risk_summary.high_risk_count,
            "policy_compliant": report.compliant,
            "policy_violations": report.non_compliant,
            "post_quantum_ready": pq_ready,
        },
        "certificates": certs,
        "services": services,
        "alerts": alerts_json,
    })
}

fn compliance_fields(status: &ComplianceStatus) -> (bool, Vec<String>) {
    match status {
        ComplianceStatus::Compliant => (true, Vec::new()),
        ComplianceStatus::NonCompliant(v) => (false, v.clone()),
        ComplianceStatus::Unknown => (false, Vec::new()),
    }
}

fn export_certificates(twin: &DigitalTwin) -> Vec<serde_json::Value> {
    let mut certs: Vec<_> = twin.certificates.values().collect();
    certs.sort_by(|a, b| {
        let ra = a.meta.risk_score.map_or(0.0, |s| s.0);
        let rb = b.meta.risk_score.map_or(0.0, |s| s.0);
        rb.total_cmp(&ra).then_with(|| a.subject.cmp(&b.subject))
    });
    certs
        .into_iter()
        .map(|cert| {
            let key = cert.key_id.and_then(|id| twin.keys.get(&id));
            let key_algo = key.and_then(|k| twin.algorithms.get(&k.algorithm_id));
            let sig_algo = cert
                .signature_algorithm_id
                .and_then(|id| twin.algorithms.get(&id));
            let post_quantum = key_algo.is_some_and(|a| a.post_quantum)
                || sig_algo.is_some_and(|a| a.post_quantum);
            let (compliant, violations) = compliance_fields(&cert.meta.compliance);
            serde_json::json!({
                "id": cert.meta.id.to_string(),
                "subject": cert.subject,
                "issuer": cert.issuer,
                "fingerprint_sha256": cert.x509.fingerprint_sha256,
                "serial": cert.x509.serial,
                "subject_alt_names": cert.x509.subject_alt_names,
                "not_before": to_unix(cert.not_before),
                "not_after": to_unix(cert.not_after),
                "risk_score": cert.meta.risk_score.map(|s| s.0),
                "compliant": compliant,
                "violations": violations,
                "post_quantum": post_quantum,
                "key_bits": key.and_then(|k| k.size_bits),
                "key_algorithm": key_algo.map(|a| a.meta.label.clone()),
                "signature_algorithm": sig_algo.map(|a| a.meta.label.clone()),
            })
        })
        .collect()
}

fn export_services(twin: &DigitalTwin) -> Vec<serde_json::Value> {
    let mut services: Vec<_> = twin.services.values().collect();
    services.sort_by(|a, b| {
        let ra = a.meta.risk_score.map_or(0.0, |s| s.0);
        let rb = b.meta.risk_score.map_or(0.0, |s| s.0);
        rb.total_cmp(&ra)
            .then_with(|| a.meta.label.cmp(&b.meta.label))
    });
    services
        .into_iter()
        .map(|service| {
            let (compliant, violations) = compliance_fields(&service.meta.compliance);
            serde_json::json!({
                "id": service.meta.id.to_string(),
                "label": service.meta.label,
                "protocol_version": service.negotiated_protocol_version,
                "cipher_suite": service.negotiated_cipher_suite,
                "risk_score": service.meta.risk_score.map(|s| s.0),
                "compliant": compliant,
                "violations": violations,
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_tls_target_supports_host_port_bare_host_and_ipv6() {
        let a = parse_tls_target("example.com:8443").unwrap();
        assert_eq!(a.host, "example.com");
        assert_eq!(a.port, 8443);

        let b = parse_tls_target("example.com").unwrap();
        assert_eq!(b.host, "example.com");
        assert_eq!(b.port, 443);

        let c = parse_tls_target("[::1]:443").unwrap();
        assert_eq!(c.host, "::1");
        assert_eq!(c.port, 443);

        let d = parse_tls_target("::1").unwrap();
        assert_eq!(d.host, "::1");
        assert_eq!(d.port, 443);

        assert!(parse_tls_target("example.com:notaport").is_err());
        assert!(parse_tls_target("").is_err());
    }

    #[test]
    fn only_missing_certificates_make_a_scan_incomplete() {
        let skipped = |is_failure| Skipped {
            item: "a.pem".to_string(),
            reason: "reason".to_string(),
            is_failure,
        };
        assert!(!is_incomplete(0, &[]));
        assert!(!is_incomplete(1, &[skipped(false)]));
        assert!(is_incomplete(0, &[skipped(false)]));
        assert!(is_incomplete(1, &[skipped(false), skipped(true)]));
    }

    #[test]
    fn take_days_flag_parses_optional_flag() {
        let (days, rest) =
            take_days_flag(vec!["--days".into(), "90".into(), "testdata".into()], 30).unwrap();
        assert_eq!(days, 90);
        assert_eq!(rest, vec!["testdata".to_string()]);

        let (default, rest2) = take_days_flag(vec!["testdata".into()], 30).unwrap();
        assert_eq!(default, 30);
        assert_eq!(rest2, vec!["testdata".to_string()]);
    }

    #[test]
    fn export_json_includes_summary_certificates_and_alerts() {
        let mut twin = discover(&["../../testdata".to_string()]).unwrap();
        let json = build_export_json(&mut twin);
        assert_eq!(json["policy"], "baseline");
        assert!(json["certificates"].as_array().unwrap().len() >= 2);
        assert!(!json["alerts"].as_array().unwrap().is_empty());
        assert!(json["summary"]["policy_violations"].as_u64().unwrap() >= 1);
    }
}
