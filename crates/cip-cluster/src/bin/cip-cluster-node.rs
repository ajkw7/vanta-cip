#![deny(warnings)]

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use cip_cluster::http::build_ops_router;
use cip_cluster::{FeatureLevel, RaftConfig, RaftNode, TcpRpcServer, TcpTransport};
use tokio::net::TcpListener;

fn parse_peers_map(raw: &str) -> Result<HashMap<u64, String>, String> {
    let mut map = HashMap::new();
    for part in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        let (id_str, addr) = part
            .split_once('=')
            .ok_or_else(|| format!("invalid peer entry '{part}'; expected id=host:port"))?;
        let id: u64 = id_str
            .trim()
            .parse()
            .map_err(|e| format!("invalid peer id '{id_str}': {e}"))?;
        map.insert(id, addr.trim().to_string());
    }
    Ok(map)
}

/// Reads `CIP_CLUSTER_START_LEVEL`.
fn parse_start_level(raw: &str) -> Result<Option<FeatureLevel>, String> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Ok(None);
    }
    raw.parse::<u32>()
        .ok()
        .and_then(|number| FeatureLevel::try_from(number).ok())
        // Data of later levels always names its level.
        .filter(|level| *level <= FeatureLevel::V1)
        .map(Some)
        .ok_or_else(|| format!("CIP_CLUSTER_START_LEVEL must be 0 or 1, not '{raw}'"))
}

/// Reads `CIP_CLUSTER_HOLD_LEVEL`. A typo must not end the hold, which is final.
fn parse_hold_level(raw: &str) -> Result<bool, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" => Ok(true),
        "" | "0" | "false" | "no" => Ok(false),
        _ => Err(format!(
            "CIP_CLUSTER_HOLD_LEVEL must be true or false, not '{raw}'"
        )),
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let node_id: u64 = std::env::var("CIP_NODE_ID")
        .unwrap_or_else(|_| "1".to_string())
        .parse()?;
    let rpc_addr = std::env::var("CIP_RPC_ADDR").unwrap_or_else(|_| "127.0.0.1:7001".to_string());
    let http_addr = std::env::var("CIP_HTTP_ADDR").unwrap_or_else(|_| "127.0.0.1:7101".to_string());
    let data_dir = PathBuf::from(
        std::env::var("CIP_DATA_DIR").unwrap_or_else(|_| format!("data/node-{node_id}")),
    );
    let peers_raw = std::env::var("CIP_CLUSTER_PEERS").unwrap_or_default();
    let mut peer_map = parse_peers_map(&peers_raw)?;
    peer_map.remove(&node_id);

    let peer_ids: Vec<u64> = peer_map.keys().copied().collect();
    let transport = Arc::new(TcpTransport::new(peer_map, Duration::from_millis(600)));
    let mut config = RaftConfig::with_defaults(node_id, peer_ids, data_dir);
    config.start_level =
        parse_start_level(&std::env::var("CIP_CLUSTER_START_LEVEL").unwrap_or_default())?;
    config.hold_level =
        parse_hold_level(&std::env::var("CIP_CLUSTER_HOLD_LEVEL").unwrap_or_default())?;

    let handle = RaftNode::spawn(config, transport)?;
    let rpc_listener = TcpListener::bind(&rpc_addr).await?;
    let _rpc_task = TcpRpcServer::spawn(rpc_listener, handle.clone());

    let http_listener = TcpListener::bind(&http_addr).await?;
    let app = build_ops_router(handle.clone());
    println!("cip-cluster-node {node_id}: rpc={rpc_addr} http={http_addr}");

    axum::serve(http_listener, app).await?;
    handle.shutdown();

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_levels_that_old_data_may_have_can_be_declared() {
        assert_eq!(parse_start_level(""), Ok(None));
        assert_eq!(parse_start_level("0"), Ok(Some(FeatureLevel::V0)));
        assert_eq!(parse_start_level(" 1 "), Ok(Some(FeatureLevel::V1)));
        for refused in ["2", "3", "-1", "one"] {
            assert!(parse_start_level(refused).is_err(), "{refused}");
        }
    }
}
