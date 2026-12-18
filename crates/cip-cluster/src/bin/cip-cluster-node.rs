#![deny(warnings)]

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use cip_cluster::http::build_ops_router;
use cip_cluster::{RaftConfig, RaftNode, TcpRpcServer, TcpTransport};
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
    let config = RaftConfig::with_defaults(node_id, peer_ids, data_dir);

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
