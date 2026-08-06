use monoce_gateway::{HttpGateway, AppState, cluster::{health_check_loop, replication_loop}};
use std::net::SocketAddr;
use tracing_subscriber;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // Initialize tracing
    tracing_subscriber::fmt::init();

    // Parse bind address from env or use default
    let addr: SocketAddr = std::env::var("MONOCE_BIND_ADDR")
        .unwrap_or_else(|_| "127.0.0.1:8080".to_string())
        .parse()
        .expect("Invalid bind address");

    // Default differs from monoce-node's "node-1" on purpose: both used to
    // default to the same ID, which made the gateway and a storage node show up
    // as two identically-named rows in `monoce cluster` output.
    let node_id = std::env::var("MONOCE_NODE_ID")
        .unwrap_or_else(|_| "gateway-1".to_string());

    let cluster_id = std::env::var("MONOCE_CLUSTER_ID")
        .unwrap_or_else(|_| "cluster-1".to_string());

    // Advertise the address we actually bind to. A wildcard bind (0.0.0.0) is
    // not reachable as a URL, so fall back to loopback with the real port.
    let self_url = if addr.ip().is_unspecified() {
        format!("http://127.0.0.1:{}", addr.port())
    } else {
        format!("http://{}", addr)
    };

    tracing::info!("Starting Monoce Gateway");
    tracing::info!("Node ID: {}", node_id);
    tracing::info!("Cluster ID: {}", cluster_id);
    tracing::info!("Listening on: {}", addr);
    tracing::info!("Advertising self as: {}", self_url);

    // Create app state
    let state = AppState::new(node_id, cluster_id, self_url);

    // Spawn health check background task
    let health_state = state.clone();
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(std::time::Duration::from_secs(2)).await;
            health_check_loop(&health_state).await;
        }
    });

    // Spawn replication reconciliation background task
    let replication_state = state.clone();
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(std::time::Duration::from_secs(10)).await;
            replication_loop(&replication_state).await;
        }
    });

    // Create and start gateway
    let gateway = HttpGateway::new(addr, state);

    tracing::info!("Gateway is ready!");
    gateway.serve().await?;

    Ok(())
}
