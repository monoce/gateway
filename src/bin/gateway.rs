use monoce_gateway::{HttpGateway, AppState, cluster::{health_check_loop, replication_loop}};
use monoce_security::TokenValidator;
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

    // Directory holding the persisted metadata snapshot. Without it every
    // namespace and chunk-location mapping is lost on restart.
    let data_dir = std::env::var("MONOCE_GATEWAY_DATA_DIR")
        .ok()
        .map(std::path::PathBuf::from);
    if data_dir.is_none() {
        tracing::warn!(
            "MONOCE_GATEWAY_DATA_DIR is not set — all metadata is in memory and \
             WILL BE LOST on restart, orphaning every stored object."
        );
    }

    // HS256 signing secret for API tokens. The value is only ever moved into
    // the validator — it is never logged, and there is deliberately no
    // hardcoded fallback: a committed default would look secure while being
    // worse than no auth at all.
    let token_validator = std::env::var("MONOCE_AUTH_SECRET")
        .ok()
        .map(|secret| TokenValidator::new(secret.into_bytes()));

    if token_validator.is_none() {
        tracing::warn!(
            "MONOCE_AUTH_SECRET is not set — the API is UNAUTHENTICATED. Any \
             client that can reach this port can read, overwrite, and delete \
             all data."
        );
    }

    // Authorization rules. With auth on and no file, every authenticated
    // subject is granted everything (see `auth::default_access_control`);
    // an unreadable or malformed file is fatal rather than silently ignored,
    // because falling back to the blanket grant would quietly widen access.
    let acl_path = std::env::var("MONOCE_ACL_FILE")
        .ok()
        .map(std::path::PathBuf::from);
    if token_validator.is_some() && acl_path.is_none() {
        tracing::warn!(
            "MONOCE_ACL_FILE is not set — every authenticated subject is \
             granted full access. Set it to restrict per-subject permissions."
        );
    }
    let access_control = monoce_gateway::auth::load_access_control(acl_path.as_deref())?;

    tracing::info!("Starting Monoce Gateway");
    tracing::info!("Node ID: {}", node_id);
    tracing::info!("Cluster ID: {}", cluster_id);
    tracing::info!("Listening on: {}", addr);
    tracing::info!("Advertising self as: {}", self_url);

    // Captured before the validator is moved into the state; the RAFT driver
    // below needs to know whether peer requests will be challenged.
    let token_validator_configured = token_validator.is_some();

    // Create app state
    let state = AppState::with_data_dir(node_id, cluster_id, self_url, data_dir)
        .with_auth(token_validator, access_control);

    // Spawn the RAFT driver, but only for a real cluster. A single voter has
    // nobody to talk to and already self-elected at startup; running a driver
    // would just burn a timer.
    //
    // The token matters: the peer routes are behind `require_auth` like every
    // other route, so against a secured gateway a driver without one would get
    // 401 on every heartbeat and the cluster would never elect anyone.
    if state.raft_peers.len() > 1 {
        let peers: std::collections::HashMap<_, _> = (*state.raft_peers).clone();
        let auth_token = std::env::var("MONOCE_AUTH_TOKEN").ok();
        if token_validator_configured && auth_token.is_none() {
            tracing::warn!(
                "MONOCE_AUTH_SECRET is set but MONOCE_AUTH_TOKEN is not — RAFT peer \
                 requests will be rejected with 401 and this cluster will never \
                 elect a leader."
            );
        }

        tracing::info!(voters = peers.len(), "starting RAFT driver");
        let network = std::sync::Arc::new(monoce_gateway::raft_rpc::HttpRaftNetwork::new(
            peers,
            auth_token,
        ));
        let driver = monoce_raft::RaftDriver::new(state.raft.clone(), network);
        tokio::spawn(driver.run());
    }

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

    // Spawn periodic metadata persistence task
    let persist_state = state.clone();
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(std::time::Duration::from_secs(5)).await;
            if let Err(e) = persist_state.persist().await {
                tracing::error!("failed to persist gateway state: {}", e);
            }
        }
    });

    // Create and start gateway
    let gateway = HttpGateway::new(addr, state.clone());

    tracing::info!("Gateway is ready!");
    tokio::select! {
        result = gateway.serve() => { result?; }
        _ = tokio::signal::ctrl_c() => {
            tracing::info!("Shutdown signal received; persisting state");
        }
    }

    if let Err(e) = state.persist().await {
        tracing::error!("final persist failed: {}", e);
    }

    Ok(())
}
