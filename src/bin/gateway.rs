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
    // An empty or whitespace-only value counts as unset. Otherwise
    // `MONOCE_AUTH_SECRET=""` builds a validator over a zero-length HMAC key —
    // a gateway that enforces authentication against a key anyone can guess,
    // while the *node* (which does filter it) sits wide open beside it, and
    // neither one's "unauthenticated" warning fires.
    let token_validator = std::env::var("MONOCE_AUTH_SECRET")
        .ok()
        .filter(|secret| !secret.trim().is_empty())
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

    // The gateway makes two kinds of outbound authenticated call, and they want
    // *different* credentials.
    //
    // `MONOCE_AUTH_TOKEN` goes to peer gateways for RAFT. Those routes now
    // require `Admin`, so it is the most privileged credential this process
    // holds. `MONOCE_NODE_AUTH_TOKEN` goes to storage nodes for replication.
    //
    // Sending one token to both is a lateral-movement path: storage-node
    // addresses are attacker-registrable, so a hostile node harvests whatever
    // the replication loop presents — and if that is the RAFT token, the
    // attacker gains an `Admin`-capable credential at *every peer gateway*,
    // including `/api/v1/raft/members`. Minting a separate, less privileged
    // token for nodes confines the damage to the node data plane.
    //
    // It falls back to `MONOCE_AUTH_TOKEN` so replication keeps working for
    // anyone who has not split them yet, with a warning when that fallback
    // actually carries the escalation (a real cluster).
    let auth_token = std::env::var("MONOCE_AUTH_TOKEN").ok();
    let node_auth_token = std::env::var("MONOCE_NODE_AUTH_TOKEN")
        .ok()
        .filter(|t| !t.trim().is_empty());
    let node_token_is_raft_token = node_auth_token.is_none();

    // Create app state
    let state = AppState::with_data_dir(node_id, cluster_id, self_url, data_dir)
        .with_auth(token_validator, access_control)
        .with_node_auth_token(node_auth_token.or_else(|| auth_token.clone()));

    // The replication loop copies chunk bytes to storage nodes on its own
    // authority. Nodes enforce authentication when they have a secret, and the
    // loop reports failure only to the log, so a missing token here presents as
    // chunks quietly never reaching their replication factor.
    //
    // Printed to stderr unconditionally, not via `tracing::warn!`: the gateway
    // uses `tracing_subscriber::fmt::init()`, which honours `RUST_LOG`, so with
    // it unset the process logs nothing at all (gotcha 14). This is precisely
    // the diagnostic that identifies silently under-replicated data — it must
    // not itself be silent in a default deployment.
    if token_validator_configured && state.node_auth_token.is_none() {
        eprintln!(
            "WARNING: MONOCE_AUTH_SECRET is set but neither MONOCE_NODE_AUTH_TOKEN \
             nor MONOCE_AUTH_TOKEN is — chunk replication to storage nodes will be \
             rejected with 401 and under-replicated chunks will never be repaired."
        );
    }

    // Only worth saying for a real cluster: with one voter there are no peers to
    // move laterally to, so reusing the token costs nothing.
    if token_validator_configured
        && node_token_is_raft_token
        && state.node_auth_token.is_some()
        && state.raft_peers.len() > 1
    {
        eprintln!(
            "WARNING: MONOCE_NODE_AUTH_TOKEN is not set, so the RAFT peer token is \
             also being sent to storage nodes. Node addresses are registrable, and \
             the RAFT routes require Admin — a hostile node would gain an \
             Admin-capable credential at every peer gateway. Set \
             MONOCE_NODE_AUTH_TOKEN to a separate, less privileged token."
        );
    }

    // Spawn the RAFT driver, but only for a real cluster. A single voter has
    // nobody to talk to and already self-elected at startup; running a driver
    // would just burn a timer.
    //
    // The condition is the core's *effective* voter set, not the length of
    // `MONOCE_RAFT_PEERS`. The two differ: the core adds this node to the
    // configured set, and a persisted membership change can replace it
    // entirely. Gating on `raft_peers.len() > 1` left real clusters inert —
    // `MONOCE_RAFT_PEERS` naming exactly one *other* gateway is a two-voter
    // cluster with a one-entry peer list, and with no driver it never
    // campaigns, so every mutating request returns 503 forever.
    let voter_count = state.raft.read().await.voters().len();
    if voter_count > 1 {
        let peers: std::collections::HashMap<_, _> = (*state.raft_peers).clone();

        // A voter with no configured address is a quorum member this gateway
        // can never reach — it counts against every majority and answers
        // nothing. Almost always a `MONOCE_RAFT_PEERS` that differs per node.
        //
        // Skip ourselves. `MONOCE_RAFT_PEERS` names the *other* gateways and
        // `open` adds this node to the voter set, so the local id is routinely
        // absent from `peers` — in exactly the two-voter configuration this
        // check was added to support. Without the skip, the gateway logs at
        // error severity that the gateway printing the message is unreachable.
        let self_voter = state.raft.read().await.id();
        for voter in state.raft.read().await.voters() {
            if *voter != self_voter && !peers.contains_key(voter) {
                tracing::error!(
                    voter = %voter,
                    "raft voter has no address in MONOCE_RAFT_PEERS — it is counted \
                     in every quorum and can never be reached. Every member must be \
                     given the same peer list."
                );
            }
        }

        // The token matters: the peer routes are behind `require_auth` like
        // every other route, so against a secured gateway a driver without one
        // would get 401 on every heartbeat and the cluster would never elect
        // anyone.
        if token_validator_configured && auth_token.is_none() {
            tracing::warn!(
                "MONOCE_AUTH_SECRET is set but MONOCE_AUTH_TOKEN is not — RAFT peer \
                 requests will be rejected with 401 and this cluster will never \
                 elect a leader."
            );
        }

        tracing::info!(voters = voter_count, "starting RAFT driver");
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
