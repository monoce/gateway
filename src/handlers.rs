use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    response::{Json, IntoResponse},
    body::Bytes,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::sync::RwLock;

use monoce_common::{Cid, NodeId, cid::Codec};
use monoce_meta::MetaStateMachine;
use monoce_node::store::{ChunkStore, MemoryChunkStore};
// `NodeInfo` is aliased because this module already exports its own `NodeInfo`
// as part of the cluster-membership JSON payload.
use monoce_placement::{
    PlacementEngine,
    policy::{PlacementPolicy, StorageClass},
    topology::{ClusterTopology, NodeInfo as PlacementNodeInfo},
};
use monoce_raft::{
    Command, RaftLog,
    command::{
        AllocateChunksCmd, ChunkAlloc, CommitManifestCmd, DeleteMode, NamespaceMode, TombstoneCmd,
        TombstoneTarget, UpdateNamespaceCmd,
    },
};
use crate::raft::GatewayRaft;
use monoce_security::{AccessControl, TokenValidator};

/// Stable synthetic `NodeId` for a registry node.
///
/// The placement engine keys on `NodeId` (a `Uuid`), but registry nodes
/// identify themselves with a free-form string from `MONOCE_NODE_ID` (e.g.
/// `"node-1"`) that cannot be parsed as a UUID. UUIDv5 is a pure function of
/// the name, so a node keeps the same placement identity across gateway
/// restarts — which is what makes rendezvous hashing produce stable placement.
pub fn synthetic_node_id(node_id: &str) -> NodeId {
    uuid::Uuid::new_v5(&uuid::Uuid::NAMESPACE_URL, node_id.as_bytes())
}

/// Parses `MONOCE_RAFT_PEERS` (`name=url,name=url,...`) into RAFT identities.
///
/// The value lists the **whole voter set including this gateway**, so every
/// node can be configured identically — a set that differs per node is the
/// classic way to end up with two disjoint majorities.
///
/// Names are mapped through [`synthetic_node_id`], the same function the
/// gateway uses for its own identity, so a peer's id matches what that peer
/// calls itself. Malformed entries are skipped with a warning rather than
/// failing startup: losing one peer degrades availability, while refusing to
/// boot removes a voter outright.
fn parse_raft_peers(spec: Option<&str>) -> HashMap<NodeId, String> {
    let mut peers = HashMap::new();
    let Some(spec) = spec else {
        return peers;
    };

    for entry in spec.split(',') {
        let entry = entry.trim();
        if entry.is_empty() {
            continue;
        }
        match entry.split_once('=') {
            Some((name, url)) if !name.trim().is_empty() && !url.trim().is_empty() => {
                peers.insert(synthetic_node_id(name.trim()), url.trim().to_string());
            }
            _ => tracing::warn!(entry = %entry, "ignoring malformed MONOCE_RAFT_PEERS entry"),
        }
    }
    peers
}

/// How long a mutation waits for its log entry to commit before giving up.
///
/// Generous relative to a heartbeat (50ms): a write should survive one election
/// rather than fail the client. Exceeding it means quorum is genuinely gone.
const COMMIT_TIMEOUT_MS: u64 = 10_000;

/// Poll interval while waiting for commit. Well under a heartbeat, so it adds
/// no meaningful latency to the common case.
const COMMIT_POLL_MS: u64 = 2;

/// Whether a mutation appended at (`index`, `term`) has resolved yet.
///
/// `None` means "still waiting". Factored out of [`AppState::submit`]'s poll
/// loop so the decision can be tested without a live driver.
///
/// **The order of the two checks is the whole point.** Testing applied-ness
/// first is unsound: a gateway partitioned after appending at `index` can have
/// that slot overwritten by a new leader, then — as a follower — apply the
/// *replacement* entry. `last_applied() >= index` is then true for a write that
/// exists nowhere, and the client is told it succeeded. Leadership is checked
/// first because a node that is still leader for the term it appended under
/// cannot have had its own entry truncated: no other leader can exist in that
/// term, and the term only ever increases.
///
/// The `term_at` check is the belt to that braces — the entry at `index` must
/// still carry the term we appended under.
fn commit_outcome(
    raft: &GatewayRaft,
    index: u64,
    term: u64,
) -> Option<crate::raft::Submitted> {
    if !raft.is_leader() || raft.term() != term {
        return Some(crate::raft::Submitted::NotLeader {
            leader_id: raft.leader_id(),
        });
    }

    if raft.last_applied() >= index {
        // Compaction can retire the entry out from under us while we wait
        // (`AppState::persist` runs on its own timer). Being covered by a
        // snapshot is stronger evidence of durability than being in the log,
        // and the leadership check above already rules out truncation, so this
        // is `Applied` — not an indefinite wait ending in a spurious timeout.
        if index < raft.log().first_index() || raft.log().term_at(index) == Some(term) {
            return Some(crate::raft::Submitted::Applied);
        }
    }

    None
}

/// The response a non-leader must give to a mutating request.
///
/// **307**, not 301/302: it is the only redirect that requires the client to
/// keep the method and body. A 302 lets a client turn a `PUT` into a `GET`,
/// which would silently drop the write and report success.
///
/// With no known leader — mid-election, or a leader absent from
/// `MONOCE_RAFT_PEERS` — there is nowhere to point, so this returns 503 rather
/// than inventing a destination. `Retry-After: 1` because an election resolves
/// in well under a second.
fn not_leader_response(
    state: &AppState,
    leader_id: Option<NodeId>,
    request_path: &str,
) -> axum::response::Response {
    match state.leader_url(leader_id) {
        Some(base) => {
            let location = format!("{}{}", base.trim_end_matches('/'), request_path);
            tracing::debug!(location = %location, "redirecting a mutation to the leader");
            (
                StatusCode::TEMPORARY_REDIRECT,
                [(axum::http::header::LOCATION, location.clone())],
                Json(json!({
                    "error": "not the leader",
                    "leader": location,
                })),
            )
                .into_response()
        }
        None => (
            StatusCode::SERVICE_UNAVAILABLE,
            [(axum::http::header::RETRY_AFTER, "1")],
            Json(json!({
                "error": "no known leader; the cluster is electing one",
            })),
        )
            .into_response(),
    }
}

// ============================================================================
// Node Registry
// ============================================================================

#[derive(Debug, Clone, Serialize)]
pub struct NodeRecord {
    pub node_id: String,
    pub address: String,
    pub is_online: bool,
    pub last_seen_ms: u64,
}

#[derive(Debug, Default, Clone)]
pub struct NodeRegistry {
    pub nodes: HashMap<String, NodeRecord>,
}

// ============================================================================
// Application State
// ============================================================================

#[derive(Clone)]
pub struct AppState {
    /// The metadata authority: a `MetaStateMachine` driven by a RAFT log.
    ///
    /// Reads go through `.read().await.state_machine()`; mutations must go
    /// through `crate::raft::submit` so they are ordered and durable before the
    /// handler answers. Mutating the state machine directly would produce state
    /// no restart can reconstruct.
    pub raft: Arc<RwLock<GatewayRaft>>,
    /// RAFT peer gateways: `NodeId` -> base URL, from `MONOCE_RAFT_PEERS`.
    /// Includes this node. Empty in single-gateway mode.
    ///
    /// Used both to reach peers and to turn a `leader_id` into the address a
    /// client should be redirected to.
    pub raft_peers: Arc<HashMap<NodeId, String>>,
    pub store: Arc<RwLock<MemoryChunkStore>>,
    pub node_id: String,
    pub cluster_id: String,
    /// Address this gateway actually serves on, as an HTTP base URL
    /// (e.g. `http://127.0.0.1:18080`). Reported in cluster membership and
    /// used to advertise locally-held chunks.
    pub self_url: String,
    /// Directory holding the persisted gateway snapshot. `None` disables
    /// persistence entirely (used by tests).
    pub data_dir: Option<PathBuf>,
    pub node_registry: Arc<RwLock<NodeRegistry>>,
    pub chunk_locations: Arc<RwLock<HashMap<String, Vec<String>>>>,
    /// JWT validator, from `MONOCE_AUTH_SECRET`. `None` disables authentication
    /// entirely — intended only for local development.
    ///
    /// `TokenValidator` is not `Clone` and `AppState` is cloned per request, so
    /// this is shared behind an `Arc`.
    pub token_validator: Option<Arc<TokenValidator>>,
    /// Authorization rules consulted by [`crate::auth::require_auth`]. Empty
    /// when authentication is disabled — it is never consulted in that case.
    pub access_control: Arc<AccessControl>,
    /// Bearer token this gateway presents when it calls a **storage node**,
    /// from `MONOCE_AUTH_TOKEN`.
    ///
    /// The replication loop copies chunk bytes node-to-node on its own
    /// authority, with no client request to inherit a credential from. Since
    /// the node data plane started enforcing authentication, a tokenless copy
    /// is rejected with 401 — and the loop's failure is a log line, not a
    /// client-visible error, so under-replication would accumulate silently.
    /// `None` means no token was configured, which is correct against an
    /// unsecured node and matches the permissive default everywhere else.
    pub node_auth_token: Option<String>,
}

impl AppState {
    pub fn new(node_id: String, cluster_id: String, self_url: String) -> Self {
        Self::with_data_dir(node_id, cluster_id, self_url, None)
    }

    pub fn with_data_dir(
        node_id: String,
        cluster_id: String,
        self_url: String,
        data_dir: Option<PathBuf>,
    ) -> Self {
        let mut registry = NodeRegistry::default();

        // Parse MONOCE_STORAGE_NODES env var
        // Format: "node-1=http://127.0.0.1:9001,node-2=http://127.0.0.1:9002,node-3=http://127.0.0.1:9003"
        if let Ok(nodes_env) = std::env::var("MONOCE_STORAGE_NODES") {
            tracing::info!("Parsing storage nodes: {}", nodes_env);
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_millis() as u64;

            for node_spec in nodes_env.split(',') {
                let node_spec = node_spec.trim();
                if node_spec.is_empty() {
                    continue;
                }
                if let Some((storage_node_id, address)) = node_spec.split_once('=') {
                    tracing::info!("Adding storage node: {} -> {}", storage_node_id, address);
                    registry.nodes.insert(
                        storage_node_id.to_string(),
                        NodeRecord {
                            node_id: storage_node_id.to_string(),
                            address: address.to_string(),
                            is_online: true,
                            last_seen_ms: now,
                        },
                    );
                }
            }
            tracing::info!("Loaded {} storage nodes", registry.nodes.len());
        } else {
            tracing::warn!("MONOCE_STORAGE_NODES not set, running in single-node mode");
        }

        let (meta, chunk_locations, snapshot_index) = match data_dir.as_deref() {
            Some(dir) => match crate::persistence::load(dir) {
                Ok(Some((meta, locations, index))) => {
                    tracing::info!(
                        objects = meta.object_index.len(),
                        chunks = locations.len(),
                        snapshot_index = index,
                        "Restored gateway state from snapshot"
                    );
                    (meta, locations, index)
                }
                Ok(None) => {
                    tracing::info!("No existing gateway snapshot; starting empty");
                    (MetaStateMachine::default(), HashMap::new(), 0)
                }
                // Refuse to silently start empty on a corrupt snapshot — that
                // is indistinguishable from data loss to an operator, and the
                // next periodic save would overwrite the recoverable file.
                Err(e) => panic!(
                    "failed to load gateway snapshot: {e}. \
                     Move or repair the file to start with empty state."
                ),
            },
            None => (MetaStateMachine::default(), HashMap::new(), 0),
        };

        // The gateway's RAFT identity must be stable across restarts, or a
        // restarted gateway would be a different voter than the one that
        // recorded the term. UUIDv5 over the configured node id gives that for
        // free, the same way `synthetic_node_id` does for storage nodes.
        let raft_node_id = synthetic_node_id(&node_id);
        let raft_peers = parse_raft_peers(std::env::var("MONOCE_RAFT_PEERS").ok().as_deref());
        let voters: std::collections::BTreeSet<NodeId> = raft_peers.keys().copied().collect();
        if voters.len() > 1 {
            tracing::info!(voters = voters.len(), "raft cluster mode");
        }

        let raft = match crate::raft::open(
            raft_node_id,
            data_dir.as_deref(),
            meta,
            snapshot_index,
            voters,
        ) {
            Ok(core) => core,
            // A gateway that cannot open its log has no durable write path.
            // Serving reads from a half-restored state machine while silently
            // dropping durability is the failure this whole plan exists to
            // prevent, so refuse to start instead.
            Err(e) => panic!(
                "failed to open the raft log: {e}. \
                 Move or repair MONOCE_GATEWAY_DATA_DIR to start with empty state."
            ),
        };

        Self {
            raft: Arc::new(RwLock::new(raft)),
            raft_peers: Arc::new(raft_peers),
            store: Arc::new(RwLock::new(MemoryChunkStore::default())),
            node_id,
            cluster_id,
            self_url,
            data_dir,
            node_registry: Arc::new(RwLock::new(registry)),
            chunk_locations: Arc::new(RwLock::new(chunk_locations)),
            // Permissive by default: an unconfigured gateway keeps serving every
            // existing client. `bin/gateway.rs` is the only place that turns
            // authentication on, via `with_auth`.
            token_validator: None,
            access_control: Arc::new(AccessControl::new()),
            node_auth_token: None,
        }
    }

    /// Enables authentication and authorization for this gateway.
    ///
    /// A `None` validator leaves the API open — that is the documented
    /// development default, not an oversight. `access_control` is only ever
    /// consulted once a token has validated.
    pub fn with_auth(
        mut self,
        token_validator: Option<TokenValidator>,
        access_control: AccessControl,
    ) -> Self {
        self.token_validator = token_validator.map(Arc::new);
        self.access_control = Arc::new(access_control);
        self
    }

    /// Sets the bearer token presented on gateway-initiated calls to storage
    /// nodes (the replication loop's chunk copies).
    ///
    /// Kept separate from [`Self::with_auth`] because it is the mirror image:
    /// `with_auth` decides who this gateway *accepts*, this decides what it
    /// *presents* to a node. An empty or whitespace-only value is treated as
    /// absent, so exporting the variable empty cannot produce an
    /// `Authorization: Bearer ` header that every node rejects.
    pub fn with_node_auth_token(mut self, token: Option<String>) -> Self {
        self.node_auth_token = token.filter(|t| !t.trim().is_empty());
        self
    }

    /// Snapshots current metadata to disk, then compacts the log it covers.
    ///
    /// No-op when persistence is disabled. Compaction happens *after* a
    /// successful save and only up to the index that save recorded — discarding
    /// log entries before the snapshot naming them is durable would lose them
    /// outright.
    ///
    /// Takes the `raft` lock before `chunk_locations`, matching every other
    /// call site. Reversing the two is the one ordering that can deadlock.
    pub async fn persist(&self) -> anyhow::Result<()> {
        let Some(dir) = self.data_dir.as_deref() else {
            return Ok(());
        };

        let (applied, needs_compaction) = {
            let raft = self.raft.read().await;
            let locations = self.chunk_locations.read().await;
            let applied = raft.last_applied();
            crate::persistence::save(dir, raft.state_machine(), &locations, applied)?;
            (applied, crate::raft::should_compact(&raft, applied))
        };

        if needs_compaction {
            let mut raft = self.raft.write().await;
            crate::raft::compact_through(&mut raft, applied)?;
        }

        Ok(())
    }

    /// Submits a metadata mutation through the log.
    ///
    /// `Ok(false)` means this gateway is not the leader and the caller must
    /// refuse the request rather than apply it locally.
    /// Submits a mutation and does not return until it is **committed and
    /// applied**, so a client that gets a success can immediately read its own
    /// write.
    ///
    /// Waiting is not optional. `append` returns as soon as the entry is in the
    /// local log; in a multi-gateway cluster that entry is not committed until a
    /// majority holds it, and a later leader may still overwrite it. Answering
    /// on append alone produced exactly that bug: an upload session was
    /// acknowledged and the very next request could not find it.
    ///
    /// Losing leadership while waiting yields `NotLeader` rather than success —
    /// the entry may be about to be truncated, and reporting a write that then
    /// vanishes is the failure this whole plan exists to prevent.
    pub async fn submit(&self, command: Command) -> anyhow::Result<crate::raft::Submitted> {
        let (index, term) = {
            let mut raft = self.raft.write().await;
            match crate::raft::append(&mut raft, command)? {
                crate::raft::Appended::At { index, term } => (index, term),
                crate::raft::Appended::NotLeader { leader_id } => {
                    return Ok(crate::raft::Submitted::NotLeader { leader_id });
                }
            }
        };

        let deadline =
            std::time::Instant::now() + std::time::Duration::from_millis(COMMIT_TIMEOUT_MS);
        loop {
            {
                let raft = self.raft.read().await;
                if let Some(outcome) = commit_outcome(&raft, index, term) {
                    return Ok(outcome);
                }
            }

            if std::time::Instant::now() >= deadline {
                anyhow::bail!(
                    "timed out waiting for log index {index} to commit; \
                     the cluster may have lost quorum"
                );
            }
            tokio::time::sleep(std::time::Duration::from_millis(COMMIT_POLL_MS)).await;
        }
    }

    /// Makes the current chunk-location map durable.
    ///
    /// Called after every change rather than left to the 5-second snapshot: a
    /// gateway killed in between would recover its namespace and object indexes
    /// from the RAFT log but forget where the chunks live, leaving objects that
    /// resolve and cannot be downloaded. A failure here is logged rather than
    /// surfaced — the location is already registered in memory and the next
    /// write or periodic snapshot will retry — but it must not be silent.
    pub async fn persist_chunk_locations(&self) {
        let Some(dir) = self.data_dir.as_deref() else {
            return;
        };
        let locations = self.chunk_locations.read().await;
        if let Err(e) = crate::persistence::save_chunk_locations(dir, &locations) {
            tracing::error!("failed to persist chunk locations: {e}");
        }
    }

    /// Base URL of the current leader, if one is known and its address is
    /// configured. `None` during an election, or for a leader missing from
    /// `MONOCE_RAFT_PEERS` — in which case a redirect is impossible and the
    /// caller must return 503 rather than invent a destination.
    pub fn leader_url(&self, leader_id: Option<NodeId>) -> Option<String> {
        self.raft_peers.get(&leader_id?).cloned()
    }
}

pub async fn check_node_health(address: &str) -> bool {
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(2))
        .build()
        .ok();
    if let Some(client) = client {
        client.get(format!("{}/health", address))
            .send()
            .await
            .map(|r| r.status().is_success())
            .unwrap_or(false)
    } else {
        false
    }
}

// ============================================================================
// Request/Response types
// ============================================================================

#[derive(Debug, Deserialize)]
pub struct AllocateChunksRequest {
    pub chunks: Vec<ChunkInfo>,
    pub replication_factor: Option<u32>,
    pub ttl_ms: Option<u64>,
}

#[derive(Debug, Deserialize)]
pub struct ChunkInfo {
    pub cid: String,
    pub size: u64,
}

#[derive(Debug, Serialize)]
pub struct AllocateChunksResponse {
    pub session_id: String,
    pub placements: Vec<ChunkPlacement>,
}

#[derive(Debug, Serialize)]
pub struct ChunkPlacement {
    pub chunk_cid: String,
    pub node_addresses: Vec<String>,
    pub lease_expires_at: u64,
}

#[derive(Debug, Deserialize)]
pub struct CommitRequest {
    pub root_cid: String,
    pub chunk_cids: Vec<String>,
}

#[derive(Debug, Deserialize)]
pub struct UpdateNamespaceRequest {
    pub root_cid: String,
    pub expected_version: Option<u64>,
    pub mode: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct NamespaceEntry {
    pub path: String,
    pub root_cid: String,
    pub version: u64,
    pub updated_at: u64,
}

#[derive(Debug, Deserialize)]
pub struct ListQuery {
    pub prefix: Option<String>,
    pub limit: Option<u64>,
    pub cursor: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct ObjectStatus {
    pub root_cid: String,
    pub state: String,
    pub size: u64,
    pub chunk_count: u32,
    /// Whether the manifest could be read. Without this, "this object has no
    /// chunks" and "the manifest itself is unreachable" are the same empty
    /// `replicas` list, and only one of them is a problem.
    pub manifest_available: bool,
    pub replicas: Vec<ChunkStatus>,
}

#[derive(Debug, Serialize)]
pub struct ChunkStatus {
    pub chunk_cid: String,
    pub nodes: Vec<String>,
    pub status: String,
}

#[derive(Debug, Serialize)]
pub struct ClusterInfo {
    pub cluster_id: String,
    pub term: u64,
    pub leader_id: String,
    pub members: Vec<NodeInfo>,
}

#[derive(Debug, Serialize)]
pub struct NodeInfo {
    pub node_id: String,
    pub address: String,
    pub role: String,
    pub state: String,
    pub is_leader: bool,
}

// ============================================================================
// Object Handlers
// ============================================================================

pub async fn list_objects(
    State(state): State<AppState>,
    Query(query): Query<ListQuery>,
) -> Json<Value> {
    let raft = state.raft.read().await;
    let meta = raft.state_machine();
    let limit = query.limit.unwrap_or(100) as usize;
    
    let objects: Vec<Value> = meta.object_index
        .iter()
        // Filter before `take`, not after: a page's worth of tombstones would
        // otherwise fill the limit and hide every live object behind them.
        .filter(|(_, record)| record.state != monoce_common::ObjectState::Deleted)
        .take(limit)
        .map(|(cid, record)| {
            json!({
                "cid": cid.to_hex(),
                "size": record.size,
                "chunk_count": record.chunk_count,
                "state": format!("{:?}", record.state)
            })
        })
        .collect();
    
    Json(json!({ "objects": objects }))
}

pub async fn get_object(
    State(state): State<AppState>,
    Path(cid_hex): Path<String>,
) -> impl IntoResponse {
    let raft = state.raft.read().await;
    let meta = raft.state_machine();
    
    for (cid, record) in meta.object_index.iter() {
        if cid.to_hex() == cid_hex {
            return (StatusCode::OK, Json(json!({
                "cid": cid.to_hex(),
                "size": record.size,
                "chunk_count": record.chunk_count,
                "state": format!("{:?}", record.state),
                "created_at": record.created_at
            }))).into_response();
        }
    }
    
    (StatusCode::NOT_FOUND, Json(json!({
        "error": "object not found",
        "cid": cid_hex
    }))).into_response()
}

pub async fn get_object_status(
    State(state): State<AppState>,
    Path(cid_hex): Path<String>,
) -> impl IntoResponse {
    let found = {
        let raft = state.raft.read().await;
        raft.state_machine()
            .object_index
            .iter()
            .find(|(cid, _)| cid.to_hex() == cid_hex)
            .map(|(cid, record)| (cid.to_hex(), record.clone()))
    };
    // The guard is dropped deliberately before the I/O below. Reading the
    // manifest can go to another node and block for the full 30s replica
    // timeout, and every mutation on this gateway needs the raft write lock —
    // holding a read guard across that fetch would stall all of them.

    let Some((root_hex, record)) = found else {
        return (StatusCode::NOT_FOUND, Json(json!({
            "error": "object not found"
        }))).into_response();
    };

    let manifest = read_chunk_bytes(&state, &record.manifest_cid.to_hex())
        .await
        .and_then(|bytes| serde_json::from_slice::<monoce_common::Manifest>(&bytes).ok());

    let mut replicas = Vec::new();
    for chunk_ref in manifest.iter().flat_map(|m| m.chunks.iter()) {
        let chunk_hex = chunk_ref.chunk_cid.to_hex();
        let nodes = chunk_locations_for(&state, &chunk_hex).await;
        replicas.push(ChunkStatus {
            // "missing" is the honest answer when nothing claims to hold a
            // chunk: the object metadata says it exists but it is unreadable.
            status: if nodes.is_empty() { "missing" } else { "available" }.to_string(),
            chunk_cid: chunk_hex,
            nodes,
        });
    }

    (StatusCode::OK, Json(ObjectStatus {
        root_cid: root_hex,
        state: format!("{:?}", record.state),
        size: record.size,
        chunk_count: record.chunk_count,
        manifest_available: manifest.is_some(),
        replicas,
    })).into_response()
}

pub async fn delete_object(
    State(state): State<AppState>,
    Path(cid_hex): Path<String>,
) -> axum::response::Response {
    // Take the key *out of the index* rather than rebuilding it from the hex
    // with `parse_cid_from_hex`: `Cid`'s `Eq`/`Hash` cover the codec, so a CID
    // reconstructed with the wrong one is a different key and the tombstone
    // would apply to nothing while still reporting success.
    let target = {
        let raft = state.raft.read().await;
        raft.state_machine()
            .object_index
            .iter()
            .find(|(cid, record)| {
                cid.to_hex() == cid_hex && record.state != monoce_common::ObjectState::Deleted
            })
            .map(|(cid, _)| cid.clone())
    };

    let Some(target) = target else {
        return (StatusCode::NOT_FOUND, Json(json!({
            "error": "object not found",
            "cid": cid_hex,
        }))).into_response();
    };

    // `SoftDelete`, not `HardDeleteRequest`. A hard delete drops the record from
    // `object_index` outright (`monoce-meta/src/state.rs:238`), which leaves
    // every namespace path still pointing at an object nothing can describe and
    // destroys the `version` monotonicity that CAS updates depend on. Nothing
    // reclaims the chunks either — `monoce-node`'s GC is a pin table, not a
    // reachability scan — so hard delete today is metadata loss with no space
    // recovered. Soft delete flips the state to `Deleted`, which `list_objects`
    // filters out.
    let cmd = Command::Tombstone(TombstoneCmd {
        cmd_id: uuid::Uuid::new_v4(),
        target: TombstoneTarget::Object(target),
        mode: DeleteMode::SoftDelete,
    });

    match state.submit(cmd).await {
        Ok(crate::raft::Submitted::Applied) => (StatusCode::OK, Json(json!({
            "cid": cid_hex,
            "status": "deleted",
        }))).into_response(),
        Ok(crate::raft::Submitted::NotLeader { leader_id }) => {
            not_leader_response(&state, leader_id, &format!("/api/v1/objects/{cid_hex}"))
        }
        Err(e) => {
            tracing::error!(cid = %cid_hex, "object delete failed: {}", e);
            (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({
                "error": "delete failed",
                "cid": cid_hex,
            }))).into_response()
        }
    }
}

// ============================================================================
// Session Handlers
// ============================================================================

pub async fn create_session(
    State(state): State<AppState>,
    Json(req): Json<AllocateChunksRequest>,
) -> axum::response::Response {
    let session_uuid = uuid::Uuid::new_v4();
    let session_id = session_uuid.to_string();
    let rf = req.replication_factor.unwrap_or(1) as usize;
    let ttl = req.ttl_ms.unwrap_or(300_000);
    let expires_at = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64 + ttl;

    // Snapshot the online nodes into a placement topology, plus a reverse map so
    // the NodeIds the engine returns can be turned back into addresses. Take the
    // read lock, copy, and drop it before doing any placement work.
    let (topology, addr_by_id): (ClusterTopology, HashMap<NodeId, String>) = {
        let registry = state.node_registry.read().await;
        let mut topology = ClusterTopology::default();
        let mut addr_by_id = HashMap::new();
        for record in registry.nodes.values().filter(|n| n.is_online) {
            let id = synthetic_node_id(&record.node_id);
            topology.add_node(PlacementNodeInfo {
                id,
                address: record.address.clone(),
                // The registry carries no topology metadata; nodes do not report
                // region/zone/rack at registration time.
                region: None,
                zone: None,
                rack: None,
                weight: 1,
                // Placeholder: nodes do not report capacity either. Claiming an
                // equal (maximal) budget for everyone keeps placement uniform
                // rather than accidentally starving a node we know nothing about.
                available_bytes: u64::MAX,
                is_healthy: true,
            });
            addr_by_id.insert(id, record.address.clone());
        }
        (topology, addr_by_id)
    };

    // No spread constraints: the registry has no rack/zone data to spread over,
    // so SpreadAcrossRacks (the crate default) would be inert at best. Placement
    // is by rendezvous hashing, which gives the same chunk the same nodes every
    // time.
    let policy = PlacementPolicy {
        replication_factor: rf as u32,
        min_replication_factor: 1,
        storage_class: StorageClass::Hot,
        constraints: vec![],
    };
    let engine = PlacementEngine::new(topology, policy.clone());

    let placements: Vec<ChunkPlacement> = req.chunks.iter().map(|c| {
        let node_addresses = match parse_cid_from_hex(&c.cid) {
            Ok(chunk_cid) => {
                let ids = engine.select_replicas(&chunk_cid, rf as u32, Some(&policy));
                let addrs: Vec<String> = ids
                    .iter()
                    .filter_map(|id| addr_by_id.get(id).cloned())
                    .collect();
                if addrs.is_empty() {
                    // Either the registry is empty (single-node mode) or the
                    // engine could not place the chunk. Say so: silently
                    // advertising the gateway itself hides placement failures.
                    tracing::warn!(
                        chunk_cid = %c.cid,
                        online_nodes = addr_by_id.len(),
                        "no placement available; falling back to gateway self_url"
                    );
                    vec![state.self_url.clone()]
                } else {
                    addrs
                }
            }
            // An unparseable CID cannot be placed by content hash; fall back so
            // the session still returns something actionable.
            Err(e) => {
                tracing::warn!(
                    chunk_cid = %c.cid,
                    "unplaceable chunk CID ({e}); falling back to gateway self_url"
                );
                vec![state.self_url.clone()]
            }
        };

        ChunkPlacement {
            chunk_cid: c.cid.clone(),
            node_addresses,
            lease_expires_at: expires_at,
        }
    }).collect();

    // Record the session in the state machine. Without this the session does
    // not exist server-side and commit has nothing to validate against.
    let cmd = Command::AllocateChunks(AllocateChunksCmd {
        cmd_id: uuid::Uuid::new_v4(),
        session_id: session_uuid,
        chunks: req
            .chunks
            .iter()
            .filter_map(|c| {
                // Skip chunks whose CID does not parse rather than failing the
                // whole session; such a chunk simply cannot be committed later.
                parse_cid_from_hex(&c.cid).ok().map(|chunk_cid| ChunkAlloc {
                    chunk_cid,
                    size: c.size,
                })
            })
            .collect(),
        replication_factor: rf as u32,
        ttl_ms: ttl,
    });

    // The session must reach the log before the client is told where to upload.
    // Returning placements for a session that was never recorded would send the
    // client's bytes somewhere the commit path cannot later validate.
    match state.submit(cmd).await {
        Ok(crate::raft::Submitted::Applied) => {}
        Ok(crate::raft::Submitted::NotLeader { leader_id }) => {
            return not_leader_response(&state, leader_id, "/api/v1/sessions");
        }
        Err(e) => {
            tracing::error!(session_id = %session_id, "failed to record upload session: {}", e);
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({"error": "failed to record upload session"})),
            )
                .into_response();
        }
    }

    (StatusCode::CREATED, Json(AllocateChunksResponse {
        session_id,
        placements,
    }))
        .into_response()
}

pub async fn commit_session(
    State(state): State<AppState>,
    Path(session_id): Path<String>,
    Json(req): Json<CommitRequest>,
) -> axum::response::Response {
    let Ok(session_uuid) = uuid::Uuid::parse_str(&session_id) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "invalid session_id", "session_id": session_id})),
        )
            .into_response();
    };

    let Ok(root_cid) = parse_cid_from_hex(&req.root_cid) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "invalid root_cid", "root_cid": req.root_cid})),
        )
            .into_response();
    };

    // Read the session out from under the lock before submitting: validation
    // needs the state machine, and the submit needs it mutably. The lock is
    // held across both so the session cannot be committed twice concurrently.
    let raft = state.raft.read().await;

    let Some(session) = raft.state_machine().sessions.get(&session_uuid) else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({"error": "unknown session", "session_id": session_id})),
        )
            .into_response();
    };

    // Every allocated chunk must have a confirmed replica before the object can
    // be published; otherwise a fully-failed upload would report success.
    let expected: Vec<Cid> = session.chunk_leases.keys().cloned().collect();
    let locations = state.chunk_locations.read().await;
    let missing: Vec<String> = expected
        .iter()
        .filter(|cid| {
            locations
                .get(&cid.to_hex())
                .is_none_or(|addrs| addrs.is_empty())
        })
        .map(|cid| cid.to_hex())
        .collect();
    drop(locations);

    if !missing.is_empty() {
        return (
            StatusCode::CONFLICT,
            Json(json!({
                "error": "cannot commit: chunks have no confirmed replica",
                "session_id": session_id,
                "missing_chunks": missing.len(),
                "example_missing": missing.first(),
            })),
        )
            .into_response();
    }

    // What gets *published* is the manifest's own chunk list, not the session's.
    // Since plan 005a the CLI allocates the manifest as the session's final
    // chunk, so `expected` is the payload chunks plus the manifest; publishing
    // its length would report N+1 chunks for an N-chunk object. `req.chunk_cids`
    // is the manifest's list, so it excludes the manifest itself and keeps
    // `size` and `chunk_count` consistent with each other.
    //
    // Order and duplicates are preserved deliberately: a file with repeated
    // chunks must still sum to its true size, which de-duplicating through
    // `chunk_leases` would break.
    let committed: Vec<Cid> = req
        .chunk_cids
        .iter()
        .filter_map(|hex| parse_cid_from_hex(hex).ok())
        .collect();

    // `CommitRequest` carries no size, and changing the wire format is out of
    // scope, so recover it from the sizes the client declared at allocation.
    let size: u64 = committed
        .iter()
        .filter_map(|cid| raft.state_machine().chunk_map.get(cid).map(|r| r.size))
        .sum();

    let cmd = Command::CommitManifest(CommitManifestCmd {
        cmd_id: uuid::Uuid::new_v4(),
        session_id: session_uuid,
        root_cid,
        size,
        chunk_count: committed.len() as u32,
        chunk_cids: committed,
    });

    // Release the read guard before taking the write guard. `RwLock` is not
    // reentrant and upgrading in place would deadlock the handler.
    drop(raft);

    match state.submit(cmd).await {
        Ok(crate::raft::Submitted::Applied) => (
            StatusCode::OK,
            Json(json!({
                "session_id": session_id,
                "root_cid": req.root_cid,
                "status": "committed"
            })),
        )
            .into_response(),
        Ok(crate::raft::Submitted::NotLeader { leader_id }) => not_leader_response(
            &state,
            leader_id,
            &format!("/api/v1/sessions/{session_id}/commit"),
        ),
        Err(e) => {
            tracing::error!(session_id = %session_id, "commit failed: {}", e);
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({"error": "commit failed", "session_id": session_id})),
            )
                .into_response()
        }
    }
}

pub async fn get_session(
    State(state): State<AppState>,
    Path(session_id): Path<String>,
) -> (StatusCode, Json<Value>) {
    let Ok(session_uuid) = uuid::Uuid::parse_str(&session_id) else {
        return (StatusCode::BAD_REQUEST, Json(json!({"error": "invalid session_id"})));
    };

    let raft = state.raft.read().await;
    let meta = raft.state_machine();
    let Some(session) = meta.sessions.get(&session_uuid) else {
        return (StatusCode::NOT_FOUND, Json(json!({"error": "unknown session"})));
    };

    let total = session.chunk_leases.len();
    let locations = state.chunk_locations.read().await;
    let received = session
        .chunk_leases
        .keys()
        .filter(|cid| locations.get(&cid.to_hex()).is_some_and(|a| !a.is_empty()))
        .count();

    (
        StatusCode::OK,
        Json(json!({
            "session_id": session_id,
            "state": format!("{:?}", session.state).to_lowercase(),
            "chunks_received": received,
            "chunks_total": total
        })),
    )
}

// ============================================================================
// Namespace Handlers
// ============================================================================

pub async fn list_namespace(
    State(state): State<AppState>,
    Query(query): Query<ListQuery>,
) -> Json<Value> {
    // No `Path` extractor: this handler is mounted at `/namespace` (http.rs),
    // which has no path parameter. Asking for one made axum reject every
    // request with a `PathRejection` — a 500 on the only route that can list
    // the namespace — before the body below ever ran. The prefix comes from the
    // query string instead.
    let raft = state.raft.read().await;
    let meta = raft.state_machine();
    let prefix = query.prefix.unwrap_or_default();
    let limit = query.limit.unwrap_or(100) as usize;
    
    let entries: Vec<NamespaceEntry> = meta.namespace_index
        .iter()
        .filter(|(p, r)| p.starts_with(&prefix) && !r.deleted)
        .take(limit)
        .map(|(p, r)| NamespaceEntry {
            path: p.clone(),
            root_cid: r.root_cid.to_hex(),
            version: r.version,
            updated_at: r.updated_at,
        })
        .collect();
    
    Json(json!({ "entries": entries }))
}

pub async fn resolve_namespace(
    State(state): State<AppState>,
    Path(path): Path<String>,
) -> impl IntoResponse {
    let raft = state.raft.read().await;
    let meta = raft.state_machine();

    if let Some(record) = meta.namespace_index.get(&path) {
        if !record.deleted {
            #[derive(Serialize)]
            struct ResolveResponse {
                path: String,
                // Hex, not a serialised `Cid` struct. Every other route on this
                // API emits a bare 64-char digest; this one used to emit
                // `{version, algo, codec, digest:[..]}`, so a client could not
                // use one decoder for both. The manifest document keeps the
                // struct form — its bytes are what hash into the root CID.
                root_cid: String,
                version: u64,
                #[serde(skip_serializing_if = "Vec::is_empty")]
                children: Vec<serde_json::Value>,
            }

            return (StatusCode::OK, Json(ResolveResponse {
                path: path.clone(),
                root_cid: record.root_cid.to_hex(),
                version: record.version,
                children: vec![],
            })).into_response();
        }
    }

    (StatusCode::NOT_FOUND, Json(json!({
        "error": "path not found",
        "path": path
    }))).into_response()
}

pub async fn update_namespace(
    State(state): State<AppState>,
    Path(path): Path<String>,
    Json(req): Json<UpdateNamespaceRequest>,
) -> impl IntoResponse {
    let root_cid_hex = req.root_cid.clone();

    let root_cid = match parse_cid_from_hex(&root_cid_hex) {
        Ok(cid) => cid,
        Err(_) => {
            return (StatusCode::BAD_REQUEST, Json(json!({
                "error": "invalid CID format"
            }))).into_response();
        }
    };

    // `mode` is accepted on the wire; anything unrecognised is a plain Put,
    // which is what the previous direct-write behaviour amounted to.
    let mode = match req.mode.as_deref() {
        Some("create_only") | Some("createonly") => NamespaceMode::CreateOnly,
        Some("replace") => NamespaceMode::Replace,
        _ => NamespaceMode::Put,
    };

    let cmd = Command::UpdateNamespace(UpdateNamespaceCmd {
        cmd_id: uuid::Uuid::new_v4(),
        path: path.clone(),
        expected_version: req.expected_version,
        new_root_cid: root_cid.clone(),
        mode,
    });

    match state.submit(cmd).await {
        Ok(crate::raft::Submitted::Applied) => {}
        Ok(crate::raft::Submitted::NotLeader { leader_id }) => {
            return not_leader_response(&state, leader_id, &format!("/api/v1/namespace/{path}"));
        }
        Err(e) => {
            tracing::error!(path = %path, "namespace update failed: {}", e);
            return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({
                "error": "namespace update failed",
                "path": path,
            }))).into_response();
        }
    }

    // `MetaStateMachine::apply` *skips* an UpdateNamespace whose object is not
    // committed, whose CreateOnly/Replace precondition fails, or whose CAS
    // version does not match — it logs and returns Ok. Before this handler went
    // through the log it wrote the index unconditionally, so it could publish a
    // path pointing at an object that exists nowhere. Reporting "updated"
    // regardless would keep that lie while adding a log entry, so read the
    // result back and answer with what actually happened.
    let raft = state.raft.read().await;
    match raft.state_machine().namespace_index.get(&path) {
        Some(record) if record.root_cid == root_cid && !record.deleted => {
            (StatusCode::OK, Json(json!({
                "path": path,
                "root_cid": root_cid_hex,
                "version": record.version,
                "status": "updated"
            }))).into_response()
        }
        _ => (StatusCode::CONFLICT, Json(json!({
            "error": "namespace update rejected: the object is not committed, \
                      or a precondition or expected_version did not match",
            "path": path,
            "root_cid": root_cid_hex,
        }))).into_response(),
    }
}

// Helper function to parse CID from hex string
fn parse_cid_from_hex(hex: &str) -> Result<Cid, String> {
    let digest_bytes = hex::decode(hex).map_err(|e| format!("hex decode error: {}", e))?;
    if digest_bytes.len() != 32 {
        return Err("digest must be 32 bytes".to_string());
    }
    let mut digest = [0u8; 32];
    digest.copy_from_slice(&digest_bytes);

    Ok(Cid {
        version: 1,
        algo: monoce_common::cid::HashAlgo::Blake3,
        codec: monoce_common::cid::Codec::Manifest,
        digest,
    })
}

pub async fn delete_namespace(
    State(state): State<AppState>,
    Path(path): Path<String>,
) -> axum::response::Response {
    let exists = {
        let raft = state.raft.read().await;
        raft.state_machine()
            .namespace_index
            .get(&path)
            .is_some_and(|record| !record.deleted)
    };

    if !exists {
        return (StatusCode::NOT_FOUND, Json(json!({
            "error": "path not found",
            "path": path,
        }))).into_response();
    }

    // Soft delete for the same reasons as `delete_object`: it bumps `version`
    // and keeps the record, so a later CAS update on this path still sees a
    // monotonic version rather than behaving as if the path was never used.
    let cmd = Command::Tombstone(TombstoneCmd {
        cmd_id: uuid::Uuid::new_v4(),
        target: TombstoneTarget::Namespace(path.clone()),
        mode: DeleteMode::SoftDelete,
    });

    match state.submit(cmd).await {
        Ok(crate::raft::Submitted::Applied) => (StatusCode::OK, Json(json!({
            "path": path,
            "status": "deleted",
        }))).into_response(),
        Ok(crate::raft::Submitted::NotLeader { leader_id }) => {
            not_leader_response(&state, leader_id, &format!("/api/v1/namespace/{path}"))
        }
        Err(e) => {
            tracing::error!(path = %path, "namespace delete failed: {}", e);
            (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({
                "error": "delete failed",
                "path": path,
            }))).into_response()
        }
    }
}

// ============================================================================
// Chunk Handlers
// ============================================================================

#[derive(Debug, Deserialize)]
pub struct PutChunkQuery {
    pub node_id: Option<String>,
}

/// Storage-node addresses this chunk belongs on, by the same rendezvous
/// placement `create_session` used.
///
/// Placement is a pure function of the chunk CID, the replication factor and
/// the online set (`monoce-placement`), so recomputing it here lands on the
/// nodes the session was told about rather than a second, unrelated choice.
/// The target factor comes from the chunk map entry `AllocateChunks` wrote;
/// a chunk with no entry (a direct PUT outside any session) gets 1.
///
/// Takes the hex and rebuilds the CID with [`parse_cid_from_hex`] rather than
/// accepting a `Cid`: the chunk map is keyed by, and placement was computed
/// from, CIDs that function produced — which always carry `Codec::Manifest`.
/// `Cid`'s `Eq`/`Hash` cover the codec, so passing the `Codec::Chunk` CID that
/// `put_chunk` verifies with misses the map entirely and silently degrades
/// every upload to a single replica.
async fn placement_addresses(state: &AppState, cid_hex: &str) -> Vec<String> {
    let Ok(chunk_cid) = parse_cid_from_hex(cid_hex) else {
        return Vec::new();
    };

    let rf = {
        let raft = state.raft.read().await;
        raft.state_machine()
            .chunk_map
            .get(&chunk_cid)
            .map(|record| record.replicas_target)
            .unwrap_or(1)
    };

    let (topology, addr_by_id): (ClusterTopology, HashMap<NodeId, String>) = {
        let registry = state.node_registry.read().await;
        let mut topology = ClusterTopology::default();
        let mut addr_by_id = HashMap::new();
        for record in registry.nodes.values().filter(|n| n.is_online) {
            let id = synthetic_node_id(&record.node_id);
            topology.add_node(PlacementNodeInfo {
                id,
                address: record.address.clone(),
                region: None,
                zone: None,
                rack: None,
                weight: 1,
                available_bytes: u64::MAX,
                is_healthy: true,
            });
            addr_by_id.insert(id, record.address.clone());
        }
        (topology, addr_by_id)
    };

    let policy = PlacementPolicy {
        replication_factor: rf,
        min_replication_factor: 1,
        storage_class: StorageClass::Hot,
        constraints: vec![],
    };
    let engine = PlacementEngine::new(topology, policy.clone());
    engine
        .select_replicas(&chunk_cid, rf, Some(&policy))
        .iter()
        .filter_map(|id| addr_by_id.get(id).cloned())
        .collect()
}

pub async fn put_chunk(
    State(state): State<AppState>,
    Path(cid_hex): Path<String>,
    Query(query): Query<PutChunkQuery>,
    body: Bytes,
) -> impl IntoResponse {
    let computed_cid = Cid::from_bytes(&body, Codec::Chunk);

    if computed_cid.to_hex() != cid_hex {
        return (StatusCode::BAD_REQUEST, Json(json!({
            "error": "CID mismatch",
            "expected": cid_hex,
            "actual": computed_cid.to_hex()
        }))).into_response();
    }

    let size = body.len();
    let chunk = monoce_common::Chunk {
        cid: computed_cid.clone(),
        size: size as u64,
        data: body.clone(),
    };

    let mut store = state.store.write().await;
    match store.put(chunk) {
        Ok(_) => {
            drop(store);

            // Forward the bytes to the storage nodes this chunk belongs on.
            //
            // Without this the gateway is the only holder of anything uploaded
            // through the browser: `state.store` is an in-memory map that is
            // never restored from disk, so a restart loses the data outright.
            // The dashboard cannot write to the nodes itself — they serve no
            // CORS headers and are on other ports — so the forward has to
            // happen here.
            //
            // A location is recorded only for a node that acknowledged the
            // write. Recording the intended placement instead would put
            // addresses in the map for nodes that never received the bytes:
            // downloads would try them and fail, and the replication loop would
            // count them toward the target and never repair the shortfall.
            let mut stored_on: Vec<String> = Vec::new();
            for address in placement_addresses(&state, &cid_hex).await {
                if address == state.self_url {
                    continue;
                }
                let url = format!("{}/api/v1/chunks/{}", address.trim_end_matches('/'), cid_hex);
                match REPLICA_HTTP.put(&url).body(body.clone()).send().await {
                    Ok(response) if response.status().is_success() => stored_on.push(address),
                    Ok(response) => tracing::warn!(
                        cid = %cid_hex, node = %address, status = %response.status(),
                        "storage node rejected a forwarded chunk"
                    ),
                    Err(e) => tracing::warn!(
                        cid = %cid_hex, node = %address,
                        "forwarding a chunk to a storage node failed: {}", e
                    ),
                }
            }

            // `?node_id=` attributes the write to a specific node when a caller
            // has already placed the bytes there itself.
            if let Some(ref node_id) = query.node_id {
                let registry = state.node_registry.read().await;
                if let Some(record) = registry.nodes.get(node_id)
                    && !stored_on.contains(&record.address)
                {
                    stored_on.push(record.address.clone());
                }
            }

            // Nothing accepted it: no nodes online, or every forward failed. The
            // gateway still holds the bytes, so name itself — otherwise the
            // chunk has no location at all and the replication loop has no
            // source to copy from once a node does come up.
            if stored_on.is_empty() {
                stored_on.push(state.self_url.clone());
            }

            {
                let mut locations = state.chunk_locations.write().await;
                let addrs = locations.entry(cid_hex.clone()).or_default();
                // Re-uploading a chunk to the same node must not duplicate the
                // entry; clients walk this list in order and would retry the
                // same node twice. Matches the guard in cluster.rs
                // replication_loop.
                for address in &stored_on {
                    if !addrs.contains(address) {
                        addrs.push(address.clone());
                    }
                }
            }
            state.persist_chunk_locations().await;

            (StatusCode::CREATED, Json(json!({
                "cid": cid_hex,
                "size": size,
                "status": "stored",
                "replicas": stored_on
            }))).into_response()
        }
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({
            "error": e.to_string()
        }))).into_response(),
    }
}

/// Shared outbound client for replica fetches.
///
/// `reqwest::Client` owns a connection pool and a resolver, so building one per
/// request opens a fresh TCP connection for every chunk of every download. The
/// timeouts match `monoce-cli`'s client (`monoce-cli/src/client.rs:38`): a dead
/// node has to fail over to the next replica rather than hang the caller.
static REPLICA_HTTP: std::sync::LazyLock<reqwest::Client> = std::sync::LazyLock::new(|| {
    reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(30))
        .connect_timeout(std::time::Duration::from_secs(5))
        .build()
        .expect("failed to build the replica HTTP client")
});

/// Replica addresses for a chunk, ordered so nodes the registry believes are
/// online come first.
///
/// Clients walk this list in order, so a replica on a node that failed its last
/// health check must not be handed out ahead of a healthy one. Addresses we know
/// nothing about (e.g. this gateway itself) are treated as online so they keep
/// their place ahead of known-dead nodes.
async fn chunk_locations_for(state: &AppState, cid_hex: &str) -> Vec<String> {
    let locations = state.chunk_locations.read().await;
    let mut result = locations.get(cid_hex).cloned().unwrap_or_default();
    drop(locations);

    // Check if chunk is also stored locally
    let store = state.store.read().await;
    let is_stored_locally = store.list().iter().any(|cid| cid.to_hex() == cid_hex);
    drop(store);

    if is_stored_locally && !result.contains(&state.self_url) {
        result.push(state.self_url.clone());
    }

    let registry = state.node_registry.read().await;
    let is_online = |address: &String| -> bool {
        registry
            .nodes
            .values()
            .find(|record| &record.address == address)
            .is_none_or(|record| record.is_online)
    };
    // Stable partition preserves the existing relative order within each group.
    result.sort_by_key(|address| !is_online(address));
    drop(registry);

    result
}

/// Reads a chunk's bytes: from the local store if present, otherwise from a
/// replica that holds it.
///
/// The fallback is what makes the dashboard able to read anything at all. There
/// is no CORS layer anywhere in this workspace and the storage nodes listen on
/// their own ports, so a browser can only ever reach this one origin — every
/// byte a CLI upload put directly on a node (`monoce-cli/src/client.rs:101`) has
/// to come back through here.
///
/// Replicas are tried in `chunk_locations_for` order and the bytes are verified
/// against the CID before being returned: a node serving wrong bytes is treated
/// exactly like an unreachable one, which is what `monoce get` does
/// (`monoce-cli/src/commands.rs:272`).
///
/// `self_url` is skipped. It appears in the location list for anything uploaded
/// through this gateway, and following it would make the gateway proxy to
/// itself. Nothing is written back into `state.store` either — it is an
/// unbounded in-memory map, so caching every proxied chunk would turn one large
/// download into an OOM.
async fn read_chunk_bytes(state: &AppState, cid_hex: &str) -> Option<Bytes> {
    {
        let store = state.store.read().await;
        for cid in store.list() {
            if cid.to_hex() == cid_hex
                && let Ok(Some(chunk)) = store.get(&cid)
            {
                return Some(chunk.data);
            }
        }
    }

    for address in chunk_locations_for(state, cid_hex).await {
        if address == state.self_url {
            continue;
        }
        let url = format!("{}/api/v1/chunks/{}", address.trim_end_matches('/'), cid_hex);
        match REPLICA_HTTP.get(&url).send().await {
            Ok(response) if response.status().is_success() => match response.bytes().await {
                Ok(data) => {
                    if Cid::from_bytes(&data, Codec::Chunk).to_hex() == cid_hex {
                        return Some(data);
                    }
                    tracing::warn!(
                        cid = %cid_hex, node = %address,
                        "replica served bytes that do not match the CID"
                    );
                }
                Err(e) => tracing::warn!(
                    cid = %cid_hex, node = %address, "reading replica body failed: {}", e
                ),
            },
            Ok(response) => tracing::debug!(
                cid = %cid_hex, node = %address, status = %response.status(),
                "replica does not hold this chunk"
            ),
            Err(e) => tracing::warn!(
                cid = %cid_hex, node = %address, "replica unreachable: {}", e
            ),
        }
    }

    None
}

pub async fn get_chunk(
    State(state): State<AppState>,
    Path(cid_hex): Path<String>,
) -> impl IntoResponse {
    match read_chunk_bytes(&state, &cid_hex).await {
        Some(data) => (
            StatusCode::OK,
            [(axum::http::header::CONTENT_TYPE, "application/octet-stream")],
            data,
        )
            .into_response(),
        None => (StatusCode::NOT_FOUND, "chunk not found".to_string()).into_response(),
    }
}

pub async fn get_chunk_locations(
    State(state): State<AppState>,
    Path(cid_hex): Path<String>,
) -> Json<Vec<String>> {
    Json(chunk_locations_for(&state, &cid_hex).await)
}

#[derive(Debug, Deserialize)]
pub struct RegisterChunkLocationRequest {
    pub node_address: String,
}

#[derive(Debug, Deserialize)]
pub struct RegisterNodeRequest {
    pub node_id: String,
    pub address: String,
}

#[derive(Debug, Serialize)]
pub struct RegisterNodeResponse {
    pub node_id: String,
    pub cluster_id: String,
    pub accepted: bool,
}

pub async fn register_chunk_location(
    State(state): State<AppState>,
    Path(cid_hex): Path<String>,
    Json(req): Json<RegisterChunkLocationRequest>,
) -> impl IntoResponse {
    {
        let mut locations = state.chunk_locations.write().await;
        let addrs = locations.entry(cid_hex.clone()).or_default();
        if !addrs.contains(&req.node_address) {
            addrs.push(req.node_address.clone());
        }
    }
    // Durable before the client is told the location is registered. Otherwise
    // a crash inside the 5-second snapshot window loses the only record of
    // where this chunk lives.
    state.persist_chunk_locations().await;

    (StatusCode::OK, Json(json!({
        "cid": cid_hex,
        "node_address": req.node_address,
        "status": "registered"
    })))
}

// ============================================================================
// Node Registration Handlers
// ============================================================================

/// Authentication for this route lives in [`crate::auth::require_auth`], which
/// runs in front of every route including this one. Plan 004's bespoke
/// `MONOCE_REGISTRATION_TOKEN` check used to sit here; it was removed rather
/// than left running in parallel with the middleware.
pub async fn register_node(
    State(state): State<AppState>,
    Json(req): Json<RegisterNodeRequest>,
) -> (StatusCode, Json<RegisterNodeResponse>) {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;

    // A storage node sharing the gateway's ID renders `monoce cluster` output
    // ambiguous (two rows, same name). Registration still succeeds so a node is
    // never locked out by a naming choice, but the operator gets told.
    if req.node_id == state.node_id {
        tracing::warn!(
            node_id = %req.node_id,
            address = %req.address,
            "Storage node registered with the same ID as this gateway; \
             set MONOCE_NODE_ID to a distinct value to disambiguate cluster output"
        );
    }

    let mut registry = state.node_registry.write().await;
    let is_new = !registry.nodes.contains_key(&req.node_id);

    if let Some(existing) = registry.nodes.get(&req.node_id)
        && existing.address != req.address
    {
        tracing::warn!(
            node_id = %req.node_id,
            old_address = %existing.address,
            new_address = %req.address,
            "Node ID collision: two storage nodes registered under the same ID; \
             the earlier address will be replaced"
        );
    }

    registry.nodes.insert(
        req.node_id.clone(),
        NodeRecord {
            node_id: req.node_id.clone(),
            address: req.address.clone(),
            is_online: true,
            last_seen_ms: now,
        },
    );

    if is_new {
        tracing::info!(node_id = %req.node_id, address = %req.address, "New storage node registered");
    } else {
        tracing::debug!(node_id = %req.node_id, "Storage node re-registered (heartbeat)");
    }

    let status = if is_new { StatusCode::CREATED } else { StatusCode::OK };

    (status, Json(RegisterNodeResponse {
        node_id: req.node_id,
        cluster_id: state.cluster_id.clone(),
        accepted: true,
    }))
}

// ============================================================================
// Cluster Handlers
// ============================================================================

pub async fn get_cluster(
    State(state): State<AppState>,
) -> Json<ClusterInfo> {
    let registry = state.node_registry.read().await;

    // Real consensus state, not a placeholder: the term advances every time
    // this gateway starts a new one, and `is_leader` is the role the core
    // actually holds.
    let (term, is_leader, leader_id) = {
        let raft = state.raft.read().await;
        (
            raft.term(),
            raft.is_leader(),
            raft.leader_id().map(|id| id.to_string()),
        )
    };

    let mut members = vec![NodeInfo {
        node_id: state.node_id.clone(),
        address: state.self_url.clone(),
        role: if is_leader { "leader" } else { "follower" }.to_string(),
        state: "healthy".to_string(),
        is_leader,
    }];

    // Add storage nodes from registry
    for record in registry.nodes.values() {
        members.push(NodeInfo {
            node_id: record.node_id.clone(),
            address: record.address.clone(),
            role: "storage".to_string(),
            state: if record.is_online { "healthy" } else { "offline" }.to_string(),
            is_leader: false,
        });
    }

    Json(ClusterInfo {
        cluster_id: state.cluster_id.clone(),
        term,
        // The RAFT identity is a UUID; report the configured name when this
        // node is itself the leader so the field stays human-readable, and the
        // raw id otherwise. An empty string means no leader is known — during
        // an election that is the honest answer.
        leader_id: if is_leader {
            state.node_id.clone()
        } else {
            leader_id.unwrap_or_default()
        },
        members,
    })
}

pub async fn get_manifest(
    State(state): State<AppState>,
    Path(cid_str): Path<String>,
) -> impl IntoResponse {
    // Parse CID - handle both "cid:v1:hex" and just "hex" formats
    let cid_hex = if cid_str.starts_with("cid:") {
        cid_str.split(':').nth(2).unwrap_or(&cid_str)
    } else {
        &cid_str
    };

    // Read through `read_chunk_bytes` rather than the local store alone: a
    // manifest uploaded by the CLI lives on a storage node and never passes
    // through this gateway, so a store-only lookup 404s for every CLI object.
    let Some(bytes) = read_chunk_bytes(&state, cid_hex).await else {
        return (StatusCode::NOT_FOUND, Json(json!({
            "error": "manifest not found",
            "cid": cid_str
        }))).into_response();
    };

    match serde_json::from_slice::<monoce_common::Manifest>(&bytes) {
        Ok(manifest) => (StatusCode::OK, Json(manifest)).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({
            "error": format!("failed to deserialize manifest: {}", e)
        }))).into_response(),
    }
}

pub async fn health_check() -> &'static str {
    "OK"
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use tower::ServiceExt;

    // ------------------------------------------------------------------
    // Placement test helpers
    // ------------------------------------------------------------------

    /// State with exactly `count` online registry nodes and nothing inherited
    /// from `MONOCE_STORAGE_NODES` in the test environment.
    async fn state_with_online_nodes(count: usize) -> AppState {
        let state = AppState::new(
            "gateway-1".to_string(),
            "cluster-1".to_string(),
            "http://127.0.0.1:19999".to_string(),
        );
        let mut registry = state.node_registry.write().await;
        registry.nodes.clear();
        for i in 1..=count {
            let node_id = format!("node-{i}");
            registry.nodes.insert(
                node_id.clone(),
                NodeRecord {
                    node_id,
                    address: format!("http://127.0.0.1:900{i}"),
                    is_online: true,
                    last_seen_ms: 0,
                },
            );
        }
        drop(registry);
        state
    }

    /// A real 64-hex CID, since placement now parses the CID to hash it.
    fn chunk_cid_hex(seed: &[u8]) -> String {
        Cid::from_bytes(seed, Codec::Chunk).to_hex()
    }

    /// POST /api/v1/sessions and return `placements` as
    /// `Vec<(chunk_cid, node_addresses)>`.
    async fn post_session(
        state: AppState,
        cids: &[String],
        rf: u32,
    ) -> Vec<(String, Vec<String>)> {
        let chunks: Vec<Value> = cids
            .iter()
            .map(|cid| json!({ "cid": cid, "size": 1024 }))
            .collect();
        let body = json!({ "chunks": chunks, "replication_factor": rf }).to_string();

        let gateway = crate::http::HttpGateway::new("127.0.0.1:0".parse().unwrap(), state);
        let response = gateway
            .router()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/sessions")
                    .header("content-type", "application/json")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::CREATED);
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let json: Value = serde_json::from_slice(&bytes).unwrap();

        json["placements"]
            .as_array()
            .expect("placements should be an array")
            .iter()
            .map(|p| {
                let cid = p["chunk_cid"].as_str().unwrap().to_string();
                let addrs = p["node_addresses"]
                    .as_array()
                    .expect("node_addresses should be an array")
                    .iter()
                    .map(|a| a.as_str().unwrap().to_string())
                    .collect();
                (cid, addrs)
            })
            .collect()
    }

    /// Placement stability rests entirely on this being a pure function of the
    /// node's string ID: a random or restart-varying UUID would reshuffle every
    /// chunk in the cluster on each gateway restart.
    #[test]
    fn synthetic_node_id_is_deterministic() {
        assert_eq!(synthetic_node_id("node-1"), synthetic_node_id("node-1"));
        assert_ne!(synthetic_node_id("node-1"), synthetic_node_id("node-2"));
        // Distinct across a wider set, so placement cannot silently collapse
        // two registry nodes onto one placement identity.
        let ids: std::collections::HashSet<NodeId> =
            (0..64).map(|i| synthetic_node_id(&format!("node-{i}"))).collect();
        assert_eq!(ids.len(), 64);
    }

    /// Rendezvous hashing must actually distribute chunks: if every chunk landed
    /// on one node, replication would be pointless.
    #[tokio::test]
    async fn create_session_spreads_across_registered_nodes() {
        let state = state_with_online_nodes(3).await;
        let cids: Vec<String> = (0..6)
            .map(|i| chunk_cid_hex(format!("spread chunk {i}").as_bytes()))
            .collect();

        let placements = post_session(state, &cids, 2).await;
        assert_eq!(placements.len(), 6);

        let used: std::collections::HashSet<String> = placements
            .iter()
            .flat_map(|(_, addrs)| addrs.iter().cloned())
            .collect();
        assert!(
            used.len() > 1,
            "placement must span more than one node, got {used:?}"
        );
        assert!(
            !used.contains("http://127.0.0.1:19999"),
            "no chunk should fall back to self_url when 3 nodes are online, got {used:?}"
        );
    }

    /// With more online nodes than the replication factor, every chunk must get
    /// exactly `rf` distinct addresses.
    #[tokio::test]
    async fn create_session_returns_rf_addresses_per_chunk() {
        let state = state_with_online_nodes(3).await;
        let cids: Vec<String> = (0..6)
            .map(|i| chunk_cid_hex(format!("rf chunk {i}").as_bytes()))
            .collect();

        for (cid, addrs) in post_session(state, &cids, 2).await {
            assert_eq!(addrs.len(), 2, "chunk {cid} got {addrs:?}, expected 2");
            let distinct: std::collections::HashSet<&String> = addrs.iter().collect();
            assert_eq!(distinct.len(), 2, "chunk {cid} got duplicate nodes: {addrs:?}");
        }
    }

    /// Single-node mode: with nothing registered, the only place a client can
    /// send bytes is the gateway itself.
    #[tokio::test]
    async fn create_session_falls_back_when_registry_empty() {
        let state = state_with_online_nodes(0).await;
        let cid = chunk_cid_hex(b"lonely chunk");

        let placements = post_session(state, std::slice::from_ref(&cid), 2).await;
        assert_eq!(placements.len(), 1);
        assert_eq!(placements[0].1, vec!["http://127.0.0.1:19999".to_string()]);
    }

    /// The property round-robin did not have: the same chunk CID against the
    /// same registry must place identically, in two independently constructed
    /// sessions. Round-robin keyed off the chunk's index in the request, so the
    /// same chunk in a different batch moved.
    #[tokio::test]
    async fn placement_is_stable_across_calls() {
        let cids = vec![
            chunk_cid_hex(b"stable chunk A"),
            chunk_cid_hex(b"stable chunk B"),
        ];

        let first = post_session(state_with_online_nodes(3).await, &cids, 2).await;
        // Second call sends the same chunks in the opposite order, so a
        // position-dependent scheme (the old round-robin) would disagree.
        let reversed: Vec<String> = cids.iter().rev().cloned().collect();
        let second = post_session(state_with_online_nodes(3).await, &reversed, 2).await;

        for (cid, addrs) in &first {
            let (_, other) = second
                .iter()
                .find(|(c, _)| c == cid)
                .expect("same chunk must appear in both sessions");
            assert_eq!(addrs, other, "placement for {cid} was not stable");
        }
    }

    #[test]
    fn test_app_state_creation() {
        let state = AppState::new(
            "gateway-1".to_string(),
            "cluster-1".to_string(),
            "http://127.0.0.1:18080".to_string(),
        );
        assert_eq!(state.node_id, "gateway-1");
        assert_eq!(state.cluster_id, "cluster-1");
        assert_eq!(state.self_url, "http://127.0.0.1:18080");
    }

    #[test]
    fn test_chunk_placement_serialization() {
        let placement = ChunkPlacement {
            chunk_cid: "abc123".to_string(),
            node_addresses: vec!["127.0.0.1:8001".to_string()],
            lease_expires_at: 12345,
        };
        let json = serde_json::to_string(&placement).unwrap();
        assert!(json.contains("abc123"));
    }

    #[test]
    fn test_cluster_info_serialization() {
        let info = ClusterInfo {
            cluster_id: "cluster-1".to_string(),
            term: 5,
            leader_id: "node-1".to_string(),
            members: vec![],
        };
        let json = serde_json::to_string(&info).unwrap();
        assert!(json.contains("cluster-1"));
        assert!(json.contains("\"term\":5"));
    }

    /// With an empty node registry, create_session must advertise this
    /// gateway's own bound address (state.self_url), not the previously
    /// hardcoded loopback address that may not exist.
    #[tokio::test]
    async fn create_session_falls_back_to_self_url() {
        let state = AppState::new(
            "gateway-1".to_string(),
            "cluster-1".to_string(),
            "http://127.0.0.1:19999".to_string(),
        );
        // Force an empty registry regardless of MONOCE_STORAGE_NODES in the
        // test environment, so the single-node fallback path is exercised.
        state.node_registry.write().await.nodes.clear();

        let gateway = crate::http::HttpGateway::new("127.0.0.1:0".parse().unwrap(), state);
        let app = gateway.router();

        let response = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/sessions")
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"chunks":[{"cid":"abc123","size":1024}]}"#))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::CREATED);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let json: Value = serde_json::from_slice(&body).unwrap();
        let addresses = json["placements"][0]["node_addresses"]
            .as_array()
            .expect("placements[0].node_addresses should be an array");
        assert!(
            addresses
                .iter()
                .any(|a| a.as_str() == Some("http://127.0.0.1:19999")),
            "fallback placement must advertise self_url, got {addresses:?}"
        );
        assert!(
            !addresses
                .iter()
                .any(|a| a.as_str().is_some_and(|s| s.contains("localhost"))),
            "placement must never contain the old hardcoded loopback address, got {addresses:?}"
        );
    }

    /// Re-uploading the same chunk to the same node must not append a
    /// duplicate entry to chunk_locations.
    #[tokio::test]
    async fn chunk_location_insert_is_idempotent() {
        let state = AppState::new(
            "gateway-1".to_string(),
            "cluster-1".to_string(),
            "http://127.0.0.1:19999".to_string(),
        );
        state.node_registry.write().await.nodes.clear();

        let gateway =
            crate::http::HttpGateway::new("127.0.0.1:0".parse().unwrap(), state.clone());
        let app = gateway.router();

        let payload = b"idempotent chunk payload";
        let cid_hex = Cid::from_bytes(&payload[..], Codec::Chunk).to_hex();

        // Upload the identical chunk twice with no node_id; both uploads
        // resolve to the same node address (self_url).
        for _ in 0..2 {
            let response = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("PUT")
                        .uri(format!("/api/v1/chunks/{cid_hex}"))
                        .body(Body::from(payload.to_vec()))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::CREATED);
        }

        let locations = state.chunk_locations.read().await;
        let addrs = locations
            .get(&cid_hex)
            .expect("upload must record a chunk location");
        assert_eq!(
            addrs.len(),
            1,
            "re-uploading the same chunk must not duplicate the location entry, got {addrs:?}"
        );
        assert_eq!(addrs[0], "http://127.0.0.1:19999");
    }

    // ========================================================================
    // Upload session lifecycle (plan 006)
    // ========================================================================

    fn session_test_state() -> AppState {
        AppState::new(
            "gateway-1".to_string(),
            "cluster-1".to_string(),
            "http://127.0.0.1:19999".to_string(),
        )
    }

    fn test_router(state: AppState) -> axum::Router {
        crate::http::HttpGateway::new("127.0.0.1:0".parse().unwrap(), state).router()
    }

    async fn json_body(response: axum::response::Response) -> Value {
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        serde_json::from_slice(&body).unwrap()
    }

    /// Allocate a session for `chunks` (hex cid, size) and return its id.
    async fn allocate(app: &axum::Router, chunks: &[(String, u64)]) -> String {
        let chunk_json: Vec<Value> = chunks
            .iter()
            .map(|(cid, size)| json!({"cid": cid, "size": size}))
            .collect();
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/sessions")
                    .header("content-type", "application/json")
                    .body(Body::from(json!({"chunks": chunk_json}).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::CREATED);
        json_body(response).await["session_id"]
            .as_str()
            .expect("session_id must be a string")
            .to_string()
    }

    async fn commit(app: &axum::Router, session_id: &str, body: Value) -> axum::response::Response {
        app.clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/api/v1/sessions/{session_id}/commit"))
                    .header("content-type", "application/json")
                    .body(Body::from(body.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn commit_unknown_session_returns_404() {
        let app = test_router(session_test_state());
        let root = Cid::from_bytes(b"root", Codec::Manifest).to_hex();

        let response = commit(
            &app,
            &uuid::Uuid::new_v4().to_string(),
            json!({"root_cid": root, "chunk_cids": []}),
        )
        .await;

        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn commit_with_invalid_session_id_returns_400() {
        let app = test_router(session_test_state());
        let root = Cid::from_bytes(b"root", Codec::Manifest).to_hex();

        let response = commit(&app, "not-a-uuid", json!({"root_cid": root, "chunk_cids": []})).await;

        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    /// Regression test for the original bug: an upload whose chunks never
    /// landed used to report `committed`. It must now be rejected.
    #[tokio::test]
    async fn commit_without_uploaded_chunks_returns_409() {
        let app = test_router(session_test_state());
        let chunk = Cid::from_bytes(b"never uploaded", Codec::Chunk).to_hex();
        let root = Cid::from_bytes(b"root", Codec::Manifest).to_hex();

        let session_id = allocate(&app, &[(chunk.clone(), 1024)]).await;
        let response = commit(
            &app,
            &session_id,
            json!({"root_cid": root, "chunk_cids": [chunk]}),
        )
        .await;

        assert_eq!(response.status(), StatusCode::CONFLICT);
        let body = json_body(response).await;
        assert_eq!(body["missing_chunks"], 1);
    }

    #[tokio::test]
    async fn commit_succeeds_when_all_chunks_present() {
        let state = session_test_state();
        let app = test_router(state.clone());
        let chunk = Cid::from_bytes(b"uploaded chunk", Codec::Chunk).to_hex();
        let root = Cid::from_bytes(b"root", Codec::Manifest).to_hex();

        let session_id = allocate(&app, &[(chunk.clone(), 1024)]).await;
        state
            .chunk_locations
            .write()
            .await
            .insert(chunk.clone(), vec!["http://127.0.0.1:9001".to_string()]);

        let response = commit(
            &app,
            &session_id,
            json!({"root_cid": root, "chunk_cids": [chunk]}),
        )
        .await;

        assert_eq!(response.status(), StatusCode::OK);
        let body = json_body(response).await;
        assert_eq!(body["status"], "committed");
        assert_eq!(body["root_cid"], root);

        // The commit must actually publish the object, not just report success.
        let raft = state.raft.read().await;
    let meta = raft.state_machine();
        let record = meta
            .object_index
            .values()
            .find(|r| r.root_cid.to_hex() == root)
            .expect("commit must write the object index");
        assert_eq!(record.chunk_count, 1);
        assert_eq!(record.size, 1024, "size must come from the allocated chunk");
    }

    /// Since plan 005a the CLI allocates the manifest as the session's final
    /// chunk, so the session holds N+1 chunks for an N-chunk object. The
    /// published `chunk_count` must describe the object, not the session, and
    /// must agree with the `size` computed from the same list.
    #[tokio::test]
    async fn commit_does_not_count_the_manifest_chunk() {
        let state = session_test_state();
        let app = test_router(state.clone());
        let data = Cid::from_bytes(b"the only data chunk", Codec::Chunk).to_hex();
        let manifest = Cid::from_bytes(b"the manifest bytes", Codec::Manifest).to_hex();

        // Allocate exactly as the CLI does: data chunks, then the manifest.
        let session_id = allocate(&app, &[(data.clone(), 4096), (manifest.clone(), 128)]).await;
        {
            let mut locations = state.chunk_locations.write().await;
            for cid in [&data, &manifest] {
                locations.insert(cid.clone(), vec!["http://127.0.0.1:9001".to_string()]);
            }
        }

        // The manifest lists only the data chunks — it never contains itself.
        let response = commit(
            &app,
            &session_id,
            json!({"root_cid": manifest, "chunk_cids": [data]}),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);

        let raft = state.raft.read().await;
    let meta = raft.state_machine();
        let record = meta
            .object_index
            .values()
            .find(|r| r.root_cid.to_hex() == manifest)
            .expect("commit must write the object index");
        assert_eq!(
            record.chunk_count, 1,
            "chunk_count must describe the object (1 data chunk), not the \
             session (2 chunks including the manifest)"
        );
        assert_eq!(
            record.size, 4096,
            "size must exclude the manifest chunk, and stay consistent with chunk_count"
        );
    }

    #[tokio::test]
    async fn get_session_reports_real_counts() {
        let state = session_test_state();
        let app = test_router(state.clone());
        let uploaded = Cid::from_bytes(b"chunk one", Codec::Chunk).to_hex();
        let pending = Cid::from_bytes(b"chunk two", Codec::Chunk).to_hex();

        let session_id = allocate(&app, &[(uploaded.clone(), 10), (pending, 20)]).await;
        state
            .chunk_locations
            .write()
            .await
            .insert(uploaded, vec!["http://127.0.0.1:9001".to_string()]);

        let response = app
            .oneshot(
                Request::builder()
                    .uri(format!("/api/v1/sessions/{session_id}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        let body = json_body(response).await;
        assert_eq!(body["chunks_total"], 2);
        assert_eq!(body["chunks_received"], 1);
        assert_eq!(body["state"], "allocated");
    }

    #[tokio::test]
    async fn get_session_unknown_returns_404() {
        let app = test_router(session_test_state());

        let response = app
            .oneshot(
                Request::builder()
                    .uri(format!("/api/v1/sessions/{}", uuid::Uuid::new_v4()))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }

    // ========================================================================
    // Node registration authentication
    //
    // Plan 004 enforced this inline in `register_node` with a bespoke shared
    // secret. Plan 009 replaced it with `auth::require_auth` in front of every
    // route, so these cover the same property — an unauthenticated caller must
    // not be able to insert or replace a node record — through the new
    // mechanism. The generic middleware behaviour is tested in `auth.rs`.
    // ========================================================================

    /// Obviously-fake secret. Never a real one, in any test.
    const TEST_SECRET: &str = "test-secret";

    /// State with an empty registry, so "did the registration land?" can be
    /// asserted regardless of `MONOCE_STORAGE_NODES` in the test environment.
    /// `authenticated` turns on the same middleware the gateway binary uses.
    async fn registration_state(authenticated: bool) -> AppState {
        let mut state = AppState::new(
            "gateway-1".to_string(),
            "cluster-1".to_string(),
            "http://127.0.0.1:19999".to_string(),
        );
        if authenticated {
            state = state.with_auth(
                Some(monoce_security::TokenValidator::new(
                    TEST_SECRET.as_bytes().to_vec(),
                )),
                crate::auth::default_access_control(),
            );
        }
        state.node_registry.write().await.nodes.clear();
        state
    }

    /// A valid `Authorization` header value for `subject`, signed with
    /// `TEST_SECRET` and expiring an hour out.
    fn bearer_for(subject: &str) -> String {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            // Claims are in seconds, unlike the milliseconds used elsewhere in
            // this file; millisecond values would never expire.
            .as_secs();
        let token = monoce_security::TokenValidator::new(TEST_SECRET.as_bytes().to_vec())
            .generate(&monoce_security::token::TokenClaims {
                sub: subject.to_string(),
                exp: now + 3600,
                iat: now,
                scope: vec![],
            })
            .expect("token generation must succeed");
        format!("Bearer {token}")
    }

    /// POST a registration for `node-7`, optionally with an `Authorization`
    /// header value.
    async fn post_registration(
        app: axum::Router,
        auth: Option<&str>,
    ) -> axum::response::Response {
        let mut builder = Request::builder()
            .method("POST")
            .uri("/api/v1/nodes/register")
            .header("content-type", "application/json");
        if let Some(auth) = auth {
            builder = builder.header("authorization", auth);
        }
        app.oneshot(
            builder
                .body(Body::from(
                    r#"{"node_id":"node-7","address":"http://127.0.0.1:9007"}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap()
    }

    #[tokio::test]
    async fn register_node_rejects_missing_token() {
        let state = registration_state(true).await;
        let response = post_registration(test_router(state.clone()), None).await;

        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert!(
            state.node_registry.read().await.nodes.is_empty(),
            "an unauthenticated registration must not mutate the registry"
        );
    }

    #[tokio::test]
    async fn register_node_rejects_wrong_token() {
        let state = registration_state(true).await;
        let response =
            post_registration(test_router(state.clone()), Some("Bearer wrong-token")).await;

        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert!(
            state.node_registry.read().await.nodes.is_empty(),
            "a bad token must not mutate the registry"
        );
    }

    #[tokio::test]
    async fn register_node_accepts_valid_token() {
        let state = registration_state(true).await;
        let response =
            post_registration(test_router(state.clone()), Some(&bearer_for("node-7"))).await;

        assert_eq!(response.status(), StatusCode::CREATED);
        let registry = state.node_registry.read().await;
        assert_eq!(
            registry.nodes.get("node-7").map(|n| n.address.as_str()),
            Some("http://127.0.0.1:9007")
        );
    }

    /// With no secret configured the endpoint stays open — the documented
    /// single-host development behavior.
    #[tokio::test]
    async fn register_node_allows_all_when_token_unset() {
        let state = registration_state(false).await;
        let response = post_registration(test_router(state.clone()), None).await;

        assert_eq!(response.status(), StatusCode::CREATED);
        assert!(state.node_registry.read().await.nodes.contains_key("node-7"));
    }

    // ------------------------------------------------------------------
    // Chunk proxy, deletes, namespace listing, object status
    // ------------------------------------------------------------------

    /// Spawn a throwaway storage node that serves exactly `body` for any chunk
    /// GET, and return its base URL.
    ///
    /// A real socket rather than a mocked client: the proxy path is only worth
    /// testing end to end, including the URL it builds and the failover when a
    /// response does not verify.
    async fn spawn_replica(body: &'static [u8]) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = axum::Router::new().route(
            "/api/v1/chunks/{cid}",
            axum::routing::get(move || async move { body.to_vec() }),
        );
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        format!("http://{addr}")
    }

    async fn get(app: &axum::Router, uri: &str) -> axum::response::Response {
        app.clone()
            .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
            .await
            .unwrap()
    }

    async fn delete(app: &axum::Router, uri: &str) -> axum::response::Response {
        app.clone()
            .oneshot(
                Request::builder()
                    .method("DELETE")
                    .uri(uri)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap()
    }

    /// `/namespace` is mounted without a path parameter, so a `Path` extractor
    /// in the handler made axum reject every request with a 500 — the only
    /// route that can list the namespace was unusable.
    #[tokio::test]
    async fn list_namespace_returns_200_not_500() {
        let app = test_router(session_test_state());

        let response = get(&app, "/api/v1/namespace").await;

        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(json_body(response).await["entries"], json!([]));
    }

    /// The decisive test for the download path: the gateway's own store is
    /// empty, exactly as it is for anything the CLI uploaded straight to a
    /// node, so bytes can only come back by proxying to the replica.
    #[tokio::test]
    async fn get_chunk_proxies_from_a_replica() {
        const PAYLOAD: &[u8] = b"bytes that only the storage node ever held";
        let cid = Cid::from_bytes(PAYLOAD, Codec::Chunk).to_hex();

        let state = session_test_state();
        state
            .chunk_locations
            .write()
            .await
            .insert(cid.clone(), vec![spawn_replica(PAYLOAD).await]);
        assert!(
            state.store.read().await.list().is_empty(),
            "the local store must be empty or this proves nothing"
        );

        let response = get(&test_router(state), &format!("/api/v1/chunks/{cid}")).await;

        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        assert_eq!(body.as_ref(), PAYLOAD);
    }

    /// A replica serving bytes that do not hash to the CID must be treated like
    /// an unreachable one and skipped, not returned to the caller.
    #[tokio::test]
    async fn get_chunk_skips_a_replica_serving_wrong_bytes() {
        const PAYLOAD: &[u8] = b"the genuine chunk payload";
        const CORRUPT: &[u8] = b"not the chunk you asked for";
        let cid = Cid::from_bytes(PAYLOAD, Codec::Chunk).to_hex();

        let state = session_test_state();
        state.chunk_locations.write().await.insert(
            cid.clone(),
            vec![spawn_replica(CORRUPT).await, spawn_replica(PAYLOAD).await],
        );

        let response = get(&test_router(state), &format!("/api/v1/chunks/{cid}")).await;

        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        assert_eq!(
            body.as_ref(),
            PAYLOAD,
            "the corrupt replica must be skipped, not served"
        );
    }

    /// `self_url` is in the location list for anything uploaded through the
    /// gateway. Following it would make the gateway proxy to itself, so a
    /// location list naming only this gateway with an empty store must 404
    /// rather than recurse.
    #[tokio::test]
    async fn get_chunk_does_not_proxy_to_itself() {
        let state = session_test_state();
        let self_url = state.self_url.clone();
        let cid = Cid::from_bytes(b"never stored anywhere", Codec::Chunk).to_hex();
        state
            .chunk_locations
            .write()
            .await
            .insert(cid.clone(), vec![self_url]);

        let response = get(&test_router(state), &format!("/api/v1/chunks/{cid}")).await;

        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }

    /// Commit an object and return `(root_cid_hex, state)`.
    async fn commit_one_object(app: &axum::Router, state: &AppState) -> String {
        let chunk = Cid::from_bytes(b"a data chunk", Codec::Chunk).to_hex();
        let root = Cid::from_bytes(b"a manifest", Codec::Manifest).to_hex();
        let session_id = allocate(app, &[(chunk.clone(), 1024)]).await;
        state
            .chunk_locations
            .write()
            .await
            .insert(chunk.clone(), vec!["http://127.0.0.1:9001".to_string()]);
        let response = commit(
            app,
            &session_id,
            json!({"root_cid": root, "chunk_cids": [chunk]}),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        root
    }

    /// Delete has to go through the log and change the state machine. The old
    /// handler returned `{"status":"deleted"}` while deleting nothing, so
    /// asserting on the response alone would pass against a stub — the object
    /// disappearing from the listing is what makes this meaningful.
    #[tokio::test]
    async fn delete_object_tombstones_and_disappears_from_list() {
        let state = session_test_state();
        let app = test_router(state.clone());
        let root = commit_one_object(&app, &state).await;

        let before = json_body(get(&app, "/api/v1/objects").await).await;
        assert_eq!(before["objects"].as_array().unwrap().len(), 1);

        let response = delete(&app, &format!("/api/v1/objects/{root}")).await;
        assert_eq!(response.status(), StatusCode::OK);

        let after = json_body(get(&app, "/api/v1/objects").await).await;
        assert_eq!(
            after["objects"].as_array().unwrap().len(),
            0,
            "a tombstoned object must not be listed"
        );

        let raft = state.raft.read().await;
        let record = raft
            .state_machine()
            .object_index
            .values()
            .find(|r| r.root_cid.to_hex() == root)
            .expect("soft delete keeps the record");
        assert_eq!(record.state, monoce_common::ObjectState::Deleted);
    }

    #[tokio::test]
    async fn delete_object_unknown_returns_404() {
        let app = test_router(session_test_state());
        let cid = Cid::from_bytes(b"never committed", Codec::Manifest).to_hex();

        let response = delete(&app, &format!("/api/v1/objects/{cid}")).await;

        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn delete_namespace_soft_deletes_and_bumps_version() {
        let state = session_test_state();
        let app = test_router(state.clone());
        let root = commit_one_object(&app, &state).await;

        let put = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri("/api/v1/namespace/demo/file.bin")
                    .header("content-type", "application/json")
                    .body(Body::from(json!({"root_cid": root}).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(put.status(), StatusCode::OK);

        let listed = json_body(get(&app, "/api/v1/namespace").await).await;
        assert_eq!(listed["entries"].as_array().unwrap().len(), 1);

        let response = delete(&app, "/api/v1/namespace/demo/file.bin").await;
        assert_eq!(response.status(), StatusCode::OK);

        let after = json_body(get(&app, "/api/v1/namespace").await).await;
        assert_eq!(after["entries"].as_array().unwrap().len(), 0);
        assert_eq!(
            get(&app, "/api/v1/namespace/demo/file.bin").await.status(),
            StatusCode::NOT_FOUND
        );

        // Soft delete keeps the record so a later CAS update still sees a
        // monotonic version; a hard delete would make the path look unused.
        let raft = state.raft.read().await;
        let record = raft
            .state_machine()
            .namespace_index
            .get("demo/file.bin")
            .expect("soft delete keeps the record");
        assert!(record.deleted);
        assert!(record.version > 1, "the tombstone must bump the version");
    }

    #[tokio::test]
    async fn delete_namespace_unknown_returns_404() {
        let app = test_router(session_test_state());

        let response = delete(&app, "/api/v1/namespace/nothing/here").await;

        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }

    /// A chunk PUT to the gateway must be forwarded to the nodes the session
    /// placed it on, and to as many of them as the replication factor asked
    /// for.
    ///
    /// The failure this guards against is silent: the chunk map is keyed by
    /// `parse_cid_from_hex` CIDs (`Codec::Manifest`), so looking it up with the
    /// `Codec::Chunk` CID `put_chunk` verifies with misses, falls back to a
    /// target of 1, and quietly stores every upload on a single node while the
    /// session response still advertises `rf` of them.
    #[tokio::test]
    async fn put_chunk_forwards_to_every_placement_node() {
        let state = state_with_online_nodes(3).await;
        let app = test_router(state.clone());
        let payload = b"a chunk uploaded the way the dashboard uploads";
        let cid = Cid::from_bytes(payload, Codec::Chunk).to_hex();

        // Allocate with rf=2, exactly as `useUpload` does before transferring.
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/sessions")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "chunks": [{"cid": cid, "size": payload.len()}],
                            "replication_factor": 2
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::CREATED);
        let placed: Vec<String> = json_body(response).await["placements"][0]["node_addresses"]
            .as_array()
            .unwrap()
            .iter()
            .map(|a| a.as_str().unwrap().to_string())
            .collect();
        assert_eq!(placed.len(), 2, "rf=2 must place on two nodes");

        // The registry nodes are not real servers here, so the forwards fail and
        // `stored_on` falls back to self_url. What matters is *which* nodes were
        // attempted, and that is what `placement_addresses` decides.
        let targets = placement_addresses(&state, &cid).await;

        assert_eq!(
            targets, placed,
            "put_chunk must target exactly the nodes the session placed the chunk on"
        );
    }

    /// `chunks` was hardcoded empty, so a detail view had nothing to render.
    /// The replica list must follow the manifest's chunk order.
    #[tokio::test]
    async fn get_object_status_lists_manifest_chunks() {
        let state = session_test_state();
        let app = test_router(state.clone());

        // Build a real manifest and store it, since status now reads it back.
        let chunk_bytes = b"the one data chunk";
        let chunk_cid = Cid::from_bytes(chunk_bytes, Codec::Chunk);
        let manifest = monoce_common::Manifest {
            object_type: monoce_common::manifest::ObjectType::File,
            object_size: chunk_bytes.len() as u64,
            chunk_size: 4 * 1024 * 1024,
            chunks: vec![monoce_common::manifest::ChunkRef {
                offset: 0,
                length: chunk_bytes.len() as u64,
                chunk_cid: chunk_cid.clone(),
            }],
            merkle_root: None,
            metadata: None,
        };
        let manifest_bytes = serde_json::to_vec(&manifest).unwrap();
        let root = Cid::from_bytes(&manifest_bytes, Codec::Manifest).to_hex();

        let session_id = allocate(
            &app,
            &[
                (chunk_cid.to_hex(), chunk_bytes.len() as u64),
                (root.clone(), manifest_bytes.len() as u64),
            ],
        )
        .await;
        {
            let mut locations = state.chunk_locations.write().await;
            locations.insert(
                chunk_cid.to_hex(),
                vec!["http://127.0.0.1:9001".to_string()],
            );
            locations.insert(root.clone(), vec!["http://127.0.0.1:9001".to_string()]);
        }
        state
            .store
            .write()
            .await
            .put(monoce_common::Chunk {
                cid: Cid::from_bytes(&manifest_bytes, Codec::Manifest),
                size: manifest_bytes.len() as u64,
                data: Bytes::from(manifest_bytes.clone()),
            })
            .unwrap();

        let response = commit(
            &app,
            &session_id,
            json!({"root_cid": root, "chunk_cids": [chunk_cid.to_hex(), root]}),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);

        let body = json_body(get(&app, &format!("/api/v1/objects/{root}/status")).await).await;

        assert_eq!(body["root_cid"], root);
        assert_eq!(body["manifest_available"], true);
        let replicas = body["replicas"].as_array().unwrap();
        assert_eq!(replicas.len(), 1, "one entry per manifest chunk");
        assert_eq!(replicas[0]["chunk_cid"], chunk_cid.to_hex());
        assert_eq!(replicas[0]["status"], "available");
        assert_eq!(replicas[0]["nodes"], json!(["http://127.0.0.1:9001"]));
    }

    // ------------------------------------------------------------------
    // `commit_outcome` — the decision `AppState::submit` polls on
    // ------------------------------------------------------------------

    /// A single-voter core, which is a leader from the moment it opens.
    fn solo_raft() -> GatewayRaft {
        crate::raft::open(
            uuid::Uuid::new_v4(),
            None,
            MetaStateMachine::default(),
            0,
            std::collections::BTreeSet::new(),
        )
        .unwrap()
    }

    fn a_namespace_command() -> Command {
        Command::UpdateNamespace(UpdateNamespaceCmd {
            cmd_id: uuid::Uuid::new_v4(),
            path: "/p/x.txt".to_string(),
            expected_version: None,
            new_root_cid: Cid::from_bytes(b"root", Codec::Manifest),
            mode: NamespaceMode::Put,
        })
    }

    /// The reordering must not break the case that matters most in practice:
    /// a single-voter gateway, still leader in the term it appended under,
    /// with the entry present. This must still be `Applied`.
    #[test]
    fn commit_outcome_is_applied_on_the_single_voter_happy_path() {
        let mut core = solo_raft();
        let crate::raft::Appended::At { index, term } =
            crate::raft::append(&mut core, a_namespace_command()).unwrap()
        else {
            panic!("a fresh single voter is the leader and must accept the append");
        };

        assert!(core.last_applied() >= index, "a single voter applies immediately");
        assert_eq!(
            commit_outcome(&core, index, term),
            Some(crate::raft::Submitted::Applied)
        );
    }

    /// The bug this fix exists for. A gateway appends at `index`, is
    /// partitioned, a new leader overwrites that slot, and this node — now a
    /// follower — applies the *replacement*. `last_applied() >= index` is then
    /// true for a write that exists nowhere, and the old code answered
    /// `Applied`.
    #[test]
    fn commit_outcome_is_notleader_when_the_entry_was_truncated() {
        let mut core = solo_raft();
        let crate::raft::Appended::At { index, term } =
            crate::raft::append(&mut core, a_namespace_command()).unwrap()
        else {
            panic!("expected the append to be accepted");
        };

        // A new leader at a higher term overwrites index `index` with a
        // different entry and tells us it is committed.
        let new_leader = uuid::Uuid::new_v4();
        let replacement = monoce_raft::LogEntry {
            index,
            term: term + 1,
            command: a_namespace_command(),
        };
        let resp = core
            .handle_append_entries(&monoce_raft::rpc::AppendEntriesRequest {
                term: term + 1,
                leader_id: new_leader,
                prev_log_index: index - 1,
                prev_log_term: core.log().term_at(index - 1).unwrap(),
                entries: vec![replacement],
                leader_commit: index,
            })
            .unwrap();
        assert!(resp.success, "the replacement must be accepted");

        // The precondition for the bug: applied is at or past our index, so the
        // old applied-first check would have returned `Applied`.
        assert!(core.last_applied() >= index);
        assert_eq!(core.log().term_at(index), Some(term + 1), "our entry is gone");

        assert_eq!(
            commit_outcome(&core, index, term),
            Some(crate::raft::Submitted::NotLeader { leader_id: Some(new_leader) }),
            "a write whose log slot was overwritten must never be reported as applied"
        );
    }

    /// Isolates the `term_at` guard from the leadership guard: same node, same
    /// term, still leader, but the entry at `index` is not the one we appended.
    /// Unreachable in practice — which is the point, it is the belt to the
    /// leadership check's braces — so the log is rewritten directly.
    #[test]
    fn commit_outcome_waits_when_the_entry_at_index_is_not_ours() {
        let mut core = solo_raft();
        let crate::raft::Appended::At { index, term } =
            crate::raft::append(&mut core, a_namespace_command()).unwrap()
        else {
            panic!("expected the append to be accepted");
        };

        core.log_mut().truncate_after(index - 1).unwrap();
        core.log_mut()
            .append(monoce_raft::LogEntry {
                index,
                term: term + 7,
                command: a_namespace_command(),
            })
            .unwrap();

        assert!(core.is_leader() && core.term() == term);
        assert!(core.last_applied() >= index);
        assert_eq!(
            commit_outcome(&core, index, term),
            None,
            "an entry carrying someone else's term is not our applied write"
        );
    }

    /// Compaction (live from plan 013's Fix B onward) can retire the entry
    /// while a submit is still polling. That must read as `Applied`, not as an
    /// indefinite wait ending in a spurious 500.
    #[test]
    fn commit_outcome_is_applied_when_the_entry_was_compacted_away() {
        let mut core = solo_raft();
        let crate::raft::Appended::At { index, term } =
            crate::raft::append(&mut core, a_namespace_command()).unwrap()
        else {
            panic!("expected the append to be accepted");
        };

        let applied = core.last_applied();
        crate::raft::compact_through(&mut core, applied).unwrap();
        assert!(index < core.log().first_index(), "the entry is no longer retained");

        assert_eq!(
            commit_outcome(&core, index, term),
            Some(crate::raft::Submitted::Applied)
        );
    }
}
