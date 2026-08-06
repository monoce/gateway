use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    response::{Json, IntoResponse},
    body::Bytes,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::RwLock;

use monoce_common::{Cid, cid::Codec};
use monoce_meta::{MetaStateMachine, namespace::NamespaceRecord};
use monoce_node::store::{ChunkStore, MemoryChunkStore};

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
    pub meta: Arc<RwLock<MetaStateMachine>>,
    pub store: Arc<RwLock<MemoryChunkStore>>,
    pub node_id: String,
    pub cluster_id: String,
    /// Address this gateway actually serves on, as an HTTP base URL
    /// (e.g. `http://127.0.0.1:18080`). Reported in cluster membership and
    /// used to advertise locally-held chunks.
    pub self_url: String,
    pub node_registry: Arc<RwLock<NodeRegistry>>,
    pub chunk_locations: Arc<RwLock<HashMap<String, Vec<String>>>>,
}

impl AppState {
    pub fn new(node_id: String, cluster_id: String, self_url: String) -> Self {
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

        Self {
            meta: Arc::new(RwLock::new(MetaStateMachine::default())),
            store: Arc::new(RwLock::new(MemoryChunkStore::default())),
            node_id,
            cluster_id,
            self_url,
            node_registry: Arc::new(RwLock::new(registry)),
            chunk_locations: Arc::new(RwLock::new(HashMap::new())),
        }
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
    pub cid: String,
    pub state: String,
    pub size: u64,
    pub chunk_count: u32,
    pub chunks: Vec<ChunkStatus>,
}

#[derive(Debug, Serialize)]
pub struct ChunkStatus {
    pub cid: String,
    pub replicas: Vec<String>,
    pub status: String,
}

/// Term reported while the gateway runs as a standalone metadata authority.
///
/// `monoce-raft` exists but is not yet wired into the gateway, so no election
/// has ever taken place and there is no real term to report. This placeholder
/// keeps the wire format stable; replace it with `RaftNode::term` once
/// consensus is actually driving the gateway.
pub const SINGLE_NODE_TERM: u64 = 1;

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
    let meta = state.meta.read().await;
    let limit = query.limit.unwrap_or(100) as usize;
    
    let objects: Vec<Value> = meta.object_index
        .iter()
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
    let meta = state.meta.read().await;
    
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
    let meta = state.meta.read().await;
    
    for (cid, record) in meta.object_index.iter() {
        if cid.to_hex() == cid_hex {
            let chunks: Vec<ChunkStatus> = vec![];
            
            return (StatusCode::OK, Json(ObjectStatus {
                cid: cid.to_hex(),
                state: format!("{:?}", record.state),
                size: record.size,
                chunk_count: record.chunk_count,
                chunks,
            })).into_response();
        }
    }
    
    (StatusCode::NOT_FOUND, Json(json!({
        "error": "object not found"
    }))).into_response()
}

pub async fn delete_object(
    State(_state): State<AppState>,
    Path(cid_hex): Path<String>,
) -> Json<Value> {
    Json(json!({
        "cid": cid_hex,
        "status": "deleted"
    }))
}

// ============================================================================
// Session Handlers
// ============================================================================

pub async fn create_session(
    State(state): State<AppState>,
    Json(req): Json<AllocateChunksRequest>,
) -> (StatusCode, Json<AllocateChunksResponse>) {
    let session_id = uuid::Uuid::new_v4().to_string();
    let rf = req.replication_factor.unwrap_or(1) as usize;
    let ttl = req.ttl_ms.unwrap_or(300_000);
    let expires_at = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64 + ttl;

    // Get list of online nodes from registry
    let registry = state.node_registry.read().await;
    let online_nodes: Vec<String> = registry
        .nodes
        .values()
        .filter(|n| n.is_online)
        .map(|n| n.address.clone())
        .collect();
    drop(registry);

    let placements: Vec<ChunkPlacement> = req.chunks.iter().enumerate().map(|(idx, c)| {
        let node_addresses = if online_nodes.is_empty() {
            // Fall back to gateway address (single-node mode)
            vec![state.self_url.clone()]
        } else {
            // Round-robin selection of rf distinct nodes
            let mut selected = Vec::with_capacity(rf);
            for i in 0..rf {
                let node_idx = (idx + i) % online_nodes.len();
                let addr = &online_nodes[node_idx];
                if !selected.contains(addr) {
                    selected.push(addr.clone());
                }
            }
            // If we couldn't get enough distinct nodes, just use what we have
            if selected.is_empty() {
                vec![state.self_url.clone()]
            } else {
                selected
            }
        };

        ChunkPlacement {
            chunk_cid: c.cid.clone(),
            node_addresses,
            lease_expires_at: expires_at,
        }
    }).collect();

    (StatusCode::CREATED, Json(AllocateChunksResponse {
        session_id,
        placements,
    }))
}

pub async fn commit_session(
    State(_state): State<AppState>,
    Path(session_id): Path<String>,
    Json(req): Json<CommitRequest>,
) -> Json<Value> {
    Json(json!({
        "session_id": session_id,
        "root_cid": req.root_cid,
        "status": "committed"
    }))
}

pub async fn get_session(
    Path(session_id): Path<String>,
) -> Json<Value> {
    Json(json!({
        "session_id": session_id,
        "state": "allocated",
        "chunks_received": 0,
        "chunks_total": 0
    }))
}

// ============================================================================
// Namespace Handlers
// ============================================================================

pub async fn list_namespace(
    State(state): State<AppState>,
    Path(path): Path<String>,
    Query(query): Query<ListQuery>,
) -> Json<Value> {
    let meta = state.meta.read().await;
    let prefix = query.prefix.unwrap_or(path);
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
    let meta = state.meta.read().await;

    if let Some(record) = meta.namespace_index.get(&path) {
        if !record.deleted {
            #[derive(Serialize)]
            struct ResolveResponse {
                path: String,
                root_cid: Cid,
                version: u64,
                #[serde(skip_serializing_if = "Vec::is_empty")]
                children: Vec<serde_json::Value>,
            }

            return (StatusCode::OK, Json(ResolveResponse {
                path: path.clone(),
                root_cid: record.root_cid.clone(),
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
    // Parse the CID from hex string
    let root_cid_hex = req.root_cid.clone();

    // For simplicity in this demo, we'll parse the hex and create a CID
    // In production, this would go through RAFT
    let root_cid = match parse_cid_from_hex(&root_cid_hex) {
        Ok(cid) => cid,
        Err(_) => {
            return (StatusCode::BAD_REQUEST, Json(json!({
                "error": "invalid CID format"
            }))).into_response();
        }
    };

    let mut meta = state.meta.write().await;

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;

    let version = meta.namespace_index
        .get(&path)
        .map(|r| r.version + 1)
        .unwrap_or(1);

    let record = NamespaceRecord {
        path: path.clone(),
        version,
        root_cid,
        deleted: false,
        updated_at: now,
    };

    meta.namespace_index.insert(path.clone(), record);

    (StatusCode::OK, Json(json!({
        "path": path,
        "root_cid": root_cid_hex,
        "version": version,
        "status": "updated"
    }))).into_response()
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
    State(_state): State<AppState>,
    Path(path): Path<String>,
) -> Json<Value> {
    Json(json!({
        "path": path,
        "status": "deleted"
    }))
}

// ============================================================================
// Chunk Handlers
// ============================================================================

#[derive(Debug, Deserialize)]
pub struct PutChunkQuery {
    pub node_id: Option<String>,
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
        data: body,
    };
    
    let mut store = state.store.write().await;
    match store.put(chunk) {
        Ok(_) => {
            drop(store);

            // Record chunk location
            let node_address = if let Some(ref node_id) = query.node_id {
                // Look up node address from registry
                let registry = state.node_registry.read().await;
                registry
                    .nodes
                    .get(node_id)
                    .map(|n| n.address.clone())
                    .unwrap_or_else(|| state.self_url.clone())
            } else {
                state.self_url.clone()
            };

            let mut locations = state.chunk_locations.write().await;
            let addrs = locations.entry(cid_hex.clone()).or_default();
            // Re-uploading a chunk to the same node must not duplicate the
            // entry; clients walk this list in order and would retry the same
            // node twice. Matches the guard in cluster.rs replication_loop.
            if !addrs.contains(&node_address) {
                addrs.push(node_address);
            }

            (StatusCode::CREATED, Json(json!({
                "cid": cid_hex,
                "size": size,
                "status": "stored"
            }))).into_response()
        }
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({
            "error": e.to_string()
        }))).into_response(),
    }
}

pub async fn get_chunk(
    State(state): State<AppState>,
    Path(cid_hex): Path<String>,
) -> impl IntoResponse {
    let store = state.store.read().await;
    
    for cid in store.list() {
        if cid.to_hex() == cid_hex {
            if let Ok(Some(chunk)) = store.get(&cid) {
                return (StatusCode::OK, chunk.data.to_vec()).into_response();
            }
        }
    }
    
    (StatusCode::NOT_FOUND, "chunk not found".to_string()).into_response()
}

pub async fn get_chunk_locations(
    State(state): State<AppState>,
    Path(cid_hex): Path<String>,
) -> Json<Vec<String>> {
    let locations = state.chunk_locations.read().await;
    let mut result = locations.get(&cid_hex).cloned().unwrap_or_default();
    drop(locations);

    // Check if chunk is also stored locally
    let store = state.store.read().await;
    let is_stored_locally = store.list().iter().any(|cid| cid.to_hex() == cid_hex);
    drop(store);

    if is_stored_locally && !result.contains(&state.self_url) {
        result.push(state.self_url.clone());
    }

    // Order replicas so that nodes the registry believes are online come first.
    // Clients walk this list in order, so a replica on a node that failed its
    // last health check must not be handed out ahead of a healthy one.
    // Addresses we know nothing about (e.g. this gateway itself) are treated as
    // online so they keep their place ahead of known-dead nodes.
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

    // If no locations found, return empty
    Json(result)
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
    let mut locations = state.chunk_locations.write().await;
    let addrs = locations.entry(cid_hex.clone()).or_insert_with(Vec::new);
    if !addrs.contains(&req.node_address) {
        addrs.push(req.node_address.clone());
    }
    (StatusCode::OK, Json(json!({
        "cid": cid_hex,
        "node_address": req.node_address,
        "status": "registered"
    })))
}

// ============================================================================
// Node Registration Handlers
// ============================================================================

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

    // Start with this gateway node as leader
    let mut members = vec![NodeInfo {
        node_id: state.node_id.clone(),
        address: state.self_url.clone(),
        role: "leader".to_string(),
        state: "healthy".to_string(),
        is_leader: true,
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
        term: SINGLE_NODE_TERM,
        leader_id: state.node_id.clone(),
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

    // Find matching CID in store
    let store = state.store.read().await;
    for stored_cid in store.list() {
        if stored_cid.to_hex() == cid_hex {
            if let Ok(Some(chunk)) = store.get(&stored_cid) {
                // Deserialize manifest from chunk data
                match serde_json::from_slice::<monoce_common::Manifest>(&chunk.data) {
                    Ok(manifest) => {
                        return (StatusCode::OK, Json(manifest)).into_response();
                    }
                    Err(e) => {
                        return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({
                            "error": format!("failed to deserialize manifest: {}", e)
                        }))).into_response();
                    }
                }
            }
        }
    }

    (StatusCode::NOT_FOUND, Json(json!({
        "error": "manifest not found",
        "cid": cid_str
    }))).into_response()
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
}
