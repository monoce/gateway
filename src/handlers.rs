use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    response::{Json, IntoResponse},
    body::Bytes,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::sync::Arc;
use tokio::sync::RwLock;

use monoce_common::{Cid, cid::Codec};
use monoce_meta::{MetaStateMachine, namespace::NamespaceRecord};
use monoce_node::store::{ChunkStore, MemoryChunkStore};

// ============================================================================
// Application State
// ============================================================================

#[derive(Clone)]
pub struct AppState {
    pub meta: Arc<RwLock<MetaStateMachine>>,
    pub store: Arc<RwLock<MemoryChunkStore>>,
    pub node_id: String,
    pub cluster_id: String,
}

impl AppState {
    pub fn new(node_id: String, cluster_id: String) -> Self {
        Self {
            meta: Arc::new(RwLock::new(MetaStateMachine::default())),
            store: Arc::new(RwLock::new(MemoryChunkStore::default())),
            node_id,
            cluster_id,
        }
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
    State(_state): State<AppState>,
    Json(req): Json<AllocateChunksRequest>,
) -> (StatusCode, Json<AllocateChunksResponse>) {
    let session_id = uuid::Uuid::new_v4().to_string();
    let _rf = req.replication_factor.unwrap_or(1);  // Default to 1 for local demo
    let ttl = req.ttl_ms.unwrap_or(300_000);
    let expires_at = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64 + ttl;

    let placements: Vec<ChunkPlacement> = req.chunks.iter().map(|c| {
        ChunkPlacement {
            chunk_cid: c.cid.clone(),
            // Use localhost:8080 (this gateway) as the storage node for demo
            node_addresses: vec!["http://localhost:8080".to_string()],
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

pub async fn put_chunk(
    State(state): State<AppState>,
    Path(cid_hex): Path<String>,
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
        Ok(_) => (StatusCode::CREATED, Json(json!({
            "cid": cid_hex,
            "size": size,
            "status": "stored"
        }))).into_response(),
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
    State(_state): State<AppState>,
    Path(_cid_hex): Path<String>,
) -> Json<Vec<String>> {
    // For this demo, all chunks are stored locally on this gateway
    Json(vec!["http://localhost:8080".to_string()])
}

// ============================================================================
// Cluster Handlers
// ============================================================================

pub async fn get_cluster(
    State(state): State<AppState>,
) -> Json<ClusterInfo> {
    Json(ClusterInfo {
        cluster_id: state.cluster_id.clone(),
        term: 1,
        leader_id: state.node_id.clone(),
        members: vec![NodeInfo {
            node_id: state.node_id.clone(),
            address: "127.0.0.1:8080".to_string(),
            role: "leader".to_string(),
            state: "healthy".to_string(),
            is_leader: true,
        }],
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

    #[test]
    fn test_app_state_creation() {
        let state = AppState::new("node-1".to_string(), "cluster-1".to_string());
        assert_eq!(state.node_id, "node-1");
        assert_eq!(state.cluster_id, "cluster-1");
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
}
