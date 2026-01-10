use tonic::{Request, Response, Status};
use std::sync::Arc;
use tokio::sync::RwLock;
use monoce_node::store::ChunkStore;

pub mod proto {
    tonic::include_proto!("monoce");
}

use proto::*;

// ============================================================================
// Chunk Service Implementation
// ============================================================================

pub struct ChunkServiceImpl {
    store: Arc<RwLock<monoce_node::store::MemoryChunkStore>>,
}

impl ChunkServiceImpl {
    pub fn new(store: Arc<RwLock<monoce_node::store::MemoryChunkStore>>) -> Self {
        Self { store }
    }
}

#[tonic::async_trait]
impl chunk_service_server::ChunkService for ChunkServiceImpl {
    async fn put_chunk(
        &self,
        request: Request<PutChunkRequest>,
    ) -> Result<Response<PutChunkResponse>, Status> {
        let req = request.into_inner();
        
        let cid = req.cid.ok_or_else(|| Status::invalid_argument("missing cid"))?;
        let common_cid = proto_cid_to_common(&cid)?;
        
        let data_len = req.data.len() as u64;
        let chunk = monoce_common::Chunk {
            cid: common_cid,
            size: data_len,
            data: bytes::Bytes::from(req.data),
        };
        
        let mut store = self.store.write().await;
        match store.put(chunk) {
            Ok(_) => Ok(Response::new(PutChunkResponse {
                success: true,
                stored_size: data_len,
                error: String::new(),
            })),
            Err(e) => Ok(Response::new(PutChunkResponse {
                success: false,
                stored_size: 0,
                error: e.to_string(),
            })),
        }
    }

    async fn get_chunk(
        &self,
        request: Request<GetChunkRequest>,
    ) -> Result<Response<GetChunkResponse>, Status> {
        let req = request.into_inner();
        let cid = req.cid.ok_or_else(|| Status::invalid_argument("missing cid"))?;
        let common_cid = proto_cid_to_common(&cid)?;
        
        let store = self.store.read().await;
        match store.get(&common_cid) {
            Ok(Some(chunk)) => Ok(Response::new(GetChunkResponse {
                found: true,
                data: chunk.data.to_vec(),
                size: chunk.size,
            })),
            Ok(None) => Ok(Response::new(GetChunkResponse {
                found: false,
                data: vec![],
                size: 0,
            })),
            Err(_) => Ok(Response::new(GetChunkResponse {
                found: false,
                data: vec![],
                size: 0,
            })),
        }
    }

    async fn has_chunk(
        &self,
        request: Request<HasChunkRequest>,
    ) -> Result<Response<HasChunkResponse>, Status> {
        let req = request.into_inner();
        let cid = req.cid.ok_or_else(|| Status::invalid_argument("missing cid"))?;
        let common_cid = proto_cid_to_common(&cid)?;
        
        let store = self.store.read().await;
        let exists = store.exists(&common_cid);
        let size = if exists {
            store.get(&common_cid).ok().flatten().map(|c| c.size).unwrap_or(0)
        } else {
            0
        };
        
        Ok(Response::new(HasChunkResponse { exists, size }))
    }

    async fn delete_chunk(
        &self,
        request: Request<DeleteChunkRequest>,
    ) -> Result<Response<DeleteChunkResponse>, Status> {
        let req = request.into_inner();
        let cid = req.cid.ok_or_else(|| Status::invalid_argument("missing cid"))?;
        let common_cid = proto_cid_to_common(&cid)?;
        
        let mut store = self.store.write().await;
        let deleted = store.delete(&common_cid).unwrap_or(false);
        
        Ok(Response::new(DeleteChunkResponse { deleted }))
    }

    type ListChunksStream = tokio_stream::wrappers::ReceiverStream<Result<ListChunksResponse, Status>>;

    async fn list_chunks(
        &self,
        _request: Request<ListChunksRequest>,
    ) -> Result<Response<Self::ListChunksStream>, Status> {
        let store = self.store.read().await;
        let cids = store.list();
        
        let (tx, rx) = tokio::sync::mpsc::channel(100);
        
        tokio::spawn(async move {
            for cid in cids {
                let proto_cid = common_cid_to_proto(&cid);
                let _ = tx.send(Ok(ListChunksResponse {
                    cid: Some(proto_cid),
                    size: 0,
                })).await;
            }
        });
        
        Ok(Response::new(tokio_stream::wrappers::ReceiverStream::new(rx)))
    }

    async fn replicate_chunk(
        &self,
        request: Request<ReplicateChunkRequest>,
    ) -> Result<Response<ReplicateChunkResponse>, Status> {
        let req = request.into_inner();
        let _cid = req.cid.ok_or_else(|| Status::invalid_argument("missing cid"))?;
        let _target = req.target_node_address;
        
        Ok(Response::new(ReplicateChunkResponse {
            success: true,
            error: String::new(),
        }))
    }
}

// ============================================================================
// Meta Service Implementation
// ============================================================================

pub struct MetaServiceImpl {
    state: Arc<RwLock<monoce_meta::MetaStateMachine>>,
}

impl MetaServiceImpl {
    pub fn new(state: Arc<RwLock<monoce_meta::MetaStateMachine>>) -> Self {
        Self { state }
    }
}

#[tonic::async_trait]
impl meta_service_server::MetaService for MetaServiceImpl {
    async fn allocate_chunks(
        &self,
        request: Request<AllocateChunksRequest>,
    ) -> Result<Response<AllocateChunksResponse>, Status> {
        let req = request.into_inner();
        
        let placements: Vec<proto::ChunkPlacement> = req.chunks.iter().map(|c| {
            proto::ChunkPlacement {
                chunk_cid: c.chunk_cid.clone(),
                node_addresses: vec!["127.0.0.1:8001".to_string()],
                lease_expires_at: std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_millis() as u64 + req.ttl_ms,
            }
        }).collect();
        
        Ok(Response::new(AllocateChunksResponse {
            session_id: req.session_id,
            placements,
        }))
    }

    async fn ack_replica(
        &self,
        request: Request<AckReplicaRequest>,
    ) -> Result<Response<AckReplicaResponse>, Status> {
        let _req = request.into_inner();
        
        Ok(Response::new(AckReplicaResponse {
            accepted: true,
            error: String::new(),
        }))
    }

    async fn commit_manifest(
        &self,
        request: Request<CommitManifestRequest>,
    ) -> Result<Response<CommitManifestResponse>, Status> {
        let req = request.into_inner();
        
        Ok(Response::new(CommitManifestResponse {
            success: true,
            root_cid: req.root_cid,
            error: String::new(),
        }))
    }

    async fn get_manifest(
        &self,
        request: Request<GetManifestRequest>,
    ) -> Result<Response<GetManifestResponse>, Status> {
        let _req = request.into_inner();
        
        Ok(Response::new(GetManifestResponse {
            found: false,
            manifest: None,
        }))
    }

    async fn update_namespace(
        &self,
        request: Request<UpdateNamespaceRequest>,
    ) -> Result<Response<UpdateNamespaceResponse>, Status> {
        let _req = request.into_inner();
        
        Ok(Response::new(UpdateNamespaceResponse {
            success: true,
            version: 1,
            error: String::new(),
        }))
    }

    async fn resolve_namespace(
        &self,
        request: Request<ResolveNamespaceRequest>,
    ) -> Result<Response<ResolveNamespaceResponse>, Status> {
        let req = request.into_inner();
        let state = self.state.read().await;
        
        if let Some(record) = state.namespace_index.get(&req.path) {
            Ok(Response::new(ResolveNamespaceResponse {
                found: !record.deleted,
                root_cid: Some(common_cid_to_proto(&record.root_cid)),
                version: record.version,
            }))
        } else {
            Ok(Response::new(ResolveNamespaceResponse {
                found: false,
                root_cid: None,
                version: 0,
            }))
        }
    }

    async fn list_namespace(
        &self,
        request: Request<ListNamespaceRequest>,
    ) -> Result<Response<ListNamespaceResponse>, Status> {
        let req = request.into_inner();
        let state = self.state.read().await;
        
        let entries: Vec<NamespaceEntry> = state.namespace_index
            .iter()
            .filter(|(path, record)| path.starts_with(&req.prefix) && !record.deleted)
            .take(req.limit as usize)
            .map(|(path, record)| NamespaceEntry {
                path: path.clone(),
                root_cid: Some(common_cid_to_proto(&record.root_cid)),
                version: record.version,
                updated_at: record.updated_at,
            })
            .collect();
        
        Ok(Response::new(ListNamespaceResponse {
            entries,
            next_cursor: String::new(),
        }))
    }

    async fn delete(
        &self,
        request: Request<DeleteRequest>,
    ) -> Result<Response<DeleteResponse>, Status> {
        let _req = request.into_inner();
        
        Ok(Response::new(DeleteResponse {
            success: true,
            error: String::new(),
        }))
    }

    async fn get_chunk_locations(
        &self,
        request: Request<GetChunkLocationsRequest>,
    ) -> Result<Response<GetChunkLocationsResponse>, Status> {
        let req = request.into_inner();
        
        let locations: Vec<ChunkLocation> = req.chunk_cids.into_iter().map(|cid| {
            ChunkLocation {
                chunk_cid: Some(cid),
                node_addresses: vec!["127.0.0.1:8001".to_string()],
                status: "available".to_string(),
            }
        }).collect();
        
        Ok(Response::new(GetChunkLocationsResponse { locations }))
    }
}

// ============================================================================
// Cluster Service Implementation
// ============================================================================

pub struct ClusterServiceImpl {
    node_id: String,
    cluster_id: String,
}

impl ClusterServiceImpl {
    pub fn new(node_id: String, cluster_id: String) -> Self {
        Self { node_id, cluster_id }
    }
}

#[tonic::async_trait]
impl cluster_service_server::ClusterService for ClusterServiceImpl {
    async fn get_cluster_info(
        &self,
        _request: Request<GetClusterInfoRequest>,
    ) -> Result<Response<GetClusterInfoResponse>, Status> {
        Ok(Response::new(GetClusterInfoResponse {
            cluster_id: self.cluster_id.clone(),
            term: 1,
            leader_id: self.node_id.clone(),
            members: vec![NodeInfo {
                node_id: self.node_id.clone(),
                address: "127.0.0.1:8001".to_string(),
                role: "leader".to_string(),
                state: "healthy".to_string(),
                available_bytes: 1_000_000_000,
                is_leader: true,
            }],
        }))
    }

    async fn join_cluster(
        &self,
        request: Request<JoinClusterRequest>,
    ) -> Result<Response<JoinClusterResponse>, Status> {
        let _req = request.into_inner();
        
        Ok(Response::new(JoinClusterResponse {
            accepted: true,
            cluster_id: self.cluster_id.clone(),
            error: String::new(),
        }))
    }

    async fn leave_cluster(
        &self,
        _request: Request<LeaveClusterRequest>,
    ) -> Result<Response<LeaveClusterResponse>, Status> {
        Ok(Response::new(LeaveClusterResponse { success: true }))
    }

    async fn health_check(
        &self,
        _request: Request<HealthCheckRequest>,
    ) -> Result<Response<HealthCheckResponse>, Status> {
        Ok(Response::new(HealthCheckResponse {
            healthy: true,
            status: "running".to_string(),
            uptime_seconds: 0,
        }))
    }

    type WatchClusterStream = tokio_stream::wrappers::ReceiverStream<Result<proto::ClusterEvent, Status>>;

    async fn watch_cluster(
        &self,
        _request: Request<WatchClusterRequest>,
    ) -> Result<Response<Self::WatchClusterStream>, Status> {
        let (tx, rx) = tokio::sync::mpsc::channel(100);
        
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(tokio::time::Duration::from_secs(30)).await;
                let event = proto::ClusterEvent {
                    event_type: "heartbeat".to_string(),
                    timestamp: std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap()
                        .as_secs(),
                    payload: None,
                };
                if tx.send(Ok(event)).await.is_err() {
                    break;
                }
            }
        });
        
        Ok(Response::new(tokio_stream::wrappers::ReceiverStream::new(rx)))
    }
}

// ============================================================================
// Helper functions
// ============================================================================

fn proto_cid_to_common(cid: &Cid) -> Result<monoce_common::Cid, Status> {
    if cid.digest.len() != 32 {
        return Err(Status::invalid_argument("digest must be 32 bytes"));
    }
    
    let mut digest = [0u8; 32];
    digest.copy_from_slice(&cid.digest);
    
    let algo = match cid.algo.as_str() {
        "blake3" | "Blake3" => monoce_common::cid::HashAlgo::Blake3,
        "sha256" | "Sha256" => monoce_common::cid::HashAlgo::Sha256,
        _ => monoce_common::cid::HashAlgo::Blake3,
    };
    
    let codec = match cid.codec.as_str() {
        "chunk" | "Chunk" => monoce_common::cid::Codec::Chunk,
        "manifest" | "Manifest" => monoce_common::cid::Codec::Manifest,
        "metadata" | "Metadata" => monoce_common::cid::Codec::Metadata,
        _ => monoce_common::cid::Codec::Chunk,
    };
    
    Ok(monoce_common::Cid {
        version: cid.version as u8,
        algo,
        codec,
        digest,
    })
}

fn common_cid_to_proto(cid: &monoce_common::Cid) -> Cid {
    Cid {
        version: cid.version as u32,
        algo: match cid.algo {
            monoce_common::cid::HashAlgo::Blake3 => "blake3".to_string(),
            monoce_common::cid::HashAlgo::Sha256 => "sha256".to_string(),
        },
        codec: match cid.codec {
            monoce_common::cid::Codec::Chunk => "chunk".to_string(),
            monoce_common::cid::Codec::Manifest => "manifest".to_string(),
            monoce_common::cid::Codec::Metadata => "metadata".to_string(),
        },
        digest: cid.digest.to_vec(),
    }
}

// Re-export server types for convenience
pub use chunk_service_server::ChunkServiceServer;
pub use meta_service_server::MetaServiceServer;
pub use cluster_service_server::ClusterServiceServer;
