use axum::{
    Router,
    routing::{get, post, put, delete},
    extract::DefaultBodyLimit,
};
use std::net::SocketAddr;

use crate::handlers::{self, AppState};

pub struct HttpGateway {
    addr: SocketAddr,
    state: AppState,
}

impl HttpGateway {
    pub fn new(addr: SocketAddr, state: AppState) -> Self {
        Self { addr, state }
    }

    pub fn router(&self) -> Router {
        Router::new()
            .route("/health", get(handlers::health_check))
            .nest("/api/v1", api_routes())
            .layer(DefaultBodyLimit::max(8 * 1024 * 1024)) // 8 MiB limit for chunks
            // Added last, so it is the outermost layer: an unauthenticated
            // request is rejected before its body is read or any handler runs.
            // Attaching it to the whole router rather than per-route means a
            // route added later is protected by default.
            .layer(axum::middleware::from_fn_with_state(
                self.state.clone(),
                crate::auth::require_auth,
            ))
            .with_state(self.state.clone())
    }

    pub async fn serve(self) -> std::io::Result<()> {
        let listener = tokio::net::TcpListener::bind(self.addr).await?;
        axum::serve(listener, self.router()).await
    }
}

fn api_routes() -> Router<AppState> {
    Router::new()
        // Objects
        .route("/objects", get(handlers::list_objects))
        .route("/objects/{cid}", get(handlers::get_object))
        .route("/objects/{cid}", delete(handlers::delete_object))
        .route("/objects/{cid}/status", get(handlers::get_object_status))
        .route("/objects/{cid}/manifest", get(handlers::get_manifest))
        
        // Sessions
        .route("/sessions", post(handlers::create_session))
        .route("/sessions/{session_id}", get(handlers::get_session))
        .route("/sessions/{session_id}/commit", post(handlers::commit_session))
        
        // Namespace
        .route("/namespace", get(handlers::list_namespace))
        .route("/namespace/{*path}", get(handlers::resolve_namespace))
        .route("/namespace/{*path}", put(handlers::update_namespace))
        .route("/namespace/{*path}", delete(handlers::delete_namespace))
        
        // Chunks
        .route("/chunks/{cid}", get(handlers::get_chunk))
        .route("/chunks/{cid}", put(handlers::put_chunk))
        .route("/chunks/{cid}/locations", get(handlers::get_chunk_locations))
        .route("/chunks/{cid}/locations", post(handlers::register_chunk_location))
        
        // Nodes
        .route("/nodes/register", post(handlers::register_node))

        // Cluster
        .route("/cluster", get(handlers::get_cluster))

        // RAFT peer transport (Phase 2). Sits inside this nested router, so
        // it inherits `require_auth` from the `.layer(...)` applied to the
        // whole router in `HttpGateway::router` above — nothing extra is
        // needed here to keep these routes authenticated.
        .route("/raft/request_vote", post(crate::raft_rpc::request_vote))
        .route("/raft/append_entries", post(crate::raft_rpc::append_entries))
        .route("/raft/install_snapshot", post(crate::raft_rpc::install_snapshot))
        // Membership changes. Behind the same auth layer as everything else.
        .route("/raft/members", post(crate::raft_rpc::add_member))
        .route("/raft/members", delete(crate::raft_rpc::remove_member))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use tower::ServiceExt;

    fn create_test_state() -> AppState {
        AppState::new(
            "test-node".to_string(),
            "test-cluster".to_string(),
            "http://127.0.0.1:8080".to_string(),
        )
    }

    #[tokio::test]
    async fn test_health_check() {
        let state = create_test_state();
        let gateway = HttpGateway::new("127.0.0.1:0".parse().unwrap(), state);
        let app = gateway.router();

        let response = app
            .oneshot(Request::builder().uri("/health").body(Body::empty()).unwrap())
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn test_list_objects() {
        let state = create_test_state();
        let gateway = HttpGateway::new("127.0.0.1:0".parse().unwrap(), state);
        let app = gateway.router();

        let response = app
            .oneshot(
                Request::builder()
                    .uri("/api/v1/objects")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn test_get_cluster() {
        let state = create_test_state();
        let gateway = HttpGateway::new("127.0.0.1:0".parse().unwrap(), state);
        let app = gateway.router();

        let response = app
            .oneshot(
                Request::builder()
                    .uri("/api/v1/cluster")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn test_create_session() {
        let state = create_test_state();
        let gateway = HttpGateway::new("127.0.0.1:0".parse().unwrap(), state);
        let app = gateway.router();

        let body = r#"{"chunks":[{"cid":"abc123","size":1024}]}"#;

        let response = app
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
    }
}
