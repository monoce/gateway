use axum::{Router, routing::get};
use std::net::SocketAddr;

pub struct HttpGateway {
    addr: SocketAddr,
}

impl HttpGateway {
    pub fn new(addr: SocketAddr) -> Self {
        Self { addr }
    }

    pub fn router(&self) -> Router {
        Router::new()
            .route("/health", get(health_check))
            .nest("/api/v1", api_routes())
    }

    pub async fn serve(self) -> std::io::Result<()> {
        let listener = tokio::net::TcpListener::bind(self.addr).await?;
        axum::serve(listener, self.router()).await
    }
}

async fn health_check() -> &'static str {
    "OK"
}

fn api_routes() -> Router {
    Router::new()
        .route("/objects", get(crate::handlers::list_objects))
        .route("/objects/:cid", get(crate::handlers::get_object))
}
