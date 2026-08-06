//! HTTP transport for the RAFT peer RPCs (`RequestVote`, `AppendEntries`,
//! `InstallSnapshot`).
//!
//! This is Phase 2 transport plumbing only — no consensus algorithm logic
//! lives here. The algorithm itself is [`monoce_raft::consensus::RaftCore`];
//! this module only carries its request/response types
//! ([`monoce_raft::rpc`]) over the wire.
//!
//! # Why HTTP, not gRPC
//!
//! The gateway already has an axum router protected end-to-end by
//! [`crate::auth::require_auth`] (see [`crate::http::HttpGateway::router`]).
//! Registering these RPCs as ordinary routes on that router means they
//! inherit authentication and authorization for free. A separate gRPC
//! service would need its own auth story — `grpc.rs` in this crate already
//! bypasses `require_auth` entirely, and standing up a second unauthenticated
//! surface that can drive `AppendEntries` (i.e. overwrite cluster metadata)
//! would be a strictly worse hole than the one plan 009 closed.
//!
//! # Server and client
//!
//! [`request_vote`], [`append_entries`], and [`install_snapshot`] are the
//! axum handlers mounted in `crate::http`. [`HttpRaftNetwork`] is the
//! client-side [`monoce_raft::rpc::RaftNetwork`] implementation a leader (or
//! candidate) uses to call those same routes on its peers.

use std::collections::HashMap;
use std::time::Duration;

use axum::{
    extract::State,
    http::StatusCode,
    response::{IntoResponse, Json},
};
use serde::de::DeserializeOwned;
use serde::Serialize;
use serde_json::json;

use monoce_common::{Error, NodeId, Result};
use monoce_raft::rpc::{
    AppendEntriesRequest, AppendEntriesResponse, InstallSnapshotRequest, InstallSnapshotResponse,
    RaftNetwork, RequestVoteRequest, RequestVoteResponse,
};

use crate::handlers::AppState;

// ============================================================================
// Server side: axum handlers
// ============================================================================

/// `POST /api/v1/raft/request_vote`.
pub async fn request_vote(
    State(state): State<AppState>,
    Json(req): Json<RequestVoteRequest>,
) -> impl IntoResponse {
    let outcome = { state.raft.write().await.handle_request_vote(&req) };
    match outcome {
        Ok(resp) => Json(resp).into_response(),
        Err(e) => {
            tracing::error!(error = %e, "request_vote handling failed");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

/// `POST /api/v1/raft/append_entries`.
pub async fn append_entries(
    State(state): State<AppState>,
    Json(req): Json<AppendEntriesRequest>,
) -> impl IntoResponse {
    let outcome = { state.raft.write().await.handle_append_entries(&req) };
    match outcome {
        Ok(resp) => Json(resp).into_response(),
        Err(e) => {
            tracing::error!(error = %e, "append_entries handling failed");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

/// `POST /api/v1/raft/install_snapshot`.
///
/// Used when a follower has fallen further behind than the leader's log still
/// reaches. The core verifies the payload's BLAKE3 checksum before restoring
/// anything — this request replaces the entire metadata state machine, so an
/// unverified body would be a way to overwrite it wholesale.
///
/// A rejected snapshot is a 500 with the reason logged, never a fabricated
/// success: a follower reporting "installed" when it did not install would
/// silently diverge from the leader.
pub async fn install_snapshot(
    State(state): State<AppState>,
    Json(req): Json<InstallSnapshotRequest>,
) -> axum::response::Response {
    // Scoped so the write guard is released before `persist`, which takes a
    // read guard on the same lock and would otherwise deadlock.
    let outcome = {
        let mut raft = state.raft.write().await;
        raft.handle_install_snapshot(&req)
    };

    let resp = match outcome {
        Ok(resp) => resp,
        Err(e) => {
            tracing::error!(
                leader = %req.leader_id,
                last_included_index = req.last_included_index,
                "install_snapshot rejected: {e}"
            );
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({"error": "install_snapshot rejected"})),
            )
                .into_response();
        }
    };

    // Snapshot the state machine to disk **before** acknowledging.
    //
    // `handle_install_snapshot` restores the state machine in memory and
    // durably compacts the log, but writes no `gateway-state.json`. Those two
    // facts together are a metadata-loss window: killed before the next
    // periodic save, this node restarts with a persisted `last_applied` behind
    // the log's compaction point, and `apply_committed` then *silently skips*
    // every index in that gap because the entries were compacted away. The
    // commands are permanently absent while the node believes it applied them
    // — and it can go on to win an election and serve that state.
    //
    // Reachable only since compaction started firing at all; it was dead code
    // before. A failure here is reported rather than swallowed: the leader
    // retries, and an operator sees it. Answering `Ok` after failing to
    // persist is the one outcome that loses data quietly.
    if let Err(e) = state.persist().await {
        tracing::error!(
            leader = %req.leader_id,
            last_included_index = req.last_included_index,
            "installed snapshot could not be persisted: {e}"
        );
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": "install_snapshot not persisted"})),
        )
            .into_response();
    }

    Json(resp).into_response()
}

/// `POST /api/v1/raft/members` — add a voter.
///
/// Single-server change: one at a time, so the old and new majorities always
/// overlap and joint consensus is unnecessary.
///
/// **This does not propagate.** `MetaStateMachine` matches `Command`
/// exhaustively and is out of scope for modification, so there is no
/// configuration-change log entry to replicate. The call must therefore be
/// made against *every* member, deliberately, while the cluster is healthy.
/// Applying it to only some nodes leaves them computing different quorums.
pub async fn add_member(
    State(state): State<AppState>,
    Json(req): Json<MemberRequest>,
) -> axum::response::Response {
    let node_id = crate::handlers::synthetic_node_id(&req.node_id);
    let mut raft = state.raft.write().await;
    match raft.add_voter(node_id) {
        Ok(()) => Json(json!({
            "node_id": req.node_id,
            "voters": raft.voters().len(),
            "status": "added",
        }))
        .into_response(),
        Err(e) => {
            tracing::error!(node_id = %req.node_id, "add_voter failed: {e}");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({"error": "failed to persist the new membership"})),
            )
                .into_response()
        }
    }
}

/// `DELETE /api/v1/raft/members` — remove a voter. See [`add_member`] for the
/// propagation caveat, which applies equally here.
pub async fn remove_member(
    State(state): State<AppState>,
    Json(req): Json<MemberRequest>,
) -> axum::response::Response {
    let node_id = crate::handlers::synthetic_node_id(&req.node_id);
    let mut raft = state.raft.write().await;
    match raft.remove_voter(node_id) {
        Ok(()) => Json(json!({
            "node_id": req.node_id,
            "voters": raft.voters().len(),
            "status": "removed",
        }))
        .into_response(),
        // The common case is a node trying to remove itself, which would leave
        // a leader that is not a member of its own cluster.
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": e.to_string()})),
        )
            .into_response(),
    }
}

#[derive(Debug, serde::Deserialize)]
pub struct MemberRequest {
    /// The peer's `MONOCE_NODE_ID`, mapped through the same `synthetic_node_id`
    /// the peer uses for itself.
    pub node_id: String,
}

// ============================================================================
// Client side: HttpRaftNetwork
// ============================================================================

/// [`RaftNetwork`] implementation that calls peer gateways over HTTP, using
/// the routes registered in `crate::http`.
pub struct HttpRaftNetwork {
    client: reqwest::Client,
    /// Base URL for each peer, e.g. `http://127.0.0.1:8081`. Looked up by
    /// the `NodeId` the consensus core addresses peers by.
    peers: HashMap<NodeId, String>,
    /// Attached as `Authorization: Bearer <token>` on every call when set.
    /// The peer routes sit behind `require_auth` like everything else, so
    /// without this every call 401s against an authenticated gateway.
    auth_token: Option<String>,
}

impl HttpRaftNetwork {
    /// Builds a client with a short timeout: a hung or unreachable peer must
    /// not stall the election clock. `auth_token` should come from
    /// `MONOCE_AUTH_TOKEN` in the caller — this constructor does not read
    /// the environment itself.
    pub fn new(peers: HashMap<NodeId, String>, auth_token: Option<String>) -> Self {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(2))
            .build()
            .expect("reqwest client with only a timeout configured cannot fail to build");
        Self {
            client,
            peers,
            auth_token,
        }
    }

    fn peer_base(&self, target: NodeId) -> Result<&str> {
        self.peers
            .get(&target)
            .map(String::as_str)
            .ok_or_else(|| Error::Raft(format!("no known address for raft peer {target}")))
    }

    async fn call<Req, Resp>(&self, target: NodeId, rpc: &str, req: &Req) -> Result<Resp>
    where
        Req: Serialize,
        Resp: DeserializeOwned,
    {
        let base = self.peer_base(target)?;
        let url = format!("{}/api/v1/raft/{}", base.trim_end_matches('/'), rpc);

        let mut builder = self.client.post(&url).json(req);
        if let Some(token) = &self.auth_token {
            builder = builder.bearer_auth(token);
        }

        let response = builder.send().await.map_err(|e| {
            Error::Raft(format!("raft {rpc} rpc to {target} ({url}) failed: {e}"))
        })?;

        if !response.status().is_success() {
            return Err(Error::Raft(format!(
                "raft {rpc} rpc to {target} ({url}) returned status {}",
                response.status()
            )));
        }

        response.json::<Resp>().await.map_err(|e| {
            Error::Raft(format!(
                "raft {rpc} rpc to {target} ({url}): could not parse response: {e}"
            ))
        })
    }
}

#[async_trait::async_trait]
impl RaftNetwork for HttpRaftNetwork {
    async fn request_vote(
        &self,
        target: NodeId,
        req: RequestVoteRequest,
    ) -> Result<RequestVoteResponse> {
        self.call(target, "request_vote", &req).await
    }

    async fn append_entries(
        &self,
        target: NodeId,
        req: AppendEntriesRequest,
    ) -> Result<AppendEntriesResponse> {
        self.call(target, "append_entries", &req).await
    }

    async fn install_snapshot(
        &self,
        target: NodeId,
        req: InstallSnapshotRequest,
    ) -> Result<InstallSnapshotResponse> {
        self.call(target, "install_snapshot", &req).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use monoce_security::TokenValidator;
    use tower::ServiceExt;

    /// Obviously-fake secret. Never a real one, in any test.
    const TEST_SECRET: &str = "test-secret";

    fn test_state() -> AppState {
        AppState::new(
            "gateway-1".to_string(),
            "cluster-1".to_string(),
            "http://127.0.0.1:18080".to_string(),
        )
    }

    fn authenticated_state() -> AppState {
        test_state().with_auth(
            Some(TokenValidator::new(TEST_SECRET.as_bytes().to_vec())),
            crate::auth::default_access_control(),
        )
    }

    fn router(state: AppState) -> axum::Router {
        crate::http::HttpGateway::new("127.0.0.1:0".parse().unwrap(), state).router()
    }

    async fn request_json(
        app: axum::Router,
        method: &str,
        uri: &str,
        body: serde_json::Value,
        auth: Option<&str>,
    ) -> axum::response::Response {
        let mut builder = Request::builder()
            .method(method)
            .uri(uri)
            .header("content-type", "application/json");
        if let Some(auth) = auth {
            builder = builder.header("authorization", auth);
        }
        app.oneshot(builder.body(Body::from(body.to_string())).unwrap())
            .await
            .unwrap()
    }

    async fn post_json(
        app: axum::Router,
        uri: &str,
        body: serde_json::Value,
        auth: Option<&str>,
    ) -> axum::response::Response {
        request_json(app, "POST", uri, body, auth).await
    }

    async fn json_body(response: axum::response::Response) -> serde_json::Value {
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        serde_json::from_slice(&body).unwrap()
    }

    #[tokio::test]
    async fn request_vote_at_a_higher_term_is_granted() {
        let state = test_state();
        let app = router(state);

        let candidate_id = uuid::Uuid::new_v4();
        // The gateway bootstrapped at term 1 and holds its start-of-term no-op,
        // so a candidate must be at least that current to win the vote.
        let response = post_json(
            app,
            "/api/v1/raft/request_vote",
            json!({
                "term": 99,
                "candidate_id": candidate_id,
                "last_log_index": 1,
                "last_log_term": 1,
            }),
            None,
        )
        .await;

        assert_eq!(response.status(), StatusCode::OK);
        let body = json_body(response).await;
        let resp: RequestVoteResponse = serde_json::from_value(body).unwrap();
        assert!(resp.vote_granted, "an up-to-date candidate must be granted a vote");
        assert_eq!(resp.term, 99);
    }

    /// The election restriction. Electing a candidate whose log is behind would
    /// erase entries this node already holds, so a newer term is not enough.
    #[tokio::test]
    async fn request_vote_from_a_stale_log_is_refused_despite_a_higher_term() {
        let state = test_state();
        let app = router(state);

        let response = post_json(
            app,
            "/api/v1/raft/request_vote",
            json!({
                "term": 99,
                "candidate_id": uuid::Uuid::new_v4(),
                "last_log_index": 0,
                "last_log_term": 0,
            }),
            None,
        )
        .await;

        assert_eq!(response.status(), StatusCode::OK);
        let resp: RequestVoteResponse =
            serde_json::from_value(json_body(response).await).unwrap();
        assert!(
            !resp.vote_granted,
            "an empty-log candidate must not win against a node holding entries"
        );
    }

    #[tokio::test]
    async fn request_vote_at_a_stale_term_is_refused() {
        // `AppState::new` bootstraps a fresh single-voter gateway at term 1,
        // so term 0 is unambiguously stale.
        let state = test_state();
        let app = router(state);

        let candidate_id = uuid::Uuid::new_v4();
        let response = post_json(
            app,
            "/api/v1/raft/request_vote",
            json!({
                "term": 0,
                "candidate_id": candidate_id,
                "last_log_index": 0,
                "last_log_term": 0,
            }),
            None,
        )
        .await;

        assert_eq!(response.status(), StatusCode::OK);
        let body = json_body(response).await;
        let resp: RequestVoteResponse = serde_json::from_value(body).unwrap();
        assert!(!resp.vote_granted, "a stale term must not be granted a vote");
        assert_eq!(resp.term, 1, "the response must echo the node's current (newer) term");
    }

    #[tokio::test]
    async fn append_entries_at_a_higher_term_demotes_the_gateway_to_follower() {
        let state = test_state();
        let app = router(state.clone());

        let leader_id = uuid::Uuid::new_v4();
        let response = post_json(
            app,
            "/api/v1/raft/append_entries",
            json!({
                "term": 99,
                "leader_id": leader_id,
                "prev_log_index": 0,
                "prev_log_term": 0,
                "entries": [],
                "leader_commit": 0,
            }),
            None,
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);

        // Query through the same router used elsewhere in the suite: the
        // gateway itself is the first member of /api/v1/cluster.
        let app2 = router(state);
        let cluster_response = app2
            .oneshot(
                Request::builder()
                    .uri("/api/v1/cluster")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(cluster_response.status(), StatusCode::OK);
        let body = json_body(cluster_response).await;
        let gateway_member = &body["members"][0];
        assert_eq!(gateway_member["node_id"], "gateway-1");
        assert_eq!(
            gateway_member["is_leader"], false,
            "a higher-term append_entries must demote the gateway to follower"
        );
    }

    /// A snapshot whose body does not match its checksum must be refused. This
    /// request replaces the whole metadata state machine, so an unverified
    /// payload is a way to overwrite it wholesale.
    #[tokio::test]
    async fn install_snapshot_rejects_a_bad_checksum_without_reporting_success() {
        let state = test_state();
        let app = router(state);

        let response = post_json(
            app,
            "/api/v1/raft/install_snapshot",
            json!({
                "term": 9,
                "leader_id": uuid::Uuid::new_v4(),
                "last_included_index": 4,
                "last_included_term": 2,
                "data": b"tampered".to_vec(),
                "checksum": vec![0u8; 32],
            }),
            None,
        )
        .await;

        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let body = json_body(response).await;
        assert!(
            serde_json::from_value::<InstallSnapshotResponse>(body.clone()).is_err(),
            "an error body must not double as a fabricated success response"
        );
        assert!(body.get("error").is_some());
    }

    /// A well-formed snapshot is installed, and the follower jumps to the
    /// index it covers.
    #[tokio::test]
    async fn install_snapshot_accepts_a_verified_payload() {
        use monoce_raft::StateMachine;

        let state = test_state();
        let data = monoce_meta::MetaStateMachine::default().snapshot().unwrap();
        let checksum = monoce_raft::file_snapshot::checksum(&data);
        let app = router(state.clone());

        let response = post_json(
            app,
            "/api/v1/raft/install_snapshot",
            json!({
                "term": 9,
                "leader_id": uuid::Uuid::new_v4(),
                "last_included_index": 7,
                "last_included_term": 3,
                "data": data,
                "checksum": checksum.to_vec(),
            }),
            None,
        )
        .await;

        assert_eq!(response.status(), StatusCode::OK);
        let installed: InstallSnapshotResponse =
            serde_json::from_value(json_body(response).await).unwrap();
        assert!(installed.success);

        let raft = state.raft.read().await;
        assert_eq!(raft.last_applied(), 7);
        assert_eq!(raft.term(), 9, "a higher-term snapshot advances the term");
    }

    #[tokio::test]
    async fn a_member_can_be_added_and_removed() {
        let state = test_state();
        let before = state.raft.read().await.voters().len();

        let response = post_json(
            router(state.clone()),
            "/api/v1/raft/members",
            json!({ "node_id": "gateway-2" }),
            None,
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(state.raft.read().await.voters().len(), before + 1);

        let removed = request_json(
            router(state.clone()),
            "DELETE",
            "/api/v1/raft/members",
            json!({ "node_id": "gateway-2" }),
            None,
        )
        .await;
        assert_eq!(removed.status(), StatusCode::OK);
        assert_eq!(state.raft.read().await.voters().len(), before);
    }

    /// A node removing itself would leave a leader that is not a member of its
    /// own cluster.
    #[tokio::test]
    async fn a_gateway_cannot_remove_itself() {
        let state = test_state();
        let self_name = state.node_id.clone();

        let response = request_json(
            router(state.clone()),
            "DELETE",
            "/api/v1/raft/members",
            json!({ "node_id": self_name }),
            None,
        )
        .await;

        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(state.raft.read().await.voters().len(), 1);
    }

    #[tokio::test]
    async fn raft_routes_require_auth_when_enabled() {
        let state = authenticated_state();

        for (uri, body) in [
            (
                "/api/v1/raft/request_vote",
                json!({
                    "term": 1,
                    "candidate_id": uuid::Uuid::new_v4(),
                    "last_log_index": 0,
                    "last_log_term": 0,
                }),
            ),
            (
                "/api/v1/raft/append_entries",
                json!({
                    "term": 1,
                    "leader_id": uuid::Uuid::new_v4(),
                    "prev_log_index": 0,
                    "prev_log_term": 0,
                    "entries": [],
                    "leader_commit": 0,
                }),
            ),
            (
                "/api/v1/raft/install_snapshot",
                json!({
                    "term": 1,
                    "leader_id": uuid::Uuid::new_v4(),
                    "last_included_index": 0,
                    "last_included_term": 0,
                    "data": [],
                    "checksum": vec![0u8; 32],
                }),
            ),
        ] {
            let response = post_json(router(state.clone()), uri, body, None).await;
            assert_eq!(
                response.status(),
                StatusCode::UNAUTHORIZED,
                "{uri} must require auth when the gateway has it enabled"
            );
        }
    }
}
