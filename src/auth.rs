//! Authentication and authorization for the whole HTTP surface.
//!
//! [`require_auth`] is attached as a single axum layer in
//! [`crate::http::HttpGateway::router`], so it covers every route rather than
//! being opted into per handler — a route added later is protected by default.
//!
//! The design is **permissive when unconfigured**: with no `MONOCE_AUTH_SECRET`
//! the gateway has no [`monoce_security::TokenValidator`] and every request is
//! allowed through.
//! That is what lets this land without breaking existing deployments, and it is
//! why `bin/gateway.rs` logs a loud warning in that mode.
//!
//! Note that `grpc.rs` does **not** pass through this layer; the gRPC surface
//! needs its own interceptor and remains unauthenticated.

use std::path::Path;

use axum::{
    extract::{Request, State},
    http::{Method, StatusCode, header},
    middleware::Next,
    response::{IntoResponse, Response},
};
use monoce_security::{AccessControl, Permission};
use monoce_security::acl::{AccessRule, RuleEffect};
use percent_encoding::percent_decode_str;

use crate::handlers::AppState;

/// The full path of the RAFT membership-change routes, as matched by the
/// outer router (see `crate::http::HttpGateway::router` / `api_routes`):
/// `require_auth` is layered on the un-nested `Router::new()`, so
/// `request.uri().path()` carries the `/api/v1` prefix rather than the
/// suffix `api_routes()` itself matches against.
const RAFT_MEMBERS_PATH: &str = "/api/v1/raft/members";

/// Every consensus route lives under this prefix. Kept with the trailing slash
/// so it cannot match a sibling like `/api/v1/raftlog`.
const RAFT_PATH_PREFIX: &str = "/api/v1/raft/";

/// Maps an HTTP method (and, for the one route that needs it, the decoded
/// path) onto the permission a caller must hold.
///
/// Anything that is not a known read or delete is treated as a write. An
/// unrecognised method must not fall through to the weakest permission.
///
/// The **whole** `/api/v1/raft/` surface is carved out to `Admin` regardless of
/// method, not just membership changes.
///
/// Membership is the obvious case — a mis-applied change is the split-brain
/// scenario the RAFT effort exists to prevent. But the consensus RPCs are
/// strictly more dangerous than membership, and scoping the carve-out to the
/// single members path left them at `Write`, the same permission as uploading a
/// file. `install_snapshot` hands its body to `handle_install_snapshot`, which
/// validates only a stale term and a checksum the *caller* computes, then
/// restores the state machine and durably compacts the log: a `Write` subject
/// could replace a gateway's entire metadata index with arbitrary content, at an
/// arbitrary term, irreversibly. `append_entries` at an inflated term rewrites
/// the committed log.
///
/// Matching on the `/api/v1/raft/` prefix rather than exact paths also means a
/// consensus route added later is `Admin` by default rather than silently
/// landing at `Write` — the same reasoning that puts `require_auth` on the whole
/// router instead of per route.
fn required_permission(method: &Method, path: &str) -> Permission {
    if path == RAFT_MEMBERS_PATH || path.starts_with(RAFT_PATH_PREFIX) {
        return Permission::Admin;
    }
    match *method {
        Method::GET | Method::HEAD => Permission::Read,
        Method::DELETE => Permission::Delete,
        _ => Permission::Write,
    }
}

/// True for the one route that is reachable without credentials.
///
/// Health probing must not require a credential: the gateway health-checks
/// storage nodes, load balancers probe the gateway, and a health endpoint that
/// 401s is indistinguishable from a dead process. It exposes no data.
fn is_public(method: &Method, path: &str) -> bool {
    path == "/health" && matches!(*method, Method::GET | Method::HEAD)
}

/// Extracts the credential from an `Authorization: Bearer <token>` header.
/// The scheme is matched case-insensitively, as RFC 7235 requires.
fn bearer_token(request: &Request) -> Option<&str> {
    let value = request
        .headers()
        .get(header::AUTHORIZATION)?
        .to_str()
        .ok()?;
    let (scheme, token) = value.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("bearer") {
        return None;
    }
    let token = token.trim();
    if token.is_empty() { None } else { Some(token) }
}

/// The ACL used when authentication is on but no `MONOCE_ACL_FILE` is given:
/// any authenticated subject may do anything.
///
/// This is deliberate. [`AccessControl::check`] starts from `allowed = false`
/// and only an `Allow` rule flips it, so an empty rule set denies *everything* —
/// a valid token would be useless and the cluster would present as broken
/// rather than as misconfigured. Authentication (who you are) is enforced;
/// authorization is opt-in through the ACL file.
///
/// The pattern is `/**` rather than a bare prefix because patterns without a
/// `*` fall back to prefix matching in `monoce-security`.
pub fn default_access_control() -> AccessControl {
    let mut acl = AccessControl::new();
    acl.add_rule(AccessRule {
        subject: "*".to_string(),
        resource_pattern: "/**".to_string(),
        permissions: vec![
            Permission::Read,
            Permission::Write,
            Permission::Delete,
            Permission::Admin,
        ],
        effect: RuleEffect::Allow,
    });
    acl
}

/// Loads authorization rules from a JSON array of `AccessRule`.
///
/// `None` yields [`default_access_control`]. An explicit file is taken at face
/// value: a file containing `[]` denies everything, which is a legitimate (if
/// drastic) configuration and must not be silently upgraded to a grant.
pub fn load_access_control(path: Option<&Path>) -> anyhow::Result<AccessControl> {
    let Some(path) = path else {
        return Ok(default_access_control());
    };

    let contents = std::fs::read_to_string(path)
        .map_err(|e| anyhow::anyhow!("failed to read ACL file {}: {e}", path.display()))?;
    let rules: Vec<AccessRule> = serde_json::from_str(&contents)
        .map_err(|e| anyhow::anyhow!("failed to parse ACL file {}: {e}", path.display()))?;

    let mut acl = AccessControl::new();
    let count = rules.len();
    for rule in rules {
        acl.add_rule(rule);
    }
    tracing::info!(rules = count, path = %path.display(), "Loaded ACL rules");
    Ok(acl)
}

/// Rejects a request that carries no usable credential.
///
/// `401` and `403` are kept distinct on purpose: collapsing them makes a
/// misconfigured ACL indistinguishable from a bad token.
fn unauthorized() -> Response {
    (
        StatusCode::UNAUTHORIZED,
        "authentication required: send `Authorization: Bearer <token>`\n",
    )
        .into_response()
}

/// Axum middleware enforcing authentication, then authorization.
pub async fn require_auth(State(state): State<AppState>, request: Request, next: Next) -> Response {
    // No secret configured — authentication is off for the whole gateway.
    let Some(validator) = state.token_validator.clone() else {
        return next.run(request).await;
    };

    let method = request.method().clone();
    let raw_path = request.uri().path();

    // The ACL must see the same path the handlers act on. Handlers receive
    // axum's `Path(...)` extractor, which percent-decodes; `request.uri()`
    // does not. Deciding authorization on the raw, still-encoded path lets a
    // `Deny` rule like `/api/v1/namespace/secret/**` be bypassed by encoding
    // one character of the protected segment — the ACL pattern no longer
    // matches, but the handler decodes it back to the real, denied path.
    let path = match percent_decode_str(raw_path).decode_utf8() {
        Ok(decoded) => decoded.into_owned(),
        Err(_) => {
            tracing::debug!(%method, path = %raw_path, "Rejected request: path is not valid UTF-8 after percent-decoding");
            return unauthorized();
        }
    };
    // Defense in depth against a decoded traversal segment (e.g. an encoded
    // `..`) reaching resource matching as something other than what it is.
    if path.split('/').any(|seg| seg == "." || seg == "..") {
        tracing::debug!(%method, %path, "Rejected request: path contains a traversal segment");
        return unauthorized();
    }

    if is_public(&method, &path) {
        return next.run(request).await;
    }

    let Some(token) = bearer_token(&request) else {
        tracing::debug!(%method, %path, "Rejected request: missing or malformed Authorization header");
        return unauthorized();
    };

    let claims = match validator.validate(token) {
        Ok(claims) => claims,
        // The validation error is logged but never returned to the caller: it
        // distinguishes "expired" from "bad signature", which is a probing
        // oracle. The token value itself is never logged.
        Err(e) => {
            tracing::debug!(%method, %path, error = %e, "Rejected request: token validation failed");
            return unauthorized();
        }
    };

    let permission = required_permission(&method, &path);
    if !state.access_control.check(&claims.sub, &path, permission) {
        tracing::warn!(
            subject = %claims.sub,
            %method,
            %path,
            ?permission,
            "Denied request: no matching ACL rule"
        );
        return (
            StatusCode::FORBIDDEN,
            "not authorized for this resource\n",
        )
            .into_response();
    }

    next.run(request).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request as HttpRequest;
    use monoce_security::TokenValidator;
    use monoce_security::token::TokenClaims;
    use std::time::{SystemTime, UNIX_EPOCH};
    use tower::ServiceExt;

    /// Obviously-fake secret. Never a real one, in any test.
    const TEST_SECRET: &str = "test-secret";

    fn now_secs() -> u64 {
        // `TokenClaims.exp`/`iat` are seconds since the epoch — the gateway uses
        // milliseconds nearly everywhere else, and millisecond claims would
        // produce tokens that never expire.
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
    }

    fn token_for(secret: &str, subject: &str, exp: u64) -> String {
        TokenValidator::new(secret.as_bytes().to_vec())
            .generate(&TokenClaims {
                sub: subject.to_string(),
                exp,
                iat: now_secs(),
                scope: vec![],
            })
            .expect("token generation must succeed")
    }

    fn state_with(acl: AccessControl) -> AppState {
        AppState::new(
            "gateway-1".to_string(),
            "cluster-1".to_string(),
            "http://127.0.0.1:18080".to_string(),
        )
        .with_auth(
            Some(TokenValidator::new(TEST_SECRET.as_bytes().to_vec())),
            acl,
        )
    }

    fn router(state: AppState) -> axum::Router {
        crate::http::HttpGateway::new("127.0.0.1:0".parse().unwrap(), state).router()
    }

    async fn send(app: axum::Router, method: &str, uri: &str, auth: Option<&str>) -> StatusCode {
        let mut builder = HttpRequest::builder().method(method).uri(uri);
        if let Some(auth) = auth {
            builder = builder.header("authorization", auth);
        }
        app.oneshot(builder.body(Body::empty()).unwrap())
            .await
            .unwrap()
            .status()
    }

    /// ACL granting `subject` exactly `permissions` over the whole API.
    fn acl_for(subject: &str, permissions: Vec<Permission>) -> AccessControl {
        let mut acl = AccessControl::new();
        acl.add_rule(AccessRule {
            subject: subject.to_string(),
            resource_pattern: "/**".to_string(),
            permissions,
            effect: RuleEffect::Allow,
        });
        acl
    }

    #[tokio::test]
    async fn no_validator_allows_all() {
        let state = AppState::new(
            "gateway-1".to_string(),
            "cluster-1".to_string(),
            "http://127.0.0.1:18080".to_string(),
        );
        let status = send(router(state), "GET", "/api/v1/objects", None).await;
        assert_eq!(status, StatusCode::OK, "auth disabled must not 401");
    }

    #[tokio::test]
    async fn missing_authorization_header_is_401() {
        let state = state_with(default_access_control());
        let status = send(router(state), "GET", "/api/v1/objects", None).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn malformed_authorization_header_is_401() {
        let state = state_with(default_access_control());
        let status = send(router(state), "GET", "/api/v1/objects", Some("Basic xyz")).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn invalid_token_is_401() {
        let state = state_with(default_access_control());
        let token = token_for("a-different-secret", "alice", now_secs() + 3600);
        let status = send(
            router(state),
            "GET",
            "/api/v1/objects",
            Some(&format!("Bearer {token}")),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn expired_token_is_401() {
        let state = state_with(default_access_control());
        // Well in the past, so this cannot pass on any clock skew allowance.
        let token = token_for(TEST_SECRET, "alice", 1);
        let status = send(
            router(state),
            "GET",
            "/api/v1/objects",
            Some(&format!("Bearer {token}")),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn valid_token_without_permission_is_403() {
        // ACL grants bob; the token says alice.
        let state = state_with(acl_for("bob", vec![Permission::Read]));
        let token = token_for(TEST_SECRET, "alice", now_secs() + 3600);
        let status = send(
            router(state),
            "GET",
            "/api/v1/objects",
            Some(&format!("Bearer {token}")),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "a valid credential that is denied must be 403, not 401"
        );
    }

    #[tokio::test]
    async fn valid_token_with_permission_is_allowed() {
        let state = state_with(acl_for("alice", vec![Permission::Read]));
        let token = token_for(TEST_SECRET, "alice", now_secs() + 3600);
        let status = send(
            router(state),
            "GET",
            "/api/v1/objects",
            Some(&format!("Bearer {token}")),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
    }

    #[tokio::test]
    async fn health_endpoint_allowed_without_token() {
        let state = state_with(default_access_control());
        let status = send(router(state), "GET", "/health", None).await;
        assert_eq!(status, StatusCode::OK);
    }

    #[tokio::test]
    async fn delete_requires_delete_permission() {
        let state = state_with(acl_for("alice", vec![Permission::Read]));
        let token = token_for(TEST_SECRET, "alice", now_secs() + 3600);
        let status = send(
            router(state),
            "DELETE",
            "/api/v1/namespace/bucket/file.txt",
            Some(&format!("Bearer {token}")),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn unknown_method_defaults_to_write_permission() {
        // A read-only subject must not reach a non-read method by default.
        let state = state_with(acl_for("alice", vec![Permission::Read]));
        let token = token_for(TEST_SECRET, "alice", now_secs() + 3600);
        let status = send(
            router(state),
            "PATCH",
            "/api/v1/namespace/bucket/file.txt",
            Some(&format!("Bearer {token}")),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "an unmapped method must require Write, not fall through to Read"
        );
        assert_eq!(
            required_permission(&Method::PATCH, "/api/v1/namespace/bucket/file.txt"),
            Permission::Write
        );
        assert_eq!(
            required_permission(&Method::OPTIONS, "/api/v1/namespace/bucket/file.txt"),
            Permission::Write
        );
    }

    /// The default grant has to cover the real route shapes, including the
    /// bare collection paths — an empty ACL denies everything, so getting this
    /// pattern wrong turns a valid token into a blanket 403.
    #[test]
    fn default_access_control_covers_every_route_shape() {
        let acl = default_access_control();
        for resource in [
            "/health",
            "/api/v1/objects",
            "/api/v1/namespace",
            "/api/v1/namespace/bucket/deep/file.txt",
            "/api/v1/nodes/register",
            "/api/v1/chunks/abc123/locations",
        ] {
            for permission in [
                Permission::Read,
                Permission::Write,
                Permission::Delete,
                Permission::Admin,
            ] {
                assert!(
                    acl.check("anyone", resource, permission),
                    "default ACL must grant {permission:?} on {resource}"
                );
            }
        }
    }

    #[test]
    fn load_access_control_without_file_is_the_default_grant() {
        let acl = load_access_control(None).unwrap();
        assert!(acl.check("anyone", "/api/v1/objects", Permission::Write));
    }

    #[test]
    fn load_access_control_reads_rules_from_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("acl.json");
        std::fs::write(
            &path,
            r#"[{"subject":"alice","resource_pattern":"/api/v1/objects/**","permissions":["Read"]}]"#,
        )
        .unwrap();

        let acl = load_access_control(Some(&path)).unwrap();
        assert!(acl.check("alice", "/api/v1/objects/abc", Permission::Read));
        assert!(!acl.check("alice", "/api/v1/objects/abc", Permission::Delete));
        assert!(
            !acl.check("bob", "/api/v1/objects/abc", Permission::Read),
            "an explicit file must not be widened by the default grant"
        );
    }

    #[test]
    fn load_access_control_rejects_malformed_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("acl.json");
        std::fs::write(&path, "not json").unwrap();
        assert!(load_access_control(Some(&path)).is_err());
    }

    #[test]
    fn bearer_scheme_is_case_insensitive() {
        let request = HttpRequest::builder()
            .uri("/api/v1/objects")
            .header("authorization", "bearer abc.def.ghi")
            .body(Body::empty())
            .unwrap();
        assert_eq!(bearer_token(&request), Some("abc.def.ghi"));
    }

    #[test]
    fn empty_bearer_value_is_not_a_token() {
        let request = HttpRequest::builder()
            .uri("/api/v1/objects")
            .header("authorization", "Bearer   ")
            .body(Body::empty())
            .unwrap();
        assert_eq!(bearer_token(&request), None);
    }

    /// ACL denying `secret` reads must still deny a percent-encoded form of
    /// the same path — the ACL decision has to be made on the same string
    /// the handler will actually serve.
    #[tokio::test]
    async fn encoded_denied_path_is_still_denied() {
        let mut acl = AccessControl::new();
        acl.add_rule(AccessRule {
            subject: "*".to_string(),
            resource_pattern: "/**".to_string(),
            permissions: vec![Permission::Read, Permission::Write, Permission::Delete],
            effect: RuleEffect::Allow,
        });
        acl.add_rule(AccessRule {
            subject: "*".to_string(),
            resource_pattern: "/api/v1/namespace/secret/**".to_string(),
            permissions: vec![Permission::Read, Permission::Write, Permission::Delete],
            effect: RuleEffect::Deny,
        });
        let state = state_with(acl);
        let token = token_for(TEST_SECRET, "alice", now_secs() + 3600);

        // "secret" with the 'e' percent-encoded (%65) — decodes to the same
        // denied segment.
        let status = send(
            router(state),
            "GET",
            "/api/v1/namespace/s%65cret/passwords.txt",
            Some(&format!("Bearer {token}")),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "an encoded form of a denied path must not bypass the ACL"
        );
    }

    /// A decoded `..` segment must be rejected rather than handed to the ACL
    /// or the handler, as defense in depth against a traversal reaching
    /// resource matching disguised as something else.
    #[tokio::test]
    async fn encoded_traversal_segment_is_rejected() {
        let state = state_with(default_access_control());
        let token = token_for(TEST_SECRET, "alice", now_secs() + 3600);
        let status = send(
            router(state),
            "GET",
            "/api/v1/namespace/%2e%2e/secret",
            Some(&format!("Bearer {token}")),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }

    /// The consensus RPCs need `Admin` too, not just `/raft/members`.
    ///
    /// They are strictly more dangerous than a membership change:
    /// `install_snapshot` validates only a stale term and a checksum the caller
    /// itself computes, then restores the state machine and compacts the log —
    /// so a `Write` subject could replace a gateway's whole metadata index with
    /// arbitrary content. CLAUDE.md's own example `ops` rule grants exactly
    /// `Read`/`Write`/`Delete` on `/api/v1/**`, so it would have sufficed.
    #[tokio::test]
    async fn consensus_routes_require_admin_permission() {
        for route in [
            "/api/v1/raft/install_snapshot",
            "/api/v1/raft/append_entries",
            "/api/v1/raft/request_vote",
        ] {
            let write_only = state_with(acl_for(
                "alice",
                vec![Permission::Read, Permission::Write, Permission::Delete],
            ));
            let token = token_for(TEST_SECRET, "alice", now_secs() + 3600);
            let status = send(
                router(write_only),
                "POST",
                route,
                Some(&format!("Bearer {token}")),
            )
            .await;
            assert_eq!(
                status,
                StatusCode::FORBIDDEN,
                "Write must not be sufficient for {route}"
            );
        }
    }

    /// RAFT membership changes require `Admin`, not the `Write`/`Delete` a
    /// routine object upload or delete would need — a mis-applied membership
    /// change is the split-brain scenario RAFT exists to prevent.
    #[tokio::test]
    async fn membership_route_requires_admin_permission() {
        let write_only = state_with(acl_for(
            "alice",
            vec![Permission::Read, Permission::Write, Permission::Delete],
        ));
        let token = token_for(TEST_SECRET, "alice", now_secs() + 3600);
        let status = send(
            router(write_only),
            "POST",
            "/api/v1/raft/members",
            Some(&format!("Bearer {token}")),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "Write must not be sufficient for a membership change"
        );

        let admin = state_with(acl_for("alice", vec![Permission::Admin]));
        let token = token_for(TEST_SECRET, "alice", now_secs() + 3600);
        let status = send(
            router(admin),
            "POST",
            "/api/v1/raft/members",
            Some(&format!("Bearer {token}")),
        )
        .await;
        // 415, not 200: the request passed authorization and reached
        // `add_member`, which rejected an empty body with no content-type.
        //
        // Asserted exactly rather than as `!= FORBIDDEN`, which would also pass
        // on a 404 — and a 404 is precisely what a drifted route constant
        // produces. This test's job is to catch that drift, so it has to
        // distinguish "authorized and reached the handler" from "did not match
        // any route at all".
        assert_eq!(
            status,
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "an Admin subject must pass authorization and reach the membership \
             handler; a 404 here means the route constant no longer matches a \
             registered route"
        );
    }

    #[test]
    fn only_health_is_public() {
        assert!(is_public(&Method::GET, "/health"));
        assert!(is_public(&Method::HEAD, "/health"));
        assert!(!is_public(&Method::GET, "/api/v1/objects"));
        assert!(!is_public(&Method::GET, "/health/../api/v1/objects"));
        assert!(!is_public(&Method::POST, "/health"));
    }
}
