use crate::handlers::AppState;
use monoce_common::Cid;
use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};

/// Used when a chunk has no chunk-map entry (e.g. uploaded before the gateway
/// recorded allocations). Matches the previous hardcoded behavior.
const DEFAULT_REPLICATION_TARGET: u32 = 2;

pub async fn health_check_loop(state: &AppState) {
    // Snapshot the node list; the lock must not be held across network I/O.
    let targets: Vec<(String, String)> = {
        let registry = state.node_registry.read().await;
        registry
            .nodes
            .values()
            .map(|record| (record.node_id.clone(), record.address.clone()))
            .collect()
    };

    if targets.is_empty() {
        return;
    }

    // Probe all nodes concurrently, with no lock held. Total probe time is
    // ~one probe timeout regardless of node count.
    let mut set = tokio::task::JoinSet::new();
    for (node_id, address) in targets {
        set.spawn(async move {
            let is_healthy = check_node_health(&address).await;
            (node_id, is_healthy)
        });
    }

    let mut results: Vec<(String, bool)> = Vec::new();
    while let Some(joined) = set.join_next().await {
        match joined {
            Ok(result) => results.push(result),
            // A probe task panicking must not take down the loop.
            Err(e) => tracing::error!("health probe task failed: {}", e),
        }
    }

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;

    // Apply the results under a short-lived write lock.
    let mut registry = state.node_registry.write().await;
    for (node_id, is_healthy) in results {
        // The node may have been removed or re-registered while we probed.
        let Some(record) = registry.nodes.get_mut(&node_id) else {
            continue;
        };
        let was_online = record.is_online;
        record.is_online = is_healthy;
        if is_healthy {
            record.last_seen_ms = now;
        }
        if was_online != is_healthy {
            if is_healthy {
                tracing::info!("Node {} is now ONLINE", node_id);
            } else {
                tracing::warn!("Node {} is now OFFLINE", node_id);
            }
        }
    }
}

async fn check_node_health(address: &str) -> bool {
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

/// Rebuild a `Cid` from the hex digest used as a `chunk_locations` key.
///
/// `chunk_locations` keys are bare 32-byte digests, so the codec is not
/// recoverable from the key. `handlers::parse_cid_from_hex` — the only path
/// that inserts into the chunk map, via `AllocateChunks` — always produces
/// `Codec::Manifest`, so chunk-map lookups must use the same convention or
/// they will miss (`Cid`'s `Hash`/`Eq` cover the codec).
fn chunk_map_key(hex: &str) -> Option<Cid> {
    let digest_bytes = hex::decode(hex).ok()?;
    let digest: [u8; 32] = digest_bytes.try_into().ok()?;
    Some(Cid {
        version: 1,
        algo: monoce_common::cid::HashAlgo::Blake3,
        codec: monoce_common::cid::Codec::Manifest,
        digest,
    })
}

/// Pick the chunks to repair this pass.
///
/// Pure so it can be tested without network I/O. At most one new replica is
/// scheduled per chunk per pass — deliberate back-pressure on source nodes, so
/// restoring RF=3 from a single replica takes two passes.
fn select_replication_tasks(
    locations: &HashMap<String, Vec<String>>,
    online_nodes: &[String],
    targets: &HashMap<String, u32>,
) -> Vec<(String, String, String)> {
    let mut replication_tasks: Vec<(String, String, String)> = Vec::new();
    let mut unrecoverable = 0usize;

    for (chunk_cid, node_addrs) in locations.iter() {
        let target = targets
            .get(chunk_cid)
            .copied()
            .unwrap_or(DEFAULT_REPLICATION_TARGET);

        let online_replicas: Vec<&String> = node_addrs.iter()
            .filter(|addr| online_nodes.contains(addr))
            .collect();

        // With no online replica there is no source to copy from; the chunk is
        // unrecoverable until one of its holders returns.
        if online_replicas.is_empty() {
            if !node_addrs.is_empty() {
                unrecoverable += 1;
            }
            continue;
        }

        // Only under-replication is repaired. A chunk at or above its target is
        // left alone, so `-r 1` is never topped up to 2.
        if (online_replicas.len() as u32) < target {
            // Find a node that doesn't have this chunk
            let missing_nodes: Vec<&String> = online_nodes.iter()
                .filter(|n| !node_addrs.contains(n))
                .collect();

            if let Some(dest_node) = missing_nodes.first() {
                if let Some(src_node) = online_replicas.first() {
                    replication_tasks.push((
                        chunk_cid.clone(),
                        (*src_node).clone(),
                        (*dest_node).clone(),
                    ));
                }
            }
        }
    }

    // Aggregated rather than per chunk: this loop runs every 10 seconds and a
    // single offline node can make thousands of chunks unrecoverable at once.
    if unrecoverable > 0 {
        tracing::warn!(
            chunks = unrecoverable,
            "chunks have no online replica; cannot repair until a holder returns"
        );
    }

    replication_tasks
}

pub async fn replication_loop(state: &AppState) {
    // Snapshot each piece of shared state under its own short-lived read lock;
    // no lock is held across another lock or across the network I/O below.
    let online_nodes: Vec<String> = {
        let registry = state.node_registry.read().await;
        registry.nodes.values()
            .filter(|n| n.is_online)
            .map(|n| n.address.clone())
            .collect()
    };

    if online_nodes.is_empty() {
        return;
    }

    let locations: HashMap<String, Vec<String>> = state.chunk_locations.read().await.clone();

    // Per-chunk replication targets, keyed by CID hex to match `locations`.
    // Chunks with no chunk-map entry are absent here and fall back to
    // DEFAULT_REPLICATION_TARGET in the selection below.
    let targets: HashMap<String, u32> = {
        let raft = state.raft.read().await;
        let meta = raft.state_machine();
        locations
            .keys()
            .filter_map(|hex| {
                let record = meta.chunk_map.get(&chunk_map_key(hex)?)?;
                Some((hex.clone(), record.replicas_target))
            })
            .collect()
    };

    let replication_tasks = select_replication_tasks(&locations, &online_nodes, &targets);

    // Perform replications and update locations
    for (chunk_cid, src_node, dest_node) in replication_tasks {
        tracing::info!(
            "Replicating chunk {} from {} to {}",
            chunk_cid, src_node, dest_node
        );
        
        match replicate_chunk(
            &chunk_cid,
            &src_node,
            &dest_node,
            state.node_auth_token.as_deref(),
        )
        .await
        {
            Ok(_) => {
                // Update chunk_locations after successful replication
                {
                    let mut locations = state.chunk_locations.write().await;
                    if let Some(addrs) = locations.get_mut(&chunk_cid) {
                        if !addrs.contains(&dest_node) {
                            addrs.push(dest_node.clone());
                        }
                    }
                }
                // Durable before the next pass runs, or a restart re-copies a
                // chunk that is already replicated.
                state.persist_chunk_locations().await;
                tracing::info!("Successfully replicated chunk {} to {}", chunk_cid, dest_node);
            }
            Err(e) => {
                tracing::error!("Failed to replicate chunk {}: {}", chunk_cid, e);
            }
        }
    }
}

/// Copies one chunk's bytes from one storage node to another.
///
/// `token`, when present, is sent as `Authorization: Bearer` on **both** legs.
/// Both are needed: the node authenticates reads as well as writes, so a token
/// on the `PUT` alone still fails at the `GET`.
///
/// The source fetch is status-checked before its body is read. Without that,
/// a 401 body — a short error document, not chunk bytes — would be `PUT` to the
/// destination under the real CID. The destination verifies the CID server-side
/// and would reject it, but only after a pointless transfer, and the resulting
/// error would name the *destination* while the actual fault was at the source.
async fn replicate_chunk(
    cid: &str,
    src: &str,
    dest: &str,
    token: Option<&str>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let client = reqwest::Client::new();

    let authenticated = |req: reqwest::RequestBuilder| match token {
        Some(t) => req.bearer_auth(t),
        None => req,
    };

    // Fetch from source
    let data = authenticated(client.get(format!("{}/api/v1/chunks/{}", src, cid)))
        .send()
        .await?
        .error_for_status()?
        .bytes()
        .await?;

    // Upload to destination
    authenticated(client.put(format!("{}/api/v1/chunks/{}", dest, cid)))
        .body(data)
        .send()
        .await?
        .error_for_status()?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::handlers::NodeRecord;
    use std::time::Duration;

    fn test_state() -> AppState {
        AppState::new(
            "gw-1".to_string(),
            "c-1".to_string(),
            "http://127.0.0.1:8080".to_string(),
        )
    }

    /// Replace the registry contents with online nodes at the given addresses.
    async fn set_nodes(state: &AppState, nodes: &[(&str, &str)]) {
        let mut registry = state.node_registry.write().await;
        registry.nodes.clear();
        for (node_id, address) in nodes {
            registry.nodes.insert(
                node_id.to_string(),
                NodeRecord {
                    node_id: node_id.to_string(),
                    address: address.to_string(),
                    is_online: true,
                    last_seen_ms: 0,
                },
            );
        }
    }

    async fn is_online(state: &AppState, node_id: &str) -> Option<bool> {
        state
            .node_registry
            .read()
            .await
            .nodes
            .get(node_id)
            .map(|record| record.is_online)
    }

    #[tokio::test]
    async fn health_check_does_not_hold_lock_during_probe() {
        // A listener that accepts connections but never responds: every probe
        // connects and then hangs until its 2s client-side timeout, so the
        // loop spends a well-defined ~2s in the probing phase.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((socket, _)) = listener.accept().await {
                held.push(socket); // keep the connection open, never answer
            }
        });

        let state = test_state();
        set_nodes(
            &state,
            &[("node-a", address.as_str()), ("node-b", address.as_str())],
        )
        .await;

        let loop_state = state.clone();
        let handle = tokio::spawn(async move { health_check_loop(&loop_state).await });

        // 300ms is comfortably inside the 2s probe-timeout window, so the
        // loop must still be probing here. Under the old code the write guard
        // was held for this entire window and try_read() would fail.
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(
            !handle.is_finished(),
            "loop finished before the probes could time out"
        );
        assert!(
            state.node_registry.try_read().is_ok(),
            "registry must be readable while health probes are in flight"
        );

        tokio::time::timeout(Duration::from_secs(10), handle)
            .await
            .expect("health_check_loop hung")
            .expect("health_check_loop task panicked");

        // The hanging listener never answers, so both probes timed out.
        assert_eq!(is_online(&state, "node-a").await, Some(false));
        assert_eq!(is_online(&state, "node-b").await, Some(false));
    }

    #[tokio::test]
    async fn health_check_marks_unreachable_nodes_offline() {
        let state = test_state();
        set_nodes(
            &state,
            &[
                ("node-a", "http://127.0.0.1:1"),
                ("node-b", "http://127.0.0.1:2"),
            ],
        )
        .await;

        tokio::time::timeout(Duration::from_secs(10), health_check_loop(&state))
            .await
            .expect("health_check_loop hung");

        assert_eq!(is_online(&state, "node-a").await, Some(false));
        assert_eq!(is_online(&state, "node-b").await, Some(false));
    }

    /// Build the (locations, online_nodes, targets) triple for one chunk.
    /// `holders` are the addresses recorded for the chunk; `online` are the
    /// addresses the registry considers online.
    fn one_chunk(
        holders: &[&str],
        online: &[&str],
        target: Option<u32>,
    ) -> (
        HashMap<String, Vec<String>>,
        Vec<String>,
        HashMap<String, u32>,
    ) {
        let cid = Cid::from_bytes(b"chunk", monoce_common::cid::Codec::Manifest).to_hex();
        let locations = HashMap::from([(
            cid.clone(),
            holders.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
        )]);
        let online_nodes: Vec<String> = online.iter().map(|s| s.to_string()).collect();
        let targets = match target {
            Some(t) => HashMap::from([(cid, t)]),
            None => HashMap::new(),
        };
        (locations, online_nodes, targets)
    }

    const NODES: [&str; 3] = [
        "http://127.0.0.1:9001",
        "http://127.0.0.1:9002",
        "http://127.0.0.1:9003",
    ];

    #[test]
    fn under_replicated_chunk_below_target_is_scheduled() {
        let (locations, online, targets) = one_chunk(&[NODES[0]], &NODES, Some(3));

        let tasks = select_replication_tasks(&locations, &online, &targets);

        assert_eq!(tasks.len(), 1, "target 3 with 1 replica must be repaired");
        let (_, src, dest) = &tasks[0];
        assert_eq!(src, NODES[0]);
        assert_ne!(dest, NODES[0], "must copy to a node without the chunk");
    }

    #[test]
    fn chunk_at_target_is_not_scheduled() {
        // Regression test for the RF=1 over-replication bug: the old code
        // hardcoded a target of 2 and would top this chunk up to two replicas.
        let (locations, online, targets) = one_chunk(&[NODES[0]], &NODES, Some(1));

        let tasks = select_replication_tasks(&locations, &online, &targets);

        assert!(tasks.is_empty(), "RF=1 chunk must not be replicated: {:?}", tasks);
    }

    #[test]
    fn chunk_above_target_is_not_scheduled() {
        let (locations, online, targets) = one_chunk(&[NODES[0], NODES[1]], &NODES, Some(1));

        let tasks = select_replication_tasks(&locations, &online, &targets);

        assert!(tasks.is_empty(), "over-target chunk must not be replicated");
    }

    #[test]
    fn chunk_with_no_online_replica_is_not_scheduled() {
        // The chunk lives only on a node that is not in the online set, so
        // there is no source to copy from.
        let (locations, online, targets) =
            one_chunk(&["http://127.0.0.1:9009"], &NODES, Some(2));

        let tasks = select_replication_tasks(&locations, &online, &targets);

        assert!(tasks.is_empty(), "no online source means no repair is possible");
    }

    #[test]
    fn chunk_missing_from_chunk_map_uses_default_target() {
        let (locations, online, targets) = one_chunk(&[NODES[0]], &NODES, None);
        assert!(targets.is_empty());

        let tasks = select_replication_tasks(&locations, &online, &targets);

        assert_eq!(
            tasks.len(),
            1,
            "a chunk with no chunk-map entry falls back to target {}",
            DEFAULT_REPLICATION_TARGET
        );
    }

    #[test]
    fn chunk_map_key_matches_the_allocation_codec() {
        // The chunk map is keyed by CIDs built by handlers::parse_cid_from_hex,
        // which always uses Codec::Manifest. A mismatch here would silently
        // miss every lookup and fall back to the default target.
        let cid = Cid::from_bytes(b"payload", monoce_common::cid::Codec::Manifest);

        assert_eq!(chunk_map_key(&cid.to_hex()), Some(cid));
        assert_eq!(chunk_map_key("not hex"), None);
        assert_eq!(chunk_map_key("aabb"), None, "digest must be 32 bytes");
    }

    #[tokio::test]
    async fn replication_loop_reads_targets_from_the_chunk_map() {
        use monoce_raft::command::{AllocateChunksCmd, ChunkAlloc, Command};

        let state = test_state();
        set_nodes(
            &state,
            &[("node-a", NODES[0]), ("node-b", NODES[1]), ("node-c", NODES[2])],
        )
        .await;

        let cid = Cid::from_bytes(b"allocated chunk", monoce_common::cid::Codec::Manifest);
        // Goes through the log rather than mutating the state machine, which is
        // now the only way to reach it.
        assert_eq!(
            state
                .submit(Command::AllocateChunks(AllocateChunksCmd {
                    cmd_id: uuid::Uuid::new_v4(),
                    session_id: uuid::Uuid::new_v4(),
                    chunks: vec![ChunkAlloc {
                        chunk_cid: cid.clone(),
                        size: 4,
                    }],
                    replication_factor: 1,
                    ttl_ms: 60_000,
                }))
                .await
                .unwrap(),
            crate::raft::Submitted::Applied
        );
        state
            .chunk_locations
            .write()
            .await
            .insert(cid.to_hex(), vec![NODES[0].to_string()]);

        // The nodes are not real, so any scheduled replication would fail on
        // the network; the assertion is that none is scheduled at all. The
        // loop must return promptly rather than attempting a copy.
        tokio::time::timeout(Duration::from_secs(10), replication_loop(&state))
            .await
            .expect("replication_loop hung");

        // An RF=1 chunk must still have exactly its one recorded location.
        let locations = state.chunk_locations.read().await;
        assert_eq!(locations.get(&cid.to_hex()).map(|a| a.len()), Some(1));
    }

    #[tokio::test]
    async fn health_check_tolerates_empty_registry() {
        let state = test_state();
        state.node_registry.write().await.nodes.clear();

        tokio::time::timeout(Duration::from_secs(5), health_check_loop(&state))
            .await
            .expect("health_check_loop hung");

        assert!(state.node_registry.read().await.nodes.is_empty());
    }
}
