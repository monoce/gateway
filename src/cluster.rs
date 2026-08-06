use crate::handlers::AppState;
use std::time::{SystemTime, UNIX_EPOCH};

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

pub async fn replication_loop(state: &AppState) {
    // Get current chunk locations and node states
    let registry = state.node_registry.read().await;
    let locations = state.chunk_locations.read().await;
    
    let online_nodes: Vec<String> = registry.nodes.values()
        .filter(|n| n.is_online)
        .map(|n| n.address.clone())
        .collect();
    
    if online_nodes.is_empty() {
        return;
    }
    
    // Collect chunks that need replication
    let mut replication_tasks: Vec<(String, String, String)> = Vec::new();
    
    for (chunk_cid, node_addrs) in locations.iter() {
        let online_replicas: Vec<&String> = node_addrs.iter()
            .filter(|addr| online_nodes.contains(addr))
            .collect();
        
        // If under-replicated (less than 2 replicas online), try to replicate
        if online_replicas.len() < 2 && !online_replicas.is_empty() {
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
    
    // Release read locks before performing replications
    drop(locations);
    drop(registry);
    
    // Perform replications and update locations
    for (chunk_cid, src_node, dest_node) in replication_tasks {
        tracing::info!(
            "Replicating chunk {} from {} to {}",
            chunk_cid, src_node, dest_node
        );
        
        match replicate_chunk(&chunk_cid, &src_node, &dest_node).await {
            Ok(_) => {
                // Update chunk_locations after successful replication
                let mut locations = state.chunk_locations.write().await;
                if let Some(addrs) = locations.get_mut(&chunk_cid) {
                    if !addrs.contains(&dest_node) {
                        addrs.push(dest_node.clone());
                    }
                }
                tracing::info!("Successfully replicated chunk {} to {}", chunk_cid, dest_node);
            }
            Err(e) => {
                tracing::error!("Failed to replicate chunk {}: {}", chunk_cid, e);
            }
        }
    }
}

async fn replicate_chunk(cid: &str, src: &str, dest: &str) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let client = reqwest::Client::new();
    
    // Fetch from source
    let data = client.get(format!("{}/api/v1/chunks/{}", src, cid))
        .send()
        .await?
        .bytes()
        .await?;
    
    // Upload to destination
    client.put(format!("{}/api/v1/chunks/{}", dest, cid))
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
