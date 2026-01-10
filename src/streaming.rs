use axum::response::sse::{Event, Sse};
use serde::{Deserialize, Serialize};
use std::convert::Infallible;
use tokio::sync::mpsc;
use tokio_stream::Stream;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ProgressEvent {
    Progress {
        bytes_uploaded: u64,
        total_bytes: u64,
    },
    ChunkComplete {
        chunk_cid: String,
        node_id: String,
    },
    Complete {
        root_cid: String,
    },
    Error {
        message: String,
    },
}

impl ProgressEvent {
    fn event_type(&self) -> &'static str {
        match self {
            ProgressEvent::Progress { .. } => "progress",
            ProgressEvent::ChunkComplete { .. } => "chunk_complete",
            ProgressEvent::Complete { .. } => "complete",
            ProgressEvent::Error { .. } => "error",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ClusterEvent {
    NodeJoined {
        node_id: String,
        address: String,
    },
    NodeLeft {
        node_id: String,
        reason: String,
    },
    LeaderChanged {
        old_leader: Option<String>,
        new_leader: String,
        term: u64,
    },
    RebalanceStarted {
        plan_id: String,
        chunks_to_move: u64,
    },
    RebalanceProgress {
        plan_id: String,
        chunks_moved: u64,
        chunks_total: u64,
    },
    RebalanceCompleted {
        plan_id: String,
    },
    Heartbeat,
}

impl ClusterEvent {
    fn event_type(&self) -> &'static str {
        match self {
            ClusterEvent::NodeJoined { .. } => "node_joined",
            ClusterEvent::NodeLeft { .. } => "node_left",
            ClusterEvent::LeaderChanged { .. } => "leader_changed",
            ClusterEvent::RebalanceStarted { .. } => "rebalance_started",
            ClusterEvent::RebalanceProgress { .. } => "rebalance_progress",
            ClusterEvent::RebalanceCompleted { .. } => "rebalance_completed",
            ClusterEvent::Heartbeat => "heartbeat",
        }
    }
}

pub async fn upload_progress(
    mut rx: mpsc::Receiver<ProgressEvent>,
) -> Sse<impl Stream<Item = Result<Event, Infallible>>> {
    let stream = async_stream::stream! {
        yield Ok(Event::default().event("start").data("{}"));

        while let Some(event) = rx.recv().await {
            let event_type = event.event_type();
            let is_terminal = matches!(event, ProgressEvent::Complete { .. } | ProgressEvent::Error { .. });

            match serde_json::to_string(&event) {
                Ok(data) => yield Ok(Event::default().event(event_type).data(data)),
                Err(e) => {
                    let error = ProgressEvent::Error { message: e.to_string() };
                    if let Ok(data) = serde_json::to_string(&error) {
                        yield Ok(Event::default().event("error").data(data));
                    }
                    break;
                }
            }

            if is_terminal {
                break;
            }
        }
    };

    Sse::new(stream).keep_alive(axum::response::sse::KeepAlive::default())
}

pub async fn cluster_events(
    mut rx: mpsc::Receiver<ClusterEvent>,
) -> Sse<impl Stream<Item = Result<Event, Infallible>>> {
    let stream = async_stream::stream! {
        loop {
            tokio::select! {
                event = rx.recv() => {
                    match event {
                        Some(cluster_event) => {
                            let event_type = cluster_event.event_type();
                            if let Ok(data) = serde_json::to_string(&cluster_event) {
                                yield Ok(Event::default().event(event_type).data(data));
                            }
                        }
                        None => break,
                    }
                }
                _ = tokio::time::sleep(tokio::time::Duration::from_secs(30)) => {
                    let heartbeat = ClusterEvent::Heartbeat;
                    if let Ok(data) = serde_json::to_string(&heartbeat) {
                        yield Ok(Event::default().event("heartbeat").data(data));
                    }
                }
            }
        }
    };

    Sse::new(stream).keep_alive(axum::response::sse::KeepAlive::default())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn progress_event_serializes_correctly() {
        let event = ProgressEvent::Progress {
            bytes_uploaded: 1024,
            total_bytes: 4096,
        };
        let json = serde_json::to_string(&event).unwrap();
        assert!(json.contains("\"type\":\"progress\""));
        assert!(json.contains("\"bytes_uploaded\":1024"));
    }

    #[test]
    fn cluster_event_serializes_correctly() {
        let event = ClusterEvent::LeaderChanged {
            old_leader: Some("node-1".into()),
            new_leader: "node-2".into(),
            term: 5,
        };
        let json = serde_json::to_string(&event).unwrap();
        assert!(json.contains("\"type\":\"leader_changed\""));
        assert!(json.contains("\"term\":5"));
    }
}
