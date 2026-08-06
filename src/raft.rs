//! The gateway's consensus handle.
//!
//! Every metadata mutation now goes through a RAFT log instead of mutating
//! `MetaStateMachine` in place. On a single-gateway deployment that is not
//! consensus — there is nobody to agree with — but it is the ordered, durable,
//! replayable command log that consensus needs, and it is the same code path a
//! multi-gateway cluster will use. A write is durable (fsynced into the log)
//! before the handler returns, rather than up to five seconds later when the
//! periodic snapshot happens to run.
//!
//! # Relationship to the snapshot file
//!
//! Plan 005 gave the gateway `gateway-state.json`. This module does not replace
//! it, it demotes it: the file is now the *snapshot* half of a log-plus-snapshot
//! pair, carrying the applied index so the log knows what it still has to
//! replay. Running both mechanisms independently would be the one thing worse
//! than either.
//!
//! # Why replay is safe
//!
//! Recovery restores the snapshot and then re-applies every log entry after it.
//! Some of those entries may already be reflected in the snapshot. That is
//! harmless because every `Command` carries a `cmd_id` and `MetaStateMachine`
//! ignores ids it has already applied — the idempotency property that predates
//! this change and is the reason it is cheap to build on.

use monoce_common::NodeId;
use monoce_meta::MetaStateMachine;
use monoce_raft::consensus::{RaftCore, SubmitOutcome};
use monoce_raft::hard_state::HardStateStore;
use monoce_raft::log::RaftLog;
use monoce_raft::{Command, FileLog, MemoryLog};
use std::collections::BTreeSet;
use std::path::Path;

/// How many log entries may accumulate past the last snapshot before the log
/// is compacted. Low enough that recovery replay stays short, high enough that
/// a snapshot (which serializes the whole state machine) is not on the hot
/// path of every upload.
pub const COMPACTION_THRESHOLD: u64 = 1024;

/// The gateway's log: durable when a data directory is configured, in-memory
/// otherwise.
///
/// Two variants rather than a boxed trait object because the state machine is
/// owned by the core, and a `Box<dyn RaftLog>` would erase the concrete type
/// that `compact`/`retained` reporting needs.
pub enum GatewayLog {
    File(Box<FileLog>),
    Memory(MemoryLog),
}

impl std::fmt::Debug for GatewayLog {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::File(l) => write!(f, "GatewayLog::File({l:?})"),
            Self::Memory(_) => write!(f, "GatewayLog::Memory"),
        }
    }
}

macro_rules! delegate {
    ($self:ident, $method:ident $(, $arg:expr)*) => {
        match $self {
            GatewayLog::File(l) => l.$method($($arg),*),
            GatewayLog::Memory(l) => l.$method($($arg),*),
        }
    };
}

impl RaftLog for GatewayLog {
    fn append(&mut self, entry: monoce_raft::LogEntry) -> monoce_common::Result<()> {
        delegate!(self, append, entry)
    }
    fn get(&self, index: u64) -> Option<&monoce_raft::LogEntry> {
        delegate!(self, get, index)
    }
    fn first_index(&self) -> u64 {
        delegate!(self, first_index)
    }
    fn last_index(&self) -> u64 {
        delegate!(self, last_index)
    }
    fn last_term(&self) -> u64 {
        delegate!(self, last_term)
    }
    fn term_at(&self, index: u64) -> Option<u64> {
        delegate!(self, term_at, index)
    }
    fn truncate_after(&mut self, index: u64) -> monoce_common::Result<()> {
        delegate!(self, truncate_after, index)
    }
    fn entries_from(&self, start: u64) -> Vec<monoce_raft::LogEntry> {
        delegate!(self, entries_from, start)
    }
    fn compact(&mut self, upto_index: u64, upto_term: u64) -> monoce_common::Result<()> {
        delegate!(self, compact, upto_index, upto_term)
    }
}

/// The gateway's RAFT node: a `MetaStateMachine` driven by a replicated log.
pub type GatewayRaft = RaftCore<GatewayLog, MetaStateMachine>;

/// Builds the gateway's RAFT node and brings it up to date.
///
/// `restored` is the state machine rebuilt from the snapshot file, and
/// `snapshot_index` the log index that snapshot covers.
///
/// `voters` is the configured cluster. With a single voter this node
/// self-elects, because it is trivially its own quorum and an election would be
/// a formality. **With more than one voter it does not**: it comes up as a
/// follower and waits for a real election. Seizing leadership on restart is
/// exactly how a partitioned node creates a second leader.
///
/// Note the asymmetry in what gets applied. A single voter applies its whole
/// log immediately — anything durably appended is committed, since it is the
/// only copy. A member of a real cluster applies nothing past the snapshot
/// until a leader tells it what is committed, because entries in its log may
/// yet be overwritten.
pub fn open(
    node_id: NodeId,
    data_dir: Option<&Path>,
    restored: MetaStateMachine,
    snapshot_index: u64,
    voters: BTreeSet<NodeId>,
) -> anyhow::Result<GatewayRaft> {
    let log = match data_dir {
        Some(dir) => GatewayLog::File(Box::new(FileLog::open(dir)?)),
        None => GatewayLog::Memory(MemoryLog::default()),
    };

    let pending = log.last_index().saturating_sub(snapshot_index);
    if pending > 0 {
        tracing::info!(
            from_index = snapshot_index + 1,
            to_index = log.last_index(),
            "raft log holds entries not covered by the snapshot"
        );
    }

    let mut voters = voters;
    voters.insert(node_id);
    let single_voter = voters.len() == 1;

    let mut core = RaftCore::new(node_id, log, restored, voters);
    if let Some(dir) = data_dir {
        // May replace the configured voter set with a persisted one.
        core = core.with_hard_state(HardStateStore::new(dir))?;
    }

    // Tell the core how far the snapshot already got, so replay starts at the
    // right place instead of re-applying from index 1.
    core.set_applied_through(snapshot_index);

    // Re-check against the *effective* voter set: persisted membership may have
    // turned a configured single voter into a real cluster, and self-electing
    // on that would be split brain.
    if single_voter && core.voters().len() == 1 {
        core.bootstrap_as_single_voter()?;
    } else {
        tracing::info!(
            voters = core.voters().len(),
            term = core.term(),
            "joining a multi-voter raft cluster as a follower; awaiting election"
        );
    }

    Ok(core)
}

/// What happened to a submitted mutation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Submitted {
    /// Appended to the log, and applied once committed.
    Applied,
    /// This node is not the leader. `leader_id` is `None` during an election.
    NotLeader { leader_id: Option<NodeId> },
}

/// Appends a command to the log, returning the index it landed at.
///
/// **Appended is not committed.** On a single-voter cluster the two coincide,
/// because the fsynced append *is* the quorum — but in a real cluster the entry
/// is not committed until a majority has it, and it may still be overwritten by
/// a later leader. Callers must wait for it to be applied before answering a
/// client; see `AppState::submit`.
///
/// A non-leader must never apply the command locally: that write would be
/// invisible to the rest of the cluster and lost at the next election.
pub fn append(core: &mut GatewayRaft, command: Command) -> anyhow::Result<Appended> {
    match core.submit(command)? {
        SubmitOutcome::Accepted { index, term } => Ok(Appended::At { index, term }),
        SubmitOutcome::NotLeader { leader_id } => Ok(Appended::NotLeader { leader_id }),
    }
}

/// Where a command landed in the log, before it is known to be committed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Appended {
    At { index: u64, term: u64 },
    NotLeader { leader_id: Option<NodeId> },
}

/// Whether enough entries now sit *below* `snapshot_index` — and are therefore
/// discardable — to be worth compacting.
///
/// Measures retained entries at or below the snapshot point, not entries above
/// it. The difference is not cosmetic: the caller passes `last_applied`, and on
/// a leader (which every single-voter gateway permanently is) `last_applied ==
/// last_index`, so measuring the gap *above* the snapshot point is always zero
/// and compaction never fires at all.
/// **Restricted to single-voter gateways** until the InstallSnapshot transport
/// is fixed. Compacting is what makes a follower need a snapshot: once entries
/// are discarded, a follower behind the compaction point can only be caught up
/// by `InstallSnapshot`. That path cannot currently carry a real state machine.
/// `InstallSnapshotRequest.data` is a plain `Vec<u8>` with no `serde_bytes`, so
/// `serde_json` encodes it as an array of decimal integers — roughly 3-4 bytes
/// on the wire per state byte, giving an effective ceiling near 2 MiB under the
/// router's 8 MiB body limit. Past that the request is rejected with 413, the
/// driver logs it at `debug` only, and the follower is stuck forever while the
/// cluster looks healthy. `MetaStateMachine::snapshot()` also serialises
/// `applied_commands`, which is never pruned, so the payload grows with lifetime
/// write count regardless of how much data is stored.
///
/// A single voter has no followers, so it never sends `InstallSnapshot` and gets
/// the bounded-log benefit with none of that risk. Lift this gate together with
/// the body-limit fix (audit CORRECTNESS-05), not before — and note compaction
/// currently has **zero** integration coverage: `test_raft_cluster.sh` never
/// accumulates 1024 entries, so a green run says nothing about this path.
pub fn should_compact(core: &GatewayRaft, snapshot_index: u64) -> bool {
    if core.voters().len() > 1 {
        return false;
    }
    // `first_index()` is the oldest entry still retained, so `first_index - 1`
    // is the index compaction has already reached.
    let compacted_through = core.log().first_index().saturating_sub(1);
    snapshot_index.saturating_sub(compacted_through) >= COMPACTION_THRESHOLD
}

/// Discards log entries a snapshot now covers.
///
/// Only ever called with an index the snapshot genuinely includes; compacting
/// past that would discard entries no other copy holds.
pub fn compact_through(core: &mut GatewayRaft, index: u64) -> anyhow::Result<()> {
    if index == 0 || index <= core.log().first_index().saturating_sub(1) {
        return Ok(());
    }
    let Some(term) = core.log().term_at(index) else {
        // The index is not in the log, so there is nothing safe to say about
        // where compaction should land. Skipping is always safe; guessing is
        // not.
        return Ok(());
    };
    let before = core.log().last_index();
    core.log_mut().compact(index, term)?;
    tracing::info!(
        compacted_through = index,
        last_index = before,
        "compacted raft log"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use monoce_common::{Cid, cid::Codec};
    use monoce_raft::StateMachine;
    use monoce_raft::command::{
        AllocateChunksCmd, ChunkAlloc, CommitManifestCmd, NamespaceMode, UpdateNamespaceCmd,
    };
    use uuid::Uuid;

    /// Opens a single-voter gateway core — the shape every test here needs.
    fn open_single(
        node: NodeId,
        dir: Option<&std::path::Path>,
        meta: MetaStateMachine,
        snapshot_index: u64,
    ) -> anyhow::Result<GatewayRaft> {
        open(node, dir, meta, snapshot_index, BTreeSet::new())
    }

    fn cid(s: &str) -> Cid {
        Cid::from_bytes(s.as_bytes(), Codec::Manifest)
    }

    /// The allocate -> commit -> update sequence a real upload performs.
    /// `UpdateNamespace` is skipped unless the object is committed, so the
    /// prefix is not optional.
    fn upload_commands(path: &str, root: &Cid, chunk: &Cid) -> Vec<Command> {
        let session_id = Uuid::new_v4();
        vec![
            Command::AllocateChunks(AllocateChunksCmd {
                cmd_id: Uuid::new_v4(),
                session_id,
                chunks: vec![ChunkAlloc { chunk_cid: chunk.clone(), size: 1024 }],
                replication_factor: 1,
                ttl_ms: 60_000,
            }),
            Command::CommitManifest(CommitManifestCmd {
                cmd_id: Uuid::new_v4(),
                session_id,
                root_cid: root.clone(),
                size: 1024,
                chunk_count: 1,
                chunk_cids: vec![chunk.clone()],
            }),
            Command::UpdateNamespace(UpdateNamespaceCmd {
                cmd_id: Uuid::new_v4(),
                path: path.to_string(),
                expected_version: None,
                new_root_cid: root.clone(),
                mode: NamespaceMode::Put,
            }),
        ]
    }

    #[test]
    fn a_fresh_gateway_bootstraps_as_leader() {
        let dir = tempfile::tempdir().unwrap();
        let core = open_single(Uuid::new_v4(), Some(dir.path()), MetaStateMachine::default(), 0).unwrap();

        assert!(core.is_leader());
        assert_eq!(core.term(), 1);
        // Index 1 is the leader's start-of-term no-op, not a client write.
        assert_eq!(core.log().last_index(), 1);
        assert!(core.state_machine().namespace_index.is_empty());
    }

    #[test]
    fn submitted_commands_apply_immediately() {
        let dir = tempfile::tempdir().unwrap();
        let mut core =
            open_single(Uuid::new_v4(), Some(dir.path()), MetaStateMachine::default(), 0).unwrap();

        let root = cid("root");
        let chunk = cid("chunk");
        for cmd in upload_commands("/p/test.txt", &root, &chunk) {
            assert!(matches!(append(&mut core, cmd).unwrap(), Appended::At { .. }));
        }

        assert_eq!(core.log().last_index(), 4, "three commands above the no-op");
        assert_eq!(core.commit_index(), 4);
        let record = core.state_machine().namespace_index.get("/p/test.txt").unwrap();
        assert_eq!(record.root_cid, root);
    }

    /// The property Phase 1 exists for: a write survives a restart because it
    /// is in the log, with no snapshot taken at all.
    #[test]
    fn writes_survive_a_restart_from_the_log_alone() {
        let dir = tempfile::tempdir().unwrap();
        let node = Uuid::new_v4();
        let root = cid("root");
        let chunk = cid("chunk");

        {
            let mut core = open_single(node, Some(dir.path()), MetaStateMachine::default(), 0).unwrap();
            for cmd in upload_commands("/p/durable.txt", &root, &chunk) {
                append(&mut core, cmd).unwrap();
            }
        }

        // Restart with an *empty* state machine and no snapshot index: the log
        // is the only source of truth.
        let core = open_single(node, Some(dir.path()), MetaStateMachine::default(), 0).unwrap();

        let record = core
            .state_machine()
            .namespace_index
            .get("/p/durable.txt")
            .expect("the namespace entry must be rebuilt from the log");
        assert_eq!(record.root_cid, root);
        assert_eq!(record.version, 1, "replay must not double-bump the version");
        assert!(core.state_machine().object_index.contains_key(&root));
    }

    #[test]
    fn the_term_advances_across_restarts() {
        // Durable hard state: each boot is a new term, and it never resets.
        let dir = tempfile::tempdir().unwrap();
        let node = Uuid::new_v4();

        let first = open_single(node, Some(dir.path()), MetaStateMachine::default(), 0).unwrap().term();
        let second = open_single(node, Some(dir.path()), MetaStateMachine::default(), 0).unwrap().term();
        let third = open_single(node, Some(dir.path()), MetaStateMachine::default(), 0).unwrap().term();

        assert_eq!((first, second, third), (1, 2, 3));
    }

    /// Replaying entries a snapshot already covers must not apply them twice.
    #[test]
    fn replay_over_a_snapshot_is_idempotent() {
        let dir = tempfile::tempdir().unwrap();
        let node = Uuid::new_v4();
        let root = cid("root");
        let chunk = cid("chunk");

        let snapshot_bytes = {
            let mut core = open_single(node, Some(dir.path()), MetaStateMachine::default(), 0).unwrap();
            for cmd in upload_commands("/p/once.txt", &root, &chunk) {
                append(&mut core, cmd).unwrap();
            }
            core.state_machine().snapshot().unwrap()
        };

        // Restore the snapshot but claim it covers *nothing*, forcing the log
        // to replay entries the state machine has already seen.
        let mut restored = MetaStateMachine::default();
        restored.restore(&snapshot_bytes).unwrap();
        let core = open_single(node, Some(dir.path()), restored, 0).unwrap();

        let record = core.state_machine().namespace_index.get("/p/once.txt").unwrap();
        assert_eq!(
            record.version, 1,
            "a re-applied UpdateNamespace must not bump the version again"
        );
    }

    #[test]
    fn replay_resumes_from_the_snapshot_index() {
        let dir = tempfile::tempdir().unwrap();
        let node = Uuid::new_v4();
        let root = cid("root");
        let chunk = cid("chunk");

        let (snapshot_bytes, index) = {
            let mut core = open_single(node, Some(dir.path()), MetaStateMachine::default(), 0).unwrap();
            for cmd in upload_commands("/p/a.txt", &root, &chunk) {
                append(&mut core, cmd).unwrap();
            }
            (core.state_machine().snapshot().unwrap(), core.last_applied())
        };

        let mut restored = MetaStateMachine::default();
        restored.restore(&snapshot_bytes).unwrap();
        let core = open_single(node, Some(dir.path()), restored, index).unwrap();

        // Reopening starts a new term, which appends another no-op, so the
        // applied index moves *past* the snapshot rather than landing on it.
        assert!(
            core.last_applied() >= index,
            "replay must never rewind below the snapshot it started from"
        );
        assert_eq!(
            core.last_applied(),
            core.log().last_index(),
            "a single voter applies its whole log"
        );
        assert!(core.state_machine().namespace_index.contains_key("/p/a.txt"));
    }

    #[test]
    fn compaction_discards_covered_entries_and_keeps_the_rest_replayable() {
        let dir = tempfile::tempdir().unwrap();
        let node = Uuid::new_v4();
        let root = cid("root");
        let chunk = cid("chunk");

        let snapshot_bytes = {
            let mut core = open_single(node, Some(dir.path()), MetaStateMachine::default(), 0).unwrap();
            for cmd in upload_commands("/p/kept.txt", &root, &chunk) {
                append(&mut core, cmd).unwrap();
            }
            let applied = core.last_applied();
            let bytes = core.state_machine().snapshot().unwrap();
            compact_through(&mut core, applied).unwrap();
            assert_eq!(core.log().first_index(), applied + 1);
            bytes
        };

        let mut restored = MetaStateMachine::default();
        restored.restore(&snapshot_bytes).unwrap();
        let core = open_single(node, Some(dir.path()), restored, 4).unwrap();
        assert!(core.state_machine().namespace_index.contains_key("/p/kept.txt"));
    }

    /// Uses the shape the only production caller uses: `AppState::persist`
    /// passes `last_applied`, which on a leader equals `last_index`. The
    /// previous version of this test passed a literal `0`, which is why a
    /// `should_compact` that could never fire in production still passed it.
    #[test]
    fn should_compact_only_once_the_threshold_is_crossed() {
        let mut core = open_single(Uuid::new_v4(), None, MetaStateMachine::default(), 0).unwrap();
        assert!(
            !should_compact(&core, core.last_applied()),
            "a log holding only the bootstrap no-op is never worth compacting"
        );

        // Cheap commands: what is being measured is log length, not content.
        let root = cid("root");
        let put = |core: &mut GatewayRaft| {
            append(
                core,
                Command::UpdateNamespace(UpdateNamespaceCmd {
                    cmd_id: Uuid::new_v4(),
                    path: "/p".to_string(),
                    expected_version: None,
                    new_root_cid: root.clone(),
                    mode: NamespaceMode::Put,
                }),
            )
            .unwrap();
        };

        // One index is already taken by the bootstrap no-op.
        for _ in 0..COMPACTION_THRESHOLD - 2 {
            put(&mut core);
        }
        assert_eq!(core.last_applied(), core.log().last_index(), "a single voter applies its whole log");
        assert!(
            !should_compact(&core, core.last_applied()),
            "one entry short must not trigger"
        );

        put(&mut core);
        assert_eq!(core.log().last_index(), COMPACTION_THRESHOLD);
        assert!(
            should_compact(&core, core.last_applied()),
            "the threshold entry must trigger compaction at the real call shape"
        );

        // And compacting resets the measurement: the entries are gone, so there
        // is nothing left below the snapshot point to discard.
        let applied = core.last_applied();
        compact_through(&mut core, applied).unwrap();
        assert!(!should_compact(&core, core.last_applied()));
    }

    #[test]
    fn an_in_memory_gateway_still_works_but_loses_everything() {
        // The `data_dir: None` path used by tests: no panic, no persistence.
        let mut core = open_single(Uuid::new_v4(), None, MetaStateMachine::default(), 0).unwrap();
        assert!(core.is_leader());

        let root = cid("root");
        let chunk = cid("chunk");
        for cmd in upload_commands("/p/ephemeral.txt", &root, &chunk) {
            assert!(matches!(append(&mut core, cmd).unwrap(), Appended::At { .. }));
        }
        assert!(core.state_machine().namespace_index.contains_key("/p/ephemeral.txt"));
    }
}
