//! On-disk persistence for gateway metadata.
//!
//! The gateway holds its entire metadata index in memory. Without this module
//! a restart reconstructs an empty namespace/object/chunk index, orphaning
//! every chunk the storage nodes still hold on disk.
//!
//! `MetaStateMachine` already implements versioned `snapshot()`/`restore()`;
//! this module wires them to a file and adds the one piece of gateway state
//! they do not cover — `chunk_locations`.

use monoce_meta::MetaStateMachine;
use monoce_raft::state_machine::StateMachine;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::io::Write;
use std::path::{Path, PathBuf};

/// Bumped only when this envelope's own shape changes. The embedded
/// state-machine snapshot carries its own independent version.
///
/// v2 added `last_applied_index`, which turned this file from the gateway's
/// only durability mechanism into the snapshot half of a log-plus-snapshot
/// pair (see [`crate::raft`]).
/// v3 moved `chunk_locations` out of this envelope into its own file, so it can
/// be made durable on every change without re-serializing the whole state
/// machine. v2 files still load and their embedded map is used as the seed.
const GATEWAY_SNAPSHOT_VERSION: u32 = 3;

const SNAPSHOT_FILE: &str = "gateway-state.json";
const SNAPSHOT_TMP_FILE: &str = "gateway-state.json.tmp";

const LOCATIONS_FILE: &str = "chunk-locations.json";
const LOCATIONS_TMP_FILE: &str = "chunk-locations.json.tmp";

#[derive(Debug, Serialize, Deserialize)]
struct GatewaySnapshot {
    version: u32,
    /// Opaque bytes produced by `MetaStateMachine::snapshot()`.
    meta: Vec<u8>,
    /// chunk CID (hex) -> node base URLs.
    ///
    /// Empty from v3 onward — this lives in its own file now. Retained so a v2
    /// envelope still deserializes and its map can seed the new file.
    #[serde(default)]
    chunk_locations: HashMap<String, Vec<String>>,
    /// The RAFT log index this snapshot reflects. Recovery replays entries
    /// *after* it.
    ///
    /// Defaults to 0 so a v1 file — written before the log existed — reads as
    /// "covers nothing", replaying the whole log over it. That is correct
    /// rather than merely tolerable: re-applying a command is a no-op thanks to
    /// `cmd_id` de-duplication, so the conservative answer is also the safe one.
    #[serde(default)]
    last_applied_index: u64,
}

/// The restored gateway state: the metadata state machine, the chunk-location
/// map that lives outside it, and the log index the snapshot covers.
pub type RestoredState = (MetaStateMachine, HashMap<String, Vec<String>>, u64);

pub fn snapshot_path(data_dir: &Path) -> PathBuf {
    data_dir.join(SNAPSHOT_FILE)
}

/// Fsyncs a directory, making a `rename` into it durable.
///
/// The temp-write/`sync_all`/rename pattern below is only half of an atomic
/// write: POSIX does not make the rename itself durable until the containing
/// directory is synced, so after power loss the directory entry can still name
/// the old file. Mirrors the same helper in `monoce-raft`.
fn fsync_dir(dir: &Path) -> std::io::Result<()> {
    std::fs::File::open(dir)?.sync_all()
}

fn snapshot_tmp_path(data_dir: &Path) -> PathBuf {
    data_dir.join(SNAPSHOT_TMP_FILE)
}

/// Writes the current metadata to `data_dir/gateway-state.json`.
///
/// Uses the repo's atomic-write pattern (`monoce-node/src/store.rs`): write to
/// a temp file, `sync_all()`, then rename. A torn snapshot is worse than a
/// stale one, so the fsync is not optional.
pub fn save(
    data_dir: &Path,
    meta: &MetaStateMachine,
    chunk_locations: &HashMap<String, Vec<String>>,
    last_applied_index: u64,
) -> anyhow::Result<()> {
    std::fs::create_dir_all(data_dir)?;

    // Locations live in their own file from v3 on. Written first: a snapshot
    // that referenced locations not yet on disk would be the torn state this
    // whole module exists to avoid.
    save_chunk_locations(data_dir, chunk_locations)?;

    let snapshot = GatewaySnapshot {
        version: GATEWAY_SNAPSHOT_VERSION,
        meta: meta.snapshot()?,
        chunk_locations: HashMap::new(),
        last_applied_index,
    };
    let bytes = serde_json::to_vec(&snapshot)?;

    // Atomic write: write to temp file, fsync, then rename
    let tmp_path = snapshot_tmp_path(data_dir);
    let mut file = std::fs::File::create(&tmp_path)?;
    file.write_all(&bytes)?;
    file.sync_all()?;
    drop(file);
    std::fs::rename(&tmp_path, snapshot_path(data_dir))?;
    fsync_dir(data_dir)?;

    Ok(())
}

/// Loads a previously saved snapshot.
///
/// Returns `Ok(None)` when no snapshot file exists — a first boot is not an
/// error. Any other failure (unreadable, malformed, wrong version) is an error:
/// the caller must not silently fall back to empty state.
pub fn load(data_dir: &Path) -> anyhow::Result<Option<RestoredState>> {
    let path = snapshot_path(data_dir);
    if !path.exists() {
        // No envelope does *not* mean no state. A gateway killed before its
        // first periodic snapshot still has a RAFT log to replay and a
        // locations file written on every change; returning `None` here would
        // discard the locations and leave every recovered object resolvable but
        // undownloadable.
        return Ok(load_chunk_locations(data_dir)?
            .map(|locations| (MetaStateMachine::default(), locations, 0)));
    }

    let bytes = std::fs::read(&path)?;
    let snapshot: GatewaySnapshot = serde_json::from_slice(&bytes)?;
    // v1 is readable: it is structurally a v2 with `last_applied_index` absent,
    // which serde defaults to 0. Refusing it would strand every gateway that
    // ran plan 005 with a file it could no longer open.
    if snapshot.version == 0 || snapshot.version > GATEWAY_SNAPSHOT_VERSION {
        anyhow::bail!(
            "unsupported gateway snapshot version: {} (expected <= {})",
            snapshot.version,
            GATEWAY_SNAPSHOT_VERSION
        );
    }

    let mut meta = MetaStateMachine::default();
    meta.restore(&snapshot.meta)?;

    // The dedicated file is authoritative when present: it is written on every
    // change, while the envelope's copy is only as fresh as the last periodic
    // snapshot. A v2 envelope has no dedicated file yet, so its embedded map is
    // the seed.
    let chunk_locations = match load_chunk_locations(data_dir)? {
        Some(locations) => locations,
        None => snapshot.chunk_locations,
    };

    Ok(Some((meta, chunk_locations, snapshot.last_applied_index)))
}

fn locations_path(data_dir: &Path) -> PathBuf {
    data_dir.join(LOCATIONS_FILE)
}

/// Writes the chunk-location map durably.
///
/// Separate from [`save`] because it is called on *every* location change,
/// where re-serializing the whole state machine would be absurd. Without this,
/// a gateway killed before its next periodic snapshot recovers its namespace
/// and object indexes from the RAFT log but forgets where the chunks are —
/// objects that resolve but cannot be downloaded.
///
/// This map is deliberately outside RAFT (see `CLAUDE.md`, "What Stays Outside
/// RAFT"): it maps to node *URLs*, which are deployment facts rather than
/// replicated metadata. It is still O(map) per call; folding replica locations
/// into `MetaStateMachine` would fix that, but needs a `Command` variant that
/// `AckReplica` cannot stand in for — see `plans/README.md`.
pub fn save_chunk_locations(
    data_dir: &Path,
    chunk_locations: &HashMap<String, Vec<String>>,
) -> anyhow::Result<()> {
    std::fs::create_dir_all(data_dir)?;
    let bytes = serde_json::to_vec(chunk_locations)?;

    let tmp_path = data_dir.join(LOCATIONS_TMP_FILE);
    let mut file = std::fs::File::create(&tmp_path)?;
    file.write_all(&bytes)?;
    file.sync_all()?;
    drop(file);
    std::fs::rename(&tmp_path, locations_path(data_dir))?;
    fsync_dir(data_dir)?;

    Ok(())
}

/// Loads the chunk-location map, or `None` if this deployment has not written
/// one yet (a fresh directory, or an upgrade from a v2 envelope).
pub fn load_chunk_locations(
    data_dir: &Path,
) -> anyhow::Result<Option<HashMap<String, Vec<String>>>> {
    let path = locations_path(data_dir);
    if !path.exists() {
        return Ok(None);
    }
    let bytes = std::fs::read(&path)?;
    Ok(Some(serde_json::from_slice(&bytes)?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use monoce_common::{Cid, cid::Codec};
    use monoce_raft::Command;
    use monoce_raft::command::{
        AllocateChunksCmd, ChunkAlloc, CommitManifestCmd, NamespaceMode, UpdateNamespaceCmd,
    };
    use uuid::Uuid;

    fn make_cid(s: &str) -> Cid {
        Cid::from_bytes(s.as_bytes(), Codec::Manifest)
    }

    #[test]
    fn load_returns_none_on_empty_dir() {
        let dir = tempfile::tempdir().unwrap();
        let loaded = load(dir.path()).unwrap();
        assert!(loaded.is_none());
    }

    #[test]
    fn save_then_load_roundtrips_chunk_locations() {
        let dir = tempfile::tempdir().unwrap();
        let meta = MetaStateMachine::default();

        let mut locations = HashMap::new();
        locations.insert(
            "aaaa".to_string(),
            vec!["http://127.0.0.1:9001".to_string()],
        );
        locations.insert(
            "bbbb".to_string(),
            vec![
                "http://127.0.0.1:9001".to_string(),
                "http://127.0.0.1:9002".to_string(),
            ],
        );

        save(dir.path(), &meta, &locations, 0).unwrap();
        let (_restored_meta, restored_locations, _) = load(dir.path()).unwrap().unwrap();

        assert_eq!(restored_locations, locations);
    }

    /// The gap this file closes: locations written between periodic snapshots
    /// must survive a crash on their own, without a `save` ever running.
    #[test]
    fn chunk_locations_are_durable_without_a_full_snapshot() {
        let dir = tempfile::tempdir().unwrap();
        let mut locations = HashMap::new();
        locations.insert("cafe".to_string(), vec!["http://127.0.0.1:9001".to_string()]);

        save_chunk_locations(dir.path(), &locations).unwrap();

        assert_eq!(load_chunk_locations(dir.path()).unwrap(), Some(locations));
        assert!(
            !snapshot_path(dir.path()).exists(),
            "no envelope was written, and none should be needed"
        );
    }

    #[test]
    fn load_chunk_locations_returns_none_on_a_fresh_dir() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(load_chunk_locations(dir.path()).unwrap(), None);
    }

    /// The exact SIGKILL case: locations were written, no envelope ever was.
    /// `load` must still surface them, or the RAFT log rebuilds a namespace
    /// pointing at chunks whose whereabouts are forgotten.
    #[test]
    fn load_returns_locations_even_with_no_envelope() {
        let dir = tempfile::tempdir().unwrap();
        let mut locations = HashMap::new();
        locations.insert("cafe".to_string(), vec!["http://127.0.0.1:9001".to_string()]);
        save_chunk_locations(dir.path(), &locations).unwrap();

        assert!(!snapshot_path(dir.path()).exists());
        let (_, loaded, index) = load(dir.path())
            .unwrap()
            .expect("a locations file alone is still recoverable state");
        assert_eq!(loaded, locations);
        assert_eq!(index, 0, "no snapshot means the whole log must replay");
    }

    /// The dedicated file is written on every change; the envelope's copy is
    /// only as fresh as the last periodic snapshot. The fresher one must win.
    #[test]
    fn the_dedicated_locations_file_beats_a_stale_envelope() {
        let dir = tempfile::tempdir().unwrap();
        let mut stale = HashMap::new();
        stale.insert("aaaa".to_string(), vec!["http://old".to_string()]);
        save(dir.path(), &MetaStateMachine::default(), &stale, 1).unwrap();

        let mut fresh = HashMap::new();
        fresh.insert("aaaa".to_string(), vec!["http://old".to_string()]);
        fresh.insert("bbbb".to_string(), vec!["http://new".to_string()]);
        save_chunk_locations(dir.path(), &fresh).unwrap();

        let (_, loaded, _) = load(dir.path()).unwrap().unwrap();
        assert_eq!(loaded, fresh, "the later, incrementally-written map must win");
    }

    /// A v2 envelope predates the dedicated file. Its embedded map is the only
    /// copy, so it must be used as the seed rather than dropped.
    #[test]
    fn load_seeds_locations_from_a_v2_envelope() {
        let dir = tempfile::tempdir().unwrap();
        let meta_bytes = MetaStateMachine::default().snapshot().unwrap();
        let v2 = serde_json::json!({
            "version": 2,
            "meta": meta_bytes,
            "chunk_locations": {"aaaa": ["http://127.0.0.1:9001"]},
            "last_applied_index": 12,
        });
        std::fs::write(snapshot_path(dir.path()), serde_json::to_vec(&v2).unwrap()).unwrap();

        let (_, locations, index) = load(dir.path()).unwrap().unwrap();
        assert_eq!(index, 12);
        assert_eq!(
            locations.get("aaaa"),
            Some(&vec!["http://127.0.0.1:9001".to_string()]),
            "a v2 envelope's locations must not be lost on upgrade"
        );
    }

    #[test]
    fn saving_locations_leaves_no_tmp_file_behind() {
        let dir = tempfile::tempdir().unwrap();
        save_chunk_locations(dir.path(), &HashMap::new()).unwrap();

        assert!(locations_path(dir.path()).exists());
        assert!(!dir.path().join(LOCATIONS_TMP_FILE).exists());
    }

    #[test]
    fn save_then_load_roundtrips_the_applied_index() {
        let dir = tempfile::tempdir().unwrap();
        save(dir.path(), &MetaStateMachine::default(), &HashMap::new(), 4321).unwrap();

        let (_, _, index) = load(dir.path()).unwrap().unwrap();
        assert_eq!(index, 4321, "recovery replays from here; a wrong value replays wrongly");
    }

    /// A file written by plan 005 predates the log entirely. It must still
    /// load, reporting index 0 so the whole log replays over it.
    #[test]
    fn load_accepts_a_v1_snapshot_as_covering_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let meta_bytes = MetaStateMachine::default().snapshot().unwrap();
        let v1 = serde_json::json!({
            "version": 1,
            "meta": meta_bytes,
            "chunk_locations": {"aaaa": ["http://127.0.0.1:9001"]},
        });
        std::fs::write(snapshot_path(dir.path()), serde_json::to_vec(&v1).unwrap()).unwrap();

        let (_, locations, index) = load(dir.path()).unwrap().unwrap();
        assert_eq!(index, 0, "a v1 file covers no log index");
        assert_eq!(locations.len(), 1, "and its payload must still be read");
    }

    #[test]
    fn save_then_load_roundtrips_namespace() {
        let dir = tempfile::tempdir().unwrap();
        let root_cid = make_cid("root-object");
        let chunk_cid = make_cid("chunk1");
        let session_id = Uuid::new_v4();

        // `UpdateNamespace` is skipped unless the object is already committed,
        // so drive the real allocate -> commit -> update sequence.
        let mut meta = MetaStateMachine::default();
        meta.apply(&Command::AllocateChunks(AllocateChunksCmd {
            cmd_id: Uuid::new_v4(),
            session_id,
            chunks: vec![ChunkAlloc { chunk_cid: chunk_cid.clone(), size: 1024 }],
            replication_factor: 2,
            ttl_ms: 60_000,
        }))
        .unwrap();
        meta.apply(&Command::CommitManifest(CommitManifestCmd {
            cmd_id: Uuid::new_v4(),
            session_id,
            root_cid: root_cid.clone(),
            size: 1024,
            chunk_count: 1,
            chunk_cids: vec![chunk_cid.clone()],
        }))
        .unwrap();
        meta.apply(&Command::UpdateNamespace(UpdateNamespaceCmd {
            cmd_id: Uuid::new_v4(),
            path: "/p/test.txt".to_string(),
            expected_version: None,
            new_root_cid: root_cid.clone(),
            mode: NamespaceMode::Put,
        }))
        .unwrap();

        save(dir.path(), &meta, &HashMap::new(), 3).unwrap();
        let (restored_meta, _, _) = load(dir.path()).unwrap().unwrap();

        let record = restored_meta
            .namespace_index
            .get("/p/test.txt")
            .expect("namespace entry should survive the roundtrip");
        assert_eq!(record.root_cid, root_cid);
        assert!(!record.deleted);

        // The object and chunk indexes must survive too, or the restored
        // namespace entry points at metadata the gateway cannot resolve.
        assert!(restored_meta.object_index.contains_key(&root_cid));
        assert!(restored_meta.chunk_map.get(&chunk_cid).is_some());
    }

    #[test]
    fn load_rejects_unknown_envelope_version() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            snapshot_path(dir.path()),
            br#"{"version":999,"meta":[],"chunk_locations":{}}"#,
        )
        .unwrap();

        assert!(load(dir.path()).is_err());
    }

    #[test]
    fn save_is_atomic_no_tmp_left_behind() {
        let dir = tempfile::tempdir().unwrap();
        save(dir.path(), &MetaStateMachine::default(), &HashMap::new(), 0).unwrap();

        assert!(snapshot_path(dir.path()).exists());
        assert!(!snapshot_tmp_path(dir.path()).exists());
    }
}
