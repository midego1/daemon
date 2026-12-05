//! Retention at a backup's destination: after an upload, the oldest of a
//! service's backups there beyond the number the machine keeps are removed.
//!
//! Only what this machine uploaded is ever touched: folders named like its
//! snapshots, directly under the service's own folder at the job's prefix,
//! whose manifest names this machine, that service and that snapshot; and
//! of those, only the files the manifest lists and the manifest itself.
//! The backup just uploaded is never removed, nor the newest one that
//! passed its check when the ones after it didn't, and nothing is when the
//! job doesn't say how many to keep.

use std::collections::BTreeMap;
use std::future::Future;

use daemon_capability::uploads::{is_file_name, is_snapshot_id, service_folder};
use daemon_jobs::Failure;

use crate::snapshot::Manifest;
use crate::verify::Outcome;

/// Where a destination keeps its objects, as much as retention needs.
pub trait ObjectStore {
    /// Every key that starts with `prefix`.
    fn list(&self, prefix: &str) -> impl Future<Output = Result<Vec<String>, Failure>> + Send;
    fn get(&self, key: &str) -> impl Future<Output = Result<Vec<u8>, Failure>> + Send;
    fn delete(&self, key: &str) -> impl Future<Output = Result<(), Failure>> + Send;
}

impl ObjectStore for crate::remote::S3Store<'_> {
    async fn list(&self, prefix: &str) -> Result<Vec<String>, Failure> {
        self.list_keys(prefix).await
    }

    async fn get(&self, key: &str) -> Result<Vec<u8>, Failure> {
        self.get_object(key).await
    }

    async fn delete(&self, key: &str) -> Result<(), Failure> {
        self.delete_object(key).await
    }
}

/// Writes each removal down before it happens, and how it went after: the
/// actions log, in the daemon.
pub trait Ledger {
    type Entry;
    /// Called before `key` is removed; an error leaves it, and everything
    /// after it, where it is.
    fn before(&self, key: &str) -> Result<Self::Entry, Failure>;
    fn after(&self, entry: Self::Entry, result: &Result<(), Failure>);
}

/// What a pass removed and what it left alone.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Pruned {
    /// Snapshots removed, oldest first.
    pub removed: Vec<String>,
    /// Folders that looked like old backups but that this machine didn't
    /// upload for this service, or can't tell, with why.
    pub left: Vec<String>,
    /// The newest backup that passed its check, kept beyond the number
    /// because none after it did.
    pub kept_good: Option<String>,
}

/// Where a service's backups go at a destination: under the prefix, in a
/// folder named after the service, one folder per snapshot.
pub fn object_base(prefix: &str, service: &str, snapshot: &str) -> String {
    [prefix.trim_matches('/'), &service_folder(service), snapshot]
        .into_iter()
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join("/")
}

/// The snapshot folders under `folder` (ending in `/`) other than
/// `current`, newest first by the time in their names. A folder holding
/// anything but plain files, or no manifest, isn't one.
pub fn candidates(keys: &[String], folder: &str, current: &str) -> Vec<String> {
    let mut folders: BTreeMap<&str, (bool, bool)> = BTreeMap::new();
    for key in keys {
        let Some(rest) = key.strip_prefix(folder) else {
            continue;
        };
        let Some((id, name)) = rest.split_once('/') else {
            continue;
        };
        if !is_snapshot_id(id) {
            continue;
        }
        let (manifest, foreign) = folders.entry(id).or_default();
        *manifest |= name == "manifest.json";
        *foreign |= !is_file_name(name);
    }

    let mut ours: Vec<String> = folders
        .into_iter()
        .filter(|(id, (manifest, foreign))| *manifest && !*foreign && *id != current)
        .map(|(id, _)| id.to_string())
        .collect();
    ours.sort_by_key(|id| std::cmp::Reverse((taken_at(id), id.clone())));
    ours
}

fn taken_at(id: &str) -> u64 {
    id.split_once('-')
        .and_then(|(t, _)| t.parse().ok())
        .unwrap_or(0)
}

/// A snapshot folder this machine uploaded for the service.
struct Own {
    /// Its files that are there, then its manifest.
    keys: Vec<String>,
    /// Whether every file its manifest lists is there: one an earlier pass
    /// cut short isn't a backup to count as kept.
    whole: bool,
    /// Whether it passed its check, or was uploaded before backups were
    /// checked: whether it can stand in for the ones removed after it.
    good: bool,
}

/// The keys of a snapshot folder this machine uploaded for `service`, from
/// its manifest. Why not, when it isn't one.
fn own_keys(
    manifest: &[u8],
    machine: &str,
    service: &str,
    id: &str,
    dir: &str,
    listed: &[String],
) -> Result<Own, String> {
    let manifest: Manifest =
        serde_json::from_slice(manifest).map_err(|_| "its manifest can't be read".to_string())?;
    if manifest.id != id || manifest.service != service {
        return Err("its manifest is for another backup".into());
    }
    match manifest.machine.as_deref() {
        Some(m) if m == machine => {}
        Some(_) => return Err("another machine uploaded it".into()),
        None => return Err("it was uploaded before backups named their machine".into()),
    }
    // Kept apart on the machine; never uploaded today, and not counted here.
    if manifest.reason == crate::PRE_DEPLOY {
        return Err("it's a pre-deploy snapshot".into());
    }
    if manifest.files.iter().any(|f| !is_file_name(&f.name)) {
        return Err("its manifest names files outside it".into());
    }
    let manifest_key = format!("{dir}manifest.json");
    let mut files: Vec<String> = manifest
        .files
        .iter()
        .map(|f| format!("{dir}{}", f.name))
        .filter(|k| *k != manifest_key)
        .collect();
    files.sort();
    files.dedup();
    let whole = files.iter().all(|k| listed.contains(k));
    let mut keys: Vec<String> = files.into_iter().filter(|k| listed.contains(k)).collect();
    keys.push(manifest_key);
    Ok(Own {
        keys,
        whole,
        good: manifest.good(),
    })
}

/// How many of this machine's backups of a service a destination keeps:
/// the job's `destination_keep`, or without one its `keep` (as panels from
/// before the two could differ meant it), between [`crate::MIN_KEEP`] and
/// [`crate::MAX_KEEP`]. None when the panel sent neither: nothing is
/// removed there.
pub fn kept_at_destination(keep: Option<usize>, destination_keep: Option<usize>) -> Option<usize> {
    destination_keep
        .or(keep)
        .map(|k| k.clamp(crate::MIN_KEEP, crate::MAX_KEEP))
}

/// After an upload: with the number from [`kept_at_destination`], [`prune_after`] the backup
/// just sent, which `checked` says how its check went. Without a number,
/// nothing is listed or removed, and None.
#[allow(clippy::too_many_arguments)]
pub async fn after_upload<S: ObjectStore + Sync, L: Ledger + Sync>(
    store: &S,
    ledger: &L,
    machine: &str,
    service: &str,
    base: &str,
    current: &str,
    keep: Option<usize>,
    checked: Outcome,
) -> Option<Result<Pruned, Failure>> {
    let keep = keep?;
    Some(
        prune_after(
            store,
            ledger,
            machine,
            service,
            base,
            current,
            keep,
            checked == Outcome::Passed,
        )
        .await,
    )
}

/// [`prune_after`] a backup that passed its check.
pub async fn prune<S: ObjectStore + Sync, L: Ledger + Sync>(
    store: &S,
    ledger: &L,
    machine: &str,
    service: &str,
    base: &str,
    current: &str,
    keep: usize,
) -> Result<Pruned, Failure> {
    prune_after(store, ledger, machine, service, base, current, keep, true).await
}

/// Removes the oldest of `service`'s backups this `machine` uploaded under
/// `base` (its folder at the destination, from [`object_base`] with no
/// snapshot) beyond `keep`, counting `current` as one kept whether the
/// listing shows it yet or not, and never removing it. Each snapshot's
/// files go first and its manifest last, so one cut short is found and
/// finished the next time.
///
/// Unless `current` passed its check, or one within the number did, the
/// newest one beyond it that passed (or predates checks) is kept too, so
/// backups that don't pass never push out the last good one, and there's
/// at most one more than the number.
#[allow(clippy::too_many_arguments)]
pub async fn prune_after<S: ObjectStore + Sync, L: Ledger + Sync>(
    store: &S,
    ledger: &L,
    machine: &str,
    service: &str,
    base: &str,
    current: &str,
    keep: usize,
    current_passed: bool,
) -> Result<Pruned, Failure> {
    let keep = keep.clamp(crate::MIN_KEEP, crate::MAX_KEEP);
    let folder = format!("{base}/");
    let listed = store.list(&folder).await?;
    let mut pruned = Pruned::default();

    // Every folder's manifest is read, newest first, so only this machine's
    // backups of this service count toward the number kept: other machines
    // sharing the prefix, or services whose names give the same folder,
    // don't crowd them out, and aren't removed.
    let mut kept = 1;
    let mut want_good = !current_passed;
    let mut old = Vec::new();
    for id in candidates(&listed, &folder, current) {
        let dir = format!("{folder}{id}/");
        let manifest = store.get(&format!("{dir}manifest.json")).await?;
        match own_keys(&manifest, machine, service, &id, &dir, &listed) {
            Err(why) => pruned.left.push(format!("{dir}: {why}")),
            Ok(own) if own.whole && kept < keep => {
                kept += 1;
                want_good &= !own.good;
            }
            Ok(own) if own.whole && own.good && want_good => {
                want_good = false;
                pruned.kept_good = Some(id);
            }
            Ok(own) => old.push((id, own.keys)),
        }
    }

    for (id, keys) in old.into_iter().rev() {
        for key in keys {
            let entry = ledger.before(&key)?;
            let result = store.delete(&key).await;
            ledger.after(entry, &result);
            result?;
        }
        pruned.removed.push(id);
    }

    Ok(pruned)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::Mutex;

    use super::*;
    use crate::snapshot::ManifestFile;

    /// An S3 bucket in memory, which records what was asked of it.
    #[derive(Default)]
    struct FakeS3 {
        objects: Mutex<BTreeMap<String, Vec<u8>>>,
        deleted: Mutex<Vec<String>>,
        fail_delete: Option<String>,
        /// Every list and get asked of it.
        reads: Mutex<usize>,
    }

    impl FakeS3 {
        fn put(&self, key: &str, body: impl Into<Vec<u8>>) {
            self.objects.lock().unwrap().insert(key.into(), body.into());
        }

        /// A backup as `backup_to` on machine m1 uploads it.
        fn backup(&self, base: &str, service: &str, id: &str, files: &[&str]) {
            self.backup_by(Some("m1"), base, service, id, files);
        }

        /// A backup uploaded by `machine`, or by a daemon from before
        /// manifests named their machine.
        fn backup_by(
            &self,
            machine: Option<&str>,
            base: &str,
            service: &str,
            id: &str,
            files: &[&str],
        ) {
            self.backup_checked(machine, base, service, id, files, None);
        }

        /// A backup whose check went as `checked`, or from before checks.
        fn backup_checked(
            &self,
            machine: Option<&str>,
            base: &str,
            service: &str,
            id: &str,
            files: &[&str],
            checked: Option<Outcome>,
        ) {
            let manifest = Manifest {
                service: service.into(),
                id: id.into(),
                created_at: taken_at(id) as i64,
                reason: "scheduled".into(),
                strategy: "pg_dumpall".into(),
                files: files
                    .iter()
                    .map(|name| ManifestFile {
                        name: name.to_string(),
                        bytes: 1,
                        sha256: "00".into(),
                    })
                    .collect(),
                total_bytes: files.len() as u64,
                uploaded_to: Some(format!("s3://bucket/{base}/{id}")),
                machine: machine.map(String::from),
                checked,
            };
            for name in files {
                self.put(&format!("{base}/{id}/{name}"), "data");
            }
            self.put(
                &format!("{base}/{id}/manifest.json"),
                serde_json::to_vec(&manifest).unwrap(),
            );
        }

        fn keys(&self) -> Vec<String> {
            self.objects.lock().unwrap().keys().cloned().collect()
        }
    }

    impl ObjectStore for FakeS3 {
        async fn list(&self, prefix: &str) -> Result<Vec<String>, Failure> {
            *self.reads.lock().unwrap() += 1;
            Ok(self
                .keys()
                .into_iter()
                .filter(|k| k.starts_with(prefix))
                .collect())
        }

        async fn get(&self, key: &str) -> Result<Vec<u8>, Failure> {
            *self.reads.lock().unwrap() += 1;
            self.objects
                .lock()
                .unwrap()
                .get(key)
                .cloned()
                .ok_or_else(|| Failure::new("storage", "storage answered HTTP 404"))
        }

        async fn delete(&self, key: &str) -> Result<(), Failure> {
            if self.fail_delete.as_deref() == Some(key) {
                return Err(Failure::new("storage", "storage answered HTTP 403"));
            }
            self.objects.lock().unwrap().remove(key);
            self.deleted.lock().unwrap().push(key.into());
            Ok(())
        }
    }

    /// The actions log, as lines: "would remove <key>" before, and how it
    /// went after.
    #[derive(Default)]
    struct Lines {
        lines: Mutex<Vec<String>>,
        refuse: bool,
    }

    impl Ledger for Lines {
        type Entry = String;

        fn before(&self, key: &str) -> Result<String, Failure> {
            if self.refuse {
                self.lines.lock().unwrap().push(format!("refused {key}"));
                return Err(Failure::new("prune", "machine is in read-only mode"));
            }
            self.lines.lock().unwrap().push(format!("remove {key}"));
            Ok(key.into())
        }

        fn after(&self, key: String, result: &Result<(), Failure>) {
            let word = if result.is_ok() { "removed" } else { "failed" };
            self.lines.lock().unwrap().push(format!("{word} {key}"));
        }
    }

    const BASE: &str = "acme/web-1/postgres";

    fn bucket_with(ids: &[&str]) -> FakeS3 {
        let s3 = FakeS3::default();
        for id in ids {
            s3.backup(BASE, "postgres", id, &["postgres.sql"]);
        }
        s3
    }

    #[tokio::test]
    async fn removes_the_oldest_beyond_the_number_kept_and_never_the_new_one() {
        let s3 = bucket_with(&[
            "100-scheduled",
            "200-scheduled",
            "300-manual",
            "400-scheduled",
        ]);
        let ledger = Lines::default();

        let pruned = prune(&s3, &ledger, "m1", "postgres", BASE, "400-scheduled", 2)
            .await
            .unwrap();

        assert_eq!(pruned.removed, vec!["100-scheduled", "200-scheduled"]);
        assert_eq!(
            s3.keys(),
            vec![
                "acme/web-1/postgres/300-manual/manifest.json",
                "acme/web-1/postgres/300-manual/postgres.sql",
                "acme/web-1/postgres/400-scheduled/manifest.json",
                "acme/web-1/postgres/400-scheduled/postgres.sql",
            ]
        );
        // Each key is written down before it goes, its manifest last.
        assert_eq!(
            ledger.lines.lock().unwrap()[..4],
            [
                "remove acme/web-1/postgres/100-scheduled/postgres.sql",
                "removed acme/web-1/postgres/100-scheduled/postgres.sql",
                "remove acme/web-1/postgres/100-scheduled/manifest.json",
                "removed acme/web-1/postgres/100-scheduled/manifest.json",
            ]
        );
    }

    #[tokio::test]
    async fn the_new_backup_counts_even_before_the_listing_shows_it() {
        let s3 = bucket_with(&["100-scheduled", "200-scheduled", "300-scheduled"]);

        let pruned = prune(
            &s3,
            &Lines::default(),
            "m1",
            "postgres",
            BASE,
            "400-scheduled",
            2,
        )
        .await
        .unwrap();

        assert_eq!(pruned.removed, vec!["100-scheduled", "200-scheduled"]);
    }

    #[tokio::test]
    async fn the_new_backup_is_kept_even_when_its_clock_was_behind() {
        let s3 = bucket_with(&["100-scheduled", "500-scheduled", "600-scheduled"]);

        prune(
            &s3,
            &Lines::default(),
            "m1",
            "postgres",
            BASE,
            "100-scheduled",
            2,
        )
        .await
        .unwrap();

        assert!(s3
            .keys()
            .contains(&"acme/web-1/postgres/100-scheduled/manifest.json".to_string()));
        assert!(!s3
            .keys()
            .contains(&"acme/web-1/postgres/500-scheduled/manifest.json".to_string()));
    }

    #[tokio::test]
    async fn leaves_everything_it_did_not_write() {
        let s3 = bucket_with(&["100-scheduled", "200-scheduled", "300-scheduled"]);
        // Someone else's files, beside, inside and above the backups.
        let theirs = [
            "acme/web-1/postgres/notes.txt",
            "acme/web-1/postgres/100-scheduled/README",
            "acme/web-1/postgres/old-dumps/manifest.json",
            "acme/web-1/postgres/50-scheduled/postgres.sql",
            "acme/web-1/postgres-old/10-scheduled/manifest.json",
            "acme/web-1/redis/10-scheduled/manifest.json",
            "acme/web-1/10-scheduled/manifest.json",
            "other/acme/web-1/postgres/10-scheduled/manifest.json",
        ];
        for key in theirs {
            s3.put(key, "theirs");
        }
        // A snapshot-shaped folder with something nested in it.
        s3.backup(BASE, "postgres", "60-scheduled", &["postgres.sql"]);
        s3.put("acme/web-1/postgres/60-scheduled/sub/file", "theirs");
        // A folder whose manifest is for another service.
        s3.backup(BASE, "mysql", "70-scheduled", &["mysql.sql"]);

        let pruned = prune(
            &s3,
            &Lines::default(),
            "m1",
            "postgres",
            BASE,
            "300-scheduled",
            2,
        )
        .await
        .unwrap();

        assert_eq!(pruned.removed, vec!["100-scheduled"]);
        assert_eq!(pruned.left.len(), 1, "{:?}", pruned.left);
        let keys = s3.keys();
        for key in theirs {
            assert!(keys.contains(&key.to_string()), "{key} was removed");
        }
        assert!(keys.contains(&"acme/web-1/postgres/60-scheduled/postgres.sql".to_string()));
        assert!(keys.contains(&"acme/web-1/postgres/70-scheduled/mysql.sql".to_string()));
        // The README in a backup's folder isn't in its manifest, so it stays.
        assert!(!keys.contains(&"acme/web-1/postgres/100-scheduled/postgres.sql".to_string()));
        assert!(s3
            .deleted
            .lock()
            .unwrap()
            .iter()
            .all(|k| k.starts_with("acme/web-1/postgres/100-scheduled/")));
    }

    #[tokio::test]
    async fn services_sharing_a_folder_each_keep_their_own_number() {
        // "web app" and "web-app" both upload into web-app/.
        let s3 = FakeS3::default();
        for (n, service) in [
            (1, "web app"),
            (2, "web-app"),
            (3, "web app"),
            (4, "web-app"),
        ] {
            s3.backup(
                "p/web-app",
                service,
                &format!("{n}00-scheduled"),
                &["files.tar.gz"],
            );
        }
        s3.backup("p/web-app", "web app", "500-scheduled", &["files.tar.gz"]);

        let pruned = prune(
            &s3,
            &Lines::default(),
            "m1",
            "web app",
            "p/web-app",
            "500-scheduled",
            2,
        )
        .await
        .unwrap();

        assert_eq!(pruned.removed, vec!["100-scheduled"]);
        assert_eq!(pruned.left.len(), 2);
        let keys = s3.keys();
        for id in ["200", "300", "400", "500"] {
            assert!(keys.contains(&format!("p/web-app/{id}-scheduled/manifest.json")));
        }
    }

    #[tokio::test]
    async fn a_manifest_naming_paths_outside_its_folder_removes_nothing() {
        let s3 = bucket_with(&["200-scheduled", "300-scheduled"]);
        s3.put("acme/web-1/important.sql", "theirs");
        s3.backup(BASE, "postgres", "100-scheduled", &["../../important.sql"]);
        // The listing has only plain names in the folder, so make that true.
        s3.objects
            .lock()
            .unwrap()
            .remove("acme/web-1/postgres/100-scheduled/../../important.sql");

        let pruned = prune(
            &s3,
            &Lines::default(),
            "m1",
            "postgres",
            BASE,
            "300-scheduled",
            2,
        )
        .await
        .unwrap();

        assert!(pruned.removed.is_empty());
        assert!(s3.deleted.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn nothing_goes_when_the_log_refuses() {
        let s3 = bucket_with(&["100-scheduled", "200-scheduled", "300-scheduled"]);
        let ledger = Lines {
            refuse: true,
            ..Default::default()
        };

        let failed = prune(&s3, &ledger, "m1", "postgres", BASE, "300-scheduled", 2)
            .await
            .unwrap_err();

        assert!(failed.message.contains("read-only"));
        assert!(s3.deleted.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_failed_removal_stops_and_keeps_the_manifest_to_finish_later() {
        let mut s3 = bucket_with(&["100-scheduled", "200-scheduled", "300-scheduled"]);
        s3.fail_delete = Some("acme/web-1/postgres/100-scheduled/postgres.sql".into());
        let ledger = Lines::default();

        assert!(
            prune(&s3, &ledger, "m1", "postgres", BASE, "300-scheduled", 2)
                .await
                .is_err()
        );
        assert!(s3.deleted.lock().unwrap().is_empty());
        assert!(ledger
            .lines
            .lock()
            .unwrap()
            .contains(&"failed acme/web-1/postgres/100-scheduled/postgres.sql".to_string()));
    }

    #[tokio::test]
    async fn a_folder_cut_short_is_finished_next_time() {
        let s3 = bucket_with(&["100-scheduled", "200-scheduled", "300-scheduled"]);
        s3.objects
            .lock()
            .unwrap()
            .remove("acme/web-1/postgres/100-scheduled/postgres.sql");

        let pruned = prune(
            &s3,
            &Lines::default(),
            "m1",
            "postgres",
            BASE,
            "300-scheduled",
            2,
        )
        .await
        .unwrap();

        assert_eq!(pruned.removed, vec!["100-scheduled"]);
        assert_eq!(
            *s3.deleted.lock().unwrap(),
            vec!["acme/web-1/postgres/100-scheduled/manifest.json"]
        );
    }

    #[tokio::test]
    async fn never_fewer_than_two() {
        let s3 = bucket_with(&["100-scheduled", "200-scheduled", "300-scheduled"]);

        let pruned = prune(
            &s3,
            &Lines::default(),
            "m1",
            "postgres",
            BASE,
            "300-scheduled",
            0,
        )
        .await
        .unwrap();

        assert_eq!(pruned.removed, vec!["100-scheduled"]);
    }

    #[tokio::test]
    async fn other_machines_sharing_the_prefix_keep_their_backups() {
        // Two machines each run a "postgres" and upload to the same place.
        let s3 = FakeS3::default();
        for (n, machine) in [
            (1, "m1"),
            (2, "m2"),
            (3, "m1"),
            (4, "m2"),
            (5, "m1"),
            (6, "m2"),
        ] {
            s3.backup_by(
                Some(machine),
                BASE,
                "postgres",
                &format!("{n}00-scheduled"),
                &["postgres.sql"],
            );
        }

        let pruned = prune(
            &s3,
            &Lines::default(),
            "m1",
            "postgres",
            BASE,
            "500-scheduled",
            2,
        )
        .await
        .unwrap();

        assert_eq!(pruned.removed, vec!["100-scheduled"]);
        assert_eq!(
            pruned.left,
            ["600", "400", "200"]
                .map(|n| format!("{BASE}/{n}-scheduled/: another machine uploaded it"))
        );
        assert!(s3
            .deleted
            .lock()
            .unwrap()
            .iter()
            .all(|k| k.starts_with(&format!("{BASE}/100-scheduled/"))));
    }

    #[tokio::test]
    async fn backups_uploaded_before_manifests_named_their_machine_are_never_removed() {
        let s3 = FakeS3::default();
        for id in ["100-scheduled", "200-scheduled", "300-scheduled"] {
            s3.backup_by(None, BASE, "postgres", id, &["postgres.sql"]);
        }
        s3.backup(BASE, "postgres", "400-scheduled", &["postgres.sql"]);

        let pruned = prune(
            &s3,
            &Lines::default(),
            "m1",
            "postgres",
            BASE,
            "400-scheduled",
            2,
        )
        .await
        .unwrap();

        assert!(pruned.removed.is_empty());
        assert_eq!(pruned.left.len(), 3);
        assert!(pruned.left[0].ends_with("uploaded before backups named their machine"));
        assert!(s3.deleted.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn without_a_number_nothing_is_even_listed() {
        let s3 = bucket_with(&["100-scheduled", "200-scheduled", "300-scheduled"]);
        let ledger = Lines::default();

        let pruned = after_upload(
            &s3,
            &ledger,
            "m1",
            "postgres",
            BASE,
            "300-scheduled",
            None,
            Outcome::Passed,
        )
        .await;

        assert!(pruned.is_none());
        assert_eq!(*s3.reads.lock().unwrap(), 0);
        assert!(s3.deleted.lock().unwrap().is_empty());
        assert!(ledger.lines.lock().unwrap().is_empty());

        let pruned = after_upload(
            &s3,
            &ledger,
            "m1",
            "postgres",
            BASE,
            "300-scheduled",
            Some(2),
            Outcome::Passed,
        )
        .await;
        assert_eq!(pruned.unwrap().unwrap().removed, vec!["100-scheduled"]);
    }

    #[tokio::test]
    async fn backups_that_dont_pass_never_push_out_the_newest_good_one() {
        let s3 = FakeS3::default();
        let ledger = Lines::default();
        let upload = |id: &'static str, checked: Outcome| {
            s3.backup_checked(
                Some("m1"),
                BASE,
                "postgres",
                id,
                &["postgres.sql"],
                Some(checked),
            );
            after_upload(&s3, &ledger, "m1", "postgres", BASE, id, Some(2), checked)
        };
        let snapshots = || {
            let mut ids: Vec<String> = s3
                .keys()
                .iter()
                .filter_map(|k| k.strip_suffix("/manifest.json"))
                .filter_map(|k| k.rsplit('/').next())
                .map(String::from)
                .collect();
            ids.sort();
            ids
        };

        upload("100-scheduled", Outcome::Passed).await;
        let pruned = upload("200-scheduled", Outcome::Failed).await;
        assert_eq!(pruned.unwrap().unwrap(), Pruned::default());

        for (id, checked, gone) in [
            ("300-scheduled", Outcome::NotChecked, None),
            ("400-scheduled", Outcome::Failed, Some("200-scheduled")),
            ("500-scheduled", Outcome::NotChecked, Some("300-scheduled")),
        ] {
            let pruned = upload(id, checked).await.unwrap().unwrap();
            assert_eq!(pruned.kept_good.as_deref(), Some("100-scheduled"), "{id}");
            assert_eq!(
                pruned.removed,
                gone.into_iter().map(String::from).collect::<Vec<_>>()
            );
            let left = snapshots();
            assert_eq!(left.len(), 3, "at most one more than the number: {left:?}");
            assert_eq!(left[0], "100-scheduled");
        }

        // One that passed lets the old good one go, back to the number.
        let pruned = upload("600-scheduled", Outcome::Passed)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(pruned.kept_good, None);
        assert_eq!(pruned.removed, vec!["100-scheduled", "400-scheduled"]);
        assert_eq!(snapshots(), vec!["500-scheduled", "600-scheduled"]);
    }

    #[tokio::test]
    async fn a_folder_an_earlier_pass_cut_short_isnt_counted_as_kept() {
        let s3 = bucket_with(&["100-scheduled", "200-scheduled", "300-scheduled"]);
        // 200's dump went, its manifest didn't; then the number went up.
        s3.objects
            .lock()
            .unwrap()
            .remove(&format!("{BASE}/200-scheduled/postgres.sql"));

        let pruned = prune(
            &s3,
            &Lines::default(),
            "m1",
            "postgres",
            BASE,
            "300-scheduled",
            3,
        )
        .await
        .unwrap();

        // 100 is whole and kept; 200 is only a manifest, and goes.
        assert_eq!(pruned.removed, vec!["200-scheduled"]);
        assert!(s3
            .keys()
            .contains(&format!("{BASE}/100-scheduled/postgres.sql")));
    }

    #[test]
    fn the_destination_keeps_its_own_number_or_else_the_machine_s() {
        assert_eq!(kept_at_destination(Some(7), Some(30)), Some(30));
        assert_eq!(kept_at_destination(Some(30), Some(7)), Some(7));
        assert_eq!(kept_at_destination(Some(7), None), Some(7), "older panels");
        assert_eq!(kept_at_destination(None, Some(5)), Some(5));
        assert_eq!(kept_at_destination(None, None), None);
        // The same bounds as the machine's number.
        assert_eq!(kept_at_destination(Some(7), Some(0)), Some(crate::MIN_KEEP));
        assert_eq!(kept_at_destination(Some(7), Some(1)), Some(crate::MIN_KEEP));
        assert_eq!(
            kept_at_destination(Some(7), Some(500)),
            Some(crate::MAX_KEEP)
        );
        assert_eq!(kept_at_destination(Some(500), None), Some(crate::MAX_KEEP));
    }

    #[tokio::test]
    async fn the_destination_s_number_is_used_there_instead_of_the_machine_s() {
        let ids = [
            "100-scheduled",
            "200-scheduled",
            "300-scheduled",
            "400-scheduled",
            "500-scheduled",
        ];
        let after = |keep, destination_keep| {
            let s3 = bucket_with(&ids);
            async move {
                after_upload(
                    &s3,
                    &Lines::default(),
                    "m1",
                    "postgres",
                    BASE,
                    "500-scheduled",
                    kept_at_destination(keep, destination_keep),
                    Outcome::Passed,
                )
                .await
                .unwrap()
                .unwrap()
                .removed
            }
        };

        // The machine keeps 2, the destination 4.
        assert_eq!(after(Some(2), Some(4)).await, vec!["100-scheduled"]);
        // And fewer there than on the machine.
        assert_eq!(
            after(Some(4), Some(2)).await,
            vec!["100-scheduled", "200-scheduled", "300-scheduled"]
        );
        // Without one, the machine's number, as before.
        assert_eq!(
            after(Some(2), None).await,
            vec!["100-scheduled", "200-scheduled", "300-scheduled"]
        );
    }

    #[tokio::test]
    async fn the_newest_good_one_is_kept_beyond_the_destination_s_number() {
        let s3 = FakeS3::default();
        let ledger = Lines::default();
        // The machine keeps 2, the destination 3.
        let at_destination = kept_at_destination(Some(2), Some(3));
        let upload = |id: &'static str, checked: Outcome| {
            s3.backup_checked(
                Some("m1"),
                BASE,
                "postgres",
                id,
                &["postgres.sql"],
                Some(checked),
            );
            after_upload(
                &s3,
                &ledger,
                "m1",
                "postgres",
                BASE,
                id,
                at_destination,
                checked,
            )
        };

        upload("100-scheduled", Outcome::Passed).await;
        upload("200-scheduled", Outcome::Failed).await;
        let pruned = upload("300-scheduled", Outcome::Failed)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(pruned, Pruned::default(), "3 is within the number");

        let pruned = upload("400-scheduled", Outcome::Failed)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(pruned.kept_good.as_deref(), Some("100-scheduled"));
        assert!(
            pruned.removed.is_empty(),
            "at most one more than the number"
        );

        let pruned = upload("500-scheduled", Outcome::NotChecked)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(pruned.kept_good.as_deref(), Some("100-scheduled"));
        assert_eq!(pruned.removed, vec!["200-scheduled"]);

        let pruned = upload("600-scheduled", Outcome::Passed)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(pruned.kept_good, None);
        assert_eq!(pruned.removed, vec!["100-scheduled", "300-scheduled"]);
    }

    #[tokio::test]
    async fn pre_deploy_snapshots_are_left_alone() {
        let s3 = bucket_with(&["100-scheduled", "200-scheduled", "300-scheduled"]);
        let key = format!("{BASE}/50-predeploy/manifest.json");
        s3.backup(BASE, "postgres", "50-predeploy", &["postgres.sql"]);
        let mut manifest: Manifest =
            serde_json::from_slice(&s3.objects.lock().unwrap()[&key]).unwrap();
        manifest.reason = crate::PRE_DEPLOY.into();
        s3.put(&key, serde_json::to_vec(&manifest).unwrap());

        let pruned = prune(
            &s3,
            &Lines::default(),
            "m1",
            "postgres",
            BASE,
            "300-scheduled",
            2,
        )
        .await
        .unwrap();

        assert_eq!(pruned.removed, vec!["100-scheduled"]);
        assert!(s3.keys().contains(&key));
    }

    #[test]
    fn objects_go_under_the_prefix_service_and_snapshot() {
        assert_eq!(
            object_base("/workspace/machine/", "serveros-mc", "1700-daily"),
            "workspace/machine/serveros-mc/1700-daily"
        );
        assert_eq!(object_base("", "a b", "1"), "a-b/1");
        assert_eq!(object_base("p", "a b", ""), "p/a-b");
    }
}
