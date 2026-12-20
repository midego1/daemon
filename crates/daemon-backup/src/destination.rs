//! Retention at an S3 destination: after `backup_to` sends a backup there,
//! the oldest of the service's backups there beyond the number the job
//! sent as `destination_keep` are removed.
//!
//! Only this machine's backups of this service count, or are touched:
//! snapshot folders in the service's folder under the job's prefix whose
//! manifest names this machine, this service and that snapshot. Of those,
//! only the files the manifest lists go, and then the manifest. Everything
//! is listed and read first, and the whole set decided, before anything is
//! deleted; when listing or reading fails, nothing is.
//!
//! The last good backup there (#69) is never removed, however many newer
//! ones failed their check: it stays as one more than the number.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::future::Future;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use daemon_capability::uploads::{folder, is_file_name, is_snapshot_id};
use tokio::time::Instant;

use crate::remote::{list_all, S3Store};
use crate::retention;
use crate::snapshot::{taken_order, Manifest};

/// The fewest backups a destination can be asked to keep. The destination's
/// own range, the same as the machine's today but not tied to it.
pub const MIN_KEEP: usize = 2;

/// The most.
pub const MAX_KEEP: usize = 90;

/// The longest one request may take.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(60);

/// Less time than this before the pass must stop, and it starts no more
/// requests.
const LAST_REQUEST: Duration = Duration::from_secs(1);

/// Where a destination keeps its objects, as much as retention needs.
pub trait Store {
    /// Every key that starts with `prefix`.
    fn list(
        &self,
        prefix: &str,
        timeout: Duration,
    ) -> impl Future<Output = Result<Vec<String>, String>> + Send;
    /// An object's body, or None when there's no such key.
    fn get(
        &self,
        key: &str,
        timeout: Duration,
    ) -> impl Future<Output = Result<Option<Vec<u8>>, String>> + Send;
    fn delete(
        &self,
        key: &str,
        timeout: Duration,
    ) -> impl Future<Output = Result<(), String>> + Send;
}

impl Store for S3Store<'_> {
    async fn list(&self, prefix: &str, timeout: Duration) -> Result<Vec<String>, String> {
        list_all(prefix, |token| async move {
            self.list_page(prefix, token.as_deref(), timeout).await
        })
        .await
    }

    async fn get(&self, key: &str, timeout: Duration) -> Result<Option<Vec<u8>>, String> {
        S3Store::get(self, key, timeout).await
    }

    async fn delete(&self, key: &str, timeout: Duration) -> Result<(), String> {
        S3Store::delete(self, key, timeout).await
    }
}

/// Writes each removal down before it happens, and how it went after: in
/// the daemon, the capability broker and actions.log.
pub trait Ledger {
    type Entry;
    /// Called before `key` is removed. An error (a refusal) leaves it, and
    /// everything after it, where it is.
    fn before(&self, key: &str) -> Result<Self::Entry, String>;
    fn after(&self, entry: Self::Entry, result: &Result<(), String>);
}

/// One removal pass, after a backup of `service` was sent.
pub struct Pass<'a> {
    /// The id this machine was enrolled with, as its manifests name it.
    pub machine: &'a str,
    pub service: &'a str,
    /// The job's prefix.
    pub prefix: &'a str,
    /// The snapshot just sent. It counts by when it was taken, like any
    /// other, but is never removed.
    pub sent: &'a str,
    /// How many of this machine's backups of the service are kept there.
    pub keep: usize,
    /// Never removed whatever their age, though they count: snapshots other
    /// jobs of this service are still sending or about to prune for.
    pub also_keep: HashSet<String>,
    /// When the pass must have stopped, to end within the job's time limit.
    pub stop_by: Instant,
    /// The job's cancel signal: no request starts once it's set.
    pub cancel: tokio::sync::watch::Receiver<bool>,
}

/// What a pass did.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Pruned {
    /// Snapshots removed, oldest first.
    pub removed: Vec<String>,
    /// Why the pass stopped before it was done, or never started.
    pub failed: Option<String>,
    /// The last good backup there, when it was kept beyond the number.
    pub kept_last_good: Option<String>,
}

/// A snapshot folder of this machine's, with its manifest.
struct Own {
    manifest: Manifest,
    /// Its files that are listed, then its manifest: what removing it deletes.
    keys: Vec<String>,
    /// Whether every file its manifest lists is there. One a pass that was
    /// cut short left isn't a backup to count as kept, nor the last good one.
    whole: bool,
}

/// Runs a pass: lists, reads every manifest, decides, then removes the
/// snapshots beyond the number kept, oldest first, each one's files first
/// and its manifest last, so a pass cut short is finished by the next.
pub async fn prune<S: Store + Sync, L: Ledger + Sync>(
    store: &S,
    ledger: &L,
    pass: &Pass<'_>,
) -> Pruned {
    let mut pruned = Pruned::default();
    if let Err(why) = remove(store, ledger, pass, &mut pruned).await {
        pruned.failed = Some(why);
    }
    pruned
}

async fn remove<S: Store + Sync, L: Ledger + Sync>(
    store: &S,
    ledger: &L,
    pass: &Pass<'_>,
    pruned: &mut Pruned,
) -> Result<(), String> {
    let (beyond, kept_last_good) = plan(store, pass).await?;
    pruned.kept_last_good = kept_last_good;
    for own in beyond {
        for key in &own.keys {
            let timeout = go_on(pass)?;
            let entry = ledger.before(key)?;
            let result = within(pass, timeout, store.delete(key, timeout)).await;
            ledger.after(entry, &result);
            // Cut off by the time limit, it says so.
            result.map_err(|why| go_on(pass).err().unwrap_or(format!("{key}: {why}")))?;
        }
        pruned.removed.push(own.manifest.id);
    }
    Ok(())
}

/// This machine's snapshots of the service to remove, oldest first, and the
/// last good one when it's kept beyond the number. Fails if anything that
/// decides it can't be listed or read.
async fn plan<S: Store + Sync>(
    store: &S,
    pass: &Pass<'_>,
) -> Result<(Vec<Own>, Option<String>), String> {
    let folder = format!("{}/", folder(pass.prefix, pass.service));
    // Each page gets at most a request's time; the whole listing, the time
    // left before the pass must stop.
    let page_timeout = go_on(pass)?;
    let left = pass.stop_by.saturating_duration_since(Instant::now());
    let listed = within(pass, left, store.list(&folder, page_timeout)).await?;

    // Snapshot folders directly in the service's folder, with what's in them.
    let mut folders: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for key in &listed {
        let Some((id, name)) = key
            .strip_prefix(&folder)
            .and_then(|rest| rest.split_once('/'))
        else {
            continue;
        };
        if is_snapshot_id(id) {
            folders.entry(id).or_default().insert(name);
        }
    }

    let mut own = Vec::new();
    // A folder without a manifest is still being uploaded, or isn't a
    // backup: it isn't counted, or touched.
    for (id, names) in folders.iter().filter(|(_, n)| n.contains("manifest.json")) {
        let dir = format!("{folder}{id}/");
        let timeout = go_on(pass)?;
        let body = within(
            pass,
            timeout,
            store.get(&format!("{dir}manifest.json"), timeout),
        )
        .await
        .map_err(|why| format!("{dir}manifest.json: {why}"))?;
        // Listed but gone by the time it's read: another pass on the same
        // folder removed it, as when two services' names clean to the same
        // folder. Without a manifest it isn't counted or touched, as if it
        // hadn't been listed.
        let Some(body) = body else {
            continue;
        };
        // A manifest that doesn't read as one, or names another machine,
        // service or snapshot, or none (uploaded before manifests named
        // their machine), isn't this machine's: it's left alone. A `checked`
        // this daemon doesn't know reads as not checked, as on the machine.
        let Ok(manifest) = serde_json::from_slice::<Manifest>(&body) else {
            continue;
        };
        // Pre-deploy snapshots are kept apart on the machine, and here too.
        let ours = manifest.id == *id
            && manifest.service == pass.service
            && manifest.reason != crate::PRE_DEPLOY
            && manifest.machine.as_deref() == Some(pass.machine)
            && manifest
                .files
                .iter()
                .all(|f| is_file_name(&f.name) && f.name != "manifest.json");
        if !ours {
            continue;
        }
        let files: BTreeSet<&str> = manifest.files.iter().map(|f| f.name.as_str()).collect();
        let whole = files.iter().all(|name| names.contains(name));
        let mut keys: Vec<String> = files
            .iter()
            .filter(|name| names.contains(*name))
            .map(|name| format!("{dir}{name}"))
            .collect();
        keys.push(format!("{dir}manifest.json"));
        own.push(Own {
            manifest,
            keys,
            whole,
        });
    }

    Ok(beyond_kept(own, pass))
}

/// Of this machine's snapshots, those beyond the newest `keep` whole ones
/// by when they were taken, oldest first. A partial one goes only when it's
/// older than every one kept. The one just sent and `also_keep` stay, and
/// so does the last good one, from [`last_good`]: when that's beyond the
/// number, its id is returned beside what to remove.
fn beyond_kept(mut own: Vec<Own>, pass: &Pass<'_>) -> (Vec<Own>, Option<String>) {
    own.sort_by(|a, b| taken_order(&b.manifest).cmp(&taken_order(&a.manifest)));
    // The caller checks the range; never fewer than the newest two, whatever.
    let keep = pass.keep.max(MIN_KEEP);
    let good = last_good(&own);
    let mut newer_whole = 0;
    let mut remove = Vec::new();
    let mut kept_good = None;
    for snapshot in own {
        let id = &snapshot.manifest.id;
        let stays = newer_whole < keep || id == pass.sent || pass.also_keep.contains(id);
        let is_good = good.as_ref() == Some(id);
        if is_good && !stays {
            kept_good = Some(id.clone());
        }
        if snapshot.whole {
            newer_whole += 1;
        }
        if !stays && !is_good {
            remove.push(snapshot);
        }
    }
    remove.reverse();
    (remove, kept_good)
}

/// The last good backup of `own`, newest first: [`retention::last_good`],
/// as on the machine, of the whole ones only. A snapshot a pass cut short
/// is missing files, so it's never the last good one, whatever its
/// manifest's check says.
fn last_good(own: &[Own]) -> Option<String> {
    let whole: Vec<Manifest> = own
        .iter()
        .rev()
        .filter(|o| o.whole)
        .map(|o| o.manifest.clone())
        .collect();
    retention::last_good(&whole).map(|m| m.id.clone())
}

/// How long the next request may take, or why the pass stops before it:
/// the job was cancelled, or its time limit is too close.
fn go_on(pass: &Pass<'_>) -> Result<Duration, String> {
    if *pass.cancel.borrow() {
        return Err(cancelled());
    }
    let left = pass.stop_by.saturating_duration_since(Instant::now());
    if left < LAST_REQUEST {
        return Err(out_of_time());
    }
    Ok(left.min(REQUEST_TIMEOUT))
}

fn out_of_time() -> String {
    "stopped for the job's time limit; the next backup goes on".into()
}

fn cancelled() -> String {
    "the job was cancelled; the next backup goes on".into()
}

/// `request`, given up after `limit` or as soon as the job is cancelled.
async fn within<T>(
    pass: &Pass<'_>,
    limit: Duration,
    request: impl Future<Output = Result<T, String>>,
) -> Result<T, String> {
    let mut cancel = pass.cancel.clone();
    let cancelled_now = async move {
        // A job that can no longer be cancelled never is.
        if cancel.wait_for(|cancelled| *cancelled).await.is_err() {
            std::future::pending::<()>().await;
        }
    };
    tokio::select! {
        result = tokio::time::timeout(limit, request) => match result {
            Ok(result) => result,
            // Cut off by the job's time limit, it says so.
            Err(_) => Err(go_on(pass)
                .err()
                .unwrap_or_else(|| format!("no answer within {}s", limit.as_secs()))),
        },
        () = cancelled_now => Err(cancelled()),
    }
}

/// One pass at a time for each service, and what the service's other
/// backups are sending meanwhile, so a pass never removes one of those.
#[derive(Clone, Default)]
pub struct Passes {
    services: Arc<Mutex<HashMap<String, Arc<Service>>>>,
}

#[derive(Default)]
struct Service {
    one: Arc<tokio::sync::Mutex<()>>,
    sending: Mutex<Vec<String>>,
}

/// A snapshot being sent, or pruned for: never removed by another pass
/// until it's dropped.
pub struct Sending {
    service: Arc<Service>,
    id: String,
}

impl Drop for Sending {
    fn drop(&mut self) {
        let mut sending = self
            .service
            .sending
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        if let Some(at) = sending.iter().position(|id| *id == self.id) {
            sending.remove(at);
        }
    }
}

impl Passes {
    fn service(&self, service: &str) -> Arc<Service> {
        let mut services = self.services.lock().unwrap_or_else(|p| p.into_inner());
        Arc::clone(services.entry(service.to_string()).or_default())
    }

    /// Marks `id` as being sent, from before its upload starts until its
    /// own pass is over.
    pub fn sending(&self, service: &str, id: &str) -> Sending {
        let entry = self.service(service);
        entry
            .sending
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .push(id.to_string());
        Sending {
            service: entry,
            id: id.to_string(),
        }
    }

    /// Waits for the service's pass running now, until `stop_by` at most.
    /// Returns the turn, and the snapshots its other jobs are sending.
    pub async fn turn(
        &self,
        service: &str,
        stop_by: Instant,
    ) -> Option<(tokio::sync::OwnedMutexGuard<()>, HashSet<String>)> {
        let entry = self.service(service);
        let turn = tokio::time::timeout_at(stop_by, Arc::clone(&entry.one).lock_owned())
            .await
            .ok()?;
        let sending = entry
            .sending
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .iter()
            .cloned()
            .collect();
        Some((turn, sending))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;
    use crate::remote::ListPage;
    use crate::snapshot::ManifestFile;

    /// A bucket in memory that lists a page of 1000 keys at a time, as S3
    /// does, and records what was asked of it.
    #[derive(Default)]
    struct FakeS3 {
        objects: Mutex<BTreeMap<String, Vec<u8>>>,
        calls: Mutex<Vec<String>>,
        fail_list: bool,
        fail_get: Option<String>,
        /// Listed, but gone by the time it's read: S3 answers 404.
        gone: Option<String>,
        delete_takes: Duration,
    }

    impl FakeS3 {
        fn put(&self, key: &str, body: impl Into<Vec<u8>>) {
            self.objects.lock().unwrap().insert(key.into(), body.into());
        }

        /// A backup as `backup_to` uploads it: its files, then its manifest.
        fn backup(&self, folder: &str, machine: Option<&str>, service: &str, id: &str) {
            let created_at = id.split('-').next().unwrap().parse().unwrap();
            let manifest = Manifest {
                service: service.into(),
                id: id.into(),
                created_at,
                reason: "scheduled".into(),
                strategy: "pg_dumpall".into(),
                files: vec![ManifestFile {
                    name: "postgres.sql".into(),
                    bytes: 4,
                    sha256: "00".into(),
                }],
                total_bytes: 4,
                uploaded_to: None,
                machine: machine.map(String::from),
                checked: None,
                took_ms: None,
            };
            self.put(&format!("{folder}/{id}/postgres.sql"), "data");
            self.put(
                &format!("{folder}/{id}/manifest.json"),
                serde_json::to_vec(&manifest).unwrap(),
            );
        }

        /// A manifest of this machine's, written into the folder `dir` with
        /// a file for each name it lists, whatever its id says.
        fn put_manifest(&self, dir: &str, id: &str, created_at: i64, files: &[&str]) {
            let manifest = Manifest {
                service: "postgres".into(),
                id: id.into(),
                created_at,
                reason: "scheduled".into(),
                strategy: "pg_dumpall".into(),
                files: files
                    .iter()
                    .map(|name| ManifestFile {
                        name: name.to_string(),
                        bytes: 4,
                        sha256: "00".into(),
                    })
                    .collect(),
                total_bytes: 4,
                uploaded_to: None,
                machine: Some("m1".into()),
                checked: None,
                took_ms: None,
            };
            for name in files {
                self.put(&format!("{FOLDER}/{dir}/{name}"), "data");
            }
            self.put(
                &format!("{FOLDER}/{dir}/manifest.json"),
                serde_json::to_vec(&manifest).unwrap(),
            );
        }

        fn ours(&self, id: &str) {
            self.backup(FOLDER, Some("m1"), "postgres", id);
        }

        /// One of ours whose manifest records its check, as `backup_to`
        /// uploads it: `passed`, `failed` or `not_checked`.
        fn checked(&self, id: &str, checked: &str) {
            self.ours(id);
            let key = format!("{FOLDER}/{id}/manifest.json");
            let mut manifest: serde_json::Value =
                serde_json::from_slice(&self.objects.lock().unwrap()[&key]).unwrap();
            manifest["checked"] = checked.into();
            self.put(&key, serde_json::to_vec(&manifest).unwrap());
        }

        fn keys(&self) -> Vec<String> {
            self.objects.lock().unwrap().keys().cloned().collect()
        }

        fn deletes(&self) -> Vec<String> {
            let calls = self.calls.lock().unwrap();
            calls
                .iter()
                .filter_map(|c| c.strip_prefix("delete "))
                .map(String::from)
                .collect()
        }
    }

    impl Store for FakeS3 {
        async fn list(&self, prefix: &str, _: Duration) -> Result<Vec<String>, String> {
            self.calls.lock().unwrap().push(format!("list {prefix}"));
            if self.fail_list {
                return Err("storage answered HTTP 403: AccessDenied".into());
            }
            let keys: Vec<String> = self
                .keys()
                .into_iter()
                .filter(|k| k.starts_with(prefix))
                .collect();
            list_all(prefix, |token| {
                let start: usize = token.map_or(0, |t| t.parse().unwrap());
                let end = (start + 1000).min(keys.len());
                let page = ListPage {
                    keys: keys[start..end].to_vec(),
                    truncated: end < keys.len(),
                    next: (end < keys.len()).then(|| end.to_string()),
                };
                async move { Ok(page) }
            })
            .await
        }

        async fn get(&self, key: &str, _: Duration) -> Result<Option<Vec<u8>>, String> {
            self.calls.lock().unwrap().push(format!("get {key}"));
            if self.fail_get.as_deref() == Some(key) {
                return Err("storage answered HTTP 500".into());
            }
            if self.gone.as_deref() == Some(key) {
                return Ok(None);
            }
            Ok(self.objects.lock().unwrap().get(key).cloned())
        }

        async fn delete(&self, key: &str, _: Duration) -> Result<(), String> {
            self.calls.lock().unwrap().push(format!("delete {key}"));
            tokio::time::sleep(self.delete_takes).await;
            self.objects.lock().unwrap().remove(key);
            Ok(())
        }
    }

    /// actions.log, as lines: written before each removal, and after.
    #[derive(Default)]
    struct Lines {
        lines: Mutex<Vec<String>>,
        read_only: bool,
    }

    impl Ledger for Lines {
        type Entry = String;

        fn before(&self, key: &str) -> Result<String, String> {
            if self.read_only {
                self.lines.lock().unwrap().push(format!("refused {key}"));
                return Err("machine is in read-only mode".into());
            }
            self.lines.lock().unwrap().push(format!("started {key}"));
            Ok(key.into())
        }

        fn after(&self, key: String, result: &Result<(), String>) {
            let word = if result.is_ok() { "ok" } else { "failed" };
            self.lines.lock().unwrap().push(format!("{word} {key}"));
        }
    }

    const FOLDER: &str = "acme/web-1/postgres";

    fn pass<'a>(sent: &'a str, keep: usize) -> Pass<'a> {
        Pass {
            machine: "m1",
            service: "postgres",
            prefix: "acme/web-1",
            sent,
            keep,
            also_keep: HashSet::new(),
            stop_by: Instant::now() + Duration::from_secs(600),
            cancel: tokio::sync::watch::channel(false).1,
        }
    }

    fn bucket(ids: &[&str]) -> FakeS3 {
        let s3 = FakeS3::default();
        for id in ids {
            s3.ours(id);
        }
        s3
    }

    #[tokio::test]
    async fn removes_the_oldest_beyond_the_number_and_writes_each_key_down_first() {
        let s3 = bucket(&[
            "100-scheduled",
            "200-manual",
            "300-scheduled",
            "400-scheduled",
        ]);
        let ledger = Lines::default();

        let pruned = prune(&s3, &ledger, &pass("400-scheduled", 2)).await;

        assert_eq!(pruned.removed, ["100-scheduled", "200-manual"]);
        assert_eq!(pruned.failed, None);
        assert_eq!(
            s3.keys(),
            [
                "acme/web-1/postgres/300-scheduled/manifest.json",
                "acme/web-1/postgres/300-scheduled/postgres.sql",
                "acme/web-1/postgres/400-scheduled/manifest.json",
                "acme/web-1/postgres/400-scheduled/postgres.sql",
            ]
        );
        // Listed and read before anything goes; each key written down before
        // it's removed, and a snapshot's manifest last.
        let calls = s3.calls.lock().unwrap().clone();
        let first_delete = calls.iter().position(|c| c.starts_with("delete")).unwrap();
        assert!(calls[..first_delete]
            .iter()
            .all(|c| !c.starts_with("delete")));
        assert_eq!(calls.iter().filter(|c| c.starts_with("get")).count(), 4);
        assert_eq!(
            ledger.lines.lock().unwrap()[..4],
            [
                "started acme/web-1/postgres/100-scheduled/postgres.sql",
                "ok acme/web-1/postgres/100-scheduled/postgres.sql",
                "started acme/web-1/postgres/100-scheduled/manifest.json",
                "ok acme/web-1/postgres/100-scheduled/manifest.json",
            ]
        );
    }

    #[tokio::test]
    async fn only_this_machines_backups_of_this_service_under_this_prefix_are_touched() {
        let s3 = bucket(&["100-scheduled", "200-scheduled", "900-scheduled"]);
        // Older than every one of ours, and none of them ours.
        s3.backup(FOLDER, Some("m2"), "postgres", "10-scheduled");
        s3.backup(FOLDER, None, "postgres", "20-scheduled");
        s3.backup(FOLDER, Some("m1"), "postgres", "30-scheduled-2");
        s3.put(
            "acme/web-1/postgres/30-scheduled-2/manifest.json",
            serde_json::to_vec(&serde_json::json!({"not": "a manifest"})).unwrap(),
        );
        s3.backup(FOLDER, Some("m1"), "postgres", "35-predeploy");
        let key = "acme/web-1/postgres/35-predeploy/manifest.json";
        let mut pre_deploy: Manifest =
            serde_json::from_slice(&s3.get(key, REQUEST_TIMEOUT).await.unwrap().unwrap()).unwrap();
        pre_deploy.reason = crate::PRE_DEPLOY.into();
        s3.put(key, serde_json::to_vec(&pre_deploy).unwrap());
        // Another service's, in this folder: as one whose name gives the
        // same folder (`my db` and `my-db`) puts it, naming itself.
        s3.backup(FOLDER, Some("m1"), "postgres ", "40-scheduled");
        s3.backup("acme/web-1/mysql", Some("m1"), "postgres", "50-scheduled");
        s3.backup(
            "other/web-1/postgres",
            Some("m1"),
            "postgres",
            "60-scheduled",
        );
        s3.backup(
            "acme/web-1/postgres/old",
            Some("m1"),
            "postgres",
            "70-scheduled",
        );
        // Still being uploaded: no manifest yet.
        s3.put("acme/web-1/postgres/80-scheduled/postgres.sql", "data");
        s3.put("acme/web-1/postgres/notes.txt", "mine");
        // A folder not named like a snapshot, though its manifest is ours.
        s3.put_manifest("old-dumps", "old-dumps", 5, &["postgres.sql"]);
        // Manifests of ours naming a file outside their folder, or the
        // manifest itself as one of their files.
        s3.put_manifest("62-scheduled", "62-scheduled", 62, &["sub/postgres.sql"]);
        s3.put_manifest("64-scheduled", "64-scheduled", 64, &["manifest.json"]);
        // A folder holding a copy of a newer manifest: it isn't the backup
        // its manifest names, so it neither counts nor pushes out 200.
        s3.put_manifest("150-scheduled", "950-scheduled", 950, &["postgres.sql"]);
        // In one of ours, but not in its manifest.
        s3.put("acme/web-1/postgres/100-scheduled/extra.bin", "mine");
        let before = s3.keys();
        s3.calls.lock().unwrap().clear();

        let pruned = prune(&s3, &Lines::default(), &pass("900-scheduled", 2)).await;

        assert_eq!(pruned.removed, ["100-scheduled"]);
        assert_eq!(
            s3.deletes(),
            [
                "acme/web-1/postgres/100-scheduled/postgres.sql",
                "acme/web-1/postgres/100-scheduled/manifest.json",
            ]
        );
        let left: Vec<String> = before
            .into_iter()
            .filter(|k| !s3.deletes().contains(k))
            .collect();
        assert_eq!(s3.keys(), left);
        // Nothing outside the service's folder under the prefix was even listed.
        assert_eq!(s3.calls.lock().unwrap()[0], "list acme/web-1/postgres/");
    }

    #[tokio::test]
    async fn when_listing_or_reading_fails_nothing_is_removed() {
        let mut s3 = bucket(&["100-scheduled", "200-scheduled", "300-scheduled"]);
        s3.fail_list = true;
        let pruned = prune(&s3, &Lines::default(), &pass("300-scheduled", 2)).await;
        assert!(pruned.failed.unwrap().contains("403"));
        assert!(pruned.removed.is_empty());

        // The newest manifest is the one that can't be read, so the oldest
        // has already been read and found beyond the number.
        s3.fail_list = false;
        s3.fail_get = Some("acme/web-1/postgres/300-scheduled/manifest.json".into());
        let pruned = prune(&s3, &Lines::default(), &pass("300-scheduled", 2)).await;
        assert!(pruned
            .failed
            .unwrap()
            .contains("300-scheduled/manifest.json"));
        assert!(pruned.removed.is_empty());
        assert!(s3.deletes().is_empty());
        assert_eq!(s3.keys().len(), 6);
    }

    #[tokio::test]
    async fn the_backup_just_sent_stays_when_an_older_one_finishes_last() {
        // 150 was taken before 200 and 300, but its upload finished last.
        let s3 = bucket(&[
            "100-scheduled",
            "150-scheduled",
            "200-scheduled",
            "300-scheduled",
        ]);

        let pruned = prune(&s3, &Lines::default(), &pass("150-scheduled", 2)).await;

        // Newest by when they were taken: 300 and 200. 150 stays anyway.
        assert_eq!(pruned.removed, ["100-scheduled"]);
        assert!(s3.keys().iter().any(|k| k.contains("150-scheduled")));

        // And one another job of the service is still sending or pruning for.
        let s3 = bucket(&[
            "100-scheduled",
            "150-scheduled",
            "200-scheduled",
            "300-scheduled",
        ]);
        let mut sending = pass("300-scheduled", 2);
        sending.also_keep.insert("150-scheduled".into());
        let pruned = prune(&s3, &Lines::default(), &sending).await;
        assert_eq!(pruned.removed, ["100-scheduled"]);
    }

    #[tokio::test]
    async fn the_sent_backup_counts_by_its_age_so_overlaps_never_push_out_a_newer_one() {
        // 250 was sent while 300 was uploading; it's older, so 300 and 250
        // are the newest two even though 250's pass runs last.
        let s3 = bucket(&[
            "100-scheduled",
            "200-scheduled",
            "250-scheduled",
            "300-scheduled",
        ]);
        let pruned = prune(&s3, &Lines::default(), &pass("250-scheduled", 2)).await;
        assert_eq!(pruned.removed, ["100-scheduled", "200-scheduled"]);
        assert!(s3.keys().iter().any(|k| k.contains("300-scheduled")));
    }

    #[tokio::test]
    async fn snapshots_of_the_same_second_go_in_the_order_they_were_taken() {
        let s3 = bucket(&[
            "1700000000-scheduled",
            "1700000000-scheduled-2",
            "1700000000-scheduled-3",
        ]);

        let pruned = prune(&s3, &Lines::default(), &pass("1700000000-scheduled-3", 2)).await;

        assert_eq!(pruned.removed, ["1700000000-scheduled"]);
    }

    #[tokio::test]
    async fn a_listing_of_many_pages_is_read_to_the_end() {
        let ids: Vec<String> = (1..=700).map(|n| format!("{n}-scheduled")).collect();
        let s3 = FakeS3::default();
        for id in &ids {
            s3.ours(id);
        }
        assert_eq!(s3.keys().len(), 1400);

        let pruned = prune(&s3, &Lines::default(), &pass("700-scheduled", 90)).await;

        assert_eq!(pruned.failed, None);
        assert_eq!(pruned.removed, ids[..610]);
        assert_eq!(s3.keys().len(), 180);
    }

    #[tokio::test]
    async fn read_only_mode_removes_nothing() {
        let s3 = bucket(&["100-scheduled", "200-scheduled", "300-scheduled"]);
        let ledger = Lines {
            read_only: true,
            ..Default::default()
        };

        let pruned = prune(&s3, &ledger, &pass("300-scheduled", 2)).await;

        assert_eq!(
            pruned.failed.as_deref(),
            Some("machine is in read-only mode")
        );
        assert!(pruned.removed.is_empty());
        assert!(s3.deletes().is_empty());
        assert_eq!(
            *ledger.lines.lock().unwrap(),
            ["refused acme/web-1/postgres/100-scheduled/postgres.sql"]
        );
    }

    #[tokio::test(start_paused = true)]
    async fn the_time_limit_stops_it_between_requests_and_the_next_pass_finishes() {
        let mut s3 = bucket(&[
            "100-scheduled",
            "200-scheduled",
            "300-scheduled",
            "400-scheduled",
        ]);
        s3.delete_takes = Duration::from_secs(1);
        let mut short = pass("400-scheduled", 2);
        // Time for three removals, and not a fourth.
        short.stop_by = Instant::now() + Duration::from_millis(3500);

        let pruned = prune(&s3, &Lines::default(), &short).await;

        assert_eq!(pruned.removed, ["100-scheduled"]);
        assert_eq!(pruned.failed, Some(out_of_time()));
        assert!(Instant::now() <= short.stop_by);
        // 200's file went, its manifest stayed: it no longer counts as kept.
        assert_eq!(s3.deletes().len(), 3);

        s3.delete_takes = Duration::ZERO;
        let pruned = prune(&s3, &Lines::default(), &pass("400-scheduled", 2)).await;
        assert_eq!(pruned.removed, ["200-scheduled"]);
        assert_eq!(pruned.failed, None);
        assert_eq!(s3.keys().len(), 4);
    }

    #[tokio::test(start_paused = true)]
    async fn cancelling_the_job_cuts_off_a_removal_already_waiting() {
        let mut s3 = bucket(&["100-scheduled", "200-scheduled", "300-scheduled"]);
        s3.delete_takes = Duration::from_secs(30);
        let (cancel, on_cancel) = tokio::sync::watch::channel(false);
        let mut pass = pass("300-scheduled", 2);
        pass.cancel = on_cancel;
        let started = Instant::now();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(1)).await;
            let _ = cancel.send(true);
        });

        let pruned = prune(&s3, &Lines::default(), &pass).await;

        assert_eq!(pruned.failed, Some(cancelled()));
        assert!(pruned.removed.is_empty());
        assert!(started.elapsed() < Duration::from_secs(2));
        assert_eq!(
            s3.deletes(),
            ["acme/web-1/postgres/100-scheduled/postgres.sql"]
        );
    }

    #[tokio::test]
    async fn a_cancelled_job_starts_no_more_removals() {
        let s3 = bucket(&["100-scheduled", "200-scheduled", "300-scheduled"]);
        let (cancel, cancelled) = tokio::sync::watch::channel(true);
        let mut pass = pass("300-scheduled", 2);
        pass.cancel = cancelled;

        let pruned = prune(&s3, &Lines::default(), &pass).await;

        assert!(pruned.failed.unwrap().contains("cancelled"));
        assert!(s3.calls.lock().unwrap().is_empty());
        drop(cancel);
    }

    #[tokio::test]
    async fn a_partial_snapshot_newer_than_one_kept_is_left_alone() {
        let s3 = bucket(&["100-scheduled", "200-scheduled", "300-scheduled"]);
        s3.objects
            .lock()
            .unwrap()
            .remove("acme/web-1/postgres/200-scheduled/postgres.sql");

        let pruned = prune(&s3, &Lines::default(), &pass("300-scheduled", 2)).await;

        // 300 and 100 are the two whole ones kept; 200 is newer than 100.
        assert!(pruned.removed.is_empty());
    }

    #[tokio::test]
    async fn a_partial_snapshot_is_never_the_last_good_one() {
        // 300 passed, but a pass cut short took its file; 100 passed and is
        // whole. 400 and 500 failed and are the newest two.
        let s3 = FakeS3::default();
        s3.checked("100-scheduled", "passed");
        s3.checked("200-scheduled", "failed");
        s3.checked("300-scheduled", "passed");
        s3.objects
            .lock()
            .unwrap()
            .remove("acme/web-1/postgres/300-scheduled/postgres.sql");
        s3.checked("400-scheduled", "failed");
        s3.checked("500-scheduled", "failed");

        let pruned = prune(&s3, &Lines::default(), &pass("500-scheduled", 2)).await;

        // 100 stays as the last good one; the partial 300 goes.
        assert_eq!(pruned.kept_last_good.as_deref(), Some("100-scheduled"));
        assert_eq!(pruned.removed, ["200-scheduled", "300-scheduled"]);
        assert!(s3
            .keys()
            .contains(&"acme/web-1/postgres/100-scheduled/postgres.sql".to_string()));
    }

    #[tokio::test]
    async fn a_manifest_gone_by_the_time_it_is_read_is_skipped() {
        let gone = "acme/web-1/postgres/300-scheduled/manifest.json";
        let s3 = FakeS3 {
            gone: Some(gone.into()),
            ..bucket(&[
                "100-scheduled",
                "200-scheduled",
                "300-scheduled",
                "400-scheduled",
            ])
        };

        let pruned = prune(&s3, &Lines::default(), &pass("400-scheduled", 2)).await;

        // 300 isn't counted or touched: 400 and 200 are the newest two.
        assert_eq!(pruned.failed, None);
        assert_eq!(pruned.removed, ["100-scheduled"]);
        assert!(s3.deletes().iter().all(|k| !k.contains("/300-scheduled/")));

        // Any other failure to read one still removes nothing.
        let s3 = FakeS3 {
            fail_get: Some(gone.into()),
            ..bucket(&[
                "100-scheduled",
                "200-scheduled",
                "300-scheduled",
                "400-scheduled",
            ])
        };
        let pruned = prune(&s3, &Lines::default(), &pass("400-scheduled", 2)).await;
        assert!(pruned.removed.is_empty());
        assert!(pruned.failed.unwrap().contains("HTTP 500"));
        assert!(s3.deletes().is_empty());
    }

    #[tokio::test]
    async fn failed_backups_in_a_row_never_push_out_the_last_good_one() {
        let s3 = FakeS3::default();
        s3.checked("100-scheduled", "passed");
        s3.checked("200-scheduled", "passed");
        for id in ["300-scheduled", "400-scheduled", "500-scheduled"] {
            s3.checked(id, "failed");
        }

        let pruned = prune(&s3, &Lines::default(), &pass("500-scheduled", 2)).await;

        // 500 and 400 are the newest two; 200 stays as one more, 100 and
        // 300 go.
        assert_eq!(pruned.removed, ["100-scheduled", "300-scheduled"]);
        assert_eq!(pruned.kept_last_good.as_deref(), Some("200-scheduled"));
        assert_eq!(pruned.failed, None);

        // However many more fail, 200 stays, and only ever one more.
        for id in ["600-scheduled", "700-scheduled"] {
            s3.checked(id, "failed");
            let pruned = prune(&s3, &Lines::default(), &pass(id, 2)).await;
            assert_eq!(pruned.removed.len(), 1, "{id}");
            assert_eq!(pruned.kept_last_good.as_deref(), Some("200-scheduled"));
        }
        let left: BTreeSet<String> = s3
            .keys()
            .iter()
            .map(|k| k.split('/').nth(3).unwrap().to_string())
            .collect();
        assert_eq!(
            left,
            BTreeSet::from(["200-scheduled", "600-scheduled", "700-scheduled"].map(String::from))
        );

        // Once a newer one passes, it's the last good one, and 200 goes.
        s3.checked("800-scheduled", "passed");
        let pruned = prune(&s3, &Lines::default(), &pass("800-scheduled", 2)).await;
        assert_eq!(pruned.removed, ["200-scheduled", "600-scheduled"]);
        assert_eq!(pruned.kept_last_good, None);
    }

    #[tokio::test]
    async fn the_last_good_one_is_found_as_on_the_machine() {
        // None passed: the newest from before checks stands in, ahead of
        // one whose check couldn't run.
        let s3 = FakeS3::default();
        s3.ours("100-scheduled");
        s3.checked("200-scheduled", "not_checked");
        s3.checked("300-scheduled", "failed");
        s3.checked("400-scheduled", "failed");
        let pruned = prune(&s3, &Lines::default(), &pass("400-scheduled", 2)).await;
        assert_eq!(pruned.removed, ["200-scheduled"]);
        assert_eq!(pruned.kept_last_good.as_deref(), Some("100-scheduled"));

        // Nor one from before checks: the newest that couldn't be checked.
        let s3 = FakeS3::default();
        s3.checked("100-scheduled", "not_checked");
        s3.checked("200-scheduled", "not_checked");
        s3.checked("300-scheduled", "failed");
        s3.checked("400-scheduled", "failed");
        let pruned = prune(&s3, &Lines::default(), &pass("400-scheduled", 2)).await;
        assert_eq!(pruned.removed, ["100-scheduled"]);
        assert_eq!(pruned.kept_last_good.as_deref(), Some("200-scheduled"));

        // Only failed ones: none stands in, and the newest two are kept.
        let s3 = FakeS3::default();
        for id in ["100-scheduled", "200-scheduled", "300-scheduled"] {
            s3.checked(id, "failed");
        }
        let pruned = prune(&s3, &Lines::default(), &pass("300-scheduled", 2)).await;
        assert_eq!(pruned.removed, ["100-scheduled"]);
        assert_eq!(pruned.kept_last_good, None);

        // A check this daemon doesn't know, from a later daemon, reads as
        // not checked, as on the machine (#83): with only failed ones newer,
        // it stands in as the last good one.
        let s3 = FakeS3::default();
        for id in ["100-scheduled", "200-scheduled", "300-scheduled"] {
            s3.checked(id, "failed");
        }
        s3.checked("50-scheduled", "something-new");
        let pruned = prune(&s3, &Lines::default(), &pass("300-scheduled", 2)).await;
        assert_eq!(pruned.removed, ["100-scheduled"]);
        assert_eq!(pruned.kept_last_good.as_deref(), Some("50-scheduled"));
        assert!(s3.keys().iter().any(|k| k.contains("/50-scheduled/")));

        // A failed one beyond the number goes: it never stands in, even
        // when the only newer ones are pre-restore snapshots.
        let s3 = FakeS3::default();
        s3.checked("100-scheduled", "failed");
        for id in ["200-prerestore", "300-prerestore"] {
            s3.ours(id);
            let key = format!("{FOLDER}/{id}/manifest.json");
            let mut pre_restore: serde_json::Value =
                serde_json::from_slice(&s3.get(&key, REQUEST_TIMEOUT).await.unwrap().unwrap())
                    .unwrap();
            pre_restore["reason"] = crate::PRE_RESTORE.into();
            s3.put(&key, serde_json::to_vec(&pre_restore).unwrap());
        }
        let pruned = prune(&s3, &Lines::default(), &pass("300-prerestore", 2)).await;
        assert_eq!(pruned.kept_last_good, None);
        assert_eq!(pruned.removed, ["100-scheduled"]);

        // Never a pre-restore snapshot, even marked as passed, nor one a
        // pass cut short.
        let s3 = FakeS3::default();
        s3.checked("100-scheduled", "passed");
        s3.checked("200-prerestore", "passed");
        let key = "acme/web-1/postgres/200-prerestore/manifest.json";
        let mut pre_restore: serde_json::Value =
            serde_json::from_slice(&s3.get(key, REQUEST_TIMEOUT).await.unwrap().unwrap()).unwrap();
        pre_restore["reason"] = crate::PRE_RESTORE.into();
        s3.put(key, serde_json::to_vec(&pre_restore).unwrap());
        s3.checked("150-scheduled", "passed");
        s3.objects
            .lock()
            .unwrap()
            .remove("acme/web-1/postgres/150-scheduled/postgres.sql");
        s3.checked("300-scheduled", "failed");
        s3.checked("400-scheduled", "failed");
        let pruned = prune(&s3, &Lines::default(), &pass("400-scheduled", 2)).await;
        assert_eq!(pruned.kept_last_good.as_deref(), Some("100-scheduled"));
        assert_eq!(pruned.removed, ["150-scheduled", "200-prerestore"]);
    }

    #[tokio::test]
    async fn no_backups_there_leave_nothing_to_remove() {
        let s3 = FakeS3::default();

        let pruned = prune(&s3, &Lines::default(), &pass("100-scheduled", 2)).await;

        assert_eq!(pruned, Pruned::default());
        assert!(s3.deletes().is_empty());
    }

    #[tokio::test]
    async fn a_single_backup_there_is_never_removed() {
        for checked in [None, Some("passed"), Some("failed"), Some("not_checked")] {
            let s3 = FakeS3::default();
            match checked {
                Some(checked) => s3.checked("100-scheduled", checked),
                None => s3.ours("100-scheduled"),
            }

            // Whether it's the one just sent or not, and whatever the
            // number: never fewer than two are kept.
            for sent in ["100-scheduled", "200-scheduled"] {
                let mut one = pass(sent, 2);
                one.keep = 0;
                let pruned = prune(&s3, &Lines::default(), &one).await;
                assert_eq!(pruned, Pruned::default(), "{checked:?} {sent}");
            }
            assert!(s3.deletes().is_empty());
        }
    }

    #[tokio::test]
    async fn one_pass_per_service_at_a_time_and_others_sending_are_kept() {
        let passes = Passes::default();
        let _a = passes.sending("postgres", "100-scheduled");
        let b = passes.sending("postgres", "200-scheduled");
        let soon = Instant::now() + Duration::from_secs(5);

        let (turn, sending) = passes.turn("postgres", soon).await.unwrap();
        assert_eq!(
            sending,
            HashSet::from(["100-scheduled".to_string(), "200-scheduled".to_string()])
        );
        // Another service isn't held up.
        assert!(passes.turn("mysql", soon).await.is_some());
        // The same one waits, and gives up at its time limit.
        let shortly = Instant::now() + Duration::from_millis(50);
        assert!(passes.turn("postgres", shortly).await.is_none());
        drop(turn);
        drop(b);
        let (_turn, sending) = passes.turn("postgres", soon).await.unwrap();
        assert_eq!(sending, HashSet::from(["100-scheduled".to_string()]));
    }
}
