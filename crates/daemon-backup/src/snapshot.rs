use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use daemon_jobs::{run_child, run_child_into, ChildOutcome, Failure, Progress};
use daemon_protocol::ServiceAction;
use daemon_services::{Lifecycle, ManagedService, RunBy};
use serde::{Deserialize, Serialize};
use tokio::sync::{watch, OwnedMutexGuard};

use crate::load;
use crate::retention;
use crate::strategy::Strategy;
use crate::verify::{self, Outcome, Verified};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Manifest {
    pub service: String,
    pub id: String,
    pub created_at: i64,
    pub reason: String,
    pub strategy: String,
    pub files: Vec<ManifestFile>,
    pub total_bytes: u64,
    #[serde(default)]
    pub uploaded_to: Option<String>,
    /// The machine that uploaded it, by the id it was enrolled with. An
    /// S3 destination's retention only ever removes this machine's backups.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub machine: Option<String>,
    /// The backup's check. `not_checked` from the moment it's taken, so a
    /// check cut off by a cancel or a restart never reads as passed. None
    /// for snapshots from before checks, and those taken before a deploy
    /// or a restore.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checked: Option<Outcome>,
    /// How long the dump and its check took, in milliseconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub took_ms: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ManifestFile {
    pub name: String,
    pub bytes: u64,
    pub sha256: String,
}

#[derive(Debug, Clone)]
pub struct Snapshotter {
    pub backups_dir: PathBuf,
    pub disk_high_water_percent: u8,
    /// Backups kept per service when a job doesn't say how many.
    pub retention: usize,
    /// The number a job sent, set with [`Snapshotter::keeping`]. The daemon
    /// passes the one the panel last sent for the service to a job that
    /// sends none. Where none was ever sent, `retention` is kept, so
    /// snapshots never pile up.
    keep: Option<usize>,
    /// One snapshot, restore or prune of a service at a time, so a backup
    /// finishing during a restore can't prune the snapshot being restored.
    busy: Arc<Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>>,
    /// Snapshots being uploaded, by service and id. An upload runs outside
    /// the service's lock, so these are what keep other jobs' pruning off
    /// them until it's finished. Only in memory: after a restart none is
    /// being uploaded.
    uploads: Arc<Mutex<HashSet<(String, String)>>>,
}

/// In a snapshot's folder while its upload hasn't finished.
const NOT_UPLOADED: &str = "not-uploaded";

/// In a pre-restore snapshot's folder while its restore hasn't finished.
const NOT_RESTORED: &str = "restore-unfinished";

/// The most a local backup's check leaves of the job's time, to finish the
/// backup before the job itself runs out.
const FINISH_TIME: Duration = Duration::from_secs(30);

/// Writes a snapshot's manifest to a file beside it, then renames that into
/// place, so whoever lists the snapshots meanwhile reads the old manifest or
/// the new one, never a half-written one. The snapshot isn't listed without
/// it, so a restore would say it's not found.
pub fn write_manifest(dir: &Path, manifest: &Manifest) -> std::io::Result<()> {
    use std::io::Write;

    let partial = dir.join("manifest.json.partial");
    let json = serde_json::to_vec_pretty(manifest).map_err(std::io::Error::other)?;
    let mut file = std::fs::File::create(&partial)?;
    file.write_all(&json)?;
    // On disk before it replaces the old one, so a crash can't leave an
    // empty manifest, and the snapshot unlisted.
    file.sync_all()?;
    std::fs::rename(&partial, dir.join("manifest.json"))
}

/// Oldest first. `created_at` is in seconds, so snapshots of the same
/// second are told apart by their ids, `<second started>-<reason>` with
/// `-2`, `-3` and so on added in the order they were taken. Between two
/// reasons started in the same second the order isn't known, and the
/// reason's name decides, so it never changes from one listing to the next.
pub(crate) fn taken_order(m: &Manifest) -> (i64, i64, &str, u32, &str) {
    let mut parts = m.id.splitn(3, '-');
    let started = parts.next().and_then(|t| t.parse().ok()).unwrap_or(0);
    let reason = parts.next().unwrap_or_default();
    let n = parts.next().and_then(|n| n.parse().ok()).unwrap_or(1);
    (m.created_at, started, reason, n, &m.id)
}

/// A restore's pre-restore snapshot, from [`Snapshotter::restore_uncounted`],
/// once the restore has worked. Dropped without [`PreRestore::count`], it
/// stays uncounted, and is kept as a failed restore's snapshot is.
#[must_use = "a pre-restore snapshot counts only once count() is called"]
pub struct PreRestore {
    id: String,
    dir: PathBuf,
}

impl PreRestore {
    pub fn id(&self) -> &str {
        &self.id
    }

    /// Counts it toward the backups kept, now the panel lists it, and
    /// returns its id.
    pub async fn count(self, progress: &Progress) -> String {
        // Left in place, it's kept a little longer than the panel expects,
        // never shorter.
        if let Err(e) = std::fs::remove_file(self.dir.join(NOT_RESTORED)) {
            progress
                .line(format!(
                    "could not mark pre-restore snapshot {} as counted: {e}",
                    self.id
                ))
                .await;
        }
        self.id
    }
}

/// A snapshot being checked and uploaded, from
/// [`Snapshotter::take_for_upload`]. No pruning removes it, and no restore
/// reads it, until it's finished or dropped.
pub struct Uploading {
    snapshotter: Snapshotter,
    service: String,
    id: String,
    pre_deploy: bool,
    started: Instant,
    /// False for a local backup, from [`Uploading::kept_here`].
    upload: bool,
}

/// What [`Uploading::finish`] left on the machine.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Finished {
    /// The service's snapshots on the machine after pruning, oldest first,
    /// as [`Snapshotter::on_machine`] lists them.
    pub snapshots_on_machine: Vec<String>,
    /// The last good backup, when it was kept beyond the number.
    pub kept_last_good: Option<String>,
}

impl Uploading {
    /// A local backup, with nothing to upload: its check isn't cut short to
    /// leave time for an upload, and what it says never talks of one.
    pub fn kept_here(mut self) -> Self {
        self.upload = false;
        self
    }

    /// Checks the snapshot's files, outside the service's lock, giving the
    /// check at most half of the time left before `deadline`, so the upload
    /// has the rest. A local backup's check gets all of it but a tenth, at
    /// most [`FINISH_TIME`], to finish the backup in. The outcome goes into
    /// `manifest` and its file, with how long the dump and check took. A
    /// check that doesn't pass doesn't fail: the backup is still sent.
    /// Fails only when the job is cancelled, and the snapshot is then never
    /// counted, nor anything pruned for it.
    pub async fn check(
        &self,
        manifest: &mut Manifest,
        deadline: Instant,
        cancel: &mut watch::Receiver<bool>,
        progress: &Progress,
    ) -> Result<Verified, Failure> {
        progress.phase("check", Some(90)).await;
        let dir = self.snapshotter.service_dir(&self.service).join(&self.id);
        let left = deadline.saturating_duration_since(Instant::now());
        let limit = if self.upload {
            left / 2
        } else {
            left - (left / 10).min(FINISH_TIME)
        };
        let mut verified = verify::verify(&dir, manifest, limit, cancel, progress).await?;
        progress.line(format!("check: {}", verified.message)).await;
        manifest.checked = Some(verified.outcome);
        manifest.took_ms = Some(self.started.elapsed().as_millis() as u64);
        // If this fails, the file keeps not_checked, never passed. A backup
        // being sent has its manifest written again, outcome included,
        // before the upload, or the upload fails. A local one isn't, so it
        // reports what its file holds, and the panel shows that.
        if let Err(e) = write_manifest(&dir, manifest) {
            progress
                .line(format!("could not record the check of {}: {e}", self.id))
                .await;
            if !self.upload {
                manifest.checked = Some(Outcome::NotChecked);
                verified.outcome = Outcome::NotChecked;
                verified.message = format!(
                    "{}; that couldn't be recorded, so it counts as not checked: {e}",
                    verified.message
                );
            }
        }
        Ok(verified)
    }

    /// Ends the upload. Once it worked, the snapshot counts toward the
    /// backups kept, and the oldest beyond them are pruned, never the last
    /// good backup. If it didn't, nothing the panel can restore is pruned
    /// for it. Cancelled by now, nothing is pruned.
    ///
    /// This waits for the service's lock first, so a restore running now
    /// finishes before its snapshot can be pruned.
    ///
    /// Fails when the upload worked but the snapshot can't be marked as
    /// uploaded: it doesn't count then, and goes when a newer one is taken,
    /// so the job must fail too, or the panel would offer a backup the
    /// machine is about to delete. Cancelled while waiting, it fails the
    /// same way.
    pub async fn finish(
        self,
        uploaded: bool,
        cancel: &mut watch::Receiver<bool>,
        progress: &Progress,
    ) -> Result<Finished, Failure> {
        let _busy = self
            .snapshotter
            .one_at_a_time(&self.service, cancel, progress)
            .await?;
        // A failed one is pruned like any other now, once it isn't the newest.
        self.snapshotter.uploaded(&self.service, &self.id);
        let dir = self.snapshotter.service_dir(&self.service).join(&self.id);
        let marked = if uploaded {
            std::fs::remove_file(dir.join(NOT_UPLOADED)).map_err(|e| {
                let done = if self.upload {
                    "was uploaded but could not be marked as uploaded"
                } else {
                    "was checked but could not be marked as finished"
                };
                Failure::new(
                    "record",
                    format!(
                        "snapshot {} {done}, so the machine doesn't keep it: {e}",
                        self.id
                    ),
                )
                .with_next_step(format!(
                    "Check that serverosd can write to {}.",
                    dir.display()
                ))
            })
        } else {
            Ok(())
        };
        let kept_last_good = if *cancel.borrow() {
            progress.line("cancelled: nothing pruned").await;
            None
        } else {
            self.snapshotter
                .prune(&self.service, self.pre_deploy, None, progress)
                .await
        };
        marked.map(|()| Finished {
            snapshots_on_machine: self.snapshotter.on_machine(&self.service),
            kept_last_good,
        })
    }
}

impl Drop for Uploading {
    fn drop(&mut self) {
        self.snapshotter.uploaded(&self.service, &self.id);
    }
}

impl Snapshotter {
    pub fn new(backups_dir: PathBuf, disk_high_water_percent: u8, retention: usize) -> Self {
        Snapshotter {
            backups_dir,
            disk_high_water_percent,
            retention,
            keep: None,
            busy: Arc::default(),
            uploads: Arc::default(),
        }
    }

    /// This snapshotter, keeping `keep` of each service's backups when the
    /// panel sent a number, between [`crate::MIN_KEEP`] and
    /// [`crate::MAX_KEEP`].
    pub fn keeping(&self, keep: Option<usize>) -> Snapshotter {
        Snapshotter {
            keep: keep.map(|k| k.clamp(crate::MIN_KEEP, crate::MAX_KEEP)),
            ..self.clone()
        }
    }

    /// How many of each service's backups are kept.
    pub fn kept(&self) -> usize {
        self.keep.unwrap_or(self.retention)
    }

    /// Waits until no other backup or restore of the service is running.
    async fn one_at_a_time(
        &self,
        service: &str,
        cancel: &mut watch::Receiver<bool>,
        progress: &Progress,
    ) -> Result<OwnedMutexGuard<()>, Failure> {
        let lock = {
            let mut busy = self.busy.lock().unwrap_or_else(|p| p.into_inner());
            Arc::clone(busy.entry(sanitise(service)).or_default())
        };
        if let Ok(guard) = Arc::clone(&lock).try_lock_owned() {
            return Ok(guard);
        }

        progress
            .line(format!(
                "waiting for another backup or restore of {service} to finish; the wait counts toward this job's time limit"
            ))
            .await;
        let cancelled = async {
            // A dropped sender never cancels.
            if cancel.wait_for(|c| *c).await.is_err() {
                std::future::pending::<()>().await;
            }
        };
        tokio::select! {
            guard = lock.lock_owned() => Ok(guard),
            () = cancelled => Err(Failure::new(
                "cancelled",
                format!("cancelled while waiting for another backup or restore of {service}"),
            )),
        }
    }

    fn is_uploading(&self, service: &str, id: &str) -> bool {
        let uploads = self.uploads.lock().unwrap_or_else(|p| p.into_inner());
        uploads.contains(&(sanitise(service), id.to_string()))
    }

    /// The snapshot isn't being uploaded any more, whether it worked or not.
    fn uploaded(&self, service: &str, id: &str) {
        let mut uploads = self.uploads.lock().unwrap_or_else(|p| p.into_inner());
        uploads.remove(&(sanitise(service), id.to_string()));
    }

    pub fn service_dir(&self, service: &str) -> PathBuf {
        self.backups_dir.join(sanitise(service))
    }

    /// The ids of the service's snapshots on the machine, oldest first:
    /// all of them but failed uploads, which can't be restored. Ones still
    /// being checked or uploaded are listed.
    pub fn on_machine(&self, service: &str) -> Vec<String> {
        let dir = self.service_dir(service);
        self.list(service)
            .into_iter()
            .filter(|m| {
                !dir.join(&m.id).join(NOT_UPLOADED).exists() || self.is_uploading(service, &m.id)
            })
            .map(|m| m.id)
            .collect()
    }

    pub fn list(&self, service: &str) -> Vec<Manifest> {
        let Ok(entries) = std::fs::read_dir(self.service_dir(service)) else {
            return Vec::new();
        };
        let mut manifests: Vec<Manifest> = entries
            .flatten()
            .filter_map(|e| std::fs::read_to_string(e.path().join("manifest.json")).ok())
            .filter_map(|j| serde_json::from_str(&j).ok())
            .collect();
        manifests.sort_by(|a, b| taken_order(a).cmp(&taken_order(b)));
        manifests
    }

    pub async fn take(
        &self,
        service: &ManagedService,
        strategy: &Strategy,
        reason: &str,
        estimate: u64,
        cancel: &mut watch::Receiver<bool>,
        progress: &Progress,
    ) -> Result<Manifest, Failure> {
        let _busy = self.one_at_a_time(&service.name, cancel, progress).await?;
        self.take_keeping(
            service, strategy, reason, estimate, None, None, cancel, progress,
        )
        .await
    }

    /// Takes a backup to check with [`Uploading::check`], and to upload. It
    /// doesn't count toward the backups kept until [`Uploading::finish`]
    /// says the upload worked: the panel can only restore a backup whose
    /// upload it saw succeed, so one that failed must never push out one it
    /// can. A local backup, with nothing to upload, finishes once checked.
    ///
    /// The service's lock is held only while the snapshot is taken, so a
    /// deploy's snapshot or a restore doesn't wait for a long check or
    /// upload. Until it's finished, no other job's pruning removes it, and
    /// no restore reads it, as it still has its marker.
    pub async fn take_for_upload(
        &self,
        service: &ManagedService,
        strategy: &Strategy,
        reason: &str,
        estimate: u64,
        cancel: &mut watch::Receiver<bool>,
        progress: &Progress,
    ) -> Result<(Manifest, Uploading), Failure> {
        let busy = self.one_at_a_time(&service.name, cancel, progress).await?;
        let started = Instant::now();
        let manifest = self
            .capture(
                service,
                strategy,
                reason,
                estimate,
                Some(NOT_UPLOADED),
                cancel,
                progress,
            )
            .await?;
        {
            let mut uploads = self.uploads.lock().unwrap_or_else(|p| p.into_inner());
            uploads.insert((sanitise(&service.name), manifest.id.clone()));
        }
        let uploading = Uploading {
            snapshotter: self.clone(),
            service: service.name.clone(),
            id: manifest.id.clone(),
            pre_deploy: reason == crate::PRE_DEPLOY,
            started,
            upload: true,
        };
        drop(busy);
        Ok((manifest, uploading))
    }

    /// `take`, but pruning never removes the snapshot `protect` names. A
    /// restore takes its pre-restore snapshot this way: with the oldest
    /// kept snapshot being restored, pruning would delete it before the
    /// restore read it. A `mark` keeps the snapshot from counting toward
    /// those kept until it's removed.
    #[allow(clippy::too_many_arguments)]
    async fn take_keeping(
        &self,
        service: &ManagedService,
        strategy: &Strategy,
        reason: &str,
        estimate: u64,
        protect: Option<&str>,
        mark: Option<&'static str>,
        cancel: &mut watch::Receiver<bool>,
        progress: &Progress,
    ) -> Result<Manifest, Failure> {
        let manifest = self
            .capture(service, strategy, reason, estimate, mark, cancel, progress)
            .await?;
        self.prune(
            &service.name,
            reason == crate::PRE_DEPLOY,
            protect,
            progress,
        )
        .await;
        Ok(manifest)
    }

    /// Dumps the service into a new snapshot and records its manifest. A
    /// `mark` is written before the manifest, so even a daemon stopped
    /// before the snapshot's upload or restore finished never leaves one
    /// that counts toward the backups kept. A snapshot that fails leaves
    /// nothing behind.
    #[allow(clippy::too_many_arguments)]
    async fn capture(
        &self,
        service: &ManagedService,
        strategy: &Strategy,
        reason: &str,
        estimate: u64,
        mark: Option<&'static str>,
        cancel: &mut watch::Receiver<bool>,
        progress: &Progress,
    ) -> Result<Manifest, Failure> {
        self.check_disk(estimate)?;

        let (id, dir) = self.new_snapshot_dir(&service.name, reason)?;
        let result = self
            .fill(&id, &dir, service, strategy, reason, mark, cancel, progress)
            .await;
        if result.is_err() {
            let _ = std::fs::remove_dir_all(&dir);
        }
        result
    }

    /// A new, empty folder for a snapshot, and its id: when it was taken
    /// and why, with a number added when another of the same second and
    /// reason exists, so one never writes into another's folder.
    fn new_snapshot_dir(&self, service: &str, reason: &str) -> Result<(String, PathBuf), Failure> {
        let base = format!(
            "{}-{}",
            time::OffsetDateTime::now_utc().unix_timestamp(),
            reason
                .chars()
                .filter(|c| c.is_ascii_alphanumeric())
                .take(12)
                .collect::<String>()
        );
        let service_dir = self.service_dir(service);
        std::fs::create_dir_all(&service_dir).map_err(|e| {
            Failure::new(
                "prepare",
                format!("could not create {}: {e}", service_dir.display()),
            )
        })?;
        let id = |n: u32| {
            if n == 1 {
                base.clone()
            } else {
                format!("{base}-{n}")
            }
        };
        // After the highest number there, never one a pruned snapshot left
        // free: the numbers give the order snapshots of a second were taken.
        let after = (1..=100)
            .rev()
            .find(|n| service_dir.join(id(*n)).exists())
            .unwrap_or(0);
        for n in after + 1..=100 {
            let id = id(n);
            let dir = service_dir.join(&id);
            match std::fs::create_dir(&dir) {
                Ok(()) => {
                    restrict(&dir);
                    return Ok((id, dir));
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => {
                    return Err(Failure::new(
                        "prepare",
                        format!("could not create {}: {e}", dir.display()),
                    ))
                }
            }
        }
        Err(Failure::new(
            "prepare",
            format!("too many snapshots of {service} named {base}"),
        ))
    }

    /// Fills a new snapshot's folder: the mark, the dump, and the manifest.
    #[allow(clippy::too_many_arguments)]
    async fn fill(
        &self,
        id: &str,
        dir: &Path,
        service: &ManagedService,
        strategy: &Strategy,
        reason: &str,
        mark: Option<&'static str>,
        cancel: &mut watch::Receiver<bool>,
        progress: &Progress,
    ) -> Result<Manifest, Failure> {
        if let Some(mark) = mark {
            std::fs::write(dir.join(mark), b"").map_err(|e| {
                Failure::new(
                    "prepare",
                    format!("could not mark {} with {mark}: {e}", dir.display()),
                )
            })?;
        }

        progress.phase("dump", Some(20)).await;

        let produced = match strategy {
            Strategy::Postgres { user } => {
                let out = dir.join("postgres.sql");
                let uid_gid = daemon_files::lookup_user(user);
                dump_to_file(
                    "pg_dumpall",
                    &["--clean", "--if-exists"],
                    &out,
                    uid_gid,
                    cancel,
                    progress,
                )
                .await?;
                vec![out]
            }
            Strategy::Mysql => {
                let out = dir.join("mysql.sql");
                dump_to_file("mysqldump", MYSQLDUMP_ARGS, &out, None, cancel, progress).await?;
                vec![out]
            }
            Strategy::Redis { .. } => {
                let out = dir.join("dump.rdb");
                let outcome = run_child(
                    "redis-cli",
                    &["--rdb", &out.to_string_lossy()],
                    None,
                    &[],
                    Duration::from_secs(600),
                    cancel,
                    progress,
                    None,
                )
                .await;
                if !outcome.success() {
                    return Err(failure("dump", outcome, "redis-cli --rdb"));
                }
                vec![out]
            }
            Strategy::Files { paths } => {
                let out = dir.join("files.tar.gz");
                let mut args: Vec<String> = vec!["-czf".into(), out.to_string_lossy().into_owned()];
                for ex in Strategy::tar_excludes() {
                    args.push(format!("--exclude={ex}"));
                }
                for p in paths {
                    args.push(p.to_string_lossy().into_owned());
                }
                let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
                let outcome = run_child(
                    "tar",
                    &arg_refs,
                    None,
                    &[],
                    Duration::from_secs(3600),
                    cancel,
                    progress,
                    None,
                )
                .await;
                if !matches!(outcome, ChildOutcome::Exited { code: 0 | 1, .. }) || !out.is_file() {
                    return Err(failure("dump", outcome, "tar"));
                }
                vec![out]
            }
            Strategy::PostgresContainer { container, user } => {
                let out = dir.join("postgres.sql");
                dump_to_file(
                    "docker",
                    &[
                        "exec",
                        container,
                        "pg_dumpall",
                        "-U",
                        user,
                        "--clean",
                        "--if-exists",
                    ],
                    &out,
                    None,
                    cancel,
                    progress,
                )
                .await?;
                vec![out]
            }
            Strategy::MysqlContainer { container } => {
                let out = dir.join("mysql.sql");
                dump_to_file(
                    "docker",
                    &["exec", container, "sh", "-c", MYSQL_DUMP],
                    &out,
                    None,
                    cancel,
                    progress,
                )
                .await?;
                vec![out]
            }
        };

        progress.phase("checksum", Some(80)).await;
        let mut files = Vec::new();
        let mut total = 0u64;

        for path in &produced {
            let (bytes, sha256) = crate::sha256_file(path)
                .await
                .map_err(|e| Failure::new("checksum", e.to_string()))?;
            total += bytes;
            files.push(ManifestFile {
                name: path.file_name().unwrap().to_string_lossy().into_owned(),
                bytes,
                sha256,
            });
        }

        let manifest = Manifest {
            service: service.name.clone(),
            id: id.to_string(),
            created_at: time::OffsetDateTime::now_utc().unix_timestamp(),
            reason: reason.into(),
            strategy: strategy.label().into(),
            files,
            total_bytes: total,
            uploaded_to: None,
            machine: None,
            // Taken to be checked: until the check says otherwise, it was
            // never checked, whatever stops the job.
            checked: (mark == Some(NOT_UPLOADED)).then_some(Outcome::NotChecked),
            took_ms: None,
        };
        write_manifest(dir, &manifest).map_err(|e| Failure::new("record", e.to_string()))?;

        Ok(manifest)
    }

    /// Removes the service's oldest snapshots beyond the number kept, never
    /// the one `protect` names nor one being uploaded, and never the last
    /// good backup, which may stay as one extra: its id is returned then.
    /// Pre-deploy snapshots and everything else are kept separately. Run
    /// with the service's lock.
    ///
    /// Only snapshots the panel can restore count toward the number. One
    /// whose upload didn't finish stays only until a newer one is taken,
    /// which holds newer data. A failed restore's pre-restore snapshot holds
    /// the data from before it, maybe the only copy, so it stays as long as
    /// a backup taken then would: until as many newer ones are kept. And
    /// never more of those than the number kept, the oldest going first,
    /// except the first taken since the newest backup kept.
    async fn prune(
        &self,
        service: &str,
        pre_deploy: bool,
        protect: Option<&str>,
        progress: &Progress,
    ) -> Option<String> {
        progress.phase("prune", Some(95)).await;
        let dir = self.service_dir(service);
        let group: Vec<Manifest> = self
            .list(service)
            .into_iter()
            .filter(|m| (m.reason == crate::PRE_DEPLOY) == pre_deploy)
            .collect();
        let newest = group.last().map(|m| m.id.clone());
        let keep = if pre_deploy {
            crate::PRE_DEPLOY_RETENTION
        } else {
            self.kept()
        }
        .max(1);
        if !pre_deploy && self.keep.is_some() {
            progress
                .line(format!("keeping the last {keep} backups of {service}"))
                .await;
        }

        let (mut counted, mut not_uploaded, mut not_restored) = (vec![], vec![], vec![]);
        for m in group {
            if dir.join(&m.id).join(NOT_UPLOADED).exists() {
                not_uploaded.push(m);
            } else if dir.join(&m.id).join(NOT_RESTORED).exists() {
                not_restored.push(m);
            } else {
                counted.push(m);
            }
        }
        let oldest_kept = counted
            .len()
            .checked_sub(keep)
            .map(|first| counted[first].created_at);
        let stale_uploads = not_uploaded
            .into_iter()
            .filter(|m| Some(&m.id) != newest.as_ref());
        // And never more of them than that number: on a machine that takes
        // no backups, failed restores' snapshots would otherwise pile up
        // until the disk check refuses. The oldest one taken since the newest
        // backup kept holds the data from before the first of those failed
        // restores, which no backup has, so it stays. Of the others, the
        // newest stay, as many as leave the number kept in all.
        let newest_counted = counted.last().map(|m| m.created_at);
        let first_failed = not_restored
            .iter()
            .position(|m| newest_counted.is_none_or(|t| m.created_at >= t));
        let held = usize::from(first_failed.is_some());
        let mut too_many = (not_restored.len() - held).saturating_sub(keep - held);
        let stale_restores = not_restored
            .into_iter()
            .enumerate()
            .filter(|(i, m)| {
                let capped = Some(*i) != first_failed && too_many > 0;
                if capped {
                    too_many -= 1;
                }
                capped || oldest_kept.is_some_and(|t| m.created_at < t)
            })
            .map(|(_, m)| m);
        let (beyond, kept_last_good) = retention::to_prune_keeping_good(&counted, keep);
        if let Some(good) = &kept_last_good {
            progress
                .line(format!(
                    "kept snapshot {good} beyond the number: no newer backup passed its check"
                ))
                .await;
        }
        for old in beyond
            .into_iter()
            .chain(stale_uploads)
            .chain(stale_restores)
        {
            if protect == Some(old.id.as_str()) || self.is_uploading(service, &old.id) {
                continue;
            }
            let _ = std::fs::remove_dir_all(dir.join(&old.id));
            progress.line(format!("pruned snapshot {}", old.id)).await;
        }
        kept_last_good
    }

    /// Restores a snapshot, first taking a pre-restore snapshot of what's
    /// there, which counts toward the backups kept once the restore works.
    /// Returns its id and the restored snapshot's manifest.
    pub async fn restore<L: Lifecycle>(
        &self,
        service: &ManagedService,
        strategy: &Strategy,
        snapshot_id: &str,
        lifecycle: &L,
        cancel: &mut watch::Receiver<bool>,
        progress: &Progress,
    ) -> Result<(String, Manifest), Failure> {
        let (safety, manifest) = self
            .restore_uncounted(service, strategy, snapshot_id, lifecycle, cancel, progress)
            .await?;
        Ok((safety.count(progress).await, manifest))
    }

    /// [`Snapshotter::restore`], but the pre-restore snapshot counts only
    /// once [`PreRestore::count`] is called. A job that restores several
    /// services, a rollback, counts them all once every one has worked: the
    /// panel records none of them otherwise, so they're kept as a failed
    /// restore's snapshot is.
    pub async fn restore_uncounted<L: Lifecycle>(
        &self,
        service: &ManagedService,
        strategy: &Strategy,
        snapshot_id: &str,
        lifecycle: &L,
        cancel: &mut watch::Receiver<bool>,
        progress: &Progress,
    ) -> Result<(PreRestore, Manifest), Failure> {
        let _busy = self.one_at_a_time(&service.name, cancel, progress).await?;
        let manifest = self
            .list(&service.name)
            .into_iter()
            .find(|m| m.id == snapshot_id)
            .ok_or_else(|| Failure::new("restore", format!("snapshot {snapshot_id} not found")))?;
        let dir = self.service_dir(&service.name).join(&manifest.id);
        // Still being checked or uploaded, or that was cut off or failed:
        // the panel never lists it, and the machine doesn't keep it.
        if dir.join(NOT_UPLOADED).exists() {
            return Err(Failure::new(
                "restore",
                format!(
                    "snapshot {snapshot_id} is a backup that hasn't finished: it's still being checked or uploaded, or that was cut off or failed"
                ),
            )
            .with_next_step("Restore a backup that finished."));
        }

        progress.phase("verify", Some(5)).await;
        for file in &manifest.files {
            let (_, sha256) = crate::sha256_file(&dir.join(&file.name))
                .await
                .map_err(|e| Failure::new("verify", format!("{}: {e}", file.name)))?;
            if sha256 != file.sha256 {
                return Err(Failure::new(
                    "verify",
                    format!(
                        "{} does not match its checksum; the snapshot is damaged",
                        file.name
                    ),
                ));
            }
        }

        progress.phase("pre-restore snapshot", Some(15)).await;
        // The snapshot being restored is left out of this one's pruning, and
        // this one doesn't count toward those kept until the restore works:
        // the panel only lists it then.
        let safety = self
            .take_keeping(
                service,
                strategy,
                crate::PRE_RESTORE,
                manifest.total_bytes,
                Some(&manifest.id),
                Some(NOT_RESTORED),
                cancel,
                progress,
            )
            .await?;
        progress
            .line(format!(
                "pre-restore snapshot {} taken; the restore can be undone from it",
                safety.id
            ))
            .await;

        progress.phase("restore", Some(50)).await;
        let safety_dir = self.service_dir(&service.name).join(&safety.id);
        match self
            .put_back(service, strategy, &dir, lifecycle, cancel, progress)
            .await
        {
            Ok(()) => Ok((
                PreRestore {
                    id: safety.id,
                    dir: safety_dir,
                },
                manifest,
            )),
            Err(mut failure) => {
                failure.message = format!(
                    "{}; the data from before the restore is in pre-restore snapshot {}",
                    failure.message, safety.id
                );
                Err(failure)
            }
        }
    }

    /// Puts a snapshot's data, in `dir`, back in place.
    async fn put_back<L: Lifecycle>(
        &self,
        service: &ManagedService,
        strategy: &Strategy,
        dir: &Path,
        lifecycle: &L,
        cancel: &mut watch::Receiver<bool>,
        progress: &Progress,
    ) -> Result<(), Failure> {
        match strategy {
            Strategy::Postgres { user } => {
                let server = load::Postgres::Native {
                    run_as: daemon_files::lookup_user(user),
                };
                load::load_postgres(server, &dir.join("postgres.sql"), cancel, progress).await?;
            }
            Strategy::Mysql => {
                load::load_mysql(
                    load::Mysql::Native,
                    &dir.join("mysql.sql"),
                    cancel,
                    progress,
                )
                .await?;
            }
            Strategy::Redis { data_dir } => {
                let target = target_for(service);
                lifecycle
                    .act(&target, ServiceAction::Stop)
                    .await
                    .map_err(|e| Failure::new("restore", format!("could not stop redis: {e}")))?;
                let result = std::fs::copy(dir.join("dump.rdb"), data_dir.join("dump.rdb"));
                let start = lifecycle.act(&target, ServiceAction::Start).await;
                result.map_err(|e| {
                    Failure::new("restore", format!("could not replace dump.rdb: {e}"))
                })?;
                start.map_err(|e| {
                    Failure::new("restore", format!("redis did not start after restore: {e}"))
                        .with_next_step("Check `journalctl -u redis` on the machine.")
                })?;
            }
            Strategy::Files { .. } => {
                // A container's files go back while it's stopped, so it
                // doesn't write over them or read them half restored.
                let container =
                    matches!(service.run_by, RunBy::Docker { .. } | RunBy::Compose { .. });
                let target = target_for(service);
                if container {
                    lifecycle
                        .act(&target, ServiceAction::Stop)
                        .await
                        .map_err(|e| {
                            Failure::new("restore", format!("could not stop {target}: {e}"))
                        })?;
                }
                let file = dir.join("files.tar.gz");
                let outcome = run_child(
                    "tar",
                    &["-xzf", &file.to_string_lossy(), "-C", "/", "--overwrite"],
                    None,
                    &[],
                    Duration::from_secs(3600),
                    cancel,
                    progress,
                    None,
                )
                .await;
                if container {
                    lifecycle
                        .act(&target, ServiceAction::Start)
                        .await
                        .map_err(|e| {
                            Failure::new(
                                "restore",
                                format!("{target} did not start after the restore: {e}"),
                            )
                        })?;
                }
                if !outcome.success() {
                    return Err(failure("restore", outcome, "tar"));
                }
            }
            Strategy::PostgresContainer { container, user } => {
                let server = load::Postgres::Container { container, user };
                load::load_postgres(server, &dir.join("postgres.sql"), cancel, progress).await?;
            }
            Strategy::MysqlContainer { container } => {
                let server = load::Mysql::Container { container };
                load::load_mysql(server, &dir.join("mysql.sql"), cancel, progress).await?;
            }
        }

        Ok(())
    }

    fn check_disk(&self, estimate: u64) -> Result<(), Failure> {
        let Some((total, free)) = disk_totals(&self.backups_dir) else {
            return Ok(());
        };

        if total == 0 {
            return Ok(());
        }

        let after = free.saturating_sub(estimate);
        let used_percent = 100 - (after * 100 / total);

        if used_percent as u8 > self.disk_high_water_percent {
            return Err(Failure::new(
                "disk",
                format!(
                    "snapshot of ~{} would push the disk to {used_percent}%, over the {}% limit",
                    human(estimate),
                    self.disk_high_water_percent
                ),
            )
            .with_next_step(
                "Free space, prune old snapshots, or raise limits.disk_high_water_percent.",
            ));
        }

        Ok(())
    }
}

/// The native MySQL or MariaDB dump's arguments, with `--comments`: its
/// last line is what the check looks for, and an option file's
/// `skip-comments` would leave it out.
const MYSQLDUMP_ARGS: &[&str] = &[
    "--all-databases",
    "--single-transaction",
    "--routines",
    "--triggers",
    "--events",
    "--comments",
];

/// Dumps every database in a MySQL or MariaDB container as root, with the
/// password its image was started with (none if it allows that), with
/// `--comments` so it always ends with the line the check looks for. Run
/// with `sh -c` inside the container; it has no single quotes.
pub const MYSQL_DUMP: &str = r#"D=mysqldump; command -v mariadb-dump >/dev/null 2>&1 && D=mariadb-dump; P="${MARIADB_ROOT_PASSWORD:-$MYSQL_ROOT_PASSWORD}"; if [ -n "$P" ]; then set -- -p"$P"; fi; exec $D --all-databases --single-transaction --routines --triggers --events --comments -uroot "$@""#;

/// Loads a dump into a MySQL or MariaDB container, the same way.
pub const MYSQL_CLIENT: &str = r#"C=mysql; command -v mariadb >/dev/null 2>&1 && C=mariadb; P="${MARIADB_ROOT_PASSWORD:-$MYSQL_ROOT_PASSWORD}"; if [ -n "$P" ]; then set -- -p"$P"; fi; exec $C -uroot "$@""#;

fn target_for(service: &ManagedService) -> String {
    match &service.run_by {
        RunBy::Systemd { unit } => unit.clone(),
        RunBy::Docker { container } | RunBy::Compose { container, .. } => container.clone(),
        RunBy::Observed { .. } => service.name.clone(),
    }
}

/// Runs a dump tool as `run_as` (a database's own user) or as root, with
/// its standard output going into `out`. The daemon makes `out` and hands
/// it to the tool already open, so a tool run as another user writes it
/// without getting into the snapshot's folder, which only root can. What
/// the tool prints on standard error goes to the job's log, as from any
/// child. No shell is involved, so no argument is ever quoted.
async fn dump_to_file(
    program: &str,
    args: &[&str],
    out: &Path,
    run_as: Option<(u32, u32)>,
    cancel: &mut watch::Receiver<bool>,
    progress: &Progress,
) -> Result<(), Failure> {
    let file = create_private(out)
        .map_err(|e| Failure::new("dump", format!("could not create {}: {e}", out.display())))?;
    let outcome = run_child_into(
        program,
        args,
        None,
        &[],
        Duration::from_secs(3600),
        cancel,
        progress,
        run_as,
        file,
    )
    .await;

    if outcome.success() {
        Ok(())
    } else {
        Err(failure("dump", outcome, program))
    }
}

/// A new file only its owner can read or write: never one already there,
/// and never through a link at `path`.
fn create_private(path: &Path) -> std::io::Result<std::fs::File> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    options.open(path)
}

pub(crate) fn failure(phase: &str, outcome: ChildOutcome, what: &str) -> Failure {
    match outcome {
        ChildOutcome::Exited { code, tail } => {
            Failure::new(phase, format!("{what} exited {code}")).with_output(tail)
        }
        ChildOutcome::TimedOut { tail } => {
            Failure::new(phase, format!("{what} timed out")).with_output(tail)
        }
        ChildOutcome::Cancelled { tail } => {
            Failure::new("cancelled", format!("{what} cancelled")).with_output(tail)
        }
        ChildOutcome::Unstartable(e) => {
            Failure::new(phase, e).with_next_step(format!("Install {what} on the machine."))
        }
    }
}

fn sanitise(service: &str) -> String {
    service
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '-'
            }
        })
        .collect()
}

fn restrict(dir: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
    }
}

#[cfg(unix)]
fn disk_totals(dir: &Path) -> Option<(u64, u64)> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    let c_path = CString::new(dir.as_os_str().as_bytes()).ok()?;
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };

    (unsafe { libc::statvfs(c_path.as_ptr(), &mut stat) } == 0).then(|| {
        (
            stat.f_blocks as u64 * stat.f_frsize as u64,
            stat.f_bavail as u64 * stat.f_frsize as u64,
        )
    })
}

#[cfg(not(unix))]
fn disk_totals(_: &Path) -> Option<(u64, u64)> {
    None
}

fn human(bytes: u64) -> String {
    if bytes >= 1 << 30 {
        format!("{:.1} GB", bytes as f64 / (1u64 << 30) as f64)
    } else if bytes >= 1 << 20 {
        format!("{:.1} MB", bytes as f64 / (1u64 << 20) as f64)
    } else {
        format!("{bytes} B")
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use daemon_protocol::ServiceOrigin;
    use daemon_state::State;
    use uuid::Uuid;

    use super::*;

    fn progress() -> Progress {
        let state = Arc::new(State::in_memory().unwrap());
        let id = Uuid::new_v4();
        state.record_job(id, "test", "backup", "{}").unwrap();
        let (tx, _rx) = tokio::sync::mpsc::channel(64);
        Progress::new(id, state, tx, vec![])
    }

    #[tokio::test]
    async fn tars_a_directory_with_a_manifest_and_prunes() {
        let dir = tempfile::tempdir().unwrap();
        let app = dir.path().join("srv/app");
        std::fs::create_dir_all(app.join("node_modules")).unwrap();
        std::fs::write(app.join("index.php"), "<?php echo 1;").unwrap();
        std::fs::write(app.join("node_modules/junk"), "x").unwrap();

        let snapshotter = Snapshotter::new(dir.path().join("backups"), 100, 2);
        let service = ManagedService {
            key: "x:app".into(),
            name: "app".into(),
            run_by: RunBy::Systemd {
                unit: "app.service".into(),
            },
            origin: ServiceOrigin::Discovered,
            adopted_at: 0,
            capabilities: vec![],
            roots: vec![app.clone()],
            config_paths: vec![],
            data_dir: None,
            added_artifacts: vec![],
        };
        let strategy = Strategy::Files {
            paths: vec![app.clone()],
        };
        let (_tx, mut cancel) = watch::channel(false);
        let progress = progress();

        for reason in ["manual", "pre-deploy", "scheduled", "weekly"] {
            let manifest = snapshotter
                .take(&service, &strategy, reason, 1024, &mut cancel, &progress)
                .await
                .unwrap();
            assert_eq!(manifest.files[0].name, "files.tar.gz");
            assert!(manifest.total_bytes > 0);
            tokio::time::sleep(Duration::from_millis(1100)).await;
        }

        // Backups keep two; the pre-deploy snapshot is kept apart from them.
        let kept: Vec<String> = snapshotter
            .list("app")
            .into_iter()
            .map(|m| m.reason)
            .collect();
        assert_eq!(kept, vec!["pre-deploy", "scheduled", "weekly"]);
    }

    #[tokio::test]
    async fn the_pre_restore_snapshot_never_prunes_the_snapshot_being_restored() {
        let dir = tempfile::tempdir().unwrap();
        let app = dir.path().join("srv/app");
        std::fs::create_dir_all(app.join("node_modules")).unwrap();
        std::fs::write(app.join("index.php"), "<?php echo 1;").unwrap();
        std::fs::write(app.join("node_modules/junk"), "x").unwrap();

        let snapshotter = Snapshotter::new(dir.path().join("backups"), 100, 2);
        let service = ManagedService {
            key: "x:app".into(),
            name: "app".into(),
            run_by: RunBy::Systemd {
                unit: "app.service".into(),
            },
            origin: ServiceOrigin::Discovered,
            adopted_at: 0,
            capabilities: vec![],
            roots: vec![app.clone()],
            config_paths: vec![],
            data_dir: None,
            added_artifacts: vec![],
        };
        let strategy = Strategy::Files {
            paths: vec![app.clone()],
        };
        let (_tx, mut cancel) = watch::channel(false);
        let progress = progress();

        let mut ids = Vec::new();
        for reason in ["scheduled", "manual"] {
            let manifest = snapshotter
                .take(&service, &strategy, reason, 1024, &mut cancel, &progress)
                .await
                .unwrap();
            ids.push(manifest.id);
            tokio::time::sleep(Duration::from_millis(1100)).await;
        }

        // Two are kept and the oldest is being restored: a plain snapshot
        // here would prune it before the restore read it.
        let safety = snapshotter
            .take_keeping(
                &service,
                &strategy,
                "pre-restore",
                1024,
                Some(&ids[0]),
                None,
                &mut cancel,
                &progress,
            )
            .await
            .unwrap();
        let kept: Vec<String> = snapshotter.list("app").into_iter().map(|m| m.id).collect();
        assert_eq!(
            kept,
            vec![ids[0].clone(), ids[1].clone(), safety.id.clone()]
        );

        // The next backup brings it back down to what's kept.
        tokio::time::sleep(Duration::from_millis(1100)).await;
        let next = snapshotter
            .take(
                &service,
                &strategy,
                "scheduled",
                1024,
                &mut cancel,
                &progress,
            )
            .await
            .unwrap();
        let kept: Vec<String> = snapshotter.list("app").into_iter().map(|m| m.id).collect();
        assert_eq!(kept, vec![safety.id, next.id]);
    }

    fn app_service(app: &Path) -> (ManagedService, Strategy) {
        let service = ManagedService {
            key: "x:app".into(),
            name: "app".into(),
            run_by: RunBy::Systemd {
                unit: "app.service".into(),
            },
            origin: ServiceOrigin::Discovered,
            adopted_at: 0,
            capabilities: vec![],
            roots: vec![app.to_path_buf()],
            config_paths: vec![],
            data_dir: None,
            added_artifacts: vec![],
        };
        let strategy = Strategy::Files {
            paths: vec![app.to_path_buf()],
        };
        (service, strategy)
    }

    /// An app directory with one file, and a snapshotter keeping 7 by
    /// default, in a temporary directory.
    fn setup(
        contents: &str,
    ) -> (
        tempfile::TempDir,
        PathBuf,
        ManagedService,
        Strategy,
        Snapshotter,
    ) {
        let dir = tempfile::tempdir().unwrap();
        let app = dir.path().join("srv/app");
        std::fs::create_dir_all(&app).unwrap();
        std::fs::write(app.join("index.php"), contents).unwrap();
        let (service, strategy) = app_service(&app);
        let snapshotter =
            Snapshotter::new(dir.path().join("backups"), 100, crate::DEFAULT_RETENTION);
        (dir, app, service, strategy, snapshotter)
    }

    fn ids(snapshotter: &Snapshotter) -> Vec<String> {
        snapshotter.list("app").into_iter().map(|m| m.id).collect()
    }

    #[test]
    fn keeps_the_panel_s_number_between_two_and_ninety() {
        let snapshotter = Snapshotter::new(PathBuf::from("/nonexistent"), 100, 7);

        assert_eq!(snapshotter.kept(), 7);
        assert_eq!(snapshotter.keeping(None).kept(), 7);
        assert_eq!(snapshotter.keeping(Some(3)).kept(), 3);
        assert_eq!(snapshotter.keeping(Some(30)).kept(), 30);
        assert_eq!(snapshotter.keeping(Some(1)).kept(), 2);
        assert_eq!(snapshotter.keeping(Some(0)).kept(), 2);
        assert_eq!(snapshotter.keeping(Some(90)).kept(), 90);
        assert_eq!(snapshotter.keeping(Some(91)).kept(), 90);
        assert_eq!(snapshotter.keeping(Some(usize::MAX)).kept(), 90);
    }

    #[tokio::test]
    async fn a_backup_prunes_to_the_number_it_was_sent() {
        let (_dir, _app, service, strategy, snapshotter) = setup("<?php echo 1;");
        let (_tx, mut cancel) = watch::channel(false);
        let progress = progress();

        // Jobs without a number keep the default, as before. The pre-deploy
        // snapshot is kept apart, whatever the number.
        for reason in [crate::PRE_DEPLOY, "scheduled", "scheduled", "scheduled"] {
            snapshotter
                .keeping(None)
                .take(&service, &strategy, reason, 1024, &mut cancel, &progress)
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_millis(1100)).await;
        }
        let before = ids(&snapshotter);
        assert_eq!(before.len(), 4);

        let newest = snapshotter
            .keeping(Some(2))
            .take(
                &service,
                &strategy,
                "scheduled",
                1024,
                &mut cancel,
                &progress,
            )
            .await
            .unwrap();
        assert_eq!(
            ids(&snapshotter),
            vec![before[0].clone(), before[3].clone(), newest.id]
        );
    }

    #[tokio::test]
    async fn the_oldest_kept_snapshot_can_be_restored_at_two() {
        let (_dir, app, service, strategy, snapshotter) = setup("");
        let snapshotter = snapshotter.keeping(Some(2));
        let (_tx, mut cancel) = watch::channel(false);
        let progress = progress();

        let mut taken = Vec::new();
        for version in ["one", "two"] {
            std::fs::write(app.join("index.php"), version).unwrap();
            taken.push(
                snapshotter
                    .take(
                        &service,
                        &strategy,
                        "scheduled",
                        1024,
                        &mut cancel,
                        &progress,
                    )
                    .await
                    .unwrap()
                    .id,
            );
            tokio::time::sleep(Duration::from_millis(1100)).await;
        }
        std::fs::write(app.join("index.php"), "three").unwrap();

        let (safety, restored) = snapshotter
            .restore(
                &service,
                &strategy,
                &taken[0],
                &daemon_services::systemd::SystemdAdapter::default(),
                &mut cancel,
                &progress,
            )
            .await
            .unwrap();

        assert_eq!(restored.id, taken[0]);
        assert_eq!(
            std::fs::read_to_string(app.join("index.php")).unwrap(),
            "one"
        );
        // The restored one stays until the next backup prunes, and the
        // pre-restore snapshot counts now the panel lists it.
        assert!(!snapshotter
            .service_dir("app")
            .join(&safety)
            .join(NOT_RESTORED)
            .exists());
        assert_eq!(
            ids(&snapshotter),
            vec![taken[0].clone(), taken[1].clone(), safety]
        );
    }

    #[tokio::test]
    async fn a_deploy_or_backup_never_waits_for_an_upload() {
        let (_dir, _app, service, strategy, snapshotter) = setup("one");
        let snapshotter = snapshotter.keeping(Some(2));
        let progress = progress();
        let (_tx, mut cancel) = watch::channel(false);
        let soon = Duration::from_millis(500);

        // A backup that's still being uploaded.
        let (sending, uploading) = snapshotter
            .take_for_upload(&service, &strategy, "manual", 1024, &mut cancel, &progress)
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(1100)).await;

        // A deploy's snapshot goes ahead.
        let deploy = tokio::time::timeout(
            soon,
            snapshotter.take(
                &service,
                &strategy,
                crate::PRE_DEPLOY,
                1024,
                &mut cancel,
                &progress,
            ),
        )
        .await
        .expect("the deploy's snapshot shouldn't wait for the upload")
        .unwrap();
        tokio::time::sleep(Duration::from_millis(1100)).await;

        // So does another backup, whose upload fails. It's newer, yet its
        // pruning leaves the one still being sent alone.
        let (newer, uploading_newer) = tokio::time::timeout(
            soon,
            snapshotter.take_for_upload(
                &service,
                &strategy,
                "scheduled",
                1024,
                &mut cancel,
                &progress,
            ),
        )
        .await
        .expect("the backup shouldn't wait for the upload")
        .unwrap();
        uploading_newer
            .finish(false, &mut cancel, &progress)
            .await
            .unwrap();
        assert_eq!(
            ids(&snapshotter),
            vec![sending.id.clone(), deploy.id.clone(), newer.id.clone()]
        );

        // Once it's sent, it counts. The failed one goes when it's no longer
        // the newest.
        uploading
            .finish(true, &mut cancel, &progress)
            .await
            .unwrap();
        assert_eq!(
            ids(&snapshotter),
            vec![sending.id.clone(), deploy.id.clone(), newer.id]
        );
        tokio::time::sleep(Duration::from_millis(1100)).await;
        let next = backup(&snapshotter, &service, &strategy, true).await;
        assert_eq!(ids(&snapshotter), vec![sending.id, deploy.id, next]);

        // Cancelling a job that's waiting stops it waiting.
        let (_restore_tx, mut restore_cancel) = watch::channel(false);
        let _restoring = snapshotter
            .one_at_a_time("app", &mut restore_cancel, &progress)
            .await
            .unwrap();
        let (cancel_tx, mut cancelled) = watch::channel(false);
        cancel_tx.send(true).unwrap();
        let failure = snapshotter
            .take(
                &service,
                &strategy,
                "scheduled",
                1024,
                &mut cancelled,
                &progress,
            )
            .await
            .unwrap_err();
        assert_eq!(failure.phase, "cancelled");
        assert_eq!(ids(&snapshotter).len(), 3);
    }

    /// A backup run as the panel's scheduled ones are: taken, then uploaded
    /// or not.
    async fn backup(
        snapshotter: &Snapshotter,
        service: &ManagedService,
        strategy: &Strategy,
        uploaded: bool,
    ) -> String {
        let (_tx, mut cancel) = watch::channel(false);
        let progress = progress();
        let (manifest, uploading) = snapshotter
            .take_for_upload(service, strategy, "scheduled", 1024, &mut cancel, &progress)
            .await
            .unwrap();
        uploading
            .finish(uploaded, &mut cancel, &progress)
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(1100)).await;
        manifest.id
    }

    #[tokio::test]
    async fn failed_uploads_never_push_out_backups_the_panel_can_restore() {
        let (_dir, _app, service, strategy, snapshotter) = setup("one");
        let snapshotter = snapshotter.keeping(Some(2));

        let first = backup(&snapshotter, &service, &strategy, true).await;
        let second = backup(&snapshotter, &service, &strategy, true).await;

        // Two nights of an expired key: both backups the panel lists stay,
        // and only the newest failed one is kept beside them.
        let failed = backup(&snapshotter, &service, &strategy, false).await;
        assert_eq!(
            ids(&snapshotter),
            vec![first.clone(), second.clone(), failed]
        );
        let failed_again = backup(&snapshotter, &service, &strategy, false).await;
        assert_eq!(ids(&snapshotter), vec![first, second.clone(), failed_again]);

        // The key is fixed: the failed one goes, and two the panel can
        // restore are kept.
        let third = backup(&snapshotter, &service, &strategy, true).await;
        assert_eq!(ids(&snapshotter), vec![second, third]);
    }

    #[tokio::test]
    async fn an_upload_cut_off_never_counts_toward_those_kept() {
        let (_dir, _app, service, strategy, snapshotter) = setup("one");
        let snapshotter = snapshotter.keeping(Some(2));
        let (_tx, mut cancel) = watch::channel(false);
        let progress = progress();

        let first = backup(&snapshotter, &service, &strategy, true).await;
        let second = backup(&snapshotter, &service, &strategy, true).await;

        // The daemon stops mid-upload: the job never finishes it.
        let (cut_off, uploading) = snapshotter
            .take_for_upload(
                &service,
                &strategy,
                "scheduled",
                1024,
                &mut cancel,
                &progress,
            )
            .await
            .unwrap();
        drop(uploading);
        tokio::time::sleep(Duration::from_millis(1100)).await;
        assert_eq!(
            ids(&snapshotter),
            vec![first.clone(), second.clone(), cut_off.id]
        );

        // A local snapshot after it counts, and the cut-off one goes, not
        // the backups the panel lists.
        let local = snapshotter
            .take(&service, &strategy, "manual", 1024, &mut cancel, &progress)
            .await
            .unwrap();
        assert_eq!(ids(&snapshotter), vec![second, local.id]);
    }

    #[tokio::test]
    async fn an_upload_that_can_t_be_marked_as_done_fails() {
        let (_dir, _app, service, strategy, snapshotter) = setup("one");
        let snapshotter = snapshotter.keeping(Some(2));
        let (_tx, mut cancel) = watch::channel(false);
        let progress = progress();

        let first = backup(&snapshotter, &service, &strategy, true).await;
        let second = backup(&snapshotter, &service, &strategy, true).await;

        let (stuck, uploading) = snapshotter
            .take_for_upload(
                &service,
                &strategy,
                "scheduled",
                1024,
                &mut cancel,
                &progress,
            )
            .await
            .unwrap();
        // A marker that can't be removed, as on a folder gone read-only.
        let marker = snapshotter
            .service_dir("app")
            .join(&stuck.id)
            .join(NOT_UPLOADED);
        std::fs::remove_file(&marker).unwrap();
        std::fs::create_dir_all(marker.join("held")).unwrap();

        let failure = uploading
            .finish(true, &mut cancel, &progress)
            .await
            .unwrap_err();
        assert_eq!(failure.phase, "record");
        assert!(failure.message.contains(&stuck.id));
        // So the panel records it as failed, and the two it lists stay.
        tokio::time::sleep(Duration::from_millis(1100)).await;
        let next = backup(&snapshotter, &service, &strategy, true).await;
        assert_eq!(ids(&snapshotter), vec![second, next]);
        assert!(!ids(&snapshotter).contains(&first));
    }

    #[tokio::test]
    async fn snapshots_of_the_same_second_never_share_a_folder() {
        let (_dir, _app, service, strategy, snapshotter) = setup("one");
        let (_tx, mut cancel) = watch::channel(false);
        let progress = progress();

        let mut taken = Vec::new();
        for _ in 0..3 {
            taken.push(
                snapshotter
                    .take(&service, &strategy, "manual", 1024, &mut cancel, &progress)
                    .await
                    .unwrap()
                    .id,
            );
        }
        taken.sort();
        taken.dedup();
        assert_eq!(taken.len(), 3);
        let mut kept = ids(&snapshotter);
        kept.sort();
        assert_eq!(kept, taken);
    }

    #[tokio::test]
    async fn snapshots_are_listed_in_the_order_they_were_taken() {
        let (_dir, _app, service, strategy, snapshotter) = setup("one");
        let (_tx, mut cancel) = watch::channel(false);
        let progress = progress();
        let mut take = async || {
            snapshotter
                .take(&service, &strategy, "manual", 1024, &mut cancel, &progress)
                .await
                .unwrap()
                .id
        };

        // Within a second, as numbers 1 to 3, or across two.
        let taken = vec![take().await, take().await, take().await];
        assert_eq!(ids(&snapshotter), taken);

        // One pruned from between them leaves its number free, but the next
        // is still listed last.
        std::fs::remove_dir_all(snapshotter.service_dir("app").join(&taken[1])).unwrap();
        let next = take().await;
        assert_eq!(
            ids(&snapshotter),
            vec![taken[0].clone(), taken[2].clone(), next]
        );
    }

    #[tokio::test]
    async fn a_failed_snapshot_leaves_no_folder() {
        let (dir, _app, service, _, snapshotter) = setup("one");
        let (_tx, mut cancel) = watch::channel(false);
        let progress = progress();
        let missing = Strategy::Files {
            paths: vec![dir.path().join("not-there")],
        };

        snapshotter
            .take(&service, &missing, "manual", 1024, &mut cancel, &progress)
            .await
            .unwrap_err();
        assert!(snapshotter
            .take_for_upload(
                &service,
                &missing,
                "scheduled",
                1024,
                &mut cancel,
                &progress,
            )
            .await
            .is_err());
        let left = std::fs::read_dir(snapshotter.service_dir("app"))
            .unwrap()
            .count();
        assert_eq!(left, 0);
    }

    #[tokio::test]
    async fn other_snapshots_prune_failed_uploads_only_when_newer() {
        let (_dir, _app, service, strategy, snapshotter) = setup("one");
        let snapshotter = snapshotter.keeping(Some(2));
        let (_tx, mut cancel) = watch::channel(false);
        let progress = progress();

        let first = backup(&snapshotter, &service, &strategy, true).await;
        let second = backup(&snapshotter, &service, &strategy, true).await;
        let failed = backup(&snapshotter, &service, &strategy, false).await;

        // A deploy's snapshot is kept apart and leaves it alone.
        let deploy = snapshotter
            .take(
                &service,
                &strategy,
                crate::PRE_DEPLOY,
                1024,
                &mut cancel,
                &progress,
            )
            .await
            .unwrap();
        assert_eq!(
            ids(&snapshotter),
            vec![first.clone(), second.clone(), failed, deploy.id.clone()]
        );
        tokio::time::sleep(Duration::from_millis(1100)).await;

        // A restore's snapshot is newer, so the failed upload goes; the two
        // the panel lists stay.
        let (safety, _) = snapshotter
            .restore(
                &service,
                &strategy,
                &second,
                &daemon_services::systemd::SystemdAdapter::default(),
                &mut cancel,
                &progress,
            )
            .await
            .unwrap();
        assert_eq!(ids(&snapshotter), vec![first, second, deploy.id, safety]);
    }

    /// Never stops the service, so a container's restore fails after its
    /// pre-restore snapshot.
    struct RefusesToStop;

    impl Lifecycle for RefusesToStop {
        async fn act(&self, target: &str, _: ServiceAction) -> daemon_services::Result<()> {
            Err(daemon_services::ServiceError::Command(format!(
                "{target} refused"
            )))
        }
        async fn status(
            &self,
            target: &str,
        ) -> daemon_services::Result<daemon_protocol::ServiceStatus> {
            Err(daemon_services::ServiceError::Command(format!(
                "{target} refused"
            )))
        }
        async fn logs(&self, _: &str, _: u32) -> daemon_services::Result<Vec<String>> {
            Ok(vec![])
        }
    }

    #[tokio::test]
    async fn a_failed_restore_s_snapshot_never_pushes_out_backups_the_panel_can_restore() {
        let (_dir, _app, mut service, strategy, snapshotter) = setup("one");
        service.run_by = RunBy::Docker {
            container: "app".into(),
        };
        let snapshotter = snapshotter.keeping(Some(2));
        let (_tx, mut cancel) = watch::channel(false);
        let progress = progress();

        // The only backup the panel lists.
        let listed = backup(&snapshotter, &service, &strategy, true).await;

        // Restoring it fails twice, after each pre-restore snapshot.
        let mut safeties = Vec::new();
        for _ in 0..2 {
            let failure = snapshotter
                .restore(
                    &service,
                    &strategy,
                    &listed,
                    &RefusesToStop,
                    &mut cancel,
                    &progress,
                )
                .await
                .unwrap_err();
            let safety = ids(&snapshotter).last().unwrap().clone();
            assert!(
                failure.message.contains(&safety),
                "the failure names the snapshot holding the data from before: {}",
                failure.message
            );
            safeties.push(safety);
            tokio::time::sleep(Duration::from_millis(1100)).await;
        }

        // Then an upload fails: the panel's one backup stays, and so does
        // the data from before each restore.
        let failed = backup(&snapshotter, &service, &strategy, false).await;
        assert_eq!(
            ids(&snapshotter),
            vec![
                listed.clone(),
                safeties[0].clone(),
                safeties[1].clone(),
                failed
            ]
        );

        // Those go once as many newer backups are kept as a backup taken
        // then would have waited for.
        let third = backup(&snapshotter, &service, &strategy, true).await;
        assert_eq!(
            ids(&snapshotter),
            vec![
                listed,
                safeties[0].clone(),
                safeties[1].clone(),
                third.clone()
            ]
        );
        let fourth = backup(&snapshotter, &service, &strategy, true).await;
        assert_eq!(ids(&snapshotter), vec![third, fourth]);
    }

    #[tokio::test]
    async fn a_rollback_that_fails_partway_never_counts_the_restores_it_made() {
        let (dir, _app, service, strategy, snapshotter) = setup("one");
        let snapshotter = snapshotter.keeping(Some(2));
        let (_tx, mut cancel) = watch::channel(false);
        let progress = progress();
        let systemd = daemon_services::systemd::SystemdAdapter::default();

        // A database in a container, whose restore fails.
        let db_dir = dir.path().join("srv/db");
        std::fs::create_dir_all(&db_dir).unwrap();
        std::fs::write(db_dir.join("data"), "rows").unwrap();
        let (mut db, db_strategy) = app_service(&db_dir);
        db.name = "db".into();
        db.key = "x:db".into();
        db.run_by = RunBy::Docker {
            container: "db".into(),
        };
        let db_backup = snapshotter
            .take(&db, &db_strategy, "manual", 1024, &mut cancel, &progress)
            .await
            .unwrap();

        // The two backups of the app the panel lists.
        let first = backup(&snapshotter, &service, &strategy, true).await;
        let second = backup(&snapshotter, &service, &strategy, true).await;

        // Two rollbacks put the app's data back, then fail on the database's,
        // so the panel records neither pre-restore snapshot of the app.
        let mut safeties = Vec::new();
        for _ in 0..2 {
            let (safety, _) = snapshotter
                .restore_uncounted(
                    &service,
                    &strategy,
                    &second,
                    &systemd,
                    &mut cancel,
                    &progress,
                )
                .await
                .unwrap();
            snapshotter
                .restore(
                    &db,
                    &db_strategy,
                    &db_backup.id,
                    &RefusesToStop,
                    &mut cancel,
                    &progress,
                )
                .await
                .unwrap_err();
            safeties.push(safety.id().to_string());
            drop(safety);
            tokio::time::sleep(Duration::from_millis(1100)).await;
        }

        // Counted, those two would have pushed out both backups the panel
        // lists. Uncounted, they're kept beside them.
        let failed = backup(&snapshotter, &service, &strategy, false).await;
        assert_eq!(
            ids(&snapshotter),
            vec![
                first,
                second.clone(),
                safeties[0].clone(),
                safeties[1].clone(),
                failed
            ]
        );

        // And go as a failed restore's snapshot does, once as many newer
        // backups are kept as a backup taken then would have waited for.
        let third = backup(&snapshotter, &service, &strategy, true).await;
        assert_eq!(
            ids(&snapshotter),
            vec![
                second,
                safeties[0].clone(),
                safeties[1].clone(),
                third.clone()
            ]
        );
        let fourth = backup(&snapshotter, &service, &strategy, true).await;
        assert_eq!(ids(&snapshotter), vec![third.clone(), fourth.clone()]);

        // A rollback that works counts them once it's done.
        let (safety, _) = snapshotter
            .restore_uncounted(
                &service,
                &strategy,
                &fourth,
                &systemd,
                &mut cancel,
                &progress,
            )
            .await
            .unwrap();
        let marker = snapshotter
            .service_dir("app")
            .join(safety.id())
            .join(NOT_RESTORED);
        assert!(marker.exists());
        let safety = safety.count(&progress).await;
        assert!(!marker.exists());
        assert_eq!(ids(&snapshotter), vec![third, fourth, safety]);
    }

    /// Stops the service only when let, and starts it straight away.
    struct StopsWhenLet(tokio::sync::Notify);

    impl Lifecycle for StopsWhenLet {
        async fn act(&self, _: &str, action: ServiceAction) -> daemon_services::Result<()> {
            if action == ServiceAction::Stop {
                self.0.notified().await;
            }
            Ok(())
        }
        async fn status(
            &self,
            target: &str,
        ) -> daemon_services::Result<daemon_protocol::ServiceStatus> {
            Err(daemon_services::ServiceError::Command(format!(
                "{target} refused"
            )))
        }
        async fn logs(&self, _: &str, _: u32) -> daemon_services::Result<Vec<String>> {
            Ok(vec![])
        }
    }

    #[tokio::test]
    async fn a_backup_waits_for_a_running_restore() {
        let (_dir, _app, mut service, strategy, snapshotter) = setup("one");
        service.run_by = RunBy::Docker {
            container: "app".into(),
        };
        let snapshotter = snapshotter.keeping(Some(2));
        let progress = progress();
        let (_tx, mut cancel) = watch::channel(false);

        let mut taken = Vec::new();
        for reason in ["manual", "weekly"] {
            taken.push(
                snapshotter
                    .take(&service, &strategy, reason, 1024, &mut cancel, &progress)
                    .await
                    .unwrap()
                    .id,
            );
        }

        // The restore of the oldest waits for the container to stop.
        let lifecycle = StopsWhenLet(tokio::sync::Notify::new());
        let (_restore_tx, mut restore_cancel) = watch::channel(false);
        let mut restore = std::pin::pin!(snapshotter.restore(
            &service,
            &strategy,
            &taken[0],
            &lifecycle,
            &mut restore_cancel,
            &progress
        ));
        assert!(
            tokio::time::timeout(Duration::from_millis(500), &mut restore)
                .await
                .is_err(),
            "the restore should wait for the stop"
        );

        let mut backup = std::pin::pin!(snapshotter.take(
            &service,
            &strategy,
            "scheduled",
            1024,
            &mut cancel,
            &progress
        ));
        assert!(
            tokio::time::timeout(Duration::from_millis(500), &mut backup)
                .await
                .is_err(),
            "the backup should wait for the restore"
        );
        assert!(ids(&snapshotter).contains(&taken[0]));

        lifecycle.0.notify_one();
        let (_, restored) = restore.await.unwrap();
        assert_eq!(restored.id, taken[0]);
        backup.await.unwrap();
        assert_eq!(ids(&snapshotter).len(), 2);
    }

    #[tokio::test]
    async fn a_restore_never_reads_a_snapshot_still_being_uploaded() {
        let (_dir, _app, service, strategy, snapshotter) = setup("one");
        let snapshotter = snapshotter.keeping(Some(2));
        let progress = progress();
        let (_tx, mut cancel) = watch::channel(false);
        let systemd = daemon_services::systemd::SystemdAdapter::default();

        let listed = backup(&snapshotter, &service, &strategy, true).await;
        let (sending, uploading) = snapshotter
            .take_for_upload(
                &service,
                &strategy,
                "scheduled",
                1024,
                &mut cancel,
                &progress,
            )
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(1100)).await;

        // The one being sent can't be restored yet.
        let failure = snapshotter
            .restore(
                &service,
                &strategy,
                &sending.id,
                &systemd,
                &mut cancel,
                &progress,
            )
            .await
            .unwrap_err();
        assert_eq!(failure.phase, "restore");
        assert!(failure.message.contains(&sending.id), "{}", failure.message);
        assert_eq!(ids(&snapshotter), vec![listed.clone(), sending.id.clone()]);

        // Another one can, and its newer pre-restore snapshot leaves the one
        // being sent alone.
        let (safety, _) = snapshotter
            .restore(
                &service,
                &strategy,
                &listed,
                &systemd,
                &mut cancel,
                &progress,
            )
            .await
            .unwrap();
        assert_eq!(
            ids(&snapshotter),
            vec![listed, sending.id.clone(), safety.clone()]
        );

        // Sent, it counts and can be restored.
        uploading
            .finish(true, &mut cancel, &progress)
            .await
            .unwrap();
        assert_eq!(ids(&snapshotter), vec![sending.id.clone(), safety]);
        snapshotter
            .restore(
                &service,
                &strategy,
                &sending.id,
                &systemd,
                &mut cancel,
                &progress,
            )
            .await
            .unwrap();

        // A failed upload never can.
        tokio::time::sleep(Duration::from_millis(1100)).await;
        let failed = backup(&snapshotter, &service, &strategy, false).await;
        let failure = snapshotter
            .restore(
                &service,
                &strategy,
                &failed,
                &systemd,
                &mut cancel,
                &progress,
            )
            .await
            .unwrap_err();
        assert!(failure.message.contains(&failed), "{}", failure.message);
    }

    #[tokio::test]
    async fn an_upload_finishing_during_a_restore_waits_to_prune() {
        let (_dir, _app, mut service, strategy, snapshotter) = setup("one");
        service.run_by = RunBy::Docker {
            container: "app".into(),
        };
        let snapshotter = snapshotter.keeping(Some(2));
        let progress = progress();
        let (_tx, mut cancel) = watch::channel(false);

        let oldest = backup(&snapshotter, &service, &strategy, true).await;
        backup(&snapshotter, &service, &strategy, true).await;
        let (sending, uploading) = snapshotter
            .take_for_upload(
                &service,
                &strategy,
                "scheduled",
                1024,
                &mut cancel,
                &progress,
            )
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(1100)).await;

        // The oldest is being restored, past its pre-restore snapshot.
        let lifecycle = StopsWhenLet(tokio::sync::Notify::new());
        let (_restore_tx, mut restore_cancel) = watch::channel(false);
        let mut restore = std::pin::pin!(snapshotter.restore(
            &service,
            &strategy,
            &oldest,
            &lifecycle,
            &mut restore_cancel,
            &progress
        ));
        assert!(
            tokio::time::timeout(Duration::from_millis(500), &mut restore)
                .await
                .is_err(),
            "the restore should wait for the stop"
        );

        // The upload finishes now. Counting it would prune the oldest, so
        // it waits for the restore.
        let mut finish = std::pin::pin!(uploading.finish(true, &mut cancel, &progress));
        assert!(
            tokio::time::timeout(Duration::from_millis(500), &mut finish)
                .await
                .is_err(),
            "the upload's end should wait for the restore"
        );
        assert!(ids(&snapshotter).contains(&oldest));
        assert!(ids(&snapshotter).contains(&sending.id));

        lifecycle.0.notify_one();
        let (safety, restored) = restore.await.unwrap();
        assert_eq!(restored.id, oldest);
        finish.await.unwrap();
        assert_eq!(ids(&snapshotter), vec![sending.id, safety]);
    }

    #[tokio::test]
    async fn an_upload_cancelled_while_waiting_to_finish_never_counts() {
        let (_dir, _app, service, strategy, snapshotter) = setup("one");
        let snapshotter = snapshotter.keeping(Some(2));
        let progress = progress();
        let (_tx, mut cancel) = watch::channel(false);

        let first = backup(&snapshotter, &service, &strategy, true).await;
        let second = backup(&snapshotter, &service, &strategy, true).await;
        let (sending, uploading) = snapshotter
            .take_for_upload(
                &service,
                &strategy,
                "scheduled",
                1024,
                &mut cancel,
                &progress,
            )
            .await
            .unwrap();

        // Sent, but cancelled while a restore holds the service.
        let (_restore_tx, mut restore_cancel) = watch::channel(false);
        let restoring = snapshotter
            .one_at_a_time("app", &mut restore_cancel, &progress)
            .await
            .unwrap();
        let (cancel_tx, mut cancelled) = watch::channel(false);
        cancel_tx.send(true).unwrap();
        let failure = uploading
            .finish(true, &mut cancelled, &progress)
            .await
            .unwrap_err();
        assert_eq!(failure.phase, "cancelled");
        drop(restoring);

        // It never counts, and the next backup prunes it, not those listed.
        assert!(snapshotter
            .service_dir("app")
            .join(&sending.id)
            .join(NOT_UPLOADED)
            .exists());
        tokio::time::sleep(Duration::from_millis(1100)).await;
        let next = backup(&snapshotter, &service, &strategy, true).await;
        assert_eq!(ids(&snapshotter), vec![second, next]);
        assert!(!ids(&snapshotter).contains(&first));
    }

    /// A backup the panel lists, written straight to disk with no files.
    fn listed_backup(snapshotter: &Snapshotter, id: &str, created_at: i64) {
        let dir = snapshotter.service_dir("app").join(id);
        std::fs::create_dir_all(&dir).unwrap();
        let manifest = Manifest {
            service: "app".into(),
            id: id.into(),
            created_at,
            reason: "scheduled".into(),
            strategy: "tar".into(),
            files: vec![],
            total_bytes: 0,
            uploaded_to: None,
            machine: None,
            checked: None,
            took_ms: None,
        };
        std::fs::write(
            dir.join("manifest.json"),
            serde_json::to_vec(&manifest).unwrap(),
        )
        .unwrap();
    }

    #[tokio::test]
    async fn a_restore_without_a_number_keeps_the_default() {
        let (_dir, _app, service, strategy, snapshotter) = setup("one");
        let (_tx, mut cancel) = watch::channel(false);
        let progress = progress();

        // The oldest of ten, more than the default, restored where no
        // number was ever sent.
        let mut restoring = snapshotter
            .take(&service, &strategy, "manual", 1024, &mut cancel, &progress)
            .await
            .unwrap();
        restoring.created_at -= 100;
        std::fs::write(
            snapshotter
                .service_dir("app")
                .join(&restoring.id)
                .join("manifest.json"),
            serde_json::to_vec(&restoring).unwrap(),
        )
        .unwrap();
        for n in 1..=9 {
            listed_backup(
                &snapshotter,
                &format!("newer-{n}"),
                restoring.created_at + n,
            );
        }

        let (safety, _) = snapshotter
            .restore(
                &service,
                &strategy,
                &restoring.id,
                &daemon_services::systemd::SystemdAdapter::default(),
                &mut cancel,
                &progress,
            )
            .await
            .unwrap();

        // It prunes back to 7, but never the one it restored from. Its own
        // snapshot counts once the restore has worked.
        let mut kept = ids(&snapshotter);
        kept.sort();
        let mut expected: Vec<String> = (3..=9).map(|n| format!("newer-{n}")).collect();
        expected.extend([restoring.id, safety]);
        expected.sort();
        assert_eq!(kept, expected);
    }

    #[tokio::test]
    async fn a_failed_restore_without_a_number_keeps_its_snapshot_as_a_backup_would() {
        let (_dir, _app, mut service, strategy, snapshotter) = setup("one");
        service.run_by = RunBy::Docker {
            container: "app".into(),
        };
        let (_tx, mut cancel) = watch::channel(false);
        let progress = progress();

        let listed = snapshotter
            .take(&service, &strategy, "manual", 1024, &mut cancel, &progress)
            .await
            .unwrap();
        // Six newer ones the panel lists, seven in all.
        let later = listed.created_at + 100;
        for n in 1..=6 {
            listed_backup(&snapshotter, &format!("newer-{n}"), later + n);
        }

        snapshotter
            .restore(
                &service,
                &strategy,
                &listed.id,
                &RefusesToStop,
                &mut cancel,
                &progress,
            )
            .await
            .unwrap_err();
        let safety = snapshotter
            .list("app")
            .into_iter()
            .find(|m| m.reason == "pre-restore")
            .unwrap()
            .id;

        // Six newer ones aren't enough for a backup taken then to go.
        backup(&snapshotter, &service, &strategy, false).await;
        assert!(ids(&snapshotter).contains(&safety));
        assert!(ids(&snapshotter).contains(&listed.id));

        // At seven it goes, with the oldest the panel lists.
        listed_backup(&snapshotter, "newer-7", later + 7);
        backup(&snapshotter, &service, &strategy, false).await;
        let mut kept = ids(&snapshotter);
        kept.sort();
        let expected: Vec<String> = (1..=7).map(|n| format!("newer-{n}")).collect();
        assert_eq!(kept, expected);
    }

    /// The snapshots of the app, as a set: the order of those taken in the
    /// same second is no part of what's tested.
    fn kept(snapshotter: &Snapshotter) -> std::collections::BTreeSet<String> {
        ids(snapshotter).into_iter().collect()
    }

    /// Restores `id` with a lifecycle that refuses to stop, so it fails
    /// after its pre-restore snapshot, and returns that snapshot's id.
    async fn fail_to_restore(
        snapshotter: &Snapshotter,
        service: &ManagedService,
        strategy: &Strategy,
        id: &str,
    ) -> String {
        let (_tx, mut cancel) = watch::channel(false);
        let progress = progress();
        let before = kept(snapshotter);
        let failure = snapshotter
            .restore(
                service,
                strategy,
                id,
                &RefusesToStop,
                &mut cancel,
                &progress,
            )
            .await
            .unwrap_err();
        let safety = snapshotter
            .list("app")
            .into_iter()
            .find(|m| m.reason == "pre-restore" && !before.contains(&m.id))
            .unwrap()
            .id;
        assert!(failure.message.contains(&safety), "{}", failure.message);
        safety
    }

    fn set(ids: &[&str]) -> std::collections::BTreeSet<String> {
        ids.iter().map(|id| id.to_string()).collect()
    }

    #[tokio::test]
    async fn failed_restores_snapshots_never_pile_up_without_backups() {
        let (_dir, _app, mut service, strategy, snapshotter) = setup("one");
        service.run_by = RunBy::Docker {
            container: "app".into(),
        };
        let snapshotter = snapshotter.keeping(Some(2));
        let (_tx, mut cancel) = watch::channel(false);
        let progress = progress();

        // One backup the panel lists, and four failed restores' snapshots
        // from before it: no newer backups will ever push those out.
        let listed = backup(&snapshotter, &service, &strategy, true).await;
        let then = snapshotter.list("app")[0].created_at;
        for n in 1..=4 {
            let id = format!("failed-{n}");
            listed_backup(&snapshotter, &id, then - 50 + n);
            std::fs::write(
                snapshotter.service_dir("app").join(&id).join(NOT_RESTORED),
                b"",
            )
            .unwrap();
        }

        // Restoring the oldest of them fails too. Its snapshot, the first
        // since the backup, stays; of the four older ones only the newest
        // would, but the one being restored stays as well.
        let first = fail_to_restore(&snapshotter, &service, &strategy, "failed-1").await;
        assert_eq!(
            kept(&snapshotter),
            set(&["failed-1", "failed-4", &listed, &first])
        );

        // Another fails during an upload: what's being sent stays, and the
        // backup the panel lists.
        let (sending, uploading) = snapshotter
            .take_for_upload(
                &service,
                &strategy,
                "scheduled",
                1024,
                &mut cancel,
                &progress,
            )
            .await
            .unwrap();
        let second = fail_to_restore(&snapshotter, &service, &strategy, &listed).await;
        assert_eq!(
            kept(&snapshotter),
            set(&[&listed, &first, &sending.id, &second])
        );
        drop(uploading);
    }

    #[tokio::test]
    async fn retries_never_remove_the_data_from_before_the_first_failed_restore() {
        let (_dir, _app, mut service, strategy, snapshotter) = setup("one");
        service.run_by = RunBy::Docker {
            container: "app".into(),
        };
        let snapshotter = snapshotter.keeping(Some(2));
        let listed = backup(&snapshotter, &service, &strategy, true).await;

        // A restore fails partway, and is tried again three times: each
        // retry's snapshot holds what the failed ones left. The first one
        // holds the data from before, which no backup has.
        let first = fail_to_restore(&snapshotter, &service, &strategy, &listed).await;
        let mut last = String::new();
        for _ in 0..3 {
            last = fail_to_restore(&snapshotter, &service, &strategy, &listed).await;
            assert!(kept(&snapshotter).contains(&first));
            assert_eq!(kept(&snapshotter).len(), 3, "{:?}", kept(&snapshotter));
        }
        assert_eq!(kept(&snapshotter), set(&[&listed, &first, &last]));
    }

    #[test]
    fn a_manifest_rewritten_is_always_there_to_read() {
        let tmp = tempfile::tempdir().unwrap();
        let snapshotter = Snapshotter::new(tmp.path().to_path_buf(), 100, crate::DEFAULT_RETENTION);
        listed_backup(&snapshotter, "sending", 1);
        let dir = snapshotter.service_dir("app").join("sending");
        let mut manifest = snapshotter.list("app").remove(0);
        manifest.uploaded_to = Some("s3://bucket/app/sending".into());

        // Rewritten over and over while it's listed, as an upload does
        // outside the service's lock: every listing finds it.
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let writer = {
            let stop = Arc::clone(&stop);
            std::thread::spawn(move || {
                while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                    write_manifest(&dir, &manifest).unwrap();
                }
            })
        };
        for _ in 0..2000 {
            assert_eq!(snapshotter.list("app").len(), 1);
        }
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        writer.join().unwrap();

        let read = snapshotter.list("app").remove(0);
        assert_eq!(read.uploaded_to.as_deref(), Some("s3://bucket/app/sending"));
        let left: Vec<_> = std::fs::read_dir(snapshotter.service_dir("app").join("sending"))
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(left, ["manifest.json"]);
    }

    fn mode(path: &Path) -> u32 {
        use std::os::unix::fs::PermissionsExt;
        std::fs::symlink_metadata(path)
            .unwrap()
            .permissions()
            .mode()
            & 0o7777
    }

    #[tokio::test]
    async fn a_dump_goes_into_a_new_file_only_its_owner_can_read() {
        let tmp = tempfile::tempdir().unwrap();
        let out = tmp.path().join("postgres.sql");
        let (_tx, mut cancel) = watch::channel(false);
        let progress = progress();

        dump_to_file(
            "sh",
            &["-c", "echo 'CREATE ROLE app;'; echo 'a warning' >&2"],
            &out,
            None,
            &mut cancel,
            &progress,
        )
        .await
        .unwrap();

        // Standard error goes to the job's log, never into the dump.
        assert_eq!(std::fs::read_to_string(&out).unwrap(), "CREATE ROLE app;\n");
        assert_eq!(mode(&out), 0o600);
        let (bytes, sha256) = crate::sha256_file(&out).await.unwrap();
        assert_eq!(bytes, "CREATE ROLE app;\n".len() as u64);
        assert_eq!(sha256.len(), 64);
    }

    #[tokio::test]
    async fn a_failed_dump_says_which_tool_and_keeps_what_it_printed() {
        let tmp = tempfile::tempdir().unwrap();
        let out = tmp.path().join("postgres.sql");
        let (_tx, mut cancel) = watch::channel(false);
        let progress = progress();

        let failed = dump_to_file(
            "sh",
            &["-c", "echo partial; echo 'could not connect' >&2; exit 2"],
            &out,
            None,
            &mut cancel,
            &progress,
        )
        .await
        .unwrap_err();

        assert_eq!(failed.phase, "dump");
        assert_eq!(failed.message, "sh exited 2");
        assert_eq!(failed.output_tail, ["could not connect"]);
    }

    #[tokio::test]
    async fn a_dump_never_writes_through_a_link_or_over_a_file() {
        let tmp = tempfile::tempdir().unwrap();
        let (_tx, mut cancel) = watch::channel(false);
        let progress = progress();
        let ran = tmp.path().join("ran");
        let elsewhere = tmp.path().join("elsewhere");
        std::fs::write(&elsewhere, "kept").unwrap();
        let link = tmp.path().join("postgres.sql");
        std::os::unix::fs::symlink(&elsewhere, &link).unwrap();
        let dangling = tmp.path().join("dump.sql");
        std::os::unix::fs::symlink(tmp.path().join("missing"), &dangling).unwrap();
        let there = tmp.path().join("mysql.sql");
        std::fs::write(&there, "old").unwrap();

        for out in [&link, &dangling, &there] {
            let failed = dump_to_file(
                "touch",
                &[ran.to_str().unwrap()],
                out,
                None,
                &mut cancel,
                &progress,
            )
            .await
            .unwrap_err();
            assert_eq!(failed.phase, "dump", "{out:?}");
            assert!(failed.message.starts_with("could not create"), "{failed:?}");
        }
        assert!(!ran.exists(), "the dump tool must not have run");
        assert_eq!(std::fs::read_to_string(&elsewhere).unwrap(), "kept");
        assert!(!tmp.path().join("missing").exists());
        assert_eq!(std::fs::read_to_string(&there).unwrap(), "old");
    }

    /// A database installed on the machine is dumped as its own user, who
    /// can't get into the snapshot's folder (issue #76). Running a child as
    /// another user needs root: CI runs ignored tests as root.
    #[tokio::test]
    #[ignore = "needs root; CI runs it as root"]
    async fn a_dump_run_as_another_user_lands_in_a_folder_only_root_can_enter() {
        use std::os::unix::fs::MetadataExt;

        // SAFETY: geteuid only reads this process's own id.
        if unsafe { libc::geteuid() } != 0 {
            return;
        }
        let nobody = daemon_files::lookup_user("nobody").expect("a nobody user");
        assert_ne!(nobody.0, 0);
        let tmp = tempfile::tempdir().unwrap();
        let snapshotter = Snapshotter::new(tmp.path().join("backups"), 100, 2);
        let (_id, dir) = snapshotter
            .new_snapshot_dir("postgresql", "manual")
            .unwrap();
        assert_eq!(mode(&dir), 0o700);
        assert_eq!(std::fs::metadata(&dir).unwrap().uid(), 0);
        let (_tx, mut cancel) = watch::channel(false);
        let progress = progress();

        // What broke: the user's own shell can't make a file in there.
        let by_shell = dir.join("by-shell.sql");
        let shell = run_child(
            "sh",
            &["-c", &format!("echo x > '{}'", by_shell.display())],
            None,
            &[],
            Duration::from_secs(10),
            &mut cancel,
            &progress,
            Some(nobody),
        )
        .await;
        assert!(!shell.success(), "{shell:?}");
        assert!(!by_shell.exists());

        let out = dir.join("postgres.sql");
        dump_to_file(
            "sh",
            &["-c", "id -u; echo 'a warning' >&2"],
            &out,
            Some(nobody),
            &mut cancel,
            &progress,
        )
        .await
        .unwrap();

        assert_eq!(
            std::fs::read_to_string(&out).unwrap(),
            format!("{}\n", nobody.0),
            "written by the dump tool, as nobody"
        );
        let meta = std::fs::symlink_metadata(&out).unwrap();
        assert_eq!((meta.uid(), mode(&out)), (0, 0o600));
        assert_eq!(mode(&dir), 0o700);
        let (bytes, _) = crate::sha256_file(&out).await.unwrap();
        assert_eq!(bytes, format!("{}\n", nobody.0).len() as u64);
    }

    /// A backup run as the panel's are: taken, checked, then uploaded. With
    /// `corrupt`, its archive is cut in half before the check, as a dump
    /// cut short would leave it.
    async fn checked_backup(
        snapshotter: &Snapshotter,
        service: &ManagedService,
        strategy: &Strategy,
        corrupt: bool,
    ) -> (String, Verified, Finished) {
        let (_tx, mut cancel) = watch::channel(false);
        let progress = progress();
        let (mut manifest, uploading) = snapshotter
            .take_for_upload(service, strategy, "scheduled", 1024, &mut cancel, &progress)
            .await
            .unwrap();
        if corrupt {
            let archive = snapshotter
                .service_dir("app")
                .join(&manifest.id)
                .join("files.tar.gz");
            let bytes = std::fs::read(&archive).unwrap();
            std::fs::write(&archive, &bytes[..bytes.len() / 2]).unwrap();
        }
        let verified = uploading
            .check(
                &mut manifest,
                Instant::now() + Duration::from_secs(600),
                &mut cancel,
                &progress,
            )
            .await
            .unwrap();
        // A check that fails doesn't stop the backup: it's still sent, and
        // counts once that worked.
        let finished = uploading
            .finish(true, &mut cancel, &progress)
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(1100)).await;
        (manifest.id, verified, finished)
    }

    fn checked_on_disk(snapshotter: &Snapshotter, id: &str) -> Option<Outcome> {
        snapshotter
            .list("app")
            .into_iter()
            .find(|m| m.id == id)
            .unwrap()
            .checked
    }

    #[tokio::test]
    async fn failed_checks_never_push_out_the_newest_backup_that_passed() {
        let (_dir, _app, service, strategy, snapshotter) = setup("one");
        let snapshotter = snapshotter.keeping(Some(2));

        let (good, verified, _) = checked_backup(&snapshotter, &service, &strategy, false).await;
        assert_eq!(verified.outcome, Outcome::Passed, "{}", verified.message);
        assert_eq!(checked_on_disk(&snapshotter, &good), Some(Outcome::Passed));

        let (bad1, verified, _) = checked_backup(&snapshotter, &service, &strategy, true).await;
        assert_eq!(verified.outcome, Outcome::Failed, "{}", verified.message);
        assert_eq!(checked_on_disk(&snapshotter, &bad1), Some(Outcome::Failed));
        let (bad2, _, finished) = checked_backup(&snapshotter, &service, &strategy, true).await;
        assert_eq!(finished.kept_last_good.as_deref(), Some(good.as_str()));
        assert_eq!(
            ids(&snapshotter),
            vec![good.clone(), bad1.clone(), bad2.clone()]
        );

        // However many fail, it's the one extra, never more.
        let (bad3, _, finished) = checked_backup(&snapshotter, &service, &strategy, true).await;
        assert_eq!(finished.kept_last_good.as_deref(), Some(good.as_str()));
        let kept = vec![good, bad2.clone(), bad3.clone()];
        assert_eq!(ids(&snapshotter), kept);
        assert_eq!(finished.snapshots_on_machine, kept);

        // Once a newer one passes, the number holds again.
        let (next, _, finished) = checked_backup(&snapshotter, &service, &strategy, false).await;
        assert_eq!(finished.kept_last_good, None);
        assert_eq!(ids(&snapshotter), vec![bad3, next]);
    }

    #[tokio::test]
    async fn a_check_cut_off_by_a_cancel_or_a_crash_is_never_good_and_prunes_nothing() {
        let (_dir, _app, service, strategy, snapshotter) = setup("one");
        let snapshotter = snapshotter.keeping(Some(2));
        let progress = progress();
        // From before checks, more than the number: the next prune removes
        // the oldest.
        for (id, at) in [
            ("100-scheduled", 100),
            ("101-scheduled", 101),
            ("102-scheduled", 102),
        ] {
            listed_backup(&snapshotter, id, at);
        }

        // Cancelled during the check: the job fails, and nothing is pruned.
        let (tx, mut cancel) = watch::channel(false);
        let (mut manifest, uploading) = snapshotter
            .take_for_upload(
                &service,
                &strategy,
                "scheduled",
                1024,
                &mut cancel,
                &progress,
            )
            .await
            .unwrap();
        tx.send(true).unwrap();
        let failure = uploading
            .check(
                &mut manifest,
                Instant::now() + Duration::from_secs(600),
                &mut cancel,
                &progress,
            )
            .await
            .unwrap_err();
        assert_eq!(failure.phase, "cancelled");
        drop(uploading);
        let cancelled = manifest.id;

        // A daemon stopped between the dump and the check's outcome.
        let (_tx, mut cancel) = watch::channel(false);
        let (crashed, uploading) = snapshotter
            .take_for_upload(
                &service,
                &strategy,
                "scheduled",
                1024,
                &mut cancel,
                &progress,
            )
            .await
            .unwrap();
        std::mem::forget(uploading);

        for id in [&cancelled, &crashed.id] {
            assert_eq!(checked_on_disk(&snapshotter, id), Some(Outcome::NotChecked));
        }
        assert_eq!(ids(&snapshotter).len(), 5, "nothing was pruned");
        let good = retention::last_good(&snapshotter.list("app")).map(|m| m.id.clone());
        assert_eq!(good.as_deref(), Some("102-scheduled"));
        // The cancelled one never finished, so it can't be restored.
        assert!(!snapshotter.on_machine("app").contains(&cancelled));

        // A cancel that comes during the upload prunes nothing either.
        let (tx, mut cancel) = watch::channel(false);
        let (mut manifest, uploading) = snapshotter
            .take_for_upload(
                &service,
                &strategy,
                "scheduled",
                1024,
                &mut cancel,
                &progress,
            )
            .await
            .unwrap();
        uploading
            .check(
                &mut manifest,
                Instant::now() + Duration::from_secs(600),
                &mut cancel,
                &progress,
            )
            .await
            .unwrap();
        tx.send(true).unwrap();
        uploading
            .finish(true, &mut cancel, &progress)
            .await
            .unwrap();
        assert!(ids(&snapshotter).contains(&"100-scheduled".to_string()));
    }

    #[tokio::test]
    async fn a_check_without_time_left_in_the_job_is_not_checked() {
        let (_dir, _app, service, strategy, snapshotter) = setup("one");
        let (_tx, mut cancel) = watch::channel(false);
        let progress = progress();
        let (mut manifest, uploading) = snapshotter
            .take_for_upload(
                &service,
                &strategy,
                "scheduled",
                1024,
                &mut cancel,
                &progress,
            )
            .await
            .unwrap();

        // Half of what's left goes to the check: too little for gzip -t.
        let verified = uploading
            .check(
                &mut manifest,
                Instant::now() + Duration::from_secs(2),
                &mut cancel,
                &progress,
            )
            .await
            .unwrap();

        assert_eq!(
            verified.outcome,
            Outcome::NotChecked,
            "{}",
            verified.message
        );
        assert_eq!(manifest.checked, Some(Outcome::NotChecked));
        assert!(manifest.took_ms.is_some());
        assert_eq!(
            checked_on_disk(&snapshotter, &manifest.id),
            Some(Outcome::NotChecked)
        );
    }

    #[tokio::test]
    async fn a_local_backup_s_check_gets_the_time_an_upload_would_have_had() {
        let (_dir, _app, service, strategy, snapshotter) = setup("one");
        let (_tx, mut cancel) = watch::channel(false);
        let progress = progress();

        for (local, expected) in [(false, Outcome::NotChecked), (true, Outcome::Passed)] {
            let (mut manifest, uploading) = snapshotter
                .take_for_upload(
                    &service,
                    &strategy,
                    "scheduled",
                    1024,
                    &mut cancel,
                    &progress,
                )
                .await
                .unwrap();
            let uploading = if local {
                uploading.kept_here()
            } else {
                uploading
            };
            // Half of 9 seconds is too little for gzip -t; nearly all of it
            // isn't.
            let verified = uploading
                .check(
                    &mut manifest,
                    Instant::now() + Duration::from_secs(9),
                    &mut cancel,
                    &progress,
                )
                .await
                .unwrap();
            assert_eq!(verified.outcome, expected, "{}", verified.message);
            tokio::time::sleep(Duration::from_millis(1100)).await;
        }
    }

    #[tokio::test]
    async fn a_local_backup_whose_check_can_t_be_recorded_reports_not_checked() {
        let (_dir, _app, service, strategy, snapshotter) = setup("one");
        let (_tx, mut cancel) = watch::channel(false);
        let progress = progress();
        let (mut manifest, uploading) = snapshotter
            .take_for_upload(&service, &strategy, "manual", 1024, &mut cancel, &progress)
            .await
            .unwrap();
        // A manifest that can't be written, even by root.
        let dir = snapshotter.service_dir("app").join(&manifest.id);
        std::fs::create_dir(dir.join("manifest.json.partial")).unwrap();

        let verified = uploading
            .kept_here()
            .check(
                &mut manifest,
                Instant::now() + Duration::from_secs(600),
                &mut cancel,
                &progress,
            )
            .await
            .unwrap();

        // What the panel gets is what the machine holds.
        assert_eq!(
            checked_on_disk(&snapshotter, &manifest.id),
            Some(Outcome::NotChecked)
        );
        assert_eq!(manifest.checked, Some(Outcome::NotChecked));
        assert_eq!(verified.outcome, Outcome::NotChecked);
        assert!(
            verified.message.starts_with(
                "files.tar.gz passed gzip -t; that couldn't be recorded, so it counts as not checked: "
            ),
            "{}",
            verified.message
        );
    }

    #[tokio::test]
    async fn a_local_backup_s_messages_never_talk_of_an_upload() {
        let (_dir, _app, service, strategy, snapshotter) = setup("one");
        let (_tx, mut cancel) = watch::channel(false);
        let progress = progress();
        let (stuck, uploading) = snapshotter
            .take_for_upload(&service, &strategy, "manual", 1024, &mut cancel, &progress)
            .await
            .unwrap();
        let uploading = uploading.kept_here();

        // Still being checked: no restore reads it.
        let refused = snapshotter
            .restore(
                &service,
                &strategy,
                &stuck.id,
                &daemon_services::systemd::SystemdAdapter::default(),
                &mut cancel,
                &progress,
            )
            .await
            .unwrap_err();
        assert_eq!(
            refused.message,
            format!(
                "snapshot {} is a backup that hasn't finished: it's still being checked or uploaded, or that was cut off or failed",
                stuck.id
            )
        );

        // A marker that can't be removed, as on a folder gone read-only.
        let marker = snapshotter
            .service_dir("app")
            .join(&stuck.id)
            .join(NOT_UPLOADED);
        std::fs::remove_file(&marker).unwrap();
        std::fs::create_dir_all(marker.join("held")).unwrap();
        let failure = uploading
            .finish(true, &mut cancel, &progress)
            .await
            .unwrap_err();
        assert!(
            failure.message.starts_with(&format!(
                "snapshot {} was checked but could not be marked as finished, so the machine doesn't keep it: ",
                stuck.id
            )),
            "{}",
            failure.message
        );
    }

    #[tokio::test]
    async fn a_pre_restore_snapshot_never_takes_the_place_of_the_last_good_backup() {
        let (_dir, _app, service, strategy, snapshotter) = setup("one");
        let snapshotter = snapshotter.keeping(Some(2));
        let (_tx, mut cancel) = watch::channel(false);
        let progress = progress();

        // A backup from before checks: no `checked`, like the pre-restore
        // snapshot about to be taken.
        let good = snapshotter
            .take(
                &service,
                &strategy,
                "scheduled",
                1024,
                &mut cancel,
                &progress,
            )
            .await
            .unwrap()
            .id;
        assert_eq!(checked_on_disk(&snapshotter, &good), None);
        tokio::time::sleep(Duration::from_millis(1100)).await;
        let (safety, _) = snapshotter
            .restore(
                &service,
                &strategy,
                &good,
                &daemon_services::systemd::SystemdAdapter::default(),
                &mut cancel,
                &progress,
            )
            .await
            .unwrap();
        assert_eq!(checked_on_disk(&snapshotter, &safety), None);
        tokio::time::sleep(Duration::from_millis(1100)).await;

        // The pre-restore snapshot is newer and as unchecked, but it may hold
        // the broken data the restore was meant to fix: the backup stays.
        let (bad1, _, _) = checked_backup(&snapshotter, &service, &strategy, true).await;
        let (bad2, _, finished) = checked_backup(&snapshotter, &service, &strategy, true).await;
        assert_eq!(finished.kept_last_good.as_deref(), Some(good.as_str()));
        assert_eq!(ids(&snapshotter), vec![good, bad1, bad2]);
        assert!(!ids(&snapshotter).contains(&safety));
    }

    #[test]
    fn a_manifest_from_before_checks_reads_and_writes_as_before() {
        let old = serde_json::json!({
            "service": "app", "id": "1-scheduled", "created_at": 1, "reason": "scheduled",
            "strategy": "tar", "files": [], "total_bytes": 0, "uploaded_to": null,
        });
        let manifest: Manifest = serde_json::from_value(old.clone()).unwrap();
        assert_eq!((manifest.checked, manifest.took_ms), (None, None));
        assert_eq!(serde_json::to_value(&manifest).unwrap(), old);

        let mut new = old;
        new["checked"] = "not_checked".into();
        new["took_ms"] = 1200.into();
        let manifest: Manifest = serde_json::from_value(new).unwrap();
        assert_eq!(manifest.checked, Some(Outcome::NotChecked));
        assert_eq!(manifest.took_ms, Some(1200));
    }

    #[test]
    fn a_check_outcome_from_a_later_daemon_still_lists_as_not_checked() {
        let (_dir, _app, _service, _strategy, snapshotter) = setup("one");
        listed_backup(&snapshotter, "100-scheduled", 100);
        let path = snapshotter
            .service_dir("app")
            .join("100-scheduled")
            .join("manifest.json");
        let mut later: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        later["checked"] = "restored_in_a_sandbox".into();
        std::fs::write(&path, later.to_string()).unwrap();

        // Dropped from the list, it would never be pruned or restored.
        assert_eq!(ids(&snapshotter), vec!["100-scheduled".to_string()]);
        assert_eq!(
            checked_on_disk(&snapshotter, "100-scheduled"),
            Some(Outcome::NotChecked)
        );
    }

    #[test]
    fn mysql_dumps_always_write_the_line_their_check_looks_for() {
        assert!(MYSQLDUMP_ARGS.contains(&"--comments"));
        assert!(MYSQL_DUMP.contains(" --comments "));
    }
}
