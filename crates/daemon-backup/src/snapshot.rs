use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use daemon_jobs::{run_child, ChildOutcome, Failure, Progress};
use daemon_protocol::ServiceAction;
use daemon_services::{Lifecycle, ManagedService, RunBy};
use serde::{Deserialize, Serialize};
use tokio::sync::{watch, OwnedMutexGuard};

use crate::retention;
use crate::strategy::Strategy;
use crate::verify::{Check, Outcome, Verified};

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
    /// The machine that uploaded it, so retention at a destination several
    /// machines share only removes its own. None before that, and on
    /// snapshots never uploaded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub machine: Option<String>,
    /// How its check went, when it was taken as a backup that's checked;
    /// `not_checked` while the check runs, so one a cancel or a restart cut
    /// short stays that. None before backups were checked, and on snapshots
    /// never checked (before a deploy or a restore).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checked: Option<Outcome>,
}

impl Manifest {
    /// Whether it can stand in for the backups pruned after it: it passed
    /// its check, or it was never checked at all. One that failed, or
    /// couldn't be checked, can't.
    pub fn good(&self) -> bool {
        matches!(self.checked, None | Some(Outcome::Passed))
    }
}

/// A backup just taken and checked, with the service's lock.
pub struct Held {
    pub manifest: Manifest,
    pub verified: Verified,
    /// The newest snapshot that passed its check, kept beyond the number
    /// because none after it passed.
    pub kept_good: Option<String>,
    /// Dropping it lets other backups and restores of the service run.
    pub busy: OwnedMutexGuard<()>,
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
    /// The number a job sent, set with [`Snapshotter::keeping`]. A restore
    /// without one (a rollback, or an older panel's) doesn't know what the
    /// machine keeps, so it prunes only beyond [`crate::MAX_KEEP`]: never
    /// what a panel could have asked to keep, but not without end either.
    keep: Option<usize>,
    /// One backup or restore of a service at a time, so a backup finishing
    /// during a restore can't prune the snapshot being restored.
    busy: Arc<Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>>,
}

impl Snapshotter {
    pub fn new(backups_dir: PathBuf, disk_high_water_percent: u8, retention: usize) -> Self {
        Snapshotter {
            backups_dir,
            disk_high_water_percent,
            retention,
            keep: None,
            busy: Arc::default(),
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

    /// How many a restore keeps: the job's number, or without one as many
    /// as any panel could have asked for.
    fn kept_after_restore(&self) -> usize {
        self.keep.unwrap_or(crate::MAX_KEEP)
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

    pub fn service_dir(&self, service: &str) -> PathBuf {
        self.backups_dir.join(sanitise(service))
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
        manifests.sort_by_key(|m| m.created_at);
        manifests
    }

    /// Takes a snapshot and prunes older ones, without checking it: for
    /// the snapshots taken before a deploy or a restore.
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
        let manifest = self
            .take_unpruned(service, strategy, reason, estimate, cancel, progress)
            .await?;
        self.prune(&service.name, reason, self.kept(), progress)
            .await;
        Ok(manifest)
    }

    /// Takes a snapshot and checks it with `check` before pruning, which
    /// keeps the number as always but never removes the newest snapshot
    /// that passed: one that's damaged, or couldn't be checked, never
    /// pushes out the last good one, and there's at most one more than the
    /// number. A cancel during the check stops there, with nothing pruned.
    ///
    /// Gives back the service's lock too, so no other backup or restore of
    /// the service can prune the snapshot while the caller still uses it
    /// (to upload it, say).
    #[allow(clippy::too_many_arguments)]
    pub async fn take_and_hold<C: Check>(
        &self,
        service: &ManagedService,
        strategy: &Strategy,
        reason: &str,
        estimate: u64,
        check: &C,
        cancel: &mut watch::Receiver<bool>,
        progress: &Progress,
    ) -> Result<Held, Failure> {
        let busy = self.one_at_a_time(&service.name, cancel, progress).await?;
        let mut manifest = self
            .take_unpruned(service, strategy, reason, estimate, cancel, progress)
            .await?;

        progress.phase("verify", Some(85)).await;
        let dir = self.service_dir(&service.name).join(&manifest.id);
        // Not checked until the check says otherwise: one cut short by a
        // cancel or a restart must never count as good, the way a snapshot
        // from before checks does.
        manifest.checked = Some(Outcome::NotChecked);
        record(&dir, &manifest)?;
        let verified = check.check(&dir, &manifest, cancel, progress).await?;
        progress.line(format!("check: {}", verified.message)).await;
        manifest.checked = Some(verified.outcome);
        record(&dir, &manifest)?;

        let kept_good = self
            .prune(&service.name, reason, self.kept(), progress)
            .await;
        Ok(Held {
            manifest,
            verified,
            kept_good,
            busy,
        })
    }

    /// Takes a snapshot without removing old ones, for a restore, which
    /// prunes only once the snapshot it puts back has been read.
    async fn take_unpruned(
        &self,
        service: &ManagedService,
        strategy: &Strategy,
        reason: &str,
        estimate: u64,
        cancel: &mut watch::Receiver<bool>,
        progress: &Progress,
    ) -> Result<Manifest, Failure> {
        self.check_disk(estimate)?;

        let id = format!(
            "{}-{}",
            time::OffsetDateTime::now_utc().unix_timestamp(),
            reason
                .chars()
                .filter(|c| c.is_ascii_alphanumeric())
                .take(12)
                .collect::<String>()
        );
        let dir = self.service_dir(&service.name).join(&id);
        std::fs::create_dir_all(&dir).map_err(|e| {
            Failure::new(
                "prepare",
                format!("could not create {}: {e}", dir.display()),
            )
        })?;
        restrict(&dir);

        progress.phase("dump", Some(20)).await;

        let produced = match strategy {
            Strategy::Postgres { user } => {
                let out = dir.join("postgres.sql");
                let uid_gid = daemon_files::lookup_user(user);
                shell_to_file(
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
                shell_to_file(
                    "mysqldump",
                    &[
                        "--all-databases",
                        "--single-transaction",
                        "--comments",
                        "--routines",
                        "--triggers",
                        "--events",
                    ],
                    &out,
                    None,
                    cancel,
                    progress,
                )
                .await?;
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
                let user = format!("'{}'", user.replace('\'', ""));
                shell_to_file(
                    "docker",
                    &[
                        "exec",
                        container,
                        "pg_dumpall",
                        "-U",
                        &user,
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
                let script = format!("'{MYSQL_DUMP}'");
                shell_to_file(
                    "docker",
                    &["exec", container, "sh", "-c", &script],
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
            id,
            created_at: time::OffsetDateTime::now_utc().unix_timestamp(),
            reason: reason.into(),
            strategy: strategy.label().into(),
            files,
            total_bytes: total,
            uploaded_to: None,
            machine: None,
            checked: None,
        };
        std::fs::write(
            dir.join("manifest.json"),
            serde_json::to_vec_pretty(&manifest).unwrap(),
        )
        .map_err(|e| Failure::new("record", e.to_string()))?;

        Ok(manifest)
    }

    /// Removes the oldest of the service's snapshots beyond what's kept of
    /// the group a snapshot taken for `reason` belongs to: `backups` for
    /// backups, a fixed number for pre-deploy snapshots.
    ///
    /// The newest snapshot that passed its check is never removed, so it
    /// can be one more; its id when it was kept that way.
    async fn prune(
        &self,
        service: &str,
        reason: &str,
        backups: usize,
        progress: &Progress,
    ) -> Option<String> {
        progress.phase("prune", Some(95)).await;
        // Pre-deploy snapshots and everything else are kept separately.
        let pre_deploy = reason == crate::PRE_DEPLOY;
        let group: Vec<Manifest> = self
            .list(service)
            .into_iter()
            .filter(|m| (m.reason == crate::PRE_DEPLOY) == pre_deploy)
            .collect();
        let keep = if pre_deploy {
            crate::PRE_DEPLOY_RETENTION
        } else {
            backups
        };
        if !pre_deploy && self.keep.is_some() {
            progress
                .line(format!("keeping the last {keep} backups of {service}"))
                .await;
        }
        let pruning = retention::to_prune(&group, keep);
        for old in &pruning.remove {
            let _ = std::fs::remove_dir_all(self.service_dir(service).join(&old.id));
            progress.line(format!("pruned snapshot {}", old.id)).await;
        }
        if let Some(good) = &pruning.kept_good {
            progress
                .line(format!(
                    "kept {good} beyond the last {keep}: it's the newest backup of {service} that passed its check"
                ))
                .await;
        }
        pruning.kept_good
    }

    pub async fn restore<L: Lifecycle>(
        &self,
        service: &ManagedService,
        strategy: &Strategy,
        snapshot_id: &str,
        lifecycle: &L,
        cancel: &mut watch::Receiver<bool>,
        progress: &Progress,
    ) -> Result<(String, Manifest), Failure> {
        let _busy = self.one_at_a_time(&service.name, cancel, progress).await?;
        let manifest = self
            .list(&service.name)
            .into_iter()
            .find(|m| m.id == snapshot_id)
            .ok_or_else(|| Failure::new("restore", format!("snapshot {snapshot_id} not found")))?;
        let dir = self.service_dir(&service.name).join(&manifest.id);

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
        // Not pruned yet: with the snapshot being restored the oldest kept,
        // pruning now would remove it before it's read.
        let safety = self
            .take_unpruned(
                service,
                strategy,
                "pre-restore",
                manifest.total_bytes,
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

        match strategy {
            Strategy::Postgres { user } => {
                let file = dir.join("postgres.sql");
                let outcome = run_child(
                    "psql",
                    &[
                        "-v",
                        "ON_ERROR_STOP=0",
                        "-f",
                        &file.to_string_lossy(),
                        "postgres",
                    ],
                    None,
                    &[],
                    Duration::from_secs(3600),
                    cancel,
                    progress,
                    daemon_files::lookup_user(user),
                )
                .await;
                if !outcome.success() {
                    return Err(failure("restore", outcome, "psql"));
                }
            }
            Strategy::Mysql => {
                let file = dir.join("mysql.sql");
                let outcome = run_child(
                    "sh",
                    &[
                        "-c",
                        &format!("mysql < '{}'", file.to_string_lossy().replace('\'', "")),
                    ],
                    None,
                    &[],
                    Duration::from_secs(3600),
                    cancel,
                    progress,
                    None,
                )
                .await;
                if !outcome.success() {
                    return Err(failure("restore", outcome, "mysql"));
                }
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
                let file = dir.join("postgres.sql");
                let command = format!(
                    "docker exec -i {container} psql -U '{}' -v ON_ERROR_STOP=0 -f - postgres < '{}'",
                    user.replace('\'', ""),
                    file.to_string_lossy().replace('\'', "")
                );
                let outcome = run_child(
                    "sh",
                    &["-c", &command],
                    None,
                    &[],
                    Duration::from_secs(3600),
                    cancel,
                    progress,
                    None,
                )
                .await;
                if !outcome.success() {
                    return Err(failure("restore", outcome, "psql"));
                }
            }
            Strategy::MysqlContainer { container } => {
                let file = dir.join("mysql.sql");
                let command = format!(
                    "docker exec -i {container} sh -c '{MYSQL_CLIENT}' < '{}'",
                    file.to_string_lossy().replace('\'', "")
                );
                let outcome = run_child(
                    "sh",
                    &["-c", &command],
                    None,
                    &[],
                    Duration::from_secs(3600),
                    cancel,
                    progress,
                    None,
                )
                .await;
                if !outcome.success() {
                    return Err(failure("restore", outcome, "mysql"));
                }
            }
        }

        // A failed restore prunes nothing, so it can be tried again.
        self.prune(
            &service.name,
            "pre-restore",
            self.kept_after_restore(),
            progress,
        )
        .await;

        Ok((safety.id, manifest))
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

/// Dumps every database in a MySQL or MariaDB container as root, with the
/// password its image was started with (none if it allows that). Run with
/// `sh -c` inside the container; it has no single quotes.
pub const MYSQL_DUMP: &str = r#"D=mysqldump; command -v mariadb-dump >/dev/null 2>&1 && D=mariadb-dump; P="${MARIADB_ROOT_PASSWORD:-$MYSQL_ROOT_PASSWORD}"; if [ -n "$P" ]; then set -- -p"$P"; fi; exec $D --all-databases --single-transaction --comments --routines --triggers --events -uroot "$@""#;

/// Loads a dump into a MySQL or MariaDB container, the same way.
pub const MYSQL_CLIENT: &str = r#"C=mysql; command -v mariadb >/dev/null 2>&1 && C=mariadb; P="${MARIADB_ROOT_PASSWORD:-$MYSQL_ROOT_PASSWORD}"; if [ -n "$P" ]; then set -- -p"$P"; fi; exec $C -uroot "$@""#;

fn target_for(service: &ManagedService) -> String {
    match &service.run_by {
        RunBy::Systemd { unit } => unit.clone(),
        RunBy::Docker { container } | RunBy::Compose { container, .. } => container.clone(),
        RunBy::Observed { .. } => service.name.clone(),
    }
}

async fn shell_to_file(
    program: &str,
    args: &[&str],
    out: &Path,
    run_as: Option<(u32, u32)>,
    cancel: &mut watch::Receiver<bool>,
    progress: &Progress,
) -> Result<(), Failure> {
    let cmd = format!(
        "{} {} > '{}'",
        program,
        args.join(" "),
        out.to_string_lossy().replace('\'', "")
    );
    let outcome = run_child(
        "sh",
        &["-c", &cmd],
        None,
        &[],
        Duration::from_secs(3600),
        cancel,
        progress,
        run_as,
    )
    .await;

    if outcome.success() {
        Ok(())
    } else {
        Err(failure("dump", outcome, program))
    }
}

/// Writes a snapshot's manifest into its folder.
fn record(dir: &Path, manifest: &Manifest) -> Result<(), Failure> {
    std::fs::write(
        dir.join("manifest.json"),
        serde_json::to_vec_pretty(manifest).unwrap_or_default(),
    )
    .map_err(|e| Failure::new("record", e.to_string()))
}

fn failure(phase: &str, outcome: ChildOutcome, what: &str) -> Failure {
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
    use crate::verify::Outcome;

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

    /// Stops and starts nothing.
    struct Refuses;

    impl Lifecycle for Refuses {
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
        // Pruned only after it was read: the restored one goes, the newer
        // backup and the pre-restore snapshot stay.
        assert_eq!(ids(&snapshotter), vec![taken[1].clone(), safety]);
    }

    #[tokio::test]
    async fn a_restore_without_a_number_keeps_more_than_the_default() {
        // A rollback sends no number. The machine keeps more than the
        // daemon's default (2 here, standing in for 7 against 14), and the
        // restore must not cut it back.
        let (dir, _app, service, strategy, _) = setup("one");
        let snapshotter = Snapshotter::new(dir.path().join("backups"), 100, 2);
        let (_tx, mut cancel) = watch::channel(false);
        let progress = progress();

        let mut taken = Vec::new();
        for reason in ["manual", "scheduled", "weekly"] {
            taken.push(
                snapshotter
                    .keeping(Some(3))
                    .take(&service, &strategy, reason, 1024, &mut cancel, &progress)
                    .await
                    .unwrap()
                    .id,
            );
        }

        let (safety, _) = snapshotter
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

        let mut kept = ids(&snapshotter);
        kept.sort();
        taken.push(safety);
        taken.sort();
        assert_eq!(kept, taken);
    }

    #[tokio::test]
    async fn a_failed_restore_prunes_nothing() {
        let (_dir, _app, mut service, strategy, snapshotter) = setup("one");
        // A container's files go back while it's stopped; this one won't stop.
        service.run_by = RunBy::Docker {
            container: "app".into(),
        };
        let snapshotter = snapshotter.keeping(Some(2));
        let (_tx, mut cancel) = watch::channel(false);
        let progress = progress();

        let mut taken = Vec::new();
        for reason in ["manual", "scheduled"] {
            taken.push(
                snapshotter
                    .take(&service, &strategy, reason, 1024, &mut cancel, &progress)
                    .await
                    .unwrap()
                    .id,
            );
        }

        let failure = snapshotter
            .restore(
                &service,
                &strategy,
                &taken[0],
                &Refuses,
                &mut cancel,
                &progress,
            )
            .await
            .unwrap_err();

        assert_eq!(failure.phase, "restore");
        // Both backups and the pre-restore snapshot are still there, so the
        // restore can be tried again.
        let kept = ids(&snapshotter);
        assert_eq!(kept.len(), 3);
        assert!(taken.iter().all(|id| kept.contains(id)));
    }

    #[tokio::test]
    async fn a_backup_waits_for_one_being_uploaded() {
        let (_dir, _app, service, strategy, snapshotter) = setup("one");
        let progress = progress();
        let (_restore_tx, mut restore_cancel) = watch::channel(false);

        // A backup that's still being uploaded holds the service's lock.
        let uploading = snapshotter
            .take_and_hold(
                &service,
                &strategy,
                "manual",
                1024,
                &Says(Outcome::Passed),
                &mut restore_cancel,
                &progress,
            )
            .await
            .unwrap();

        // A job's own number gives a copy; it still waits on the same lock.
        let keeping = snapshotter.keeping(Some(2));
        let (_tx, mut cancel) = watch::channel(false);
        let mut backup = std::pin::pin!(keeping.take(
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
            "the backup should wait"
        );
        assert_eq!(ids(&snapshotter).len(), 1);

        drop(uploading);
        backup.await.unwrap();
        assert_eq!(ids(&snapshotter).len(), 2);

        // Cancelling a job that's waiting stops it waiting.
        let _restoring = snapshotter
            .one_at_a_time("app", &mut restore_cancel, &progress)
            .await
            .unwrap();
        let (cancel_tx, mut cancel) = watch::channel(false);
        cancel_tx.send(true).unwrap();
        let failure = snapshotter
            .take(
                &service,
                &strategy,
                "scheduled",
                1024,
                &mut cancel,
                &progress,
            )
            .await
            .unwrap_err();
        assert_eq!(failure.phase, "cancelled");
        assert_eq!(ids(&snapshotter).len(), 2);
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
    async fn a_restore_without_a_number_prunes_only_beyond_ninety() {
        let (_dir, _app, service, strategy, snapshotter) = setup("one");
        let (_tx, mut cancel) = watch::channel(false);
        let progress = progress();

        let restoring = snapshotter
            .take(&service, &strategy, "manual", 1024, &mut cancel, &progress)
            .await
            .unwrap();
        // 90 older backups, as many as a panel can ask a machine to keep.
        for n in 1..=crate::MAX_KEEP as i64 {
            let id = format!("{n}-scheduled");
            let dir = snapshotter.service_dir("app").join(&id);
            std::fs::create_dir_all(&dir).unwrap();
            let manifest = Manifest {
                service: "app".into(),
                id,
                created_at: n,
                reason: "scheduled".into(),
                strategy: "tar".into(),
                files: vec![],
                total_bytes: 0,
                uploaded_to: None,
                machine: None,
                checked: None,
            };
            std::fs::write(
                dir.join("manifest.json"),
                serde_json::to_vec(&manifest).unwrap(),
            )
            .unwrap();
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

        // 92 then; the two oldest go.
        let kept = ids(&snapshotter);
        assert_eq!(kept.len(), crate::MAX_KEEP);
        assert!(!kept.contains(&"1-scheduled".to_string()));
        assert!(!kept.contains(&"2-scheduled".to_string()));
        assert!(kept.contains(&"3-scheduled".to_string()));
        assert!(kept.contains(&restoring.id) && kept.contains(&safety));
    }

    /// A check that finds what it's told to, or is cancelled.
    struct Says(Outcome);

    impl Check for Says {
        async fn check(
            &self,
            _: &Path,
            _: &Manifest,
            _: &mut watch::Receiver<bool>,
            _: &Progress,
        ) -> Result<Verified, Failure> {
            Ok(Verified {
                outcome: self.0,
                method: "test".into(),
                message: "test".into(),
            })
        }
    }

    struct Cancelled;

    impl Check for Cancelled {
        async fn check(
            &self,
            _: &Path,
            _: &Manifest,
            _: &mut watch::Receiver<bool>,
            _: &Progress,
        ) -> Result<Verified, Failure> {
            Err(Failure::new("cancelled", "cancelled while checking"))
        }
    }

    #[tokio::test]
    async fn backups_that_dont_pass_never_push_out_the_newest_good_one() {
        let (_dir, _app, service, strategy, snapshotter) = setup("one");
        let keeping = snapshotter.keeping(Some(2));
        let (_tx, cancel) = watch::channel(false);
        let progress = progress();
        let take = |reason: &'static str, outcome: Outcome| {
            let keeping = keeping.clone();
            let (service, strategy, progress) =
                (service.clone(), strategy.clone(), progress.clone());
            let mut cancel = cancel.clone();
            async move {
                let held = keeping
                    .take_and_hold(
                        &service,
                        &strategy,
                        reason,
                        1024,
                        &Says(outcome),
                        &mut cancel,
                        &progress,
                    )
                    .await
                    .unwrap();
                assert_eq!(held.verified.outcome, outcome);
                assert_eq!(held.manifest.checked, Some(outcome));
                tokio::time::sleep(Duration::from_millis(1100)).await;
                (held.manifest.id, held.kept_good)
            }
        };

        take("first", Outcome::Passed).await;
        let (good, _) = take("second", Outcome::Passed).await;
        take("damaged", Outcome::Failed).await;
        assert_eq!(
            ids(&snapshotter).len(),
            2,
            "the number, with a good one in it"
        );

        // From here none within the number passed: the newest good one
        // stays, one beyond it, and no more however many follow.
        for (reason, outcome) in [
            ("unchecked", Outcome::NotChecked),
            ("damagedagain", Outcome::Failed),
            ("uncheckedtoo", Outcome::NotChecked),
        ] {
            let (_, kept_good) = take(reason, outcome).await;
            assert_eq!(kept_good.as_deref(), Some(good.as_str()));
            let on_disk = ids(&snapshotter);
            assert_eq!(on_disk.len(), 3, "{on_disk:?}");
            assert_eq!(on_disk[0], good);
        }
        // What each check found is in its manifest on the machine.
        let checked: Vec<Option<Outcome>> = snapshotter
            .list("app")
            .into_iter()
            .map(|m| m.checked)
            .collect();
        assert_eq!(
            checked,
            vec![
                Some(Outcome::Passed),
                Some(Outcome::Failed),
                Some(Outcome::NotChecked)
            ]
        );

        let (whole, kept_good) = take("whole", Outcome::Passed).await;
        assert_eq!(kept_good, None);
        assert_eq!(ids(&snapshotter).len(), 2);
        assert!(!ids(&snapshotter).contains(&good));

        // A cancel during the check stops the job before anything is pruned.
        let (_cancelled_tx, mut cancelled) = watch::channel(false);
        let failure = keeping
            .take_and_hold(
                &service,
                &strategy,
                "cancelled",
                1024,
                &Cancelled,
                &mut cancelled,
                &progress,
            )
            .await
            .err()
            .unwrap();
        assert_eq!(failure.phase, "cancelled");
        assert_eq!(ids(&snapshotter).len(), 3);
        // The one cut short reads as not checked, not as good: it never
        // stands in for the backup that passed.
        let cut_short = snapshotter.list("app").pop().unwrap();
        assert_eq!(cut_short.checked, Some(Outcome::NotChecked));
        assert!(!cut_short.good());
        tokio::time::sleep(Duration::from_millis(1100)).await;

        for reason in ["faila", "failb"] {
            let (_, kept_good) = take(reason, Outcome::Failed).await;
            assert_eq!(kept_good.as_deref(), Some(whole.as_str()));
            let on_disk = ids(&snapshotter);
            assert_eq!(on_disk.len(), 3, "{on_disk:?}");
            assert_eq!(on_disk[0], whole);
        }
        assert!(!ids(&snapshotter).contains(&cut_short.id));
    }

    #[tokio::test]
    async fn a_backup_of_files_is_checked_with_gzip_t() {
        let (_dir, _app, service, strategy, snapshotter) = setup("one");
        let (_tx, mut cancel) = watch::channel(false);

        let held = snapshotter
            .take_and_hold(
                &service,
                &strategy,
                "manual",
                1024,
                &crate::verify::Before(std::time::Instant::now() + Duration::from_secs(600)),
                &mut cancel,
                &progress(),
            )
            .await
            .unwrap();

        assert_eq!(
            held.verified.outcome,
            Outcome::Passed,
            "{}",
            held.verified.message
        );
        assert_eq!(held.verified.method, "gzip -t");
    }
}
