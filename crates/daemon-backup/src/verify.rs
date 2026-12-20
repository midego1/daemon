//! A check of a backup's files on the machine, right after they're made
//! and before older backups are pruned: that each one is whole, as far as
//! its kind can tell. A gzip archive is tested end to end with `gzip -t`;
//! a database dump has to end with the line its tool writes only once it
//! finished; a Redis or Valkey RDB file has to start and end the way the
//! format says. The checks only read: they show a file is whole, not that
//! it restores.

use std::io::{Read, Seek, SeekFrom};
use std::path::Path;
use std::time::Duration;

use daemon_jobs::{run_child, ChildOutcome, Failure, Progress};
use serde::{Deserialize, Serialize};
use tokio::sync::watch;

use crate::snapshot::Manifest;

/// How far from the end a dump's last line is looked for.
const TAIL_BYTES: u64 = 4096;

/// The line `pg_dumpall` writes last, once every database is dumped.
pub const PG_DUMPALL_END: &str = "-- PostgreSQL database cluster dump complete";

/// The line `mysqldump` and `mariadb-dump` write last, once they finished.
/// They're run with `--comments`, so a `skip-comments` in an option file
/// can't leave it out.
pub const MYSQLDUMP_END: &str = "-- Dump completed";

/// Below this, there's no time left in the job to run `gzip -t`.
const LEAST_TIME: Duration = Duration::from_secs(5);

/// A backup's check, as its manifest records it.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    /// Every file was checked and is whole.
    Passed,
    /// A file is cut short or damaged.
    Failed,
    /// A file couldn't be checked, the check was cut off, or there's no
    /// check for its kind. Says nothing either way about the backup. An
    /// outcome this daemon doesn't know, written by a later one before a
    /// downgrade, reads as this too, so its backup is still listed, pruned
    /// and restored.
    #[serde(other)]
    NotChecked,
}

/// How a backup's check went, for the job's result.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Verified {
    pub outcome: Outcome,
    /// The checks that ran, like "gzip -t".
    pub method: String,
    /// What they found, file by file.
    pub message: String,
}

/// What one check found about one file.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Finding {
    Whole,
    Damaged(String),
    /// The check itself couldn't run.
    Unchecked(String),
}

/// Checks each file of the snapshot in `dir`, giving `gzip -t` at most
/// `limit`. Fails only when the job is cancelled.
pub async fn verify(
    dir: &Path,
    manifest: &Manifest,
    limit: Duration,
    cancel: &mut watch::Receiver<bool>,
    progress: &Progress,
) -> Result<Verified, Failure> {
    let mut checked = Vec::new();
    for file in &manifest.files {
        let path = dir.join(&file.name);
        let check = if file.name.ends_with(".gz") {
            Some(("gzip -t", gzip_test(&path, limit, cancel, progress).await))
        } else {
            file_check(&file.name, &path)
        };
        if *cancel.borrow() {
            return Err(Failure::new(
                "cancelled",
                format!("cancelled while checking {}", file.name),
            ));
        }
        if let Some((method, finding)) = check {
            checked.push((file.name.as_str(), method, finding));
        }
    }
    Ok(combine(&checked))
}

/// The checks that only read the file: a dump's last line, an RDB file's
/// shape. None for a kind of file it has no check for.
fn file_check(name: &str, path: &Path) -> Option<(&'static str, Finding)> {
    let (method, result) = match name {
        "postgres.sql" => ("pg_dumpall end line", ends_with_line(path, PG_DUMPALL_END)),
        "mysql.sql" => ("mysqldump end line", ends_with_line(path, MYSQLDUMP_END)),
        "dump.rdb" => ("RDB header and end", rdb(path)),
        _ => return None,
    };
    Some((
        method,
        result.unwrap_or_else(|e| Finding::Unchecked(format!("couldn't read it: {e}"))),
    ))
}

async fn gzip_test(
    path: &Path,
    limit: Duration,
    cancel: &mut watch::Receiver<bool>,
    progress: &Progress,
) -> Finding {
    if limit < LEAST_TIME {
        return Finding::Unchecked("there was no time left in the job to run gzip -t".into());
    }
    let outcome = run_child(
        "gzip",
        &["-t", &path.to_string_lossy()],
        None,
        &[],
        limit,
        cancel,
        progress,
        None,
    )
    .await;
    match outcome {
        // 2 is a warning, like zeros after the data: every byte of the
        // archive itself decompressed and matched its CRC.
        ChildOutcome::Exited { code: 0 | 2, .. } => Finding::Whole,
        ChildOutcome::Exited { code, tail } => Finding::Damaged(match tail.last() {
            Some(line) => format!("gzip exited {code}: {line}"),
            None => format!("gzip exited {code}"),
        }),
        ChildOutcome::TimedOut { .. } => Finding::Unchecked(format!(
            "gzip -t didn't finish in the {}s left for it in the job",
            limit.as_secs()
        )),
        ChildOutcome::Cancelled { .. } => Finding::Unchecked("gzip -t was cancelled".into()),
        ChildOutcome::Unstartable(e) => Finding::Unchecked(format!("couldn't run gzip: {e}")),
    }
}

/// Whether the dump's last line starts with `marker`, leaving aside blank
/// lines and bare `--`. A trailing `\unrestrict` line is left aside too: a
/// newer pg_dump ends each database's part with one, though pg_dumpall's
/// own completion line comes after them, so it's only a precaution. Only
/// the end counts: the same words with more dump after them are data, not
/// the tool saying it finished.
fn ends_with_line(path: &Path, marker: &str) -> std::io::Result<Finding> {
    let mut file = std::fs::File::open(path)?;
    let len = file.metadata()?.len();
    file.seek(SeekFrom::Start(len.saturating_sub(TAIL_BYTES)))?;
    let mut tail = Vec::new();
    file.read_to_end(&mut tail)?;
    let tail = String::from_utf8_lossy(&tail);
    let last = tail
        .lines()
        .map(str::trim)
        .rfind(|l| !l.is_empty() && *l != "--" && !l.starts_with("\\unrestrict "));
    Ok(if last.is_some_and(|l| l.starts_with(marker)) {
        Finding::Whole
    } else {
        Finding::Damaged(format!(
            "it doesn't end with \"{marker}\", so the dump stopped early"
        ))
    })
}

/// The 9 bytes an RDB file starts with: `REDIS` and a four-digit version,
/// or `VALKEY` and a three-digit one. The version, or None for neither.
fn rdb_version(head: &[u8; 9]) -> Option<u32> {
    let digits = if head.starts_with(b"REDIS") {
        &head[5..]
    } else if head.starts_with(b"VALKEY") {
        &head[6..]
    } else {
        return None;
    };
    if !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    std::str::from_utf8(digits).ok()?.parse().ok()
}

/// An RDB file starts with its magic and version, and from version 5 ends
/// with the end-of-file byte and an 8-byte checksum.
fn rdb(path: &Path) -> std::io::Result<Finding> {
    let mut file = std::fs::File::open(path)?;
    let len = file.metadata()?.len();
    let mut head = [0u8; 9];
    if len < head.len() as u64 {
        return Ok(Finding::Damaged(format!("it's only {len} bytes")));
    }
    file.read_exact(&mut head)?;
    let Some(version) = rdb_version(&head) else {
        return Ok(Finding::Unchecked(
            "it doesn't start like a Redis or Valkey RDB file this daemon knows".into(),
        ));
    };
    if version < 5 {
        return Ok(Finding::Whole);
    }
    if len < 18 {
        return Ok(Finding::Damaged(format!("it's only {len} bytes")));
    }
    file.seek(SeekFrom::Start(len - 9))?;
    let mut end = [0u8; 1];
    file.read_exact(&mut end)?;
    Ok(if end[0] == 0xFF {
        Finding::Whole
    } else {
        Finding::Damaged("it doesn't end like an RDB file, so it was cut short".into())
    })
}

/// One damaged file fails the backup; otherwise one that couldn't be
/// checked leaves it not checked.
fn combine(checked: &[(&str, &'static str, Finding)]) -> Verified {
    if checked.is_empty() {
        return Verified {
            outcome: Outcome::NotChecked,
            method: "none".into(),
            message: "there's no check for this kind of backup".into(),
        };
    }

    let mut methods: Vec<&str> = Vec::new();
    let mut lines = Vec::new();
    let (mut damaged, mut unchecked) = (false, false);
    for (name, method, finding) in checked {
        if !methods.contains(method) {
            methods.push(method);
        }
        lines.push(match finding {
            Finding::Whole => format!("{name} passed {method}"),
            Finding::Damaged(why) => {
                damaged = true;
                format!("{name} failed {method}: {why}")
            }
            Finding::Unchecked(why) => {
                unchecked = true;
                format!("{name} couldn't be checked: {why}")
            }
        });
    }
    let outcome = if damaged {
        Outcome::Failed
    } else if unchecked {
        Outcome::NotChecked
    } else {
        Outcome::Passed
    };
    Verified {
        outcome,
        method: methods.join(", "),
        message: lines.join("; "),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use daemon_state::State;
    use uuid::Uuid;

    use super::*;
    use crate::snapshot::ManifestFile;

    fn progress() -> Progress {
        let state = Arc::new(State::in_memory().unwrap());
        let id = Uuid::new_v4();
        state.record_job(id, "test", "backup", "{}").unwrap();
        let (tx, _rx) = tokio::sync::mpsc::channel(64);
        Progress::new(id, state, tx, vec![])
    }

    fn manifest(names: &[&str]) -> Manifest {
        Manifest {
            service: "db".into(),
            id: "1765000000-scheduled".into(),
            created_at: 1_765_000_000,
            reason: "scheduled".into(),
            strategy: "test".into(),
            files: names
                .iter()
                .map(|n| ManifestFile {
                    name: (*n).into(),
                    bytes: 0,
                    sha256: String::new(),
                })
                .collect(),
            total_bytes: 0,
            uploaded_to: None,
            machine: None,
            checked: None,
            took_ms: None,
        }
    }

    async fn check_within(dir: &Path, names: &[&str], limit: Duration) -> Verified {
        let (_tx, mut cancel) = watch::channel(false);
        verify(dir, &manifest(names), limit, &mut cancel, &progress())
            .await
            .unwrap()
    }

    async fn check(dir: &Path, names: &[&str]) -> Verified {
        check_within(dir, names, Duration::from_secs(60)).await
    }

    fn gzipped(body: &[u8]) -> Vec<u8> {
        use std::io::Write;
        let mut child = std::process::Command::new("gzip")
            .arg("-c")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .expect("gzip is needed for this test");
        child.stdin.take().unwrap().write_all(body).unwrap();
        child.wait_with_output().unwrap().stdout
    }

    #[tokio::test]
    async fn a_whole_archive_passes_gzip_t_and_a_cut_one_fails() {
        let dir = tempfile::tempdir().unwrap();
        let body: Vec<u8> = (0..200_000u32).map(|i| (i * 7 % 251) as u8).collect();
        let archive = gzipped(&body);
        std::fs::write(dir.path().join("files.tar.gz"), &archive).unwrap();

        let whole = check(dir.path(), &["files.tar.gz"]).await;
        assert_eq!(whole.outcome, Outcome::Passed, "{}", whole.message);
        assert_eq!(whole.method, "gzip -t");
        assert_eq!(whole.message, "files.tar.gz passed gzip -t");

        std::fs::write(
            dir.path().join("files.tar.gz"),
            &archive[..archive.len() / 2],
        )
        .unwrap();
        let cut = check(dir.path(), &["files.tar.gz"]).await;
        assert_eq!(cut.outcome, Outcome::Failed, "{}", cut.message);
        assert!(
            cut.message
                .starts_with("files.tar.gz failed gzip -t: gzip exited 1"),
            "{}",
            cut.message
        );
    }

    #[tokio::test]
    async fn zeros_after_an_archive_are_only_a_warning() {
        let dir = tempfile::tempdir().unwrap();
        let mut archive = gzipped(b"hello");
        archive.extend_from_slice(&[0; 512]);
        std::fs::write(dir.path().join("files.tar.gz"), &archive).unwrap();

        let whole = check(dir.path(), &["files.tar.gz"]).await;
        assert_eq!(whole.outcome, Outcome::Passed, "{}", whole.message);
    }

    #[tokio::test]
    async fn without_time_left_in_the_job_the_archive_is_not_checked() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("files.tar.gz"), gzipped(b"hello")).unwrap();

        let late = check_within(dir.path(), &["files.tar.gz"], Duration::from_secs(1)).await;

        assert_eq!(late.outcome, Outcome::NotChecked);
        assert!(late.message.contains("no time left"), "{}", late.message);
    }

    #[tokio::test]
    async fn a_cancel_stops_the_check_instead_of_reading_as_not_checked() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("files.tar.gz"), gzipped(b"hello")).unwrap();
        let (tx, mut cancel) = watch::channel(false);
        tx.send(true).unwrap();

        let stopped = verify(
            dir.path(),
            &manifest(&["files.tar.gz"]),
            Duration::from_secs(60),
            &mut cancel,
            &progress(),
        )
        .await
        .unwrap_err();

        assert_eq!(stopped.phase, "cancelled");
    }

    #[tokio::test]
    async fn a_pg_dump_passes_only_when_it_ends_with_pg_dumpall_s_last_line() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("postgres.sql");
        let mut dump = "CREATE TABLE t (id int);\n".repeat(500);
        std::fs::write(&file, &dump).unwrap();
        let cut = check(dir.path(), &["postgres.sql"]).await;
        assert_eq!(cut.outcome, Outcome::Failed);
        assert_eq!(cut.method, "pg_dumpall end line");

        dump.push_str("--\n-- PostgreSQL database cluster dump complete\n--\n\n");
        std::fs::write(&file, &dump).unwrap();
        let whole = check(dir.path(), &["postgres.sql"]).await;
        assert_eq!(whole.outcome, Outcome::Passed, "{}", whole.message);

        let restricted = format!("{dump}\\unrestrict FAKEKEYFAKEKEY\n\n");
        std::fs::write(&file, &restricted).unwrap();
        let whole = check(dir.path(), &["postgres.sql"]).await;
        assert_eq!(whole.outcome, Outcome::Passed, "{}", whole.message);

        // The same words in the data, with more dump after them, aren't
        // the end.
        dump.push_str("INSERT INTO t VALUES ('x');\n");
        std::fs::write(&file, &dump).unwrap();
        assert_eq!(
            check(dir.path(), &["postgres.sql"]).await.outcome,
            Outcome::Failed
        );
    }

    #[tokio::test]
    async fn a_mysql_dump_passes_only_when_it_ends_with_the_dump_completed_line() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("mysql.sql");
        // What mysqldump writes with --skip-comments: no end line at all,
        // which is why the daemon always runs it with --comments.
        std::fs::write(&file, "INSERT INTO t VALUES (1);\nUNLOCK TABLES;\n").unwrap();
        assert_eq!(
            check(dir.path(), &["mysql.sql"]).await.outcome,
            Outcome::Failed
        );

        for end in [
            "-- Dump completed on 2026-12-05 10:00:00\n",
            // Either tool with --skip-dump-date.
            "-- Dump completed\n",
        ] {
            std::fs::write(&file, format!("INSERT INTO t VALUES (1);\n{end}")).unwrap();
            let whole = check(dir.path(), &["mysql.sql"]).await;
            assert_eq!(whole.outcome, Outcome::Passed, "{}", whole.message);
            assert_eq!(whole.method, "mysqldump end line");
        }

        std::fs::write(&file, "").unwrap();
        assert_eq!(
            check(dir.path(), &["mysql.sql"]).await.outcome,
            Outcome::Failed
        );
    }

    #[tokio::test]
    async fn an_rdb_file_has_to_start_and_end_like_one() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("dump.rdb");
        // Redis, and Valkey from 9, which starts its files with its own name.
        for magic in [&b"REDIS0011"[..], &b"VALKEY080"[..]] {
            let mut rdb = magic.to_vec();
            rdb.extend_from_slice(&[0xFA, 1, 2, 3, 4, 5, 6, 7]);
            rdb.push(0xFF);
            rdb.extend_from_slice(&[9; 8]);
            std::fs::write(&file, &rdb).unwrap();
            let whole = check(dir.path(), &["dump.rdb"]).await;
            assert_eq!(whole.outcome, Outcome::Passed, "{}", whole.message);

            std::fs::write(&file, &rdb[..rdb.len() - 4]).unwrap();
            assert_eq!(
                check(dir.path(), &["dump.rdb"]).await.outcome,
                Outcome::Failed
            );
        }

        // Before version 5 there's no end byte to look for.
        std::fs::write(&file, b"REDIS0004\x00\x01").unwrap();
        assert_eq!(
            check(dir.path(), &["dump.rdb"]).await.outcome,
            Outcome::Passed
        );

        std::fs::write(&file, b"REDIS").unwrap();
        assert_eq!(
            check(dir.path(), &["dump.rdb"]).await.outcome,
            Outcome::Failed
        );

        // A start it doesn't know may be a format it doesn't know yet.
        std::fs::write(&file, [b'x'; 64]).unwrap();
        let unknown = check(dir.path(), &["dump.rdb"]).await;
        assert_eq!(unknown.outcome, Outcome::NotChecked, "{}", unknown.message);
    }

    #[tokio::test]
    async fn what_it_has_no_check_for_or_can_t_read_is_not_checked() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("other.bin"), "x").unwrap();
        let none = check(dir.path(), &["other.bin"]).await;
        assert_eq!(none.outcome, Outcome::NotChecked);
        assert_eq!(none.method, "none");

        let missing = check(dir.path(), &["postgres.sql"]).await;
        assert_eq!(missing.outcome, Outcome::NotChecked);
        assert!(
            missing
                .message
                .starts_with("postgres.sql couldn't be checked"),
            "{}",
            missing.message
        );
    }

    #[test]
    fn one_damaged_file_fails_the_backup_whatever_else_passed() {
        let verified = combine(&[
            ("a.sql", "pg_dumpall end line", Finding::Whole),
            (
                "b.gz",
                "gzip -t",
                Finding::Unchecked("gzip -t timed out".into()),
            ),
            ("c.gz", "gzip -t", Finding::Damaged("gzip exited 1".into())),
        ]);
        assert_eq!(verified.outcome, Outcome::Failed);
        assert_eq!(verified.method, "pg_dumpall end line, gzip -t");
        assert_eq!(
            verified.message,
            "a.sql passed pg_dumpall end line; b.gz couldn't be checked: gzip -t timed out; c.gz failed gzip -t: gzip exited 1"
        );
    }

    #[test]
    fn its_result_reads_as_the_panel_gets_it() {
        let verified = Verified {
            outcome: Outcome::NotChecked,
            method: "none".into(),
            message: "m".into(),
        };
        assert_eq!(
            serde_json::to_value(&verified).unwrap(),
            serde_json::json!({"outcome": "not_checked", "method": "none", "message": "m"})
        );
    }
}
