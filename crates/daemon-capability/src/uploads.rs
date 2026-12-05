//! How backups are laid out at a destination, so the policy can tell an
//! object the daemon uploaded from anything else in a bucket.
//!
//! A backup goes to `<prefix>/<service folder>/<snapshot id>/<file>`.

/// The folder a service's backups go in: its name, with anything but
/// letters, digits, `-`, `_` and `.` made a `-`.
pub fn service_folder(service: &str) -> String {
    service
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || "-_.".contains(c) {
                c
            } else {
                '-'
            }
        })
        .collect()
}

/// Whether `id` is shaped like a snapshot the daemon names: the time it
/// was taken, a dash, and up to 12 letters and digits of its reason.
pub fn is_snapshot_id(id: &str) -> bool {
    let Some((time, reason)) = id.split_once('-') else {
        return false;
    };
    !time.is_empty()
        && time.len() <= 20
        && time.bytes().all(|b| b.is_ascii_digit())
        && reason.len() <= 12
        && reason.bytes().all(|b| b.is_ascii_alphanumeric())
}

/// Whether `name` is a file name the daemon could have written into a
/// snapshot's folder: no path, nothing hidden, nothing odd.
pub fn is_file_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && !name.starts_with('.')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
}

/// Whether `key` is a file of one of `service`'s backups: in a snapshot
/// folder, directly in the service's folder (never `.` or `..`), under a
/// prefix with no `.`, `..` or empty parts and nothing unprintable.
pub fn is_backup_of(service: &str, key: &str) -> bool {
    let parts: Vec<&str> = key.split('/').collect();
    let [prefix @ .., folder, id, name] = parts.as_slice() else {
        return false;
    };
    prefix
        .iter()
        .all(|p| !p.is_empty() && *p != "." && *p != ".." && !p.chars().any(char::is_control))
        && *folder != "."
        && *folder != ".."
        && *folder == service_folder(service)
        && is_snapshot_id(id)
        && is_file_name(name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_ids_are_the_daemons_own() {
        assert!(is_snapshot_id("1700000000-scheduled"));
        assert!(is_snapshot_id("1700000000-"));
        assert!(!is_snapshot_id("old-dumps"));
        assert!(!is_snapshot_id("1700000000"));
        assert!(!is_snapshot_id("1700000000-pre-deploy"));
        assert!(!is_snapshot_id("1700000000-averyveryverylongreason"));
    }

    #[test]
    fn a_backup_is_a_plain_file_in_a_snapshot_folder_of_the_service() {
        let ok = "acme/machine-1/postgres/1700000000-scheduled/postgres.sql";
        assert!(is_backup_of("postgres", ok));
        assert!(is_backup_of("postgres", "postgres/1-x/manifest.json"));
        assert!(is_backup_of("web app", "p/web-app/1-x/files.tar.gz"));

        for key in [
            "acme/postgres/1700000000-scheduled/../../important.sql",
            "acme/../postgres/1700000000-scheduled/postgres.sql",
            "acme//postgres/1700000000-scheduled/postgres.sql",
            "acme/postgres/1700000000-scheduled/sub/postgres.sql",
            "acme/mysql/1700000000-scheduled/mysql.sql",
            "acme/postgres/old-dumps/postgres.sql",
            "acme/postgres/1700000000-scheduled/.hidden",
            "acme/postgres/1700000000-scheduled/",
            "acme/postgres/1700000000-scheduled",
            "acme\n2026 forged line/postgres/1-x/postgres.sql",
            "1-x/postgres.sql",
        ] {
            assert!(!is_backup_of("postgres", key), "{key}");
        }
        // A service named like a dot segment never gets a folder to remove in.
        assert!(!is_backup_of("..", "p/../1-x/f"));
        assert!(!is_backup_of(".", "p/./1-x/f"));
    }
}
