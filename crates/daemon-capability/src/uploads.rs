//! Where `backup_to` puts a service's backups at an S3 destination, so the
//! broker can tell one of them from anything else in a bucket:
//! `<prefix>/<service folder>/<snapshot id>/<file>`.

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

/// A service's folder under a job's prefix, as uploads name it.
pub fn folder(prefix: &str, service: &str) -> String {
    let service = service_folder(service);
    match prefix.trim_matches('/') {
        "" => service,
        prefix => format!("{prefix}/{service}"),
    }
}

/// Whether `id` is shaped like a snapshot id the daemon makes: the second
/// it was taken, a dash, up to 12 letters and digits of its reason, and a
/// number from 2 when more than one was taken that second
/// (`1700000000-scheduled`, `1700000000-scheduled-2`).
pub fn is_snapshot_id(id: &str) -> bool {
    let digits = |s: &str, max: usize| {
        !s.is_empty() && s.len() <= max && s.bytes().all(|b| b.is_ascii_digit())
    };
    let mut parts = id.split('-');
    let (Some(time), Some(reason)) = (parts.next(), parts.next()) else {
        return false;
    };
    let number = parts.next();
    digits(time, 20)
        && reason.len() <= 12
        && reason.bytes().all(|b| b.is_ascii_alphanumeric())
        && number.is_none_or(|n| digits(n, 3))
        && parts.next().is_none()
}

/// Whether `name` is a file name the daemon writes into a snapshot's
/// folder: no path, nothing hidden, nothing odd.
pub fn is_file_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && !name.starts_with('.')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
}

/// Whether `key` is a file in one of `service`'s snapshot folders under
/// exactly `prefix`: never another service's folder, another prefix, a
/// folder inside a snapshot, or a path through `.` or `..`. It checks this
/// on its own, whatever its caller checked first.
pub fn is_backup_of(prefix: &str, service: &str, key: &str) -> bool {
    let folder = folder(prefix, service);
    // The prefix's parts and the service's, as they're put together: not
    // one of them may be `.` or `..`, wherever it is. The service's own
    // folder is never empty, so the folder never starts with `/` (a key
    // with a leading `/`) or ends with one.
    let plain = !service_folder(service).is_empty()
        && folder.split('/').all(|part| part != "." && part != "..")
        && !folder.chars().any(char::is_control);
    if !plain {
        return false;
    }
    let Some(rest) = key
        .strip_prefix(&folder)
        .and_then(|rest| rest.strip_prefix('/'))
    else {
        return false;
    };
    match rest.split_once('/') {
        Some((id, name)) => is_snapshot_id(id) && is_file_name(name),
        None => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_ids_are_the_daemons_own_with_or_without_a_number() {
        for id in [
            "1700000000-scheduled",
            "1700000000-scheduled-2",
            "1700000000-scheduled-100",
            "1700000000-",
            "1700000000-predeploy",
        ] {
            assert!(is_snapshot_id(id), "{id}");
        }
        for id in [
            "old-dumps",
            "1700000000",
            "1700000000-scheduled-x",
            "1700000000-scheduled-2-3",
            "1700000000-averyveryverylongreason",
            "1700000000-sched.uled",
            "..",
        ] {
            assert!(!is_snapshot_id(id), "{id}");
        }
    }

    #[test]
    fn a_backup_is_a_plain_file_in_a_snapshot_folder_of_the_service_under_the_prefix() {
        assert!(is_backup_of(
            "acme/web-1",
            "postgres",
            "acme/web-1/postgres/1700000000-scheduled/postgres.sql"
        ));
        assert!(is_backup_of(
            "/acme/web-1/",
            "postgres",
            "acme/web-1/postgres/1700000000-scheduled-2/manifest.json"
        ));
        assert!(is_backup_of("", "postgres", "postgres/1-x/manifest.json"));
        assert!(is_backup_of("p", "web app", "p/web-app/1-x/files.tar.gz"));
        // Two services can share a folder; their manifests tell them apart.
        assert_eq!(folder("p", "my db"), folder("p", "my-db"));

        for key in [
            "acme/web-1/postgres/1700000000-scheduled/../../important.sql",
            "acme/web-1/postgres/../postgres/1700000000-scheduled/postgres.sql",
            "acme/web-1/postgres/1700000000-scheduled/sub/postgres.sql",
            "acme/web-1/mysql/1700000000-scheduled/mysql.sql",
            "acme/web-2/postgres/1700000000-scheduled/postgres.sql",
            "acme/postgres/1700000000-scheduled/postgres.sql",
            "other/acme/web-1/postgres/1700000000-scheduled/postgres.sql",
            "acme/web-1/postgres/old-dumps/postgres.sql",
            "acme/web-1/postgres/1700000000-scheduled/.hidden",
            "acme/web-1/postgres/1700000000-scheduled/",
            "acme/web-1/postgres/1700000000-scheduled",
            "acme/web-1/postgres-old/1700000000-scheduled/postgres.sql",
            "important.sql",
        ] {
            assert!(!is_backup_of("acme/web-1", "postgres", key), "{key}");
        }
        // A prefix through `.` or `..`, or a service that names one, gets
        // nothing to remove.
        assert!(!is_backup_of("acme/..", "db", "acme/../db/1-x/f"));
        assert!(!is_backup_of("a\nb", "db", "a\nb/db/1-x/f"));
        assert!(!is_backup_of("p", "..", "p/../1-x/f"));
        assert!(!is_backup_of("", ".", "./1-x/f"));
        // Nor when the `.` or `..` is the whole folder, or anywhere in it.
        assert!(!is_backup_of("", "..", "../1-x/f"));
        assert!(!is_backup_of("/", "..", "../1-x/f"));
        assert!(!is_backup_of("/", ".", "./1-x/f"));
        assert!(!is_backup_of("..", "db", "../db/1-x/f"));
        assert!(!is_backup_of("/../", "db", "../db/1-x/f"));
        assert!(!is_backup_of("a/./b", "db", "a/./b/db/1-x/f"));
        assert!(!is_backup_of("a/../b", "db", "a/../b/db/1-x/f"));
        assert!(!is_backup_of("./a", "db", "./a/db/1-x/f"));
    }

    #[test]
    fn slashes_around_the_prefix_are_dropped_as_uploads_drop_them() {
        // `backup_to` uploads under the prefix with its outer slashes
        // trimmed, so a prefix of `/` puts a service's folder at the top.
        assert!(is_backup_of("/", "db", "db/1-x/f"));
        assert!(is_backup_of("//acme//", "db", "acme/db/1-x/f"));
        assert!(!is_backup_of("/", "db", "/db/1-x/f"));
    }

    #[test]
    fn a_service_with_no_folder_name_gets_nothing_to_remove() {
        // Without one, the folder is empty or ends in `/`: a key with a
        // leading `/`, or an empty part, would pass as a snapshot folder.
        assert!(!is_backup_of("", "", "/1-x/f"));
        assert!(!is_backup_of("/", "", "/1-x/f"));
        assert!(!is_backup_of("", "", "1-x/f"));
        assert!(!is_backup_of("p", "", "p//1-x/f"));
        assert!(!is_backup_of("p", "", "p/1-x/f"));
    }
}
