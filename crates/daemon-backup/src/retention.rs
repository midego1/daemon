use crate::snapshot::Manifest;
use crate::verify::Outcome;

pub fn to_prune(manifests: &[Manifest], keep: usize) -> Vec<Manifest> {
    let keep = keep.max(1);

    if manifests.len() <= keep {
        return Vec::new();
    }

    manifests[..manifests.len() - keep].to_vec()
}

/// The backup that stands as the last good one, of `manifests` oldest
/// first: the newest that passed its check; until one has, the newest from
/// before checks (no `checked` at all); failing that, the newest that
/// couldn't be checked, as a check that ran out of time says nothing
/// against it. Never one that failed its check, and never a snapshot taken
/// before a restore or a deploy: those weren't checked, and a pre-restore
/// one may hold the broken data the restore was meant to fix.
pub fn last_good(manifests: &[Manifest]) -> Option<&Manifest> {
    let backups = || {
        manifests
            .iter()
            .rev()
            .filter(|m| m.reason != crate::PRE_RESTORE && m.reason != crate::PRE_DEPLOY)
    };
    backups()
        .find(|m| m.checked == Some(Outcome::Passed))
        .or_else(|| backups().find(|m| m.checked.is_none()))
        .or_else(|| backups().find(|m| m.checked == Some(Outcome::NotChecked)))
}

/// [`to_prune`], but never [`last_good`]: when it's beyond the number, it
/// stays as one extra, and its id is returned beside what to prune.
pub fn to_prune_keeping_good(
    manifests: &[Manifest],
    keep: usize,
) -> (Vec<Manifest>, Option<String>) {
    let good = last_good(manifests).map(|m| m.id.clone());
    let (spared, pruned): (Vec<Manifest>, Vec<Manifest>) = to_prune(manifests, keep)
        .into_iter()
        .partition(|m| Some(&m.id) == good.as_ref());
    (pruned, spared.into_iter().next().map(|m| m.id))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn manifest(id: &str, ts: i64) -> Manifest {
        Manifest {
            service: "x".into(),
            id: id.into(),
            created_at: ts,
            reason: "t".into(),
            strategy: "tar".into(),
            files: vec![],
            total_bytes: 0,
            uploaded_to: None,
            machine: None,
            checked: Some(Outcome::Passed),
            took_ms: None,
        }
    }

    fn checked(id: &str, ts: i64, checked: Option<Outcome>) -> Manifest {
        Manifest {
            checked,
            ..manifest(id, ts)
        }
    }

    fn ids(manifests: &[Manifest]) -> Vec<&str> {
        manifests.iter().map(|m| m.id.as_str()).collect()
    }

    #[test]
    fn keeps_the_newest_and_never_the_last() {
        let all = vec![manifest("a", 1), manifest("b", 2), manifest("c", 3)];

        assert_eq!(ids(&to_prune(&all, 2)), vec!["a"]);
        assert!(to_prune(&all, 5).is_empty());
        assert_eq!(to_prune(&all, 0).len(), 2, "keep=0 still keeps one");
        assert!(to_prune(&all[..1], 0).is_empty());
    }

    #[test]
    fn failed_backups_never_push_out_the_newest_that_passed() {
        let failed = Some(Outcome::Failed);
        let all = vec![
            manifest("a", 1),
            manifest("b", 2),
            checked("c", 3, failed),
            checked("d", 4, failed),
            checked("e", 5, failed),
        ];

        // b is kept beyond the number, a goes: never more than one extra.
        let (pruned, kept) = to_prune_keeping_good(&all, 2);
        assert_eq!(ids(&pruned), vec!["a", "c"]);
        assert_eq!(kept.as_deref(), Some("b"));

        // Within the number, nothing is kept beyond it.
        let (pruned, kept) = to_prune_keeping_good(&all, 4);
        assert_eq!(ids(&pruned), vec!["a"]);
        assert_eq!(kept, None);
    }

    #[test]
    fn one_not_checked_stands_in_only_when_none_passed_or_came_before_checks() {
        let not_checked = Some(Outcome::NotChecked);
        let failed = Some(Outcome::Failed);
        let all = vec![
            manifest("a", 1),
            checked("b", 2, not_checked),
            checked("c", 3, failed),
        ];
        assert_eq!(last_good(&all).map(|m| m.id.as_str()), Some("a"));
        let older = vec![checked("old", 0, None), checked("b", 2, not_checked)];
        assert_eq!(last_good(&older).map(|m| m.id.as_str()), Some("old"));

        // A new service whose checks ran out of time twice, then failed
        // twice: the newest not checked stays, and never more than one
        // extra.
        let all = vec![
            checked("n1", 1, not_checked),
            checked("n2", 2, not_checked),
            checked("f1", 3, failed),
            checked("f2", 4, failed),
        ];
        let (pruned, kept) = to_prune_keeping_good(&all, 2);
        assert_eq!(ids(&pruned), vec!["n1"]);
        assert_eq!(kept.as_deref(), Some("n2"));

        // Only failed ones: none stands in.
        assert_eq!(last_good(&all[2..]), None);
    }

    #[test]
    fn one_that_passed_is_preferred_to_one_from_before_checks() {
        // Snapshots from before checks have no `checked`. One stays good
        // only until a backup has passed.
        let all = vec![
            checked("old", 1, None),
            checked("older-daemon", 2, None),
            checked("bad", 3, Some(Outcome::Failed)),
        ];
        assert_eq!(last_good(&all).map(|m| m.id.as_str()), Some("older-daemon"));

        let mut all = all;
        all.insert(1, manifest("passed", 1));
        assert_eq!(last_good(&all).map(|m| m.id.as_str()), Some("passed"));
    }

    #[test]
    fn snapshots_before_a_restore_or_deploy_never_count_as_good() {
        let mut pre_restore = checked("pre-restore", 3, None);
        pre_restore.reason = crate::PRE_RESTORE.into();
        let mut pre_deploy = checked("pre-deploy", 4, None);
        pre_deploy.reason = crate::PRE_DEPLOY.into();
        let all = vec![
            checked("old", 1, None),
            checked("bad", 2, Some(Outcome::Failed)),
            pre_restore.clone(),
            pre_deploy,
        ];
        assert_eq!(last_good(&all).map(|m| m.id.as_str()), Some("old"));
        assert_eq!(last_good(&all[1..]), None);

        // Even marked as passed, as a manifest might be by hand.
        pre_restore.checked = Some(Outcome::Passed);
        assert_eq!(last_good(&[pre_restore]), None);
    }

    #[test]
    fn no_backups_leave_nothing_to_prune() {
        let (pruned, kept) = to_prune_keeping_good(&[], 0);
        assert!(pruned.is_empty());
        assert_eq!(kept, None);
    }

    #[test]
    fn a_single_backup_is_never_pruned() {
        for outcome in [Outcome::Passed, Outcome::Failed, Outcome::NotChecked] {
            let all = vec![checked("only", 1, Some(outcome))];

            // keep=0 still keeps one, so nothing is kept beyond the number.
            let (pruned, kept) = to_prune_keeping_good(&all, 0);
            assert!(pruned.is_empty(), "{outcome:?}");
            assert_eq!(kept, None, "{outcome:?}");
        }
    }
}
