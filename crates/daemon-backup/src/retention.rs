use crate::snapshot::Manifest;

/// What pruning a group of snapshots down to a number removes.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Pruning {
    /// Oldest first.
    pub remove: Vec<Manifest>,
    /// The newest snapshot that passed its check, kept beyond the number
    /// because every one after it within the number didn't pass.
    pub kept_good: Option<String>,
}

/// The oldest of `manifests` (oldest first) beyond `keep`, but never the
/// newest one that is good (see [`Manifest::good`]): a run of backups that
/// fail their check, or can't be checked, never pushes out the last good
/// one, and holds at most one more than the number.
pub fn to_prune(manifests: &[Manifest], keep: usize) -> Pruning {
    let keep = keep.max(1);

    if manifests.len() <= keep {
        return Pruning::default();
    }

    let (old, kept) = manifests.split_at(manifests.len() - keep);
    let mut remove = old.to_vec();
    let mut kept_good = None;
    if !kept.iter().any(Manifest::good) {
        if let Some(at) = remove.iter().rposition(Manifest::good) {
            kept_good = Some(remove.remove(at).id);
        }
    }
    Pruning { remove, kept_good }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::verify::Outcome;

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
            checked: None,
        }
    }

    fn checked(id: &str, ts: i64, outcome: Outcome) -> Manifest {
        Manifest {
            checked: Some(outcome),
            ..manifest(id, ts)
        }
    }

    fn ids(pruning: &Pruning) -> Vec<&str> {
        pruning.remove.iter().map(|m| m.id.as_str()).collect()
    }

    #[test]
    fn keeps_the_newest_and_never_the_last() {
        let all = vec![manifest("a", 1), manifest("b", 2), manifest("c", 3)];

        assert_eq!(ids(&to_prune(&all, 2)), vec!["a"]);
        assert!(to_prune(&all, 5).remove.is_empty());
        assert_eq!(to_prune(&all, 0).remove.len(), 2, "keep=0 still keeps one");
        assert!(to_prune(&all[..1], 0).remove.is_empty());
        assert_eq!(to_prune(&all, 2).kept_good, None);
    }

    #[test]
    fn the_newest_good_one_stays_however_many_after_it_dont_pass() {
        let mut all = vec![
            checked("old", 1, Outcome::Passed),
            checked("good", 2, Outcome::Passed),
        ];
        for (ts, outcome) in (3..20).zip([Outcome::NotChecked, Outcome::Failed].into_iter().cycle())
        {
            all.push(checked(&format!("bad{ts}"), ts, outcome));
            let pruning = to_prune(&all, 2);
            all.retain(|m| !pruning.remove.contains(m));

            assert!(all.len() <= 3, "at most one more than the number");
            assert!(all.iter().any(|m| m.id == "good"));
            assert!(!all.iter().any(|m| m.id == "old"));
            if all.len() == 3 {
                assert_eq!(pruning.kept_good.as_deref(), Some("good"));
            }
        }
        assert_eq!(all[0].id, "good");

        // Once one passes again, the old good one goes as usual.
        all.push(checked("new", 30, Outcome::Passed));
        let pruning = to_prune(&all, 2);
        assert_eq!(pruning.kept_good, None);
        assert!(ids(&pruning).contains(&"good"));
    }

    #[test]
    fn snapshots_from_before_checks_count_as_good() {
        let all = vec![
            manifest("unchecked-era", 1),
            checked("bad1", 2, Outcome::Failed),
            checked("bad2", 3, Outcome::Failed),
        ];
        let pruning = to_prune(&all, 2);
        assert!(pruning.remove.is_empty());
        assert_eq!(pruning.kept_good.as_deref(), Some("unchecked-era"));

        // With none good at all, it's the number, as before.
        let bad = vec![
            checked("bad1", 1, Outcome::Failed),
            checked("bad2", 2, Outcome::NotChecked),
            checked("bad3", 3, Outcome::Failed),
        ];
        assert_eq!(ids(&to_prune(&bad, 2)), vec!["bad1"]);
    }
}
