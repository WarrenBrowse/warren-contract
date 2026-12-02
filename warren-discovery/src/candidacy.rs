//! Whether a fresh selection may dial a node of the signed exit list: one rule
//! for every consumer of the list, whatever type it projects a node onto.

/// Seconds a stale mark is believed after the list carrying it was read.
///
/// The API's own stale window (`EXIT_STALE_WINDOW_SECS` in warren-api): it
/// announces a node stale for at most that long, after which the node has
/// either reported again or left the list. A mark held longer describes a
/// state the API itself no longer reports, so it says nothing any more.
pub const STALE_MARK_MAX_AGE_SECS: u64 = 600;

/// What the signed exit list says of one node, for selection. Named fields,
/// so a caller cannot swap two flags of the same type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NodeMarks {
    /// `false` while a rollout drains the node.
    pub active: bool,
    /// Selection weight; zero parks the node.
    pub weight: u64,
    /// The API stopped hearing the node's heartbeats.
    pub stale: bool,
}

/// What a selection may do with a node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Candidacy {
    /// Active, weighted, and not stale: dial it.
    Candidate,
    /// Drained, parked, or marked stale by a list whose marks are believed:
    /// never dial it, and a client pinned to it may leave.
    Withdrawn,
    /// Marked stale by a list whose marks are not believed: nothing is known.
    /// Unknown never moves a client: one on a fallback stays there until a
    /// freshly read list serves the pin again, one with no session may dial
    /// the node.
    Unknown,
}

impl Candidacy {
    /// Whether a client with no session may dial the node.
    #[must_use]
    pub fn may_dial(self) -> bool {
        self != Candidacy::Withdrawn
    }
}

/// Whether a list's stale marks are believed (see [`stale_marks`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StaleMarks {
    /// The list is young and shows at least one fresh candidate.
    Believed,
    /// The list is too old, or every node it lists is stale or withdrawn.
    Ignored,
}

impl NodeMarks {
    /// What a selection may do with this node, under the list's
    /// [`StaleMarks`]. A drain or a zero weight withdraws the node whatever
    /// the marks; only a stale mark depends on them.
    #[must_use]
    pub fn candidacy(self, stale_marks: StaleMarks) -> Candidacy {
        match (self.active && self.weight > 0, self.stale, stale_marks) {
            (false, _, _) => Candidacy::Withdrawn,
            (true, false, _) => Candidacy::Candidate,
            (true, true, StaleMarks::Believed) => Candidacy::Withdrawn,
            (true, true, StaleMarks::Ignored) => Candidacy::Unknown,
        }
    }

    /// Active, weighted and not stale: what a list must show at least once
    /// for its stale marks to be believed.
    fn is_fresh_candidate(self) -> bool {
        self.active && self.weight > 0 && !self.stale
    }
}

/// Whether the stale marks of a list read `list_age_secs` ago, listing
/// `nodes`, are believed: only while the list is younger than
/// [`STALE_MARK_MAX_AGE_SECS`], and only when it shows at least one fresh
/// candidate. A list in which every node is stale or withdrawn is evidence
/// about the API (it stopped recording heartbeats, the 2026-08-29 class), not
/// about the exits, and believing it would leave every client with nothing.
/// Drains and zero weights are not affected: they are the operator's word.
#[must_use]
pub fn stale_marks(list_age_secs: u64, nodes: impl IntoIterator<Item = NodeMarks>) -> StaleMarks {
    if list_age_secs < STALE_MARK_MAX_AGE_SECS
        && nodes.into_iter().any(NodeMarks::is_fresh_candidate)
    {
        StaleMarks::Believed
    } else {
        StaleMarks::Ignored
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIVE: NodeMarks = NodeMarks {
        active: true,
        weight: 100,
        stale: false,
    };
    const DEAD: NodeMarks = NodeMarks {
        active: true,
        weight: 100,
        stale: true,
    };
    const DRAINED: NodeMarks = NodeMarks {
        active: false,
        weight: 100,
        stale: false,
    };
    const PARKED: NodeMarks = NodeMarks {
        active: true,
        weight: 0,
        stale: false,
    };

    #[test]
    fn one_dead_exit_among_live_ones_in_a_young_list_is_withdrawn() {
        let marks = stale_marks(30, [LIVE, DEAD]);

        assert_eq!(marks, StaleMarks::Believed);
        assert_eq!(DEAD.candidacy(marks), Candidacy::Withdrawn);
        assert_eq!(LIVE.candidacy(marks), Candidacy::Candidate);
    }

    #[test]
    fn a_list_where_every_node_is_stale_says_something_about_the_api_not_the_exits() {
        // The API stopped recording heartbeats: 90 s later every node is
        // stale, and believing it would leave every client with nothing.
        let marks = stale_marks(30, [DEAD, DEAD, DRAINED]);

        assert_eq!(marks, StaleMarks::Ignored);
        assert_eq!(DEAD.candidacy(marks), Candidacy::Unknown);
        assert!(DEAD.candidacy(marks).may_dial());
    }

    #[test]
    fn a_stale_mark_held_past_the_apis_stale_window_is_unknown() {
        // Whoever blocks the API right after a list marked an exit stale
        // keeps the client on that list: the mark lapses with the window the
        // API itself would have shown it for.
        assert_eq!(
            stale_marks(STALE_MARK_MAX_AGE_SECS - 1, [LIVE, DEAD]),
            StaleMarks::Believed
        );
        let marks = stale_marks(STALE_MARK_MAX_AGE_SECS, [LIVE, DEAD]);

        assert_eq!(marks, StaleMarks::Ignored);
        assert_eq!(DEAD.candidacy(marks), Candidacy::Unknown);
    }

    #[test]
    fn a_drain_or_a_zero_weight_withdraws_whatever_the_stale_marks() {
        for marks in [StaleMarks::Believed, StaleMarks::Ignored] {
            assert_eq!(DRAINED.candidacy(marks), Candidacy::Withdrawn);
            assert_eq!(PARKED.candidacy(marks), Candidacy::Withdrawn);
            assert!(!DRAINED.candidacy(marks).may_dial());
            assert_eq!(LIVE.candidacy(marks), Candidacy::Candidate);
        }
    }
}
