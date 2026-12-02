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

    /// Active and weighted: part of the fleet that serves.
    fn serves(self) -> bool {
        self.active && self.weight > 0
    }
}

/// When a list was read, on both clocks.
///
/// The monotonic clock does not count a device's sleep (`CLOCK_UPTIME_RAW`
/// on macOS, `CLOCK_MONOTONIC` on Linux, which is what `Instant` reads), so a
/// list read before an hour asleep would still look young on it; the wall
/// clock counts the sleep but can be stepped back. The age is the larger of
/// the two, so a sleep ages a list and a clock stepped back cannot make it
/// younger than the monotonic clock says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ListRead {
    mono: std::time::Instant,
    wall_unix_secs: u64,
}

impl ListRead {
    /// A read at `mono` on the monotonic clock and `wall_unix_secs` on the
    /// wall clock.
    #[must_use]
    pub fn at(mono: std::time::Instant, wall_unix_secs: u64) -> Self {
        Self {
            mono,
            wall_unix_secs,
        }
    }

    /// The read of a list loaded from a cache, read from the API at
    /// `saved_unix_secs` on the wall clock: the time saved beside the cached
    /// list when it was read, never the time it was loaded. The monotonic
    /// clock did not see that read, so the wall clock alone ages it.
    #[must_use]
    pub fn from_saved_wall(saved_unix_secs: u64) -> Self {
        Self::at(std::time::Instant::now(), saved_unix_secs)
    }

    /// A read now, on both clocks: for a list just read from the API.
    #[must_use]
    pub fn now() -> Self {
        let wall_unix_secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        Self::at(std::time::Instant::now(), wall_unix_secs)
    }

    /// Seconds from this read to `later`.
    #[must_use]
    pub fn age_secs_at(&self, later: ListRead) -> u64 {
        let mono = later.mono.saturating_duration_since(self.mono).as_secs();
        let wall = later.wall_unix_secs.saturating_sub(self.wall_unix_secs);
        mono.max(wall)
    }

    /// Seconds from this read to now.
    #[must_use]
    pub fn age_secs(&self) -> u64 {
        self.age_secs_at(Self::now())
    }
}

/// Whether the stale marks of a list read `list_age_secs` ago, listing
/// `nodes`, are believed: only while the list is younger than
/// [`STALE_MARK_MAX_AGE_SECS`] (pass `u64::MAX` for a list of unknown age,
/// which believes nothing), and only while at least half the active,
/// weighted fleet it lists is fresh.
///
/// A list in which most nodes are stale says something about the API, not
/// about the exits: the API stopped recording heartbeats (the 2026-08-29
/// class), or a party on the heartbeat path to the API drops most of them.
/// Believing it would empty or concentrate every client's choice; at least
/// half fresh keeps the ordinary case (one dead exit among live ones, and
/// one of two) believed. Drains and zero weights are not affected: they are
/// the operator's word.
///
/// A shared cache in front of the API (`public, max-age=60`) can hand out a
/// list up to 60 s old as if just signed: a client then undercounts the age
/// by up to that much.
#[must_use]
pub fn stale_marks(list_age_secs: u64, nodes: impl IntoIterator<Item = NodeMarks>) -> StaleMarks {
    if list_age_secs >= STALE_MARK_MAX_AGE_SECS {
        return StaleMarks::Ignored;
    }
    let (serving, fresh) = nodes
        .into_iter()
        .filter(|n| n.serves())
        .fold((0u64, 0u64), |(serving, fresh), n| {
            (serving + 1, fresh + u64::from(!n.stale))
        });
    if fresh > 0 && fresh * 2 >= serving {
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
    fn a_mark_is_believed_while_at_least_half_the_weighted_fleet_is_fresh() {
        // One exit let through a heartbeat path that drops the others must
        // not make every mark believed: whoever holds that path would move
        // every preferring client onto it.
        assert_eq!(stale_marks(30, [LIVE, DEAD]), StaleMarks::Believed);
        assert_eq!(
            stale_marks(30, [LIVE, LIVE, DEAD, DEAD]),
            StaleMarks::Believed
        );
        assert_eq!(stale_marks(30, [LIVE, DEAD, DEAD]), StaleMarks::Ignored);
        assert_eq!(
            stale_marks(30, [LIVE, DEAD, DEAD, DRAINED, PARKED]),
            StaleMarks::Ignored,
            "a drained or parked node is not part of the fleet that serves"
        );
        assert_eq!(
            stale_marks(30, [LIVE, DEAD, DRAINED, DRAINED]),
            StaleMarks::Believed
        );
    }

    #[test]
    fn a_list_of_unknown_age_believes_no_mark() {
        assert_eq!(
            stale_marks(u64::MAX, [LIVE, LIVE, DEAD]),
            StaleMarks::Ignored
        );
    }

    #[test]
    fn a_device_sleep_ages_a_list_its_monotonic_clock_did_not_see_age() {
        let mono = std::time::Instant::now();
        let read = ListRead::at(mono, 1_000);

        let after_sleep = ListRead::at(mono + std::time::Duration::from_secs(5), 4_600);

        assert_eq!(read.age_secs_at(after_sleep), 3_600);
    }

    #[test]
    fn a_list_loaded_from_a_cache_is_as_old_as_the_read_saved_beside_it() {
        let read_now = ListRead::now();
        let saved = read_now.wall_unix_secs.saturating_sub(700);

        assert!(ListRead::from_saved_wall(saved).age_secs() >= 700);
    }

    #[test]
    fn a_wall_clock_stepped_back_does_not_make_a_list_younger() {
        let mono = std::time::Instant::now();
        let read = ListRead::at(mono, 1_000);

        let stepped_back = ListRead::at(mono + std::time::Duration::from_secs(700), 900);

        assert_eq!(read.age_secs_at(stepped_back), 700);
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
