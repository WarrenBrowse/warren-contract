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
    /// Marked stale, or absent from the list, under a list whose marks are
    /// not believed: nothing is known. Unknown never moves a client: one on a
    /// fallback stays there until a freshly read list serves the pin again,
    /// one with no session may dial the node.
    Unknown,
}

impl Candidacy {
    /// Whether a client WITH NO SESSION may dial the node: a candidate, or
    /// unknown. Never the question for a client that has a working session
    /// elsewhere: that one asks [`Self::serves_a_return`].
    #[must_use]
    pub fn may_dial(self) -> bool {
        self != Candidacy::Withdrawn
    }

    /// Whether the node counts as served for a client ON A FALLBACK to go
    /// back to its pin: a candidate only. An unknown node may be dead, and a
    /// working session must not be left for it.
    #[must_use]
    pub fn serves_a_return(self) -> bool {
        self == Candidacy::Candidate
    }
}

/// What the signed exit list says of a node the client knows from the signed
/// multihop directory: the list carries it, with its marks, or it does not.
///
/// The API drops a node from the list once its last heartbeat is 690 s old
/// (its 90 s TTL plus the 600 s it shows it stale), and at once when an
/// operator evicts it; the directory, published by an operator, still names
/// it until it is republished. So absence says what a stale mark says, for
/// longer, and is judged the same way: it withdraws a node only under a list
/// whose marks are believed, and is unknown otherwise. Read as a withdrawal
/// whatever the list, it would wall every pinned client once an API stall
/// outlasts 690 s (the 2026-08-29 class); read as nothing, it would let a
/// client dial a node dead for hours for ever.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Listing {
    /// The list carries the node, with these marks.
    Listed(NodeMarks),
    /// The directory names the node and the list does not carry it.
    Absent,
}

impl From<NodeMarks> for Listing {
    fn from(marks: NodeMarks) -> Self {
        Listing::Listed(marks)
    }
}

impl Listing {
    /// What a selection may do with the node, under the list's
    /// [`StaleMarks`].
    #[must_use]
    pub fn candidacy(self, stale_marks: StaleMarks) -> Candidacy {
        match (self, stale_marks) {
            (Listing::Listed(marks), _) => marks.candidacy(stale_marks),
            (Listing::Absent, StaleMarks::Believed) => Candidacy::Withdrawn,
            (Listing::Absent, StaleMarks::Ignored) => Candidacy::Unknown,
        }
    }

    /// Part of the fleet the fresh share is counted over: listed active and
    /// weighted, or absent (an absent node is not the operator's drain).
    fn in_fleet(self) -> bool {
        match self {
            Listing::Listed(marks) => marks.serves(),
            Listing::Absent => true,
        }
    }

    /// Listed active, weighted and not stale.
    fn is_fresh(self) -> bool {
        matches!(self, Listing::Listed(marks) if marks.serves() && !marks.stale)
    }
}

/// Which of two signed lists is newer: by generation first (a drain bumps it,
/// and a client never accepts one below the highest it has seen), then by
/// signing time (one-second resolution, and the API host's clock can step
/// back). The one comparison every consumer makes before it lets a read
/// replace the list it holds, or renew that list's read time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct ListVersion {
    /// The list's generation.
    pub generation: u64,
    /// When the API signed it, unix seconds on the API's clock.
    pub signed_at: u64,
}

impl ListVersion {
    /// Whether a list of this version is newer than the one held (`None`
    /// when none is held yet): only a newer list replaces it and renews its
    /// read time, so re-serving an older or equal list renews nothing.
    #[must_use]
    pub fn is_newer_than(self, held: Option<ListVersion>) -> bool {
        held.is_none_or(|held| self > held)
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
    /// `None` for a read this process did not see (a cached list).
    mono: Option<std::time::Instant>,
    wall_unix_secs: u64,
}

impl ListRead {
    /// A read at `mono` on the monotonic clock and `wall_unix_secs` on the
    /// wall clock.
    #[must_use]
    pub fn at(mono: std::time::Instant, wall_unix_secs: u64) -> Self {
        Self {
            mono: Some(mono),
            wall_unix_secs,
        }
    }

    /// The read of a list loaded from a cache, read from the API at
    /// `saved_unix_secs` on the wall clock: the time saved beside the cached
    /// list when it was read, never the time it was loaded. The monotonic
    /// clock did not see that read, so the wall clock alone ages it, and a
    /// saved time later than now (a clock stepped back since, or a corrupt
    /// side file) reads as unknown: its marks are never believed.
    #[must_use]
    pub fn from_saved_wall(saved_unix_secs: u64) -> Self {
        Self {
            mono: None,
            wall_unix_secs: saved_unix_secs,
        }
    }

    /// A read now, on both clocks: for a list just read from the API.
    #[must_use]
    pub fn now() -> Self {
        let wall_unix_secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        Self::at(std::time::Instant::now(), wall_unix_secs)
    }

    /// Seconds from this read to `later`; `u64::MAX` (unknown) for a cached
    /// read whose saved time is later than `later`.
    #[must_use]
    pub fn age_secs_at(&self, later: ListRead) -> u64 {
        let wall = later.wall_unix_secs.checked_sub(self.wall_unix_secs);
        match (self.mono, later.mono) {
            (Some(read), Some(now)) => {
                let mono = now.saturating_duration_since(read).as_secs();
                mono.max(wall.unwrap_or(0))
            }
            _ => wall.unwrap_or(u64::MAX),
        }
    }

    /// Seconds from this read to now.
    #[must_use]
    pub fn age_secs(&self) -> u64 {
        self.age_secs_at(Self::now())
    }
}

/// Whether the stale marks of a list read `list_age_secs` ago are believed:
/// only while the list is younger than [`STALE_MARK_MAX_AGE_SECS`] (pass
/// `u64::MAX` for a list of unknown age, which believes nothing), and only
/// while at least half the fleet is listed fresh. `nodes` is the fleet: the
/// nodes the list carries, or, for a consumer that dials from the signed
/// directory, every node the directory names, as [`Listing::Absent`] when
/// the list does not carry it. A drained or parked node is not counted; an
/// absent one is, so a list that dropped most of the fleet believes nothing.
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
pub fn stale_marks(
    list_age_secs: u64,
    nodes: impl IntoIterator<Item = impl Into<Listing>>,
) -> StaleMarks {
    if list_age_secs >= STALE_MARK_MAX_AGE_SECS {
        return StaleMarks::Ignored;
    }
    let (serving, fresh) = nodes
        .into_iter()
        .map(Into::into)
        .filter(|n: &Listing| n.in_fleet())
        .fold((0u64, 0u64), |(serving, fresh), n| {
            (serving + 1, fresh + u64::from(n.is_fresh()))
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

    use Listing::{Absent, Listed};

    #[test]
    fn an_exit_dead_for_an_hour_among_live_ones_stays_withdrawn_once_the_list_drops_it() {
        // Stale from about 61 s after its death, dropped at 690 s: the same
        // verdict before and after the drop.
        let stale = stale_marks(30, [LIVE, LIVE, DEAD]);
        assert_eq!(DEAD.candidacy(stale), Candidacy::Withdrawn);

        let dropped = stale_marks(30, [Listed(LIVE), Listed(LIVE), Absent]);
        assert_eq!(dropped, StaleMarks::Believed);
        assert_eq!(Absent.candidacy(dropped), Candidacy::Withdrawn);
    }

    #[test]
    fn an_api_stall_that_dropped_the_fleet_withdraws_no_exit() {
        // Past 690 s of stall every node has left the list: evidence about
        // the API, which must not wall a pinned client (2026-08-29).
        let all_gone = stale_marks(30, [Absent, Absent, Absent]);
        assert_eq!(all_gone, StaleMarks::Ignored);
        assert_eq!(Absent.candidacy(all_gone), Candidacy::Unknown);
        assert!(Absent.candidacy(all_gone).may_dial());

        assert_eq!(
            stale_marks(30, [Listed(LIVE), Absent, Absent]),
            StaleMarks::Ignored,
            "one exit let through a heartbeat path is not half the fleet"
        );
    }

    #[test]
    fn a_decommissioned_exit_the_directory_still_names_is_not_dialled() {
        // Evicted from the registry, the exit leaves the list at once; the
        // directory names it until an operator republishes it.
        let marks = stale_marks(30, [Listed(LIVE), Listed(LIVE), Listed(LIVE), Absent]);

        assert!(!Absent.candidacy(marks).may_dial());
    }

    #[test]
    fn an_absence_read_before_the_api_went_unreachable_lapses_with_the_window() {
        let marks = stale_marks(
            STALE_MARK_MAX_AGE_SECS,
            [Listed(LIVE), Listed(LIVE), Absent],
        );

        let absent = Absent.candidacy(marks);
        assert_eq!(absent, Candidacy::Unknown);
        assert!(absent.may_dial(), "a client with no session dials it again");
        assert!(
            !absent.serves_a_return(),
            "a client on its fallback does not leave a working session for it"
        );
    }

    #[test]
    fn a_drained_node_is_left_out_of_the_fleet_and_an_absent_one_is_counted() {
        assert_eq!(
            stale_marks(30, [Listed(LIVE), Absent, Listed(DRAINED), Listed(DRAINED)]),
            StaleMarks::Believed
        );
        assert_eq!(
            stale_marks(30, [Listed(LIVE), Absent, Absent]),
            StaleMarks::Ignored
        );
    }

    #[test]
    fn only_a_candidate_serves_a_return() {
        assert!(Candidacy::Candidate.serves_a_return());
        assert!(!Candidacy::Unknown.serves_a_return());
        assert!(!Candidacy::Withdrawn.serves_a_return());
    }

    #[test]
    fn a_list_is_newer_by_generation_first_and_signing_time_second() {
        let held = ListVersion {
            generation: 5,
            signed_at: 1_000,
        };
        let drained_same_second = ListVersion {
            generation: 6,
            signed_at: 1_000,
        };
        let clock_stepped_back = ListVersion {
            generation: 6,
            signed_at: 900,
        };
        let resigned_later = ListVersion {
            generation: 5,
            signed_at: 1_001,
        };

        assert!(drained_same_second.is_newer_than(Some(held)));
        assert!(clock_stepped_back.is_newer_than(Some(held)));
        assert!(resigned_later.is_newer_than(Some(held)));
        assert!(!held.is_newer_than(Some(held)));
        assert!(!held.is_newer_than(Some(drained_same_second)));
        assert!(held.is_newer_than(None));
    }

    #[test]
    fn a_saved_read_time_later_than_now_is_unknown() {
        let future = ListRead::now().wall_unix_secs + 3_600;

        assert_eq!(ListRead::from_saved_wall(future).age_secs(), u64::MAX);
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
