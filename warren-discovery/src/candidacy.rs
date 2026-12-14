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

/// What the signed exit list says of a node the signed directory names: the
/// list carries it, with its marks, or it does not. Only [`ListJudge`] builds
/// one, from the directory and the list together, so no consumer can judge an
/// absence without handing the directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Listing {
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

/// The signed exit list judged over the signed multihop directory, read at a
/// known age: the one place a consumer asks what it may do with an exit.
///
/// The rule:
/// - a node listed drained or weighted to zero is withdrawn while the list's
///   signature holds;
/// - a node listed stale is withdrawn while the list is younger than
///   [`STALE_MARK_MAX_AGE_SECS`] and at least half the directory's fleet is
///   listed fresh, and unknown otherwise (a marked node is one the operator
///   has not evicted, so the mark lapses with the API's own window);
/// - a node the directory names and the list does not carry (dead past the
///   API's 690 s window, or evicted, `POST /v1/admin/exits/{pubkey}/evict`)
///   is withdrawn while the list held shows at least half the fleet fresh,
///   whatever its age and after its expiry too, so a party that blocks the API
///   cannot make an evicted exit dialable by waiting. It is unknown only in
///   the stall shape, a list in which most of the fleet is absent or stale,
///   which only the signer can produce (the 2026-08-29 class: a pinned client
///   must not be walled by it).
///
/// An exit the signed list names as evicted ([`Self::with_evicted`]) is
/// withdrawn in every shape, the stall shape and an expired list included.
/// The lasting eviction stays a republished directory: a client that never
/// read a list carrying the eviction still judges the node by its absence.
///
/// For operators: the stall shape, in which an absent node becomes unknown,
/// is produced not only by an API stall but by a directory that names many
/// nodes which are not live (published before they serve, or left in after a
/// decommission). While fewer than half of the directory's fleet is listed
/// fresh, no stale mark and no absence is believed, and the rule withdraws
/// nothing but drains. A party on the heartbeat path of more than half the
/// fleet that also sits on a user's path can produce that shape on purpose.
/// The published directory must name the fleet that actually serves.
///
/// A shared cache in front of the API (`public, max-age=60`) can hand out a
/// list up to 60 s after it was signed: the age is undercounted by that much.
#[derive(Debug, Clone)]
pub struct ListJudge {
    listings: std::collections::HashMap<[u8; 32], Listing>,
    list_young: bool,
    stale_believed: bool,
    most_fleet_fresh: bool,
    list_withdraws: bool,
}

impl ListJudge {
    /// Judges `list` (each listed node's key and marks) over the nodes the
    /// signed directory names (`directory_keys`, a key named twice counted
    /// once), for a list read `list_age_secs` ago (`u64::MAX` when the read
    /// time is unknown: [`ListRead::age_secs`]) and past its signed expiry or
    /// not. A consumer that selects among listed nodes only, with no
    /// directory, passes the list's own keys as the directory.
    #[must_use]
    pub fn new(
        directory_keys: impl IntoIterator<Item = [u8; 32]>,
        list: impl IntoIterator<Item = ([u8; 32], NodeMarks)>,
        list_age_secs: u64,
        list_expired: bool,
    ) -> Self {
        let listed: std::collections::HashMap<[u8; 32], NodeMarks> = list.into_iter().collect();
        let listings: std::collections::HashMap<[u8; 32], Listing> = directory_keys
            .into_iter()
            .map(|key| {
                let listing = listed
                    .get(&key)
                    .map_or(Listing::Absent, |marks| Listing::Listed(*marks));
                (key, listing)
            })
            .collect();
        let list_young = list_age_secs < STALE_MARK_MAX_AGE_SECS;
        let most_fleet_fresh = most_fleet_fresh(listings.values().copied());
        Self {
            list_young,
            stale_believed: list_young && most_fleet_fresh,
            most_fleet_fresh,
            list_withdraws: !list_expired,
            listings,
        }
    }

    /// Withdraws the exits the signed list names as evicted
    /// ([`crate::VerifiedRelayList::evicted`]), whatever the list's age, its
    /// expiry or the share of the fleet it shows fresh, and counts the fresh
    /// share over the fleet without them: the operator retired them, so they
    /// are not part of the fleet that serves.
    #[must_use]
    pub fn with_evicted<'a>(
        mut self,
        evicted: impl IntoIterator<Item = &'a warrenguard_wire::WarrenPubkey>,
    ) -> Self {
        for key in evicted {
            self.listings.remove(key.as_bytes());
        }
        self.most_fleet_fresh = most_fleet_fresh(self.listings.values().copied());
        self.stale_believed = self.list_young && self.most_fleet_fresh;
        self
    }

    /// What a selection may do with the node of `key`: ask
    /// [`Candidacy::may_dial`] with no session, and
    /// [`Candidacy::serves_a_return`] to leave a working fallback for it. A
    /// key the directory does not name has nothing to dial: withdrawn.
    #[must_use]
    pub fn candidacy(&self, key: &[u8; 32]) -> Candidacy {
        match self.listings.get(key) {
            None => Candidacy::Withdrawn,
            Some(Listing::Absent) if self.most_fleet_fresh => Candidacy::Withdrawn,
            Some(Listing::Absent) => Candidacy::Unknown,
            // A list past its signed expiry withdraws nothing it lists: the
            // pin wins over a list nobody can refresh.
            Some(Listing::Listed(_)) if !self.list_withdraws => Candidacy::Candidate,
            Some(Listing::Listed(marks)) => marks.candidacy(if self.stale_believed {
                StaleMarks::Believed
            } else {
                StaleMarks::Ignored
            }),
        }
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

/// Whether a list's stale marks are believed (see [`ListJudge`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StaleMarks {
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
    pub(crate) fn candidacy(self, stale_marks: StaleMarks) -> Candidacy {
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

/// Whether at least half the fleet is listed fresh: listed active, weighted
/// and not stale. The fleet is the directory's nodes, a drained or parked one
/// left out and an absent one counted, so a list that dropped or marked most
/// of the fleet (an API that stopped recording heartbeats, or a party on the
/// heartbeat path that drops most of them) is evidence about the API and
/// believes nothing. At least half keeps the ordinary case (one dead exit
/// among live ones, and one of two) believed.
fn most_fleet_fresh(nodes: impl IntoIterator<Item = Listing>) -> bool {
    let (serving, fresh) = nodes
        .into_iter()
        .filter(|n| n.in_fleet())
        .fold((0u64, 0u64), |(serving, fresh), n| {
            (serving + 1, fresh + u64::from(n.is_fresh()))
        });
    fresh > 0 && fresh * 2 >= serving
}

/// Whether the stale marks of a list read `list_age_secs` ago, over `nodes`,
/// are believed: young, and most of the fleet fresh.
#[cfg(test)]
fn stale_marks(
    list_age_secs: u64,
    nodes: impl IntoIterator<Item = impl Into<Listing>>,
) -> StaleMarks {
    if list_age_secs < STALE_MARK_MAX_AGE_SECS
        && most_fleet_fresh(nodes.into_iter().map(Into::into))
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

    /// A judge over a directory of `n` nodes keyed 1..=n, the list carrying
    /// `listed` of them with their marks.
    fn judge(n: u8, listed: &[(u8, NodeMarks)], age: u64, expired: bool) -> ListJudge {
        ListJudge::new(
            (1..=n).map(|k| [k; 32]),
            listed.iter().map(|&(k, marks)| ([k; 32], marks)),
            age,
            expired,
        )
    }

    #[test]
    fn an_exit_dead_for_an_hour_among_live_ones_stays_withdrawn_once_the_list_drops_it() {
        // Stale from about 61 s after its death, dropped at 690 s.
        let stale = judge(3, &[(1, LIVE), (2, LIVE), (3, DEAD)], 30, false);
        assert_eq!(stale.candidacy(&[3; 32]), Candidacy::Withdrawn);

        let dropped = judge(3, &[(1, LIVE), (2, LIVE)], 30, false);
        assert_eq!(dropped.candidacy(&[3; 32]), Candidacy::Withdrawn);
        assert_eq!(dropped.candidacy(&[1; 32]), Candidacy::Candidate);
    }

    #[test]
    fn an_api_stall_that_dropped_the_fleet_withdraws_no_exit() {
        // Past 690 s of stall every node has left the list: evidence about
        // the API, which must not wall a pinned client (2026-08-29).
        let all_gone = judge(3, &[], 30, false);
        assert_eq!(all_gone.candidacy(&[1; 32]), Candidacy::Unknown);
        assert!(all_gone.candidacy(&[1; 32]).may_dial());

        let one_let_through = judge(3, &[(1, LIVE)], 30, false);
        assert_eq!(
            one_let_through.candidacy(&[2; 32]),
            Candidacy::Unknown,
            "one exit let through a heartbeat path is not half the fleet"
        );
    }

    #[test]
    fn an_evicted_exit_stays_withdrawn_while_the_api_is_blocked() {
        // Evicted: the list dropped it at once, the directory still names it.
        // Whoever blocks the API keeps the client on that list for an hour,
        // and past its expiry: the absence does not age.
        for (age, expired) in [
            (30, false),
            (3_600, false),
            (u64::MAX, false),
            (90_000, true),
        ] {
            let held = judge(4, &[(1, LIVE), (2, LIVE), (3, LIVE)], age, expired);

            assert!(
                !held.candidacy(&[4; 32]).may_dial(),
                "age {age}, expired {expired}"
            );
        }
    }

    #[test]
    fn a_stale_mark_lapses_with_the_window_and_an_absence_does_not() {
        let held = judge(
            4,
            &[(1, LIVE), (2, LIVE), (3, DEAD)],
            STALE_MARK_MAX_AGE_SECS,
            false,
        );

        let marked = held.candidacy(&[3; 32]);
        assert_eq!(marked, Candidacy::Unknown);
        assert!(marked.may_dial(), "a client with no session dials it again");
        assert!(
            !marked.serves_a_return(),
            "a client on its fallback does not leave a working session for it"
        );
        assert_eq!(held.candidacy(&[4; 32]), Candidacy::Withdrawn);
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
    fn a_node_named_twice_by_the_directory_is_counted_once() {
        // One fresh, one absent named twice: counted twice, the absent one
        // would turn half the fleet into a third.
        let held = ListJudge::new([[1; 32], [2; 32], [2; 32]], [([1; 32], LIVE)], 30, false);

        assert_eq!(held.candidacy(&[2; 32]), Candidacy::Withdrawn);
    }

    #[test]
    fn a_key_the_directory_does_not_name_is_never_dialled() {
        let held = judge(2, &[(1, LIVE), (2, LIVE), (9, LIVE)], 30, false);

        assert_eq!(held.candidacy(&[9; 32]), Candidacy::Withdrawn);
    }

    #[test]
    fn a_list_past_its_expiry_withdraws_nothing_it_lists() {
        let held = judge(2, &[(1, LIVE), (2, DRAINED)], 90_000, true);

        assert_eq!(held.candidacy(&[2; 32]), Candidacy::Candidate);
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

    fn evicted(k: u8) -> [warrenguard_wire::WarrenPubkey; 1] {
        [warrenguard_wire::WarrenPubkey::from_bytes([k; 32])]
    }

    #[test]
    fn an_evicted_exit_stays_withdrawn_in_the_stall_shape() {
        let stalled = judge(4, &[(1, LIVE)], 30, false);
        assert_eq!(stalled.candidacy(&[2; 32]), Candidacy::Unknown);

        let evicted = judge(4, &[(1, LIVE)], 30, false).with_evicted(&evicted(2));

        assert_eq!(evicted.candidacy(&[2; 32]), Candidacy::Withdrawn);
        assert_eq!(evicted.candidacy(&[3; 32]), Candidacy::Unknown);
    }

    #[test]
    fn an_evicted_exit_the_list_still_carries_is_withdrawn_past_the_expiry() {
        let held = judge(2, &[(1, LIVE), (2, LIVE)], u64::MAX, true).with_evicted(&evicted(2));

        assert_eq!(held.candidacy(&[2; 32]), Candidacy::Withdrawn);
        assert_eq!(held.candidacy(&[1; 32]), Candidacy::Candidate);
    }

    #[test]
    fn an_evicted_exit_leaves_the_fleet_the_fresh_share_is_counted_over() {
        let before = judge(3, &[(1, LIVE)], 30, false);
        assert_eq!(before.candidacy(&[3; 32]), Candidacy::Unknown);

        let after = judge(3, &[(1, LIVE)], 30, false).with_evicted(&evicted(2));

        assert_eq!(after.candidacy(&[3; 32]), Candidacy::Withdrawn);
    }

    #[test]
    fn evicting_a_key_the_directory_does_not_name_changes_nothing() {
        let judged = judge(2, &[(1, LIVE)], 30, false).with_evicted(&evicted(9));

        assert_eq!(judged.candidacy(&[2; 32]), Candidacy::Withdrawn);
        assert_eq!(judged.candidacy(&[1; 32]), Candidacy::Candidate);
    }
}
