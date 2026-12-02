//! Warren relay selector.

use rand::SeedableRng;
use rand::rngs::StdRng;
use rand::{Rng, RngExt};
use thiserror::Error;

use crate::{ListJudge, ListRead, WarrenRelay, WarrenRelayList, WarrenRelayQuery};

/// Errors returned by [`WarrenRelaySelector::select`].
#[derive(Debug, Error)]
pub enum SelectorError {
    /// No active relay satisfies all query constraints (location,
    /// ip_availability, weight > 0, ...).
    #[error("no relay matches the query constraints")]
    NoRelayMatch,
}

/// Selects a [`WarrenRelay`] from a [`WarrenRelayList`] based on the
/// constraints of a [`WarrenRelayQuery`].
#[derive(Debug, Clone)]
pub struct WarrenRelaySelector {
    relays: WarrenRelayList,
    /// When the list was read, for its stale marks; `None` when unknown.
    read: Option<ListRead>,
    /// The keys the signed directory names, when the consumer holds it: the
    /// fleet the list is judged over. `None` judges the list over itself.
    directory: Option<Vec<[u8; 32]>>,
}

impl WarrenRelaySelector {
    /// Builds a selector from a `WarrenRelayList` whose read time is unknown:
    /// its stale marks are never believed. Right only for a list of unknown
    /// age; a list just fetched or cached with its read time takes
    /// [`Self::read_at`], and a consumer that holds the signed directory
    /// takes [`Self::read_with_directory`].
    ///
    /// No selector applies the "past its expiry the list withdraws nothing"
    /// rule of a pinned client: a selector judges its list as unexpired.
    #[must_use]
    pub fn new(relays: WarrenRelayList) -> Self {
        Self {
            relays,
            read: None,
            directory: None,
        }
    }

    /// Builds a selector over a list read at `read`: its stale marks are
    /// believed while the list is young ([`crate::ListJudge`]), measured
    /// at each selection.
    ///
    /// `read` is when the list was actually read from the API: [`ListRead::now`]
    /// right after a fetch, [`ListRead::from_saved_wall`] for a list loaded
    /// from a disk cache, with the wall-clock time saved beside it when it
    /// was read. A consumer that caches the list must persist that time with
    /// it; a cached list built with [`ListRead::now`] would look young and
    /// keep its marks believed for another window after every load.
    #[must_use]
    pub fn read_at(relays: WarrenRelayList, read: ListRead) -> Self {
        Self {
            relays,
            read: Some(read),
            directory: None,
        }
    }

    /// [`Self::read_at`] judging the list over the nodes the signed directory
    /// names (`directory_keys`), as [`ListJudge`] does for a consumer that
    /// dials from the directory: one fleet, so the selector and that
    /// consumer cannot disagree on whether the list's marks are believed. A
    /// listed node the directory does not name (added to the list before the
    /// directory is republished) is never selected here, though
    /// [`Self::read_at`] selects it: a client can only dial what the signed
    /// directory names.
    #[must_use]
    pub fn read_with_directory(
        relays: WarrenRelayList,
        directory_keys: Vec<[u8; 32]>,
        read: ListRead,
    ) -> Self {
        Self {
            relays,
            read: Some(read),
            directory: Some(directory_keys),
        }
    }

    /// The list judged now, at its age.
    fn judge(&self) -> ListJudge {
        let listed = self
            .relays
            .relays()
            .iter()
            .map(|relay| (*relay.endpoint_id().as_bytes(), relay.marks()));
        let directory = match &self.directory {
            Some(keys) => keys.clone(),
            None => self
                .relays
                .relays()
                .iter()
                .map(|relay| *relay.endpoint_id().as_bytes())
                .collect(),
        };
        ListJudge::new(
            directory,
            listed,
            self.read.map_or(u64::MAX, |read| read.age_secs()),
            false,
        )
    }

    /// The relays a selection draws from: those `query` matches and `keep`
    /// keeps, the known-fresh ones only when there are any, so an exit whose
    /// stale mark is merely not believed is tried after one known to serve.
    fn eligible(
        &self,
        query: &WarrenRelayQuery,
        keep: impl Fn(&WarrenRelay) -> bool,
    ) -> Vec<&WarrenRelay> {
        let judge = self.judge();
        let matching: Vec<&WarrenRelay> = self
            .relays
            .relays()
            .iter()
            .filter(|relay| keep(relay) && query.matches(relay, &judge))
            .collect();
        let fresh: Vec<&WarrenRelay> = matching
            .iter()
            .copied()
            .filter(|relay| {
                judge
                    .candidacy(relay.endpoint_id().as_bytes())
                    .serves_a_return()
            })
            .collect();
        if fresh.is_empty() { matching } else { fresh }
    }

    /// Deterministically selects the first matching relay.
    ///
    /// Convenient for tests and cases where weighting is not required.
    /// For weighted selection by `weight`, use
    /// [`Self::select_with_rng`]. A `weight == 0` relay is parked and never
    /// returned, here as on the weighted path.
    ///
    /// # Errors
    ///
    /// Returns [`SelectorError::NoRelayMatch`] if no active relay
    /// satisfies every query constraint.
    pub fn select(&self, query: &WarrenRelayQuery) -> Result<&WarrenRelay, SelectorError> {
        self.eligible(query, |_| true)
            .first()
            .copied()
            .ok_or(SelectorError::NoRelayMatch)
    }

    /// Selects a relay matching the query, weighted by `weight`.
    ///
    /// Draws a relay among the active candidates matching `query`,
    /// with probability proportional to its `weight`. Relays with
    /// `weight == 0` are excluded from selection even if active and
    /// matching.
    ///
    /// # Errors
    ///
    /// Returns [`SelectorError::NoRelayMatch`] if no active relay
    /// with `weight > 0` satisfies the query constraints.
    ///
    /// # Panics
    ///
    /// Never panics in practice: the early `candidates.is_empty()` check
    /// guarantees `weighted_pick`'s non-empty precondition, and the
    /// `weight > 0` filter guarantees `total_weight > 0`. The internal
    /// `unreachable!()` inside `weighted_pick` is defensive only.
    pub fn select_with_rng<R: Rng + ?Sized>(
        &self,
        query: &WarrenRelayQuery,
        rng: &mut R,
    ) -> Result<&WarrenRelay, SelectorError> {
        let candidates = self.eligible(query, |_| true);

        if candidates.is_empty() {
            return Err(SelectorError::NoRelayMatch);
        }

        // Delegate to the single weighting implementation so the
        // distribution (and any future overflow/precision fix) lives in
        // exactly one place, shared with the failover path.
        Ok(weighted_pick(&candidates, rng))
    }

    /// Selects a relay for a given retry attempt.
    ///
    /// The `retry_attempt` acts as a deterministic seed: the same
    /// attempt always returns the same relay (idempotent), successive
    /// attempts explore the relay space according to the weights.
    ///
    /// API mirrors Mullvad's `RelaySelector::get_relay(retry_attempt,
    /// …)` - eases integration with
    /// `mullvad-daemon::ParametersGenerator`.
    ///
    /// # Errors
    ///
    /// Returns [`SelectorError::NoRelayMatch`] if no active relay
    /// with `weight > 0` satisfies the query constraints.
    pub fn select_for_attempt(
        &self,
        query: &WarrenRelayQuery,
        retry_attempt: u32,
    ) -> Result<&WarrenRelay, SelectorError> {
        let mut rng = StdRng::seed_from_u64(u64::from(retry_attempt));
        self.select_with_rng(query, &mut rng)
    }

    /// Convenience over [`Self::select_failover_alternative`] that
    /// seeds the random pick from the `retry_attempt` counter, so the
    /// caller doesn't need to thread a rand crate through the call
    /// site (avoids cross-workspace `rand 0.9 vs 0.10` mismatches when
    /// called from `mullvad-daemon`).
    ///
    /// Behaviour is otherwise identical: same-country preference,
    /// global fallback when needed, excluded relay skipped.
    ///
    /// # Errors
    ///
    /// See [`Self::select_failover_alternative`].
    pub fn select_failover_alternative_for_attempt(
        &self,
        query: &WarrenRelayQuery,
        excluded: &WarrenRelay,
        retry_attempt: u32,
    ) -> Result<&WarrenRelay, SelectorError> {
        let mut rng = StdRng::seed_from_u64(u64::from(retry_attempt));
        self.select_failover_alternative(query, excluded, &mut rng)
    }

    /// Selects a failover alternative when the current exit has
    /// become unreachable (auto-failover).
    ///
    /// Two-stage policy:
    ///
    /// 1. **Same-country preference**: filter out `excluded_pubkey`
    ///    and try a weighted pick over relays whose
    ///    [`crate::Location::country_code`] matches the current
    ///    relay's. If at least one such relay exists, return it.
    /// 2. **Global fallback**: if no same-country alternative is
    ///    available, fall back to a weighted pick across *all*
    ///    relays satisfying `query`, still excluding
    ///    `excluded_pubkey`. The caller is expected to surface a UI
    ///    warning ("switched to a server in a different country")
    ///    when the returned relay's country differs from the
    ///    excluded one's.
    ///
    /// The function never returns the excluded relay itself, even
    /// when it is the only match.
    ///
    /// # Errors
    ///
    /// Returns [`SelectorError::NoRelayMatch`] if no eligible
    /// alternative relay exists.
    pub fn select_failover_alternative<R: Rng + ?Sized>(
        &self,
        query: &WarrenRelayQuery,
        excluded: &WarrenRelay,
        rng: &mut R,
    ) -> Result<&WarrenRelay, SelectorError> {
        // Stage 1: same-country preference (excludes current relay).
        let same_country = self.eligible(query, |r| {
            r.endpoint_id() != excluded.endpoint_id()
                && r.location().country_code() == excluded.location().country_code()
        });
        if !same_country.is_empty() {
            return Ok(weighted_pick(&same_country, rng));
        }

        // Stage 2: global fallback (any country), still excluding the
        // failed exit's pubkey.
        let global = self.eligible(query, |r| r.endpoint_id() != excluded.endpoint_id());
        if global.is_empty() {
            return Err(SelectorError::NoRelayMatch);
        }
        Ok(weighted_pick(&global, rng))
    }
}

/// Weighted random pick over a non-empty candidate slice, shared by
/// [`WarrenRelaySelector::select_with_rng`] and the failover path.
///
/// # Panics
///
/// Panics if `candidates` is empty (caller's invariant). The internal
/// `unreachable!` covers the byzantine case of `sum(weights) <= roll`,
/// which is statically impossible.
fn weighted_pick<'a, R: Rng + ?Sized>(
    candidates: &[&'a WarrenRelay],
    rng: &mut R,
) -> &'a WarrenRelay {
    assert!(
        !candidates.is_empty(),
        "weighted_pick MUST be called with at least one candidate"
    );
    // `weight` is untrusted wire data (u64): summing in u64 can overflow
    // (two relays near u64::MAX) which panics in debug and, in release,
    // can wrap to a total of 0 and make `random_range(0..0)` panic. u128
    // cannot overflow for any combination of u64 weights.
    let total_weight: u128 = candidates.iter().map(|r| u128::from(r.weight())).sum();
    let mut roll = rng.random_range(0..total_weight);
    for relay in candidates {
        let w = u128::from(relay.weight());
        if roll < w {
            return relay;
        }
        roll -= w;
    }
    unreachable!("weighted_pick invariant violated: sum(weights) <= roll");
}

#[cfg(test)]
mod tests {
    use warrenguard_wire::{ExitId, WarrenPubkey};

    use super::*;
    use crate::{Addr, Ingress, Listener, Location};

    fn relay(seed: u8, weight: u64) -> WarrenRelay {
        WarrenRelay::from_public(
            WarrenPubkey::from_bytes([seed; 32]),
            ExitId::from_bytes([seed; 16]),
            Location::new("fr", "Paris"),
            weight,
            true,
            vec![Ingress::new(
                Addr::new("1.2.3.4".parse().unwrap(), None),
                vec![Listener::new(443, "quic", "h3")],
            )],
            true,
            false,
        )
    }

    #[test]
    fn weighted_pick_does_not_panic_on_u64_max_weight_sum() {
        // Regression: two relays at u64::MAX overflow a u64 weight sum
        // (debug panic; release wraps and can make random_range(0..0)
        // panic). Must draw a valid pick instead.
        let list = WarrenRelayList::new(vec![relay(1, u64::MAX), relay(2, u64::MAX)]);
        let selector = WarrenRelaySelector::new(list);
        let mut rng = StdRng::seed_from_u64(0);
        let picked = selector
            .select_with_rng(&WarrenRelayQuery::any(), &mut rng)
            .expect("a weighted pick must succeed without overflow");
        assert!(
            picked.exit_id() == ExitId::from_bytes([1; 16])
                || picked.exit_id() == ExitId::from_bytes([2; 16]),
            "pick must be one of the two candidates"
        );
    }

    fn relay_in(seed: u8, weight: u64, country: &str) -> WarrenRelay {
        WarrenRelay::from_public(
            WarrenPubkey::from_bytes([seed; 32]),
            ExitId::from_bytes([seed; 16]),
            Location::new(country, "_"),
            weight,
            true,
            vec![Ingress::new(
                Addr::new("1.2.3.4".parse().unwrap(), None),
                vec![Listener::new(443, "quic", "h3")],
            )],
            true,
            false,
        )
    }

    /// A list read just now: one dead exit in DE, one live in FR.
    fn dead_de_live_fr() -> WarrenRelayList {
        WarrenRelayList::new(vec![
            relay_in(1, 100, "de").with_stale(true),
            relay_in(2, 1, "fr"),
        ])
    }

    #[test]
    fn a_young_list_never_selects_the_exit_it_marks_stale() {
        let selector = WarrenRelaySelector::read_at(dead_de_live_fr(), ListRead::now());

        assert!(
            selector
                .select(
                    &WarrenRelayQuery::any()
                        .with_location(crate::LocationConstraint::Country("de".to_owned()))
                )
                .is_err()
        );
    }

    #[test]
    fn a_selector_that_does_not_know_when_its_list_was_read_believes_no_stale_mark() {
        // A consumer that builds its selector from a list cached on disk, and
        // says nothing of its age, must not hold a mark believed for as long
        // as it keeps the list.
        let selector = WarrenRelaySelector::new(dead_de_live_fr());

        assert_eq!(
            selector
                .select(
                    &WarrenRelayQuery::any()
                        .with_location(crate::LocationConstraint::Country("de".to_owned()))
                )
                .expect("an unknown exit may be dialled")
                .exit_id(),
            ExitId::from_bytes([1; 16])
        );
    }

    #[test]
    fn a_stale_mark_past_the_apis_stale_window_withdraws_nothing() {
        let long_ago = ListRead::at(std::time::Instant::now(), 0);
        let old = WarrenRelaySelector::read_at(dead_de_live_fr(), long_ago);

        assert!(
            old.select(
                &WarrenRelayQuery::any()
                    .with_location(crate::LocationConstraint::Country("de".to_owned()))
            )
            .is_ok()
        );
    }

    #[test]
    fn a_list_where_every_exit_is_stale_still_selects() {
        // The API stopped recording heartbeats: the marks say nothing about
        // the exits, and no client must lose every candidate to them.
        let list = WarrenRelayList::new(vec![relay(1, 100).with_stale(true)]);

        assert!(
            WarrenRelaySelector::read_at(list, ListRead::now())
                .select(&WarrenRelayQuery::any())
                .is_ok()
        );
    }

    #[test]
    fn a_selector_given_the_directory_judges_the_list_over_the_same_fleet() {
        // The directory names two more exits the list dropped: most of the
        // fleet is gone, so the stale mark is not believed there, while the
        // list alone would believe it.
        let directory = vec![[1; 32], [2; 32], [3; 32], [4; 32]];
        let query = WarrenRelayQuery::any()
            .with_location(crate::LocationConstraint::Country("de".to_owned()));

        let list_only = WarrenRelaySelector::read_at(dead_de_live_fr(), ListRead::now());
        let over_directory =
            WarrenRelaySelector::read_with_directory(dead_de_live_fr(), directory, ListRead::now());

        assert!(list_only.select(&query).is_err());
        assert!(over_directory.select(&query).is_ok());
    }

    #[test]
    fn a_known_fresh_exit_is_tried_before_one_whose_mark_is_not_believed() {
        let selector = WarrenRelaySelector::new(dead_de_live_fr());

        assert_eq!(
            selector
                .select(&WarrenRelayQuery::any())
                .expect("a pick")
                .exit_id(),
            ExitId::from_bytes([2; 16])
        );
        for seed in 0..32 {
            let mut rng = StdRng::seed_from_u64(seed);
            let picked = selector
                .select_with_rng(&WarrenRelayQuery::any(), &mut rng)
                .expect("a pick");
            assert_eq!(picked.exit_id(), ExitId::from_bytes([2; 16]));
        }
    }

    #[test]
    fn a_parked_exit_is_never_selected_on_either_path() {
        let list = WarrenRelayList::new(vec![relay(1, 0), relay(2, 1)]);
        let selector = WarrenRelaySelector::new(list);

        assert_eq!(
            selector
                .select(&WarrenRelayQuery::any())
                .expect("a pick")
                .exit_id(),
            ExitId::from_bytes([2; 16])
        );
    }
}
