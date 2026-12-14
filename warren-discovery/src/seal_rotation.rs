//! The seal keys an exit draws at random and certifies with its node key
//! (warrenguard doc 92), applied to the exits a client verified.
//!
//! The signed `/v3` relay list carries one statement per exit
//! ([`crate::VerifiedRelayList::seal_rotations`]). A client seals to the keys
//! a statement names only once the statement verifies against the identity
//! key its verified directory names for that exit, inside its window. Every
//! client applies the same rule, so it lives here.

use warrenguard_multihop::directory_chain_v3::{NodeDescriptorV3, TypedKey};
use warrenguard_multihop::seal_rotation::SignedSealRotation;
use warrenguard_suite::{KemSuite, SigAlg};

use crate::VerifiedExit;

/// A hybrid seal key is the post-quantum encapsulation key followed by the
/// classical key: what a [`VerifiedExit`] carries is the first part.
const HYBRID_ENCAPSULATION_KEY_LEN: usize =
    KemSuite::FROZEN_HYBRID.public_key_len() - KemSuite::FROZEN_CLASSICAL.public_key_len();

/// Seal to the rotating keys each statement certifies for its exit.
///
/// Call it on the exits of a verified directory before any
/// [`VerifiedExit::via_entry`]: the statement is verified against
/// `exit_ed25519_pubkey`, which `via_entry` replaces with the entry's key.
///
/// An exit keeps the keys its directory names when no statement names it,
/// when its statement does not verify, is outside its window, carries no
/// classical key, or would take the post-quantum seal away from an exit
/// that offers it. Returns how many exits moved.
pub fn apply_seal_rotations(
    exits: &mut [VerifiedExit],
    statements: &[Vec<u8>],
    now_unix_secs: u64,
) -> usize {
    let statements: Vec<SignedSealRotation> = statements
        .iter()
        .filter_map(|bytes| SignedSealRotation::from_bytes(bytes).ok())
        .collect();
    let mut moved = 0;
    for exit in exits.iter_mut() {
        let rotated = statements
            .iter()
            .filter(|signed| signed.statement.node_id == exit.exit_id)
            .find_map(|signed| rotated_keys(exit, signed, now_unix_secs));
        let Some((classical, encapsulation_key)) = rotated else {
            continue;
        };
        let Ok(classical) = classical.try_into() else {
            continue;
        };
        exit.exit_x25519_multihop_pubkey = classical;
        exit.exit_mlkem768_pubkey = encapsulation_key;
        moved += 1;
    }
    moved
}

fn rotated_keys(
    exit: &VerifiedExit,
    signed: &SignedSealRotation,
    now_unix_secs: u64,
) -> Option<(Vec<u8>, Option<Vec<u8>>)> {
    let node = NodeDescriptorV3 {
        node_id: exit.exit_id,
        identity_keys: vec![TypedKey {
            id: SigAlg::FROZEN_FORMATS.id(),
            public_key: exit.exit_ed25519_pubkey.to_vec(),
        }],
        seal_keys: Vec::new(),
        dns_disabled: exit.dns_disabled,
        asn: exit.asn,
        country: exit.country.clone(),
    };
    let rotated = signed.apply_to(&node, now_unix_secs).ok()?;
    let key_of = |suite: KemSuite| {
        rotated
            .seal_keys
            .iter()
            .find(|key| key.id == suite.id())
            .map(|key| key.public_key.as_slice())
    };
    let classical = key_of(KemSuite::FROZEN_CLASSICAL)?;
    let encapsulation_key = match key_of(KemSuite::FROZEN_HYBRID) {
        Some(hybrid) => {
            let (encapsulation_key, classical_half) =
                hybrid.split_at_checked(HYBRID_ENCAPSULATION_KEY_LEN)?;
            if classical_half != classical {
                return None;
            }
            Some(encapsulation_key.to_vec())
        }
        None if exit.exit_mlkem768_pubkey.is_some() => return None,
        None => None,
    };
    Some((classical.to_vec(), encapsulation_key))
}

#[cfg(test)]
mod tests {
    use ed25519_dalek::SigningKey;
    use warrenguard_multihop::seal_rotation::SealRotationStatement;

    use super::*;

    const NOW: u64 = 1_800_000_000;
    const EXIT: [u8; 16] = [0x3e; 16];
    const ROTATED: [u8; 32] = [0x71; 32];

    fn node_key() -> SigningKey {
        SigningKey::from_bytes(&[0x19; 32])
    }

    fn exit(pq: bool) -> VerifiedExit {
        VerifiedExit {
            exit_id: EXIT,
            exit_ed25519_pubkey: node_key().verifying_key().to_bytes(),
            exit_x25519_multihop_pubkey: [0x0d; 32],
            endpoint: "198.51.100.7:443".parse().unwrap(),
            endpoint_v6: None,
            country: "NL".to_owned(),
            asn: 0,
            city: "Amsterdam".to_owned(),
            weight: 1,
            dns_disabled: false,
            cover_domain: None,
            tcp_fallback: false,
            edge_cert_sha256: None,
            exit_mlkem768_pubkey: pq.then(|| vec![0x0e; HYBRID_ENCAPSULATION_KEY_LEN]),
        }
    }

    fn classical(key: [u8; 32]) -> TypedKey {
        TypedKey {
            id: KemSuite::FROZEN_CLASSICAL.id(),
            public_key: key.to_vec(),
        }
    }

    fn hybrid(ek: u8, x25519: [u8; 32]) -> TypedKey {
        let mut public_key = vec![ek; HYBRID_ENCAPSULATION_KEY_LEN];
        public_key.extend_from_slice(&x25519);
        TypedKey {
            id: KemSuite::FROZEN_HYBRID.id(),
            public_key,
        }
    }

    fn statement(signer: &SigningKey, node_id: [u8; 16], seal_keys: Vec<TypedKey>) -> Vec<u8> {
        SignedSealRotation::sign(
            SealRotationStatement {
                node_id,
                seal_keys,
                not_before: NOW - 60,
                not_after: NOW + 3600,
            },
            signer,
        )
        .to_bytes()
    }

    fn pq_statement() -> Vec<u8> {
        statement(
            &node_key(),
            EXIT,
            vec![hybrid(0x72, ROTATED), classical(ROTATED)],
        )
    }

    #[test]
    fn an_exit_seals_to_the_keys_its_node_key_certifies() {
        let mut exits = [exit(true)];

        let moved = apply_seal_rotations(&mut exits, &[pq_statement()], NOW);

        assert_eq!(moved, 1);
        assert_eq!(exits[0].exit_x25519_multihop_pubkey, ROTATED);
        assert_eq!(
            exits[0].exit_mlkem768_pubkey.as_deref(),
            Some(&[0x72; HYBRID_ENCAPSULATION_KEY_LEN][..]),
            "the ML-KEM half of the certified X-Wing key is what the client seals to"
        );
    }

    #[test]
    fn a_statement_signed_by_another_key_moves_nothing() {
        let mut exits = [exit(false)];
        let forged = statement(
            &SigningKey::from_bytes(&[0x20; 32]),
            EXIT,
            vec![classical(ROTATED)],
        );

        assert_eq!(apply_seal_rotations(&mut exits, &[forged], NOW), 0);
        assert_eq!(
            exits[0].exit_x25519_multihop_pubkey, [0x0d; 32],
            "a key the exit did not certify would hand the seal to whoever forged it"
        );
    }

    #[test]
    fn a_statement_for_another_exit_moves_nothing() {
        let mut exits = [exit(false)];
        let other = statement(&node_key(), [0x01; 16], vec![classical(ROTATED)]);

        assert_eq!(apply_seal_rotations(&mut exits, &[other], NOW), 0);
    }

    #[test]
    fn a_statement_past_its_window_moves_nothing() {
        let mut exits = [exit(true)];

        assert_eq!(
            apply_seal_rotations(&mut exits, &[pq_statement()], NOW + 7200),
            0,
            "the exit erases a set at its deadline: sealing to it then reaches nothing"
        );
        assert_eq!(exits[0].exit_x25519_multihop_pubkey, [0x0d; 32]);
    }

    #[test]
    fn a_classical_statement_never_takes_the_post_quantum_seal_away() {
        let mut exits = [exit(true)];
        let classical_only = statement(&node_key(), EXIT, vec![classical(ROTATED)]);

        assert_eq!(apply_seal_rotations(&mut exits, &[classical_only], NOW), 0);
        assert!(exits[0].exit_mlkem768_pubkey.is_some());
    }

    #[test]
    fn a_classical_exit_takes_a_classical_statement() {
        let mut exits = [exit(false)];
        let classical_only = statement(&node_key(), EXIT, vec![classical(ROTATED)]);

        assert_eq!(apply_seal_rotations(&mut exits, &[classical_only], NOW), 1);
        assert_eq!(exits[0].exit_x25519_multihop_pubkey, ROTATED);
        assert_eq!(exits[0].exit_mlkem768_pubkey, None);
    }

    #[test]
    fn a_hybrid_key_whose_x25519_half_is_not_the_classical_key_moves_nothing() {
        let mut exits = [exit(true)];
        let split = statement(
            &node_key(),
            EXIT,
            vec![hybrid(0x72, [0x55; 32]), classical(ROTATED)],
        );

        assert_eq!(apply_seal_rotations(&mut exits, &[split], NOW), 0);
    }

    #[test]
    fn unreadable_bytes_are_skipped_and_the_next_statement_applies() {
        let mut exits = [exit(true)];

        assert_eq!(
            apply_seal_rotations(&mut exits, &[vec![0xff; 7], pq_statement()], NOW),
            1
        );
    }
}
