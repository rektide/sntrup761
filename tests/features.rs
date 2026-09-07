//! Tests that feature flags correctly gate the public API.
//!
//! Run individual features:
//!   cargo test --no-default-features --features kgen --test features
//!   cargo test --no-default-features --features ecap --test features
//!   cargo test --no-default-features --features dcap --test features
#![allow(missing_docs)]

use sntrup761::*;

// ---------------------------------------------------------------------------
// kgen — key generation
// ---------------------------------------------------------------------------

#[cfg(feature = "kgen")]
mod kgen {
    use super::*;

    #[test]
    fn generate_key_available() {
        let pair = generate_key(rand::rng());
        assert_eq!(pair.encapsulation_key.as_ref().len(), PUBLIC_KEY_SIZE);
        assert_eq!(pair.decapsulation_key.as_ref().len(), SECRET_KEY_SIZE);
    }

    #[test]
    fn generate_key_from_seed_available() {
        let seed = [0x42u8; 32];
        let pair1 = generate_key_from_seed(seed);
        let pair2 = generate_key_from_seed(seed);
        assert_eq!(pair1.encapsulation_key, pair2.encapsulation_key);
        assert!(pair1.decapsulation_key == pair2.decapsulation_key);
    }

    #[test]
    fn compressed_key_generate_and_expand() {
        let csk = CompressedDecapsulationKey::generate(rand::rng());
        let pair = csk.expand();
        assert_eq!(pair.encapsulation_key.as_ref().len(), PUBLIC_KEY_SIZE);
        assert_eq!(pair.decapsulation_key.as_ref().len(), SECRET_KEY_SIZE);

        // expand is deterministic
        let pair2 = csk.expand();
        assert_eq!(pair.encapsulation_key, pair2.encapsulation_key);
        assert!(pair.decapsulation_key == pair2.decapsulation_key);
    }

    #[test]
    fn encapsulation_key_from_decapsulation_key() {
        let pair = generate_key(rand::rng());
        let pk_from_sk = EncapsulationKey::from(&pair.decapsulation_key);
        assert_eq!(pair.encapsulation_key, pk_from_sk);
    }

    #[test]
    fn key_pair_named_result() {
        let seed = [0x42u8; SEED_SIZE];
        let pair = generate_key_from_seed(seed);
        assert_eq!(pair.encapsulation_key.as_ref().len(), PUBLIC_KEY_SIZE);
        assert_eq!(pair.decapsulation_key.as_ref().len(), SECRET_KEY_SIZE);
        // The public key half is recoverable from the secret key half
        assert_eq!(
            pair.encapsulation_key,
            EncapsulationKey::from(&pair.decapsulation_key)
        );
    }

    #[test]
    fn seed_size_constants() {
        assert_eq!(SEED_SIZE, 32);
        assert_eq!(COMPRESSED_SECRET_KEY_SIZE, SEED_SIZE);
        // Compressed decapsulation keys store exactly one seed
        let csk = CompressedDecapsulationKey::from([0u8; COMPRESSED_SECRET_KEY_SIZE]);
        assert_eq!(csk.as_ref().len(), SEED_SIZE);
    }
}

// ---------------------------------------------------------------------------
// ecap — encapsulation (works without kgen by constructing key from bytes)
// ---------------------------------------------------------------------------

#[cfg(feature = "ecap")]
mod ecap {
    use super::*;

    #[test]
    fn encapsulate_available() {
        let pk = EncapsulationKey::from([0u8; PUBLIC_KEY_SIZE]);
        let enc = pk.encapsulate(rand::rng());
        assert_eq!(enc.ciphertext.as_ref().len(), CIPHERTEXT_SIZE);
        assert_eq!(enc.shared_secret.as_ref().len(), SHARED_SECRET_SIZE);
    }

    #[test]
    fn encapsulate_deterministic_available() {
        let pk = EncapsulationKey::from([0u8; PUBLIC_KEY_SIZE]);
        let seed = [0x42u8; 32];
        let enc1 = pk.encapsulate_deterministic(seed);
        let enc2 = pk.encapsulate_deterministic(seed);
        assert_eq!(enc1.ciphertext, enc2.ciphertext);
        assert!(enc1.shared_secret == enc2.shared_secret);
    }

    #[test]
    fn encapsulation_named_result() {
        let pk = EncapsulationKey::from([0u8; PUBLIC_KEY_SIZE]);
        let enc = pk.encapsulate(rand::rng());
        assert_eq!(enc.ciphertext.as_ref().len(), CIPHERTEXT_SIZE);
        assert_eq!(enc.shared_secret.as_ref().len(), SHARED_SECRET_SIZE);
    }
}

// ---------------------------------------------------------------------------
// dcap — decapsulation (works without kgen/ecap by constructing from bytes)
// ---------------------------------------------------------------------------

#[cfg(feature = "dcap")]
mod dcap {
    use super::*;

    #[test]
    fn decapsulate_available() {
        let sk = DecapsulationKey::from([0u8; SECRET_KEY_SIZE]);
        let ct = Ciphertext::from([0u8; CIPHERTEXT_SIZE]);
        let ss = sk.decapsulate(&ct);
        assert_eq!(ss.as_ref().len(), SHARED_SECRET_SIZE);
    }
}

// ---------------------------------------------------------------------------
// Combined feature tests
// ---------------------------------------------------------------------------

#[cfg(all(feature = "kgen", feature = "ecap"))]
mod kgen_ecap {
    use super::*;

    #[test]
    fn generate_then_encapsulate() {
        let pair = generate_key(rand::rng());
        let enc = pair.encapsulation_key.encapsulate(rand::rng());
        assert_eq!(enc.ciphertext.as_ref().len(), CIPHERTEXT_SIZE);
        assert_eq!(enc.shared_secret.as_ref().len(), SHARED_SECRET_SIZE);
    }
}

#[cfg(all(feature = "kgen", feature = "dcap"))]
mod kgen_dcap {
    use super::*;

    #[test]
    fn compressed_key_decapsulate() {
        let csk = CompressedDecapsulationKey::generate(rand::rng());
        let pair = csk.expand();
        // Need ecap to produce a valid ciphertext, so use raw bytes
        let ct = Ciphertext::from([0u8; CIPHERTEXT_SIZE]);
        let ss = csk.decapsulate(&ct);
        assert_eq!(ss.as_ref().len(), SHARED_SECRET_SIZE);
        let _ = pair;
    }
}

#[cfg(all(feature = "kgen", feature = "ecap", feature = "dcap"))]
mod full {
    use super::*;

    #[test]
    fn full_roundtrip() {
        let pair = generate_key(rand::rng());
        let enc = pair.encapsulation_key.encapsulate(rand::rng());
        let ss_dec = pair.decapsulation_key.decapsulate(&enc.ciphertext);
        assert!(enc.shared_secret == ss_dec);
    }

    #[test]
    fn compressed_full_roundtrip() {
        let csk = CompressedDecapsulationKey::generate(rand::rng());
        let pair = csk.expand();
        let enc = pair.encapsulation_key.encapsulate(rand::rng());
        let ss_dec = csk.decapsulate(&enc.ciphertext);
        assert!(enc.shared_secret == ss_dec);
    }
}
