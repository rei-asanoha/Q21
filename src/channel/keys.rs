//! Per-channel keys and the one thing the engine asks of them: to sign.
//!
//! A channel uses one key per party, of the network's default scheme
//! (ML-DSA-87). The key is derived from the wallet seed and a channel index,
//! so a wallet reconstructs every channel key from its seed alone, and two
//! channels never share a key. A second seed, derived the same way under a
//! different tag, feeds the revocation shachain ([`crate::shachain`]).
//!
//! A wallet also holds one static [`NodeIdentity`], derived from the same
//! seed under its own tag, which authenticates the transport between channel
//! peers.
//!
//! Verification always goes through [`crate::sig::verify`], exactly as it does
//! for an ordinary spend. Only *signing* is placed behind a trait, so the
//! engine never carries a private-key format of its own and a test can sign
//! without standing up a wallet.

use crate::hash::{tagged_hash_parts, Hash256};
use crate::sig::{self, SchemeId, SignError};

/// The scheme every channel key uses: the network default, the maximum level
/// of the standard. A channel is a long-lived object; it takes the margin.
pub const CHANNEL_SCHEME: SchemeId = SchemeId::MlDsa87;

/// Derivation tag of a channel's funding (signing) key.
const TAG_FUND: &str = "Q21/channel/fund-key";
/// Derivation tag of a channel's revocation shachain root.
#[cfg(feature = "mldsa")]
const TAG_REVOKE: &str = "Q21/channel/revoke-root";

/// The 32-byte seed of a channel's signing key, from the wallet seed and a
/// channel index.
pub fn funding_key_seed(wallet_seed: &[u8; 32], channel_index: u32) -> [u8; 32] {
    tagged_hash_parts(TAG_FUND, &[wallet_seed, &channel_index.to_le_bytes()]).0
}

/// What the state machine needs of a key: to name itself, to sign, and to
/// yield its private revocation root.
///
/// A blanket [`Self::pubkey_hash`] ties the key to its scheme the one way the
/// rest of the protocol does ([`sig::pubkey_hash`]).
pub trait Signer: Send + Sync {
    /// The public key, `CHANNEL_SCHEME.pubkey_len()` bytes.
    fn pubkey(&self) -> &[u8];

    /// The hash an output or a policy leaf commits to.
    fn pubkey_hash(&self) -> Hash256 {
        sig::pubkey_hash(CHANNEL_SCHEME, self.pubkey())
    }

    /// Signs a 32-byte message. The result is `CHANNEL_SCHEME.sig_len()`
    /// bytes, never the same twice, and it verifies.
    fn sign(&self, message: &Hash256) -> Result<Vec<u8>, SignError>;

    /// The root of this channel's revocation shachain, bound to `channel_id`.
    ///
    /// **Must derive from private material**: the counterparty, who knows our
    /// public key and the channel id, must not be able to compute it, or it
    /// could derive every revocation secret and so every penalty preimage. A
    /// public-key-only derivation here would hand the channel away.
    fn revocation_root(&self, channel_id: &Hash256) -> [u8; 32];

    /// The wallet key index this key derives from, when it does: journaled
    /// in the channel's opening record, so a restart finds the key at once.
    fn key_index(&self) -> Option<u32> {
        None
    }
}

/// A concrete ML-DSA-87 channel key, holding the expanded signing key so a
/// channel that signs thousands of states pays the key expansion only once.
///
/// Its seed, which also roots the channel's revocation shachain, is wiped
/// when the key is dropped; the expanded signing key wipes itself (the
/// signing backend is built with its `zeroize` feature).
#[cfg(feature = "mldsa")]
pub struct ChannelKey {
    seed: [u8; 32],
    sk: ml_dsa::SigningKey<ml_dsa::MlDsa87>,
    pubkey: Vec<u8>,
    index: Option<u32>,
}

#[cfg(feature = "mldsa")]
impl ChannelKey {
    /// Builds a key from its 32-byte seed.
    pub fn from_seed(seed: &[u8; 32]) -> ChannelKey {
        use ml_dsa::{signature::Keypair, SigningKey, B32};
        let sk = SigningKey::<ml_dsa::MlDsa87>::from_seed(&B32::from(*seed));
        let pubkey = sk.verifying_key().encode()[..].to_vec();
        ChannelKey {
            seed: *seed,
            sk,
            pubkey,
            index: None,
        }
    }

    /// Builds a channel's signing key from the wallet seed and the index.
    pub fn derive(wallet_seed: &[u8; 32], channel_index: u32) -> ChannelKey {
        let mut seed = funding_key_seed(wallet_seed, channel_index);
        let mut key = ChannelKey::from_seed(&seed);
        crate::kdf::wipe(&mut seed);
        key.index = Some(channel_index);
        key
    }

    /// Where the seed lives, so a test can check it is wiped on drop.
    #[cfg(test)]
    pub(crate) fn seed_location(&self) -> *const [u8; 32] {
        &self.seed
    }
}

/// Derivation tag of the node identity key's seed.
#[cfg(feature = "mldsa")]
const TAG_NODE_IDENTITY: &str = "Q21/channel/node-identity-key";
/// Tag of a node id: the hash of a node identity public key.
const TAG_NODE_ID: &str = "Q21/channel/node-id/3";
/// Tag of the node id that wallets advertised before the transport existed:
/// a hash of the channel seed itself, bound to nothing a peer could check.
#[cfg(feature = "mldsa")]
const TAG_LEGACY_NODE_ID: &str = "Q21/channel/node-id";

/// Bytes of a legacy node id (see [`NodeIdentity::legacy_id`]).
pub const LEGACY_NODE_ID_LEN: usize = 16;

/// The node id of an identity public key: what a channel is bound to, and
/// what the transport authenticates (see [`crate::channel::transport`]).
pub fn node_id(identity_pubkey: &[u8]) -> Hash256 {
    tagged_hash_parts(TAG_NODE_ID, &[identity_pubkey])
}

/// A node's static channel identity: one ML-DSA-87 key per wallet, derived
/// from the channel seed under a tag of its own, so it shares nothing with a
/// channel's funding keys or revocation roots. It signs the transport
/// handshake only; its hash, the node id, is the identity every channel of
/// the wallet is bound to.
///
/// Its seed lives only while the key is expanded, and is wiped then; the
/// expanded signing key wipes itself on drop.
#[cfg(feature = "mldsa")]
pub struct NodeIdentity {
    sk: ml_dsa::SigningKey<ml_dsa::MlDsa87>,
    pubkey: Vec<u8>,
    id: Hash256,
    legacy: [u8; LEGACY_NODE_ID_LEN],
}

#[cfg(feature = "mldsa")]
impl NodeIdentity {
    /// The identity of the wallet whose channel seed is `channel_seed`.
    pub fn derive(channel_seed: &[u8; 32]) -> NodeIdentity {
        use ml_dsa::{signature::Keypair, SigningKey, B32};
        let mut seed = tagged_hash_parts(TAG_NODE_IDENTITY, &[channel_seed]).0;
        let mut b32 = B32::from(seed);
        let sk = SigningKey::<ml_dsa::MlDsa87>::from_seed(&b32);
        crate::kdf::wipe(&mut seed);
        crate::kdf::wipe(&mut b32);
        let pubkey = sk.verifying_key().encode()[..].to_vec();
        let id = node_id(&pubkey);
        let mut legacy = [0u8; LEGACY_NODE_ID_LEN];
        legacy.copy_from_slice(
            &tagged_hash_parts(TAG_LEGACY_NODE_ID, &[channel_seed]).0[..LEGACY_NODE_ID_LEN],
        );
        NodeIdentity {
            sk,
            pubkey,
            id,
            legacy,
        }
    }

    /// The public key, `CHANNEL_SCHEME.pubkey_len()` bytes.
    pub fn pubkey(&self) -> &[u8] {
        &self.pubkey
    }

    /// The node id: [`node_id`] of the public key.
    pub fn id(&self) -> Hash256 {
        self.id
    }

    /// The node id this wallet advertised before the transport, a hash of
    /// its channel seed. Carried, signed, in the handshake so that a channel
    /// whose journal still names its peer that way can be bound again (see
    /// [`crate::channel::manager`]); it authenticates nothing on its own.
    pub fn legacy_id(&self) -> [u8; LEGACY_NODE_ID_LEN] {
        self.legacy
    }

    /// Signs a 32-byte message (see [`sig::sign`]).
    pub fn sign(&self, message: &Hash256) -> Result<Vec<u8>, SignError> {
        sig::sign(&self.sk, CHANNEL_SCHEME, &self.pubkey, message)
    }
}

#[cfg(feature = "mldsa")]
impl Drop for ChannelKey {
    fn drop(&mut self) {
        crate::kdf::wipe(&mut self.seed);
    }
}

#[cfg(feature = "mldsa")]
impl Signer for ChannelKey {
    fn pubkey(&self) -> &[u8] {
        &self.pubkey
    }

    fn sign(&self, message: &Hash256) -> Result<Vec<u8>, SignError> {
        // A state is signed again when its message was lost: the peer takes
        // any signature that verifies, and compares no bytes.
        sig::sign(&self.sk, CHANNEL_SCHEME, &self.pubkey, message)
    }

    fn revocation_root(&self, channel_id: &Hash256) -> [u8; 32] {
        // From the private seed, never the public key.
        tagged_hash_parts(TAG_REVOKE, &[&self.seed, channel_id.as_bytes()]).0
    }

    fn key_index(&self) -> Option<u32> {
        self.index
    }
}

#[cfg(all(test, feature = "mldsa"))]
mod tests {
    use super::*;
    use crate::sig::FAULTS;

    /// Its name, how it signs, its public key.
    type Key = (
        &'static str,
        Box<dyn Fn(&Hash256) -> Option<Vec<u8>>>,
        Vec<u8>,
    );

    /// Every key that signs for a person: a fault of the computer must show
    /// nothing of it.
    fn signers() -> Vec<Key> {
        let (channel, identity) = (
            ChannelKey::derive(&[1; 32], 0),
            NodeIdentity::derive(&[1; 32]),
        );
        let (c, i) = (channel.pubkey().to_vec(), identity.pubkey().to_vec());
        vec![
            ("channel", Box::new(move |m| channel.sign(m).ok()), c),
            ("identity", Box::new(move |m| identity.sign(m).ok()), i),
        ]
    }

    /// The same message signed again, as after a message lost, never has the
    /// same mask twice.
    #[test]
    fn a_message_signed_again_has_other_bytes() {
        let m = Hash256([9; 32]);
        for (name, sign, pubkey) in signers() {
            let (a, b) = (sign(&m).unwrap(), sign(&m).unwrap());
            assert_ne!(a, b, "{name}");
            for s in [a, b] {
                assert_eq!(
                    sig::verify(CHANNEL_SCHEME, &pubkey, &m, &s),
                    Ok(()),
                    "{name}"
                );
            }
        }
    }

    /// A signature that came out wrong is never handed over: made again once,
    /// then nothing.
    #[test]
    fn a_wrong_signature_never_leaves() {
        let m = Hash256([9; 32]);
        for (name, sign, pubkey) in signers() {
            FAULTS.with(|f| f.set(1));
            let s = sign(&m).expect("made again");
            assert_eq!(
                sig::verify(CHANNEL_SCHEME, &pubkey, &m, &s),
                Ok(()),
                "{name}"
            );
            FAULTS.with(|f| f.set(2));
            assert_eq!(sign(&m), None, "{name}");
            assert_eq!(FAULTS.with(|f| f.get()), 0, "{name}");
        }
    }

    /// `cargo test --release --features mldsa -- --ignored --nocapture signing_bench`
    #[test]
    #[ignore = "measurement benchmark, not an assertion"]
    fn signing_bench() {
        use ml_dsa::Signer as _;
        const N: u32 = 2_000;
        let key = ChannelKey::derive(&[1; 32], 0);
        let time = |sign: &dyn Fn(&Hash256)| {
            let t = std::time::Instant::now();
            (0..N).for_each(|n| sign(&Hash256(crate::sha256::sha256(&n.to_le_bytes()))));
            t.elapsed().as_secs_f64() * 1e6 / f64::from(N)
        };
        let alone = time(&|m| drop(key.sk.sign(m.as_bytes())));
        let verified = time(&|m| drop(key.sign(m).unwrap()));
        println!("one signature: {alone:.0} us alone, {verified:.0} us verified");
    }
}
