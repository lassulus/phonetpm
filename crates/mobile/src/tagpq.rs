//! Phone side of age `mlkem768p256tag` stanzas (`age1tagpq` recipients, see
//! the C2SP age spec): HPKE with the MLKEM768-P256 hybrid KEM. The P-256 half
//! is a Keystore key, so the app does that ECDH itself; the ML-KEM-768 half
//! is a seed the app keeps encrypted and passes in for one unwrap only.

use base64::prelude::{Engine, BASE64_STANDARD_NO_PAD};
use hpke::aead::ChaCha20Poly1305;
use hpke::hybrid_array::typenum::{U0, U32};
use hpke::kdf::HkdfSha256;
use hpke::kem::SharedSecret;
use hpke::rand_core::CryptoRng;
use hpke::{Deserializable, HpkeError, OpModeR, Serializable};
use ml_kem::{ml_kem_768, Decapsulate, Generate, KeyExport};
use sha3::{Digest, Sha3_256};
use subtle::{Choice, ConstantTimeEq};
use zeroize::Zeroizing;

use crate::Stanza;

/// Stanza tags with their HPKE `info`: age 1.3 writes the first, the current
/// spec and the age crate the second.
const VERSIONS: [(&str, &str); 2] = [
    ("mlkem768p256tag", "age-encryption.org/mlkem768p256tag"),
    ("mlkem768p256tagv2", "age-encryption.org/mlkem768p256tagv2"),
];
const MLKEM_CT_BYTES: usize = 1088;
/// ML-KEM-768 ciphertext followed by an uncompressed P-256 point.
const ENC_BYTES: usize = MLKEM_CT_BYTES + 65;
const TAG_BYTES: usize = 4;
const BODY_BYTES: usize = 16 + 16;
/// MLKEM768-P256 in draft-ietf-hpke-pq.
const KEM_ID: u16 = 0x0050;
const KEM_LABEL: &[u8] = b"MLKEM768-P256";

#[derive(uniffi::Record)]
pub struct MlKemKey {
    /// 64-byte ML-KEM-768 seed (d || z), the private key.
    pub seed: Vec<u8>,
    /// 1184-byte encapsulation key.
    pub encapsulation_key: Vec<u8>,
}

/// A fresh ML-KEM-768 key.
#[uniffi::export]
pub fn mlkem768_generate() -> MlKemKey {
    let dk = ml_kem_768::DecapsulationKey::generate();
    MlKemKey {
        seed: dk.to_bytes().to_vec(),
        encapsulation_key: dk.encapsulation_key().to_bytes().to_vec(),
    }
}

/// The sender's ephemeral P-256 point (uncompressed) of a well-formed
/// `mlkem768p256tag` stanza, for the app's Keystore ECDH; `None` for a
/// malformed stanza.
#[uniffi::export]
pub fn tagpq_ephemeral_point(stanza: Stanza) -> Option<Vec<u8>> {
    let (_, enc) = parse(&stanza)?;
    Some(enc[MLKEM_CT_BYTES..].to_vec())
}

/// The file key in `stanza` if it opens with the hybrid key made of
/// `mlkem_seed` and the P-256 key with public point `p256_public`
/// (uncompressed), whose ECDH with the stanza's ephemeral point gave
/// `p256_shared`.
#[uniffi::export]
pub fn tagpq_unwrap(
    mlkem_seed: Vec<u8>,
    p256_public: Vec<u8>,
    p256_shared: Vec<u8>,
    stanza: Stanza,
) -> Option<Vec<u8>> {
    let mlkem_seed = Zeroizing::new(mlkem_seed);
    let ss_t = Zeroizing::new(p256_shared);
    let (info, enc) = parse(&stanza)?;
    let (ct_pq, ct_t) = enc.split_at(MLKEM_CT_BYTES);
    let dk = ml_kem_768::DecapsulationKey::from_seed(mlkem_seed.as_slice().try_into().ok()?);
    let ss_pq = Zeroizing::new(dk.decapsulate(&ct_pq.try_into().expect("length checked in parse")));
    // The MLKEM768-P256 combiner (draft-irtf-cfrg-concrete-hybrid-kems).
    let mut combined = Sha3_256::new();
    for part in [&ss_pq[..], &ss_t, ct_t, &p256_public, KEM_LABEL] {
        combined.update(part);
    }
    let sk = Decapsulated(Zeroizing::new(combined.finalize().into()));
    hpke::single_shot_open::<ChaCha20Poly1305, HkdfSha256, Hybrid>(
        &OpModeR::Base,
        &sk,
        &NoKey,
        info.as_bytes(),
        &stanza.body,
        b"",
    )
    .ok()
}

/// `(info, enc)` of a well-formed stanza (C2SP age: a 4-byte tag and the
/// encapsulated key in canonical base64, a 32-byte body).
fn parse(s: &Stanza) -> Option<(&'static str, Vec<u8>)> {
    let (_, info) = VERSIONS.iter().find(|(tag, _)| *tag == s.tag)?;
    let [tag, enc] = s.args.as_slice() else { return None };
    let tag = BASE64_STANDARD_NO_PAD.decode(tag).ok()?;
    let enc = BASE64_STANDARD_NO_PAD.decode(enc).ok()?;
    (tag.len() == TAG_BYTES && enc.len() == ENC_BYTES && s.body.len() == BODY_BYTES)
        .then_some((info, enc))
}

/// MLKEM768-P256 with the decapsulation already done (it needs the Keystore),
/// so that `hpke` runs the HPKE key schedule and AEAD on the shared secret.
struct Hybrid;

/// The combined shared secret, standing in for the private key.
#[derive(Clone)]
struct Decapsulated(Zeroizing<[u8; 32]>);

/// Stands in for the public and the encapsulated key; neither is needed after
/// decapsulation.
#[derive(Clone, Debug, PartialEq, Eq)]
struct NoKey;

impl ConstantTimeEq for Decapsulated {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.0.ct_eq(&*other.0)
    }
}

impl Serializable for Decapsulated {
    type OutputSize = U32;
    fn write_exact(&self, buf: &mut [u8]) {
        buf.copy_from_slice(&*self.0);
    }
}

impl Deserializable for Decapsulated {
    fn from_bytes(bytes: &[u8]) -> Result<Self, HpkeError> {
        let ss = bytes.try_into().map_err(|_| HpkeError::ValidationError)?;
        Ok(Self(Zeroizing::new(ss)))
    }
}

impl Serializable for NoKey {
    type OutputSize = U0;
    fn write_exact(&self, _: &mut [u8]) {}
}

impl Deserializable for NoKey {
    fn from_bytes(_: &[u8]) -> Result<Self, HpkeError> {
        Ok(NoKey)
    }
}

impl hpke::Kem for Hybrid {
    type PublicKey = NoKey;
    type PrivateKey = Decapsulated;
    type EncappedKey = NoKey;
    type NSecret = U32;
    const KEM_ID: u16 = KEM_ID;

    fn sk_to_pk(_: &Decapsulated) -> NoKey {
        NoKey
    }

    fn derive_keypair(_: &[u8]) -> (Decapsulated, NoKey) {
        unreachable!("only used to open")
    }

    fn decap(sk: &Decapsulated, _: Option<&NoKey>, _: &NoKey) -> Result<SharedSecret<Self>, HpkeError> {
        Ok(SharedSecret((*sk.0).into()))
    }

    fn encap_with_rng(
        _: &NoKey,
        _: Option<(&Decapsulated, &NoKey)>,
        _: &mut impl CryptoRng,
    ) -> Result<(SharedSecret<Self>, NoKey), HpkeError> {
        Err(HpkeError::EncapError)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hpke::kem::MlKem768P256;
    use p256::elliptic_curve::sec1::ToEncodedPoint;
    use p256::{PublicKey, SecretKey};

    /// What the app's Keystore ECDH returns.
    fn ecdh(sk: &SecretKey, point: &[u8]) -> Vec<u8> {
        let peer = PublicKey::from_sec1_bytes(point).unwrap();
        p256::ecdh::diffie_hellman(sk.to_nonzero_scalar(), peer.as_affine()).raw_secret_bytes().to_vec()
    }

    struct Phone {
        mlkem: MlKemKey,
        p256: SecretKey,
    }

    impl Phone {
        fn new() -> Self {
            Phone { mlkem: mlkem768_generate(), p256: SecretKey::random(&mut rand::thread_rng()) }
        }

        fn p256_public(&self) -> Vec<u8> {
            self.p256.public_key().to_encoded_point(false).as_bytes().to_vec()
        }

        /// The `age1tagpq` recipient payload.
        fn recipient(&self) -> Vec<u8> {
            [self.mlkem.encapsulation_key.clone(), self.p256_public()].concat()
        }

        /// What the app does for `Request::Unwrap`.
        fn unwrap(&self, stanza: Stanza) -> Option<Vec<u8>> {
            let shared = ecdh(&self.p256, &tagpq_ephemeral_point(stanza.clone())?);
            tagpq_unwrap(self.mlkem.seed.clone(), self.p256_public(), shared, stanza)
        }
    }

    /// What age does to encrypt to `recipient` (the tag is left zero; the
    /// phone does not use it).
    fn wrap(recipient: &[u8], version: usize, file_key: &[u8; 16]) -> Stanza {
        let (tag, info) = VERSIONS[version];
        let pk = <MlKem768P256 as hpke::Kem>::PublicKey::from_bytes(recipient).unwrap();
        let (enc, body) = hpke::single_shot_seal::<ChaCha20Poly1305, HkdfSha256, MlKem768P256>(
            &hpke::OpModeS::Base,
            &pk,
            info.as_bytes(),
            file_key,
            b"",
        )
        .unwrap();
        Stanza {
            tag: tag.into(),
            args: vec![BASE64_STANDARD_NO_PAD.encode([0; TAG_BYTES]), BASE64_STANDARD_NO_PAD.encode(enc.to_bytes())],
            body,
        }
    }

    #[test]
    fn unwrap_round_trip_both_versions() {
        let phone = Phone::new();
        assert_eq!(phone.recipient().len(), 1249);
        for version in 0..VERSIONS.len() {
            let stanza = wrap(&phone.recipient(), version, &[7; 16]);
            assert_eq!(tagpq_ephemeral_point(stanza.clone()).unwrap().len(), 65);
            assert_eq!(phone.unwrap(stanza).unwrap(), [7; 16]);
        }
    }

    #[test]
    fn unwrap_needs_both_halves() {
        let phone = Phone::new();
        let other = Phone::new();
        let stanza = wrap(&phone.recipient(), 1, &[1; 16]);
        assert!(other.unwrap(stanza.clone()).is_none());

        // Right ML-KEM seed with the wrong P-256 key, and vice versa.
        let point = tagpq_ephemeral_point(stanza.clone()).unwrap();
        let wrong_shared = ecdh(&other.p256, &point);
        assert!(tagpq_unwrap(phone.mlkem.seed.clone(), phone.p256_public(), wrong_shared, stanza.clone()).is_none());
        let shared = ecdh(&phone.p256, &point);
        assert!(tagpq_unwrap(other.mlkem.seed.clone(), phone.p256_public(), shared, stanza.clone()).is_none());

        // The tag selects the HPKE info: a v2 stanza relabeled v1 does not open.
        let relabeled = Stanza { tag: VERSIONS[0].0.into(), ..stanza };
        assert!(phone.unwrap(relabeled).is_none());
    }

    #[test]
    fn malformed_stanzas_are_rejected_before_asking() {
        let phone = Phone::new();
        let good = wrap(&phone.recipient(), 0, &[3; 16]);
        let mut short_body = good.clone();
        short_body.body.pop();
        let mut extra_arg = good.clone();
        extra_arg.args.push("AAAA".into());
        let mut short_enc = good.clone();
        short_enc.args[1].truncate(100);
        let foreign = Stanza { tag: "mlkem768x25519".into(), ..good.clone() };
        for bad in [short_body, extra_arg, short_enc, foreign] {
            assert!(tagpq_ephemeral_point(bad.clone()).is_none());
            assert!(tagpq_unwrap(phone.mlkem.seed.clone(), phone.p256_public(), vec![0; 32], bad).is_none());
        }
    }
}
