//! Phone side of age's native post-quantum recipient type (`age1pq`,
//! `mlkem768x25519` stanzas, see the C2SP age spec): HPKE with the X-Wing
//! (ML-KEM-768 + X25519) KEM. The app keeps the 32-byte identity encrypted
//! and passes it in for one unwrap only.

use base64::prelude::{Engine, BASE64_STANDARD_NO_PAD};
use hpke::aead::ChaCha20Poly1305;
use hpke::kdf::HkdfSha256;
use hpke::kem::XWingRejectNonContrib as Kem;
use hpke::{Deserializable, Kem as _, OpModeR, Serializable};
use zeroize::Zeroizing;

use crate::Stanza;

const STANZA_TAG: &str = "mlkem768x25519";
const INFO: &[u8] = b"age-encryption.org/mlkem768x25519";
const ENC_BYTES: usize = 1120;
const BODY_BYTES: usize = 16 + 16;

#[derive(uniffi::Record)]
pub struct PqKey {
    /// The 32-byte age identity (`AGE-SECRET-KEY-PQ-1…` payload).
    pub identity: Vec<u8>,
    /// The 1216-byte recipient (`age1pq1…` payload).
    pub recipient: Vec<u8>,
}

/// A fresh age `mlkem768x25519` identity.
#[uniffi::export]
pub fn pq_generate() -> PqKey {
    let (sk, pk) = Kem::gen_keypair();
    PqKey { identity: sk.to_bytes().to_vec(), recipient: pk.to_bytes().to_vec() }
}

/// Whether `stanzas` is non-empty and all are well-formed `mlkem768x25519`
/// stanzas; checked before the user is asked.
#[uniffi::export]
pub fn pq_stanzas_valid(stanzas: Vec<Stanza>) -> bool {
    !stanzas.is_empty() && stanzas.iter().all(|s| parse(s).is_some())
}

/// The file key from the first of `stanzas` that opens with `identity`.
#[uniffi::export]
pub fn pq_unwrap(identity: Vec<u8>, stanzas: Vec<Stanza>) -> Option<Vec<u8>> {
    let identity = Zeroizing::new(identity);
    let sk = <Kem as hpke::Kem>::PrivateKey::from_bytes(&identity).ok()?;
    stanzas.iter().find_map(|s| {
        let enc = parse(s)?;
        hpke::single_shot_open::<ChaCha20Poly1305, HkdfSha256, Kem>(&OpModeR::Base, &sk, &enc, INFO, &s.body, b"")
            .ok()
    })
}

/// The encapsulated key of a well-formed stanza (C2SP age: exactly one
/// argument, a 1120-byte key in canonical base64, a 32-byte body).
fn parse(s: &Stanza) -> Option<<Kem as hpke::Kem>::EncappedKey> {
    let [enc] = s.args.as_slice() else { return None };
    let enc = BASE64_STANDARD_NO_PAD.decode(enc).ok()?;
    if s.tag != STANZA_TAG || enc.len() != ENC_BYTES || s.body.len() != BODY_BYTES {
        return None;
    }
    <Kem as hpke::Kem>::EncappedKey::from_bytes(&enc).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use bech32::FromBase32;

    fn bech32(s: &str) -> Vec<u8> {
        let (_, data, _) = bech32::decode(s).unwrap();
        Vec::from_base32(&data).unwrap()
    }

    /// What age does to encrypt to `recipient`.
    fn wrap(recipient: &[u8], file_key: &[u8; 16]) -> Stanza {
        let pk = <Kem as hpke::Kem>::PublicKey::from_bytes(recipient).unwrap();
        let (enc, body) =
            hpke::single_shot_seal::<ChaCha20Poly1305, HkdfSha256, Kem>(&hpke::OpModeS::Base, &pk, INFO, file_key, b"")
                .unwrap();
        Stanza { tag: STANZA_TAG.into(), args: vec![BASE64_STANDARD_NO_PAD.encode(enc.to_bytes())], body }
    }

    #[test]
    fn spec_vector_opens() {
        // The C2SP age example identity, its recipient and a stanza to it.
        let lines: Vec<&str> = include_str!("../testdata/pq-vectors.txt").lines().collect();
        let identity = bech32(lines[0]);
        let sk = <Kem as hpke::Kem>::PrivateKey::from_bytes(&identity).unwrap();
        assert_eq!(Kem::sk_to_pk(&sk).to_bytes().to_vec(), bech32(lines[1]));
        let (tag, enc) = lines[2].split_once(' ').unwrap();
        let body = BASE64_STANDARD_NO_PAD.decode(lines[3]).unwrap();
        let stanza = Stanza { tag: tag.into(), args: vec![enc.into()], body };
        assert!(pq_stanzas_valid(vec![stanza.clone()]));
        assert_eq!(pq_unwrap(identity, vec![stanza]).unwrap().len(), 16);
    }

    #[test]
    fn unwrap_finds_its_stanza_among_others() {
        let ours = pq_generate();
        let theirs = pq_generate();
        assert_eq!((ours.identity.len(), ours.recipient.len()), (32, 1216));
        let stanzas = vec![wrap(&theirs.recipient, &[1; 16]), wrap(&ours.recipient, &[1; 16])];
        assert!(pq_stanzas_valid(stanzas.clone()));
        assert_eq!(pq_unwrap(ours.identity.clone(), stanzas.clone()).unwrap(), [1; 16]);
        assert!(pq_unwrap(ours.identity, stanzas[..1].to_vec()).is_none());
    }

    #[test]
    fn malformed_stanzas_are_rejected_before_asking() {
        let key = pq_generate();
        let good = wrap(&key.recipient, &[3; 16]);
        assert!(!pq_stanzas_valid(vec![]));
        let mut short_body = good.clone();
        short_body.body.pop();
        let mut extra_arg = good.clone();
        extra_arg.args.push("AAAA".into());
        let mut short_enc = good.clone();
        short_enc.args[0].truncate(100);
        let foreign = Stanza { tag: "mlkem768p256tag".into(), ..good.clone() };
        for bad in [short_body, extra_arg, short_enc, foreign] {
            assert!(!pq_stanzas_valid(vec![good.clone(), bad.clone()]));
            assert!(pq_unwrap(key.identity.clone(), vec![bad]).is_none());
        }
    }
}
