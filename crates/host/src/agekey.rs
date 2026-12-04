//! age recipient/identity encodings and the stanzas the phone unwraps:
//! `piv-p256` (the format used by age-plugin-yubikey and Secure Enclave
//! plugins, so files are interoperable across those hardware backends) and
//! the hybrid post-quantum `mlkem768p256tag` of age's `age1tagpq` recipients.

use age_core::format::{FileKey, Stanza, FILE_KEY_BYTES};
use age_core::primitives::{aead_decrypt, aead_encrypt, hkdf};
use anyhow::{anyhow, bail, Result};
use base64::prelude::{Engine, BASE64_STANDARD_NO_PAD};
use bech32::{FromBase32, ToBase32, Variant};
use p256::ecdh::EphemeralSecret;
use p256::elliptic_curve::sec1::ToEncodedPoint;
use p256::pkcs8::{DecodePublicKey, EncodePublicKey};
use p256::PublicKey;
use rand::rngs::OsRng;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::proto;

pub const PLUGIN_NAME: &str = "phone";
pub const RECIPIENT_HRP: &str = "age1phone";
pub const IDENTITY_HRP: &str = "age-plugin-phone-";
pub const STANZA_TAG: &str = "piv-p256";
const STANZA_KEY_LABEL: &[u8] = b"piv-p256";
const TAG_BYTES: usize = 4;
const POINT_BYTES: usize = 33;

fn compressed(pk: &PublicKey) -> [u8; POINT_BYTES] {
    pk.to_encoded_point(true)
        .as_bytes()
        .try_into()
        .expect("compressed P-256 point is 33 bytes")
}

fn point_from_bytes(bytes: &[u8]) -> Result<PublicKey> {
    if bytes.len() != POINT_BYTES {
        bail!("expected a {POINT_BYTES}-byte compressed point, got {} bytes", bytes.len());
    }
    PublicKey::from_sec1_bytes(bytes).map_err(|_| anyhow!("invalid P-256 point"))
}

fn bech32_decode(s: &str, want_hrp: &str) -> Result<Vec<u8>> {
    let (hrp, data, variant) = bech32::decode(s).map_err(|e| anyhow!("invalid bech32: {e}"))?;
    if hrp != want_hrp || variant != Variant::Bech32 {
        bail!("expected a {want_hrp} string, got {hrp}");
    }
    Vec::<u8>::from_base32(&data).map_err(|e| anyhow!("invalid bech32 payload: {e}"))
}

/// A phone key someone can encrypt to. Encoded as `age1phone1…`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recipient(PublicKey);

impl Recipient {
    pub fn from_spki(der: &[u8]) -> Result<Self> {
        PublicKey::from_public_key_der(der)
            .map(Self)
            .map_err(|e| anyhow!("invalid SPKI public key: {e}"))
    }

    /// From the raw payload of an `age1phone` bech32 string.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        point_from_bytes(bytes).map(Self)
    }

    pub fn decode(s: &str) -> Result<Self> {
        Self::from_bytes(&bech32_decode(s, RECIPIENT_HRP)?)
    }

    pub fn encode(&self) -> String {
        bech32::encode(RECIPIENT_HRP, compressed(&self.0).to_base32(), Variant::Bech32)
            .expect("valid hrp")
    }

    pub fn public_key(&self) -> &PublicKey {
        &self.0
    }

    /// `sha256(compressed point)[..4]`: identifies the recipient in a stanza.
    fn tag(&self) -> [u8; TAG_BYTES] {
        Sha256::digest(compressed(&self.0))[..TAG_BYTES].try_into().unwrap()
    }

    /// Wraps `file_key` for this recipient with a fresh ephemeral key. Runs
    /// entirely on the host; the phone is only needed to unwrap.
    pub fn wrap(&self, file_key: &[u8; FILE_KEY_BYTES]) -> Stanza {
        let esk = EphemeralSecret::random(&mut OsRng);
        let epk = compressed(&esk.public_key());
        let shared = esk.diffie_hellman(&self.0);
        let key = wrap_key(&epk, &compressed(&self.0), shared.raw_secret_bytes());
        Stanza {
            tag: STANZA_TAG.to_owned(),
            args: vec![BASE64_STANDARD_NO_PAD.encode(self.tag()), BASE64_STANDARD_NO_PAD.encode(epk)],
            body: aead_encrypt(&key, file_key),
        }
    }
}

fn wrap_key(epk: &[u8; POINT_BYTES], rpk: &[u8; POINT_BYTES], shared_x: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut salt = [0u8; 2 * POINT_BYTES];
    salt[..POINT_BYTES].copy_from_slice(epk);
    salt[POINT_BYTES..].copy_from_slice(rpk);
    Zeroizing::new(hkdf(&salt, STANZA_KEY_LABEL, shared_x))
}

/// A reference to a key on the phone. Encoded as `AGE-PLUGIN-PHONE-1…`; the
/// payload is the compressed public point followed by the phone-side key id.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Identity {
    recipient: Recipient,
    key_id: String,
}

impl Identity {
    pub fn new(recipient: Recipient, key_id: String) -> Self {
        Self { recipient, key_id }
    }

    /// From the raw payload of an `AGE-PLUGIN-PHONE-` bech32 string.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() <= POINT_BYTES {
            bail!("identity payload too short");
        }
        let (point, id) = bytes.split_at(POINT_BYTES);
        let key_id = std::str::from_utf8(id).map_err(|_| anyhow!("key id is not UTF-8"))?;
        Ok(Self { recipient: Recipient::from_bytes(point)?, key_id: key_id.to_owned() })
    }

    pub fn decode(s: &str) -> Result<Self> {
        Self::from_bytes(&bech32_decode(s, IDENTITY_HRP)?)
    }

    pub fn encode(&self) -> String {
        let mut payload = compressed(&self.recipient.0).to_vec();
        payload.extend_from_slice(self.key_id.as_bytes());
        bech32::encode(IDENTITY_HRP, payload.to_base32(), Variant::Bech32)
            .expect("valid hrp")
            .to_uppercase()
    }

    pub fn recipient(&self) -> &Recipient {
        &self.recipient
    }

    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    /// Whether `stanza` was wrapped to this identity's key.
    pub fn matches(&self, stanza: &ParsedStanza) -> bool {
        stanza.tag == self.recipient.tag()
    }

    /// Recovers the file key given the ECDH result from the phone for the
    /// stanza's ephemeral key (see [`ParsedStanza::ephemeral_spki`]).
    pub fn unwrap(&self, stanza: &ParsedStanza, shared_x: &[u8]) -> Result<FileKey> {
        if shared_x.len() != 32 {
            bail!("expected a 32-byte shared secret, got {} bytes", shared_x.len());
        }
        let key = wrap_key(&stanza.epk, &compressed(&self.recipient.0), shared_x);
        let pt = Zeroizing::new(
            aead_decrypt(&key, FILE_KEY_BYTES, &stanza.body)
                .map_err(|_| anyhow!("file key decryption failed"))?,
        );
        Ok(FileKey::init_with_mut(|fk| fk.copy_from_slice(&pt)))
    }
}

/// A validated `piv-p256` stanza.
pub struct ParsedStanza {
    tag: [u8; TAG_BYTES],
    epk: [u8; POINT_BYTES],
    body: Vec<u8>,
}

impl ParsedStanza {
    /// `Ok(None)` for stanzas of other types (which must be ignored);
    /// `Err` for a malformed `piv-p256` stanza.
    pub fn parse(stanza: &Stanza) -> Result<Option<Self>> {
        if stanza.tag != STANZA_TAG {
            return Ok(None);
        }
        let [tag, epk] = stanza.args.as_slice() else {
            bail!("{STANZA_TAG} stanza must have exactly two arguments");
        };
        let tag = BASE64_STANDARD_NO_PAD.decode(tag).map_err(|_| anyhow!("invalid tag encoding"))?;
        let tag = tag.as_slice().try_into().map_err(|_| anyhow!("tag must be {TAG_BYTES} bytes"))?;
        let epk = BASE64_STANDARD_NO_PAD.decode(epk).map_err(|_| anyhow!("invalid ephemeral key encoding"))?;
        let epk = compressed(&point_from_bytes(&epk)?);
        if stanza.body.len() != FILE_KEY_BYTES + 16 {
            bail!("invalid {STANZA_TAG} stanza body length {}", stanza.body.len());
        }
        Ok(Some(Self { tag, epk, body: stanza.body.clone() }))
    }

    /// The ephemeral public key as SPKI DER, ready for `Request::Ecdh`.
    pub fn ephemeral_spki(&self) -> Vec<u8> {
        PublicKey::from_sec1_bytes(&self.epk)
            .expect("validated in parse")
            .to_public_key_der()
            .expect("P-256 keys encode")
            .into_vec()
    }
}

/// `age1tagpq` recipients: an ML-KEM-768 encapsulation key followed by an
/// uncompressed P-256 point (C2SP age, "tagged recipient types"). age 1.3
/// encrypts to them natively; the phone holds both private halves.
pub const TAGPQ_RECIPIENT_HRP: &str = "age1tagpq";
/// Stanza tags of `age1tagpq` recipients with the HKDF salt of their tag.
const TAGPQ_VERSIONS: [(&str, &str); 2] = [
    ("mlkem768p256tag", "age-encryption.org/mlkem768p256tag"),
    ("mlkem768p256tagv2", "age-encryption.org/mlkem768p256tagv2"),
];
const MLKEM_EK_BYTES: usize = 1184;
const UNCOMPRESSED_POINT_BYTES: usize = 65;
/// ML-KEM-768 ciphertext followed by an uncompressed P-256 point.
const TAGPQ_ENC_BYTES: usize = 1088 + UNCOMPRESSED_POINT_BYTES;
const TAGPQ_HASH_BYTES: usize = 32;

/// The `age1tagpq1…` recipient of an `AgeTagPq` key's `KeyInfo::public_key`.
pub fn tagpq_recipient(public_key: &[u8]) -> Result<String> {
    tagpq_point(public_key)?;
    Ok(bech32::encode(TAGPQ_RECIPIENT_HRP, public_key.to_base32(), Variant::Bech32).expect("valid hrp"))
}

/// The P-256 half of an `age1tagpq` recipient payload.
fn tagpq_point(recipient: &[u8]) -> Result<[u8; UNCOMPRESSED_POINT_BYTES]> {
    if recipient.len() != MLKEM_EK_BYTES + UNCOMPRESSED_POINT_BYTES {
        bail!("expected a {}-byte age1tagpq recipient, got {} bytes", MLKEM_EK_BYTES + UNCOMPRESSED_POINT_BYTES, recipient.len());
    }
    uncompressed_point(&recipient[MLKEM_EK_BYTES..])
}

fn uncompressed_point(bytes: &[u8]) -> Result<[u8; UNCOMPRESSED_POINT_BYTES]> {
    let point: [u8; UNCOMPRESSED_POINT_BYTES] =
        bytes.try_into().map_err(|_| anyhow!("expected an uncompressed P-256 point"))?;
    if point[0] != 0x04 || PublicKey::from_sec1_bytes(&point).is_err() {
        bail!("invalid uncompressed P-256 point");
    }
    Ok(point)
}

/// A hybrid ML-KEM-768 + P-256 key on the phone. Encoded as
/// `AGE-PLUGIN-PHONE-1…` like [`Identity`]; the payload is the uncompressed
/// P-256 point (its leading 0x04 tells it apart from [`Identity`]'s
/// compressed point), SHA-256 of the whole recipient, and the phone-side key
/// id. Those are what the two stanza versions' tags commit to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TagPqIdentity {
    point: [u8; UNCOMPRESSED_POINT_BYTES],
    recipient_hash: [u8; TAGPQ_HASH_BYTES],
    key_id: String,
}

impl TagPqIdentity {
    /// From an `AgeTagPq` key's `KeyInfo::public_key` and id.
    pub fn new(recipient: &[u8], key_id: String) -> Result<Self> {
        let point = tagpq_point(recipient)?;
        Ok(Self { point, recipient_hash: Sha256::digest(recipient).into(), key_id })
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() <= UNCOMPRESSED_POINT_BYTES + TAGPQ_HASH_BYTES {
            bail!("identity payload too short");
        }
        let (point, rest) = bytes.split_at(UNCOMPRESSED_POINT_BYTES);
        let (hash, id) = rest.split_at(TAGPQ_HASH_BYTES);
        let key_id = std::str::from_utf8(id).map_err(|_| anyhow!("key id is not UTF-8"))?;
        Ok(Self {
            point: uncompressed_point(point)?,
            recipient_hash: hash.try_into().expect("split at hash length"),
            key_id: key_id.to_owned(),
        })
    }

    pub fn encode(&self) -> String {
        let payload = [&self.point[..], &self.recipient_hash, self.key_id.as_bytes()].concat();
        bech32::encode(IDENTITY_HRP, payload.to_base32(), Variant::Bech32)
            .expect("valid hrp")
            .to_uppercase()
    }

    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    /// Whether `stanza` was wrapped to this key, by its tag:
    /// `HKDF-Extract(salt, enc || recipient hash)[..4]`, where the hash is
    /// `SHA-256(P-256 point)[..4]` for v1 and `SHA-256(recipient)` for v2.
    pub fn matches(&self, stanza: &TagPqStanza) -> bool {
        let ikm = match stanza.version {
            0 => [&stanza.enc[..], &Sha256::digest(self.point)[..TAG_BYTES]].concat(),
            _ => [&stanza.enc[..], &self.recipient_hash[..]].concat(),
        };
        let salt = TAGPQ_VERSIONS[stanza.version].1;
        let (prk, _) = ::hkdf::Hkdf::<Sha256>::extract(Some(salt.as_bytes()), &ikm);
        prk[..TAG_BYTES] == stanza.tag
    }
}

/// A well-formed `mlkem768p256tag` or `mlkem768p256tagv2` stanza.
pub struct TagPqStanza {
    /// Index into `TAGPQ_VERSIONS`.
    version: usize,
    tag: [u8; TAG_BYTES],
    enc: Vec<u8>,
    body: Vec<u8>,
}

impl TagPqStanza {
    /// `Ok(None)` for stanzas of other types; `Err` for a malformed one
    /// (C2SP age: a 4-byte tag and a 1153-byte encapsulated key in canonical
    /// base64, a 32-byte body).
    pub fn parse(stanza: &Stanza) -> Result<Option<Self>> {
        let Some(version) = TAGPQ_VERSIONS.iter().position(|(t, _)| *t == stanza.tag) else {
            return Ok(None);
        };
        let [tag, enc] = stanza.args.as_slice() else {
            bail!("{} stanza must have exactly two arguments", stanza.tag);
        };
        let tag = BASE64_STANDARD_NO_PAD.decode(tag).map_err(|_| anyhow!("invalid tag encoding"))?;
        let tag = tag.as_slice().try_into().map_err(|_| anyhow!("tag must be {TAG_BYTES} bytes"))?;
        let enc = BASE64_STANDARD_NO_PAD.decode(enc).map_err(|_| anyhow!("invalid encapsulated key encoding"))?;
        if enc.len() != TAGPQ_ENC_BYTES {
            bail!("encapsulated key must be {TAGPQ_ENC_BYTES} bytes, got {}", enc.len());
        }
        if stanza.body.len() != FILE_KEY_BYTES + 16 {
            bail!("invalid {} stanza body length {}", stanza.tag, stanza.body.len());
        }
        Ok(Some(Self { version, tag, enc, body: stanza.body.clone() }))
    }

    /// The stanza for `Request::Unwrap`.
    pub fn to_proto(&self) -> proto::Stanza {
        proto::Stanza {
            tag: TAGPQ_VERSIONS[self.version].0.to_owned(),
            args: vec![BASE64_STANDARD_NO_PAD.encode(self.tag), BASE64_STANDARD_NO_PAD.encode(&self.enc)],
            body: self.body.clone(),
        }
    }
}

/// Any identity `age-plugin-phone` decrypts with.
pub enum PhoneIdentity {
    P256(Identity),
    TagPq(TagPqIdentity),
}

impl PhoneIdentity {
    /// From the raw payload of an `AGE-PLUGIN-PHONE-` bech32 string.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        match bytes.first() {
            Some(0x04) => TagPqIdentity::from_bytes(bytes).map(Self::TagPq),
            _ => Identity::from_bytes(bytes).map(Self::P256),
        }
    }

    pub fn key_id(&self) -> &str {
        match self {
            Self::P256(i) => i.key_id(),
            Self::TagPq(i) => i.key_id(),
        }
    }

    pub fn matches(&self, stanza: &PhoneStanza) -> bool {
        match (self, stanza) {
            (Self::P256(i), PhoneStanza::P256(s)) => i.matches(s),
            (Self::TagPq(i), PhoneStanza::TagPq(s)) => i.matches(s),
            _ => false,
        }
    }
}

/// Any stanza `age-plugin-phone` unwraps.
pub enum PhoneStanza {
    P256(ParsedStanza),
    TagPq(TagPqStanza),
}

impl PhoneStanza {
    /// `Ok(None)` for stanzas of other types; `Err` for malformed ones.
    pub fn parse(stanza: &Stanza) -> Result<Option<Self>> {
        if let Some(s) = ParsedStanza::parse(stanza)? {
            return Ok(Some(Self::P256(s)));
        }
        Ok(TagPqStanza::parse(stanza)?.map(Self::TagPq))
    }

    /// The sender's ephemeral (encapsulated) key.
    pub fn ephemeral(&self) -> Vec<u8> {
        match self {
            Self::P256(s) => s.ephemeral_spki(),
            Self::TagPq(s) => s.enc.clone(),
        }
    }
}

/// A file key as returned by the phone for `Request::Unwrap`.
pub fn file_key(bytes: &[u8]) -> Result<FileKey> {
    if bytes.len() != FILE_KEY_BYTES {
        bail!("expected a {FILE_KEY_BYTES}-byte file key, got {} bytes", bytes.len());
    }
    Ok(FileKey::init_with_mut(|fk| fk.copy_from_slice(bytes)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use age_core::secrecy::ExposeSecret;
    use hpke::aead::ChaCha20Poly1305;
    use hpke::kdf::HkdfSha256;
    use hpke::kem::MlKem768P256;
    use hpke::{Deserializable, OpModeR, OpModeS, Serializable};
    use p256::SecretKey;

    fn phone_key() -> (SecretKey, Recipient) {
        let sk = SecretKey::random(&mut OsRng);
        let spki = sk.public_key().to_public_key_der().unwrap();
        let recipient = Recipient::from_spki(spki.as_bytes()).unwrap();
        (sk, recipient)
    }

    /// What the phone does for `Request::Ecdh`.
    fn phone_ecdh(sk: &SecretKey, peer_spki: &[u8]) -> Vec<u8> {
        let peer = PublicKey::from_public_key_der(peer_spki).unwrap();
        p256::ecdh::diffie_hellman(sk.to_nonzero_scalar(), peer.as_affine())
            .raw_secret_bytes()
            .to_vec()
    }

    #[test]
    fn recipient_and_identity_round_trip() {
        let (_, recipient) = phone_key();
        let s = recipient.encode();
        assert!(s.starts_with("age1phone1"), "{s}");
        assert_eq!(Recipient::decode(&s).unwrap(), recipient);

        let identity = Identity::new(recipient.clone(), "phonetpm-age-3f2a".into());
        let s = identity.encode();
        assert!(s.starts_with("AGE-PLUGIN-PHONE-1"), "{s}");
        assert_eq!(s, s.to_uppercase());
        let decoded = Identity::decode(&s).unwrap();
        assert_eq!(decoded, identity);
        assert_eq!(decoded.key_id(), "phonetpm-age-3f2a");
        assert_eq!(decoded.recipient(), &recipient);

        // Wrong HRPs are rejected, not silently accepted.
        let x25519 = "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p";
        assert!(Recipient::decode(x25519).is_err());
        assert!(Identity::decode(&recipient.encode()).is_err());
        assert!(Recipient::decode(&identity.encode()).is_err());
    }

    #[test]
    fn stanza_wrap_unwrap_round_trip() {
        let (sk, recipient) = phone_key();
        let identity = Identity::new(recipient.clone(), "k1".into());
        let file_key = [7u8; FILE_KEY_BYTES];

        let stanza = recipient.wrap(&file_key);
        assert_eq!(stanza.tag, "piv-p256");
        assert_eq!(stanza.args.len(), 2);
        assert_eq!(stanza.body.len(), FILE_KEY_BYTES + 16);

        let parsed = ParsedStanza::parse(&stanza).unwrap().expect("piv-p256 stanza");
        assert!(identity.matches(&parsed));
        let shared = phone_ecdh(&sk, &parsed.ephemeral_spki());
        assert_eq!(identity.unwrap(&parsed, &shared).unwrap().expose_secret(), &file_key);

        // A different phone key neither matches nor decrypts.
        let (other_sk, other_recipient) = phone_key();
        let other = Identity::new(other_recipient, "k2".into());
        assert!(!other.matches(&parsed));
        let wrong = phone_ecdh(&other_sk, &parsed.ephemeral_spki());
        assert!(other.unwrap(&parsed, &wrong).is_err());

        // Foreign stanzas are ignored; malformed piv-p256 ones are errors.
        let x25519 = Stanza { tag: "X25519".into(), args: vec!["abc".into()], body: vec![0; 32] };
        assert!(ParsedStanza::parse(&x25519).unwrap().is_none());
        let mut bad = recipient.wrap(&file_key);
        bad.args.pop();
        assert!(ParsedStanza::parse(&bad).is_err());
    }

    /// The C2SP age example `age1tagpq` recipient and stanzas addressed to it:
    /// v1 written by age 1.3.2, v2 the age crate's test vector (C2SP/C2SP#402).
    fn tagpq_vectors() -> (String, Vec<Stanza>) {
        let mut lines = include_str!("../testdata/tagpq-vectors.txt").lines();
        let recipient = lines.next().unwrap().to_owned();
        let stanzas = lines
            .map(|l| {
                let mut words = l.split(' ').map(String::from);
                let tag = words.next().unwrap();
                Stanza { tag, args: words.collect(), body: vec![0; FILE_KEY_BYTES + 16] }
            })
            .collect();
        (recipient, stanzas)
    }

    #[test]
    fn tagpq_tags_match_spec_vectors() {
        let (encoded, stanzas) = tagpq_vectors();
        let recipient = bech32_decode(&encoded, TAGPQ_RECIPIENT_HRP).unwrap();
        assert_eq!(tagpq_recipient(&recipient).unwrap(), encoded);
        let identity = TagPqIdentity::new(&recipient, "k1".into()).unwrap();
        let (_, other_pk) = <MlKem768P256 as hpke::Kem>::gen_keypair();
        let other = TagPqIdentity::new(&other_pk.to_bytes(), "k2".into()).unwrap();
        assert_eq!(stanzas.len(), 2);
        for stanza in &stanzas {
            let parsed = TagPqStanza::parse(stanza).unwrap().expect("tagpq stanza");
            assert!(identity.matches(&parsed), "{}", stanza.tag);
            assert!(!other.matches(&parsed), "{}", stanza.tag);
        }
        // The versions hash the recipient differently.
        let relabeled = Stanza { tag: stanzas[1].tag.clone(), args: stanzas[0].args.clone(), body: stanzas[0].body.clone() };
        assert!(!identity.matches(&TagPqStanza::parse(&relabeled).unwrap().unwrap()));
    }

    /// What age does to encrypt to an `age1tagpq` recipient.
    fn tagpq_wrap(recipient: &[u8], version: usize, file_key: &[u8; FILE_KEY_BYTES]) -> Stanza {
        let (tag, info) = TAGPQ_VERSIONS[version];
        let pk = <MlKem768P256 as hpke::Kem>::PublicKey::from_bytes(recipient).unwrap();
        let (enc, body) =
            hpke::single_shot_seal::<ChaCha20Poly1305, HkdfSha256, MlKem768P256>(&OpModeS::Base, &pk, info.as_bytes(), file_key, b"")
                .unwrap();
        let enc = enc.to_bytes();
        let hash = match version {
            0 => Sha256::digest(&recipient[MLKEM_EK_BYTES..])[..TAG_BYTES].to_vec(),
            _ => Sha256::digest(recipient).to_vec(),
        };
        let (prk, _) = ::hkdf::Hkdf::<Sha256>::extract(Some(info.as_bytes()), &[&enc[..], &hash].concat());
        Stanza {
            tag: tag.into(),
            args: vec![BASE64_STANDARD_NO_PAD.encode(&prk[..TAG_BYTES]), BASE64_STANDARD_NO_PAD.encode(enc)],
            body,
        }
    }

    /// What the phone does for `Request::Unwrap`.
    fn phone_unwrap(sk: &<MlKem768P256 as hpke::Kem>::PrivateKey, stanza: &proto::Stanza) -> Option<Vec<u8>> {
        let info = TAGPQ_VERSIONS.iter().find(|(t, _)| *t == stanza.tag)?.1;
        let enc = BASE64_STANDARD_NO_PAD.decode(&stanza.args[1]).ok()?;
        let enc = <MlKem768P256 as hpke::Kem>::EncappedKey::from_bytes(&enc).ok()?;
        hpke::single_shot_open::<ChaCha20Poly1305, HkdfSha256, MlKem768P256>(
            &OpModeR::Base,
            sk,
            &enc,
            info.as_bytes(),
            &stanza.body,
            b"",
        )
        .ok()
    }

    #[test]
    fn tagpq_wrap_unwrap_round_trip() {
        let (sk, pk) = <MlKem768P256 as hpke::Kem>::gen_keypair();
        let recipient = pk.to_bytes().to_vec();
        let encoded = TagPqIdentity::new(&recipient, "phonetpm-age-3f2a".into()).unwrap().encode();
        assert!(encoded.starts_with("AGE-PLUGIN-PHONE-1"), "{encoded}");
        let identity = PhoneIdentity::from_bytes(&bech32_decode(&encoded, IDENTITY_HRP).unwrap()).unwrap();
        assert!(matches!(identity, PhoneIdentity::TagPq(_)));
        assert_eq!(identity.key_id(), "phonetpm-age-3f2a");

        let (_, p256_recipient) = phone_key();
        let p256_identity = PhoneIdentity::P256(Identity::new(p256_recipient, "k2".into()));
        for version in 0..TAGPQ_VERSIONS.len() {
            let stanza = tagpq_wrap(&recipient, version, &[9; FILE_KEY_BYTES]);
            let parsed = PhoneStanza::parse(&stanza).unwrap().expect("tagpq stanza");
            assert!(identity.matches(&parsed));
            assert!(!p256_identity.matches(&parsed));
            let PhoneStanza::TagPq(tagpq) = &parsed else { panic!("not a tagpq stanza") };
            let fk = phone_unwrap(&sk, &tagpq.to_proto()).expect("phone unwraps");
            assert_eq!(file_key(&fk).unwrap().expose_secret(), &[9; FILE_KEY_BYTES]);
        }

        let mut bad = tagpq_wrap(&recipient, 1, &[9; FILE_KEY_BYTES]);
        bad.body.pop();
        assert!(PhoneStanza::parse(&bad).is_err());
        bad.body.push(0);
        bad.args[1].truncate(64);
        assert!(PhoneStanza::parse(&bad).is_err());
        assert!(file_key(&[0; 32]).is_err());
    }
}
