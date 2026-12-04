//! Software halves of `ssh-mldsa44-ed25519` keys (ML-DSA-44 + Ed25519
//! composite, as in OpenSSH's ssh-mldsa-eddsa.c). Seeds are the 32-byte
//! FIPS 204 / RFC 8032 private keys; they are zeroized after each call.

use ed25519_dalek::Signer;
use ml_dsa::common::getrandom::SysRng;
use ml_dsa::{MlDsa44, B32};
use sha2::{Digest, Sha512};
use zeroize::Zeroizing;

const PREFIX: &[u8] = b"CompositeAlgorithmSignatures2025";
/// Also the ML-DSA context string.
const LABEL: &[u8] = b"COMPSIG-MLDSA44-Ed25519-SHA512";

#[derive(Debug, uniffi::Error)]
#[uniffi(flat_error)]
pub enum CompositeError {
    InvalidSeed,
    Signing,
}

impl std::fmt::Display for CompositeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CompositeError::InvalidSeed => write!(f, "seed must be 32 bytes"),
            CompositeError::Signing => write!(f, "ML-DSA signing failed"),
        }
    }
}

impl std::error::Error for CompositeError {}

fn seed(bytes: Vec<u8>) -> Result<Zeroizing<[u8; 32]>, CompositeError> {
    let bytes = Zeroizing::new(bytes);
    let arr = bytes.as_slice().try_into().map_err(|_| CompositeError::InvalidSeed)?;
    Ok(Zeroizing::new(arr))
}

fn mldsa_key(seed_bytes: Vec<u8>) -> Result<ml_dsa::ExpandedSigningKey<MlDsa44>, CompositeError> {
    let seed = Zeroizing::new(B32::from(*seed(seed_bytes)?));
    Ok(ml_dsa::ExpandedSigningKey::from_seed(&seed))
}

fn ed25519_key(seed_bytes: Vec<u8>) -> Result<ed25519_dalek::SigningKey, CompositeError> {
    Ok(ed25519_dalek::SigningKey::from_bytes(&*seed(seed_bytes)?))
}

/// `M'`, the message both halves sign for SSH `data`:
/// prefix || label || len(ctx) = 0 || SHA-512(data).
#[uniffi::export]
pub fn mldsa44_ed25519_message(data: Vec<u8>) -> Vec<u8> {
    [PREFIX, LABEL, &[0], &Sha512::digest(&data)].concat()
}

/// Encoded ML-DSA-44 public key (1312 bytes).
#[uniffi::export]
pub fn mldsa44_public_key(seed: Vec<u8>) -> Result<Vec<u8>, CompositeError> {
    Ok(mldsa_key(seed)?.verifying_key().encode().to_vec())
}

/// Hedged ML-DSA-44 signature (2420 bytes) over `message` (`M'`) with the
/// composite label as context.
#[uniffi::export]
pub fn mldsa44_sign(seed: Vec<u8>, message: Vec<u8>) -> Result<Vec<u8>, CompositeError> {
    let sig = mldsa_key(seed)?
        .sign_randomized(&message, LABEL, &mut SysRng)
        .map_err(|_| CompositeError::Signing)?;
    Ok(sig.encode().to_vec())
}

/// Ed25519 public key (32 bytes).
#[uniffi::export]
pub fn ed25519_public_key(seed: Vec<u8>) -> Result<Vec<u8>, CompositeError> {
    Ok(ed25519_key(seed)?.verifying_key().to_bytes().to_vec())
}

/// Ed25519 signature (64 bytes) over `message` (`M'`).
#[uniffi::export]
pub fn ed25519_sign(seed: Vec<u8>, message: Vec<u8>) -> Result<Vec<u8>, CompositeError> {
    Ok(ed25519_key(seed)?.sign(&message).to_bytes().to_vec())
}

#[cfg(test)]
mod tests {
    //! OpenSSH test data: 10.6p2 regress/unittests/sshsig/testdata (public
    //! key, signature and signed data only).
    use super::*;
    use base64::prelude::*;

    const MLDSA_PK: usize = 1312;
    const MLDSA_SIG: usize = 2420;
    const TYPE: &[u8] = b"ssh-mldsa44-ed25519";
    /// ML-DSA-44 seed || Ed25519 seed, random, made for this test only.
    const TEST_SEEDS: &str = "9df77269b73e85813b08f50f729de20c4d31d009ffd187dd1ef614a79c1fc10a\
                              fb2ba45f6b1f1585be23afa5f03e09d9f2adda576129f408a864bb890f814cfa";
    /// `ssh-keygen -l` fingerprint of the public key of [`TEST_SEEDS`]; an
    /// OpenSSH signature made from these seeds verified against that key.
    const TEST_FINGERPRINT: &str = "SHA256:ezqZvLCRUrlyUEr9upZQ6OiSaYP4OiWg6fgSdvfxR/g";

    fn test_seeds() -> (Vec<u8>, Vec<u8>) {
        let bytes: Vec<u8> = (0..TEST_SEEDS.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&TEST_SEEDS[i..i + 2], 16).unwrap())
            .collect();
        (bytes[..32].to_vec(), bytes[32..].to_vec())
    }

    fn test_public_key() -> Vec<u8> {
        let (mldsa_seed, ed_seed) = test_seeds();
        [mldsa44_public_key(mldsa_seed).unwrap(), ed25519_public_key(ed_seed).unwrap()].concat()
    }

    fn get_string<'a>(buf: &mut &'a [u8]) -> &'a [u8] {
        let (len, rest) = buf.split_first_chunk::<4>().unwrap();
        let (s, rest) = rest.split_at(u32::from_be_bytes(*len) as usize);
        *buf = rest;
        s
    }

    fn put_string(out: &mut Vec<u8>, s: &[u8]) {
        out.extend_from_slice(&(s.len() as u32).to_be_bytes());
        out.extend_from_slice(s);
    }

    fn unarmor(text: &str) -> Vec<u8> {
        let body: String = text.lines().filter(|l| !l.starts_with("-----")).collect();
        BASE64_STANDARD.decode(body).unwrap()
    }

    /// Composite public key from an OpenSSH public key line.
    fn public_key(line: &str) -> Vec<u8> {
        let blob = BASE64_STANDARD.decode(line.split(' ').nth(1).unwrap()).unwrap();
        let mut buf = blob.as_slice();
        assert_eq!(get_string(&mut buf), TYPE);
        let pk = get_string(&mut buf).to_vec();
        assert!(buf.is_empty());
        pk
    }

    fn verify(pk: &[u8], sig: &[u8], data: &[u8]) -> bool {
        let m = mldsa44_ed25519_message(data.to_vec());
        let (mldsa_pk, ed_pk) = pk.split_at(MLDSA_PK);
        let (mldsa_sig, ed_sig) = sig.split_at(MLDSA_SIG);
        let vk = ml_dsa::VerifyingKey::<MlDsa44>::decode(&mldsa_pk.try_into().unwrap());
        let Some(mldsa_sig) = ml_dsa::Signature::<MlDsa44>::decode(&mldsa_sig.try_into().unwrap())
        else {
            return false;
        };
        let ed_vk = ed25519_dalek::VerifyingKey::from_bytes(ed_pk.try_into().unwrap()).unwrap();
        let ed_sig = ed25519_dalek::Signature::from_bytes(ed_sig.try_into().unwrap());
        vk.verify_with_context(&m, LABEL, &mldsa_sig) && ed_vk.verify_strict(&m, &ed_sig).is_ok()
    }

    /// The data an SSHSIG signature covers (PROTOCOL.sshsig).
    fn sshsig_signed_data(namespace: &[u8], hash_alg: &[u8], message: &[u8]) -> Vec<u8> {
        let hash = match hash_alg {
            b"sha512" => Sha512::digest(message).to_vec(),
            other => panic!("unexpected hash {other:?}"),
        };
        let mut out = b"SSHSIG".to_vec();
        put_string(&mut out, namespace);
        put_string(&mut out, b"");
        put_string(&mut out, hash_alg);
        put_string(&mut out, &hash);
        out
    }

    #[test]
    fn public_key_from_seeds_matches_openssh() {
        let mut blob = Vec::new();
        put_string(&mut blob, TYPE);
        put_string(&mut blob, &test_public_key());
        let fingerprint = BASE64_STANDARD_NO_PAD.encode(sha2::Sha256::digest(&blob));
        assert_eq!(format!("SHA256:{fingerprint}"), TEST_FINGERPRINT);
    }

    #[test]
    fn verifies_openssh_signature_and_signs_verifiably() {
        let pk = public_key(include_str!("../testdata/mldsa44-ed25519.pub"));
        let message = include_bytes!("../testdata/signed-data");

        // ssh-keygen -Y sign output: SSHSIG || version || pk || ns || reserved || hash || sig.
        let armored = unarmor(include_str!("../testdata/mldsa44-ed25519.sig"));
        let mut buf = armored.strip_prefix(b"SSHSIG").unwrap();
        buf = &buf[4..];
        let mut pk_blob = get_string(&mut buf);
        assert_eq!(get_string(&mut pk_blob), TYPE);
        assert_eq!(get_string(&mut pk_blob), pk);
        let namespace = get_string(&mut buf);
        get_string(&mut buf);
        let hash_alg = get_string(&mut buf);
        let mut sig_blob = get_string(&mut buf);
        assert_eq!(get_string(&mut sig_blob), TYPE);
        let openssh_sig = get_string(&mut sig_blob);
        assert_eq!(openssh_sig.len(), MLDSA_SIG + 64);
        let data = sshsig_signed_data(namespace, hash_alg, message);
        assert!(verify(&pk, openssh_sig, &data));
        assert!(!verify(&pk, openssh_sig, b"other data"));

        let (pk, (mldsa_seed, ed_seed)) = (test_public_key(), test_seeds());
        let m = mldsa44_ed25519_message(data.clone());
        let ours = [mldsa44_sign(mldsa_seed, m.clone()).unwrap(), ed25519_sign(ed_seed, m).unwrap()]
            .concat();
        assert!(verify(&pk, &ours, &data));
        // Each half alone must not pass.
        let mut bad = ours.clone();
        bad[MLDSA_SIG + 1] ^= 1;
        assert!(!verify(&pk, &bad, &data));
        bad = ours;
        bad[1] ^= 1;
        assert!(!verify(&pk, &bad, &data));
    }
}
