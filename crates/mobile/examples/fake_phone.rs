//! In-memory stand-in for the Android app: runs the real iroh node with
//! software P-256 and ML-KEM keys and auto-approves everything. For smoke
//! tests only.
//! Like the app's pairing window, pairing is open until the first host pairs;
//! after that, unpaired peers are dropped right after the handshake.
//!
//! Usage: `cargo run -p phonetpm-mobile --example fake_phone` and pass the
//! printed endpoint id to `phonetpm pair`.

use std::collections::HashSet;
use parking_lot::Mutex;

use p256::ecdsa::{signature::Signer, Signature, SigningKey};
use p256::elliptic_curve::sec1::ToEncodedPoint;
use p256::pkcs8::{DecodePublicKey, EncodePublicKey};
use p256::{PublicKey, SecretKey};
use phonetpm_mobile::tagpq;
use phonetpm_mobile::{Handler, KeyInfo, KeyKind, Node, Request, Response};

struct FakeKey {
    info: KeyInfo,
    secret: SecretKey,
    /// ML-KEM-768 seed of an `AgeTagPq` key, else empty.
    mlkem_seed: Vec<u8>,
}

struct FakePhone {
    keys: Vec<FakeKey>,
    paired: Mutex<HashSet<String>>,
}

impl FakePhone {
    fn new() -> Self {
        let mut rng = rand::thread_rng();
        let mut mk = |id: &str, label: &str, kind: KeyKind| {
            let secret = SecretKey::random(&mut rng);
            let (public_key, mlkem_seed) = match kind {
                KeyKind::AgeTagPq => {
                    let mlkem = tagpq::mlkem768_generate();
                    let point = secret.public_key().to_encoded_point(false);
                    ([mlkem.encapsulation_key, point.as_bytes().to_vec()].concat(), mlkem.seed)
                }
                _ => (secret.public_key().to_public_key_der().unwrap().into_vec(), Vec::new()),
            };
            FakeKey {
                info: KeyInfo { id: id.into(), label: label.into(), kind, public_key },
                secret,
                mlkem_seed,
            }
        };
        FakePhone {
            keys: vec![
                mk("0123456789abcdef", "fake ssh", KeyKind::Ssh),
                mk("fedcba9876543210", "fake age", KeyKind::Age),
                mk("00112233445566ff", "fake age pq", KeyKind::AgeTagPq),
            ],
            paired: Mutex::new(HashSet::new()),
        }
    }

    fn key(&self, id: &str) -> Option<&FakeKey> {
        self.keys.iter().find(|k| k.info.id == id)
    }
}

impl Handler for FakePhone {
    fn handle(&self, peer_id: String, request: Request) -> Response {
        eprintln!("[fake_phone] {peer_id}: {request:?}");
        if let Request::Pair { host_name } = &request {
            eprintln!("[fake_phone] auto-approving pair from {host_name}");
            self.paired.lock().insert(peer_id);
            return Response::Paired { push_endpoint: push_endpoint() };
        }
        if !self.paired.lock().contains(&peer_id) {
            return Response::Denied;
        }
        match request {
            Request::Pair { .. } => unreachable!(),
            Request::PushEndpoint => Response::PushEndpoint { endpoint: push_endpoint() },
            Request::ListKeys => {
                Response::Keys { keys: self.keys.iter().map(|k| k.info.clone()).collect() }
            }
            Request::Sign { key_id, data, .. } => match self.key(&key_id) {
                Some(k) if k.info.kind == KeyKind::Ssh => {
                    let sig: Signature = SigningKey::from(&k.secret).sign(&data);
                    Response::Signature { der: sig.to_der().as_bytes().to_vec() }
                }
                Some(_) => Response::Error { message: "not a signing key".into() },
                None => Response::UnknownKey,
            },
            Request::Ecdh { key_id, peer_public_key, .. } => match self.key(&key_id) {
                Some(k) if k.info.kind == KeyKind::Age => {
                    let peer = match PublicKey::from_public_key_der(&peer_public_key) {
                        Ok(p) => p,
                        Err(e) => return Response::Error { message: e.to_string() },
                    };
                    let shared =
                        p256::ecdh::diffie_hellman(k.secret.to_nonzero_scalar(), peer.as_affine());
                    Response::SharedSecret { secret: shared.raw_secret_bytes().to_vec() }
                }
                Some(_) => Response::Error { message: "not an agreement key".into() },
                None => Response::UnknownKey,
            },
            Request::Unwrap { key_id, stanzas, .. } => match self.key(&key_id) {
                Some(k) if k.info.kind == KeyKind::AgeTagPq => {
                    let peers: Option<Vec<PublicKey>> = stanzas
                        .iter()
                        .map(|s| tagpq::tagpq_ephemeral_point(s.clone()).and_then(|p| PublicKey::from_sec1_bytes(&p).ok()))
                        .collect();
                    let Some(peers) = peers.filter(|p| !p.is_empty()) else {
                        return Response::Error { message: "malformed stanza".into() };
                    };
                    let point = k.secret.public_key().to_encoded_point(false).as_bytes().to_vec();
                    let file_key = stanzas.into_iter().zip(peers).find_map(|(stanza, peer)| {
                        let shared = p256::ecdh::diffie_hellman(k.secret.to_nonzero_scalar(), peer.as_affine());
                        let shared = shared.raw_secret_bytes().to_vec();
                        tagpq::tagpq_unwrap(k.mlkem_seed.clone(), point.clone(), shared, stanza)
                    });
                    match file_key {
                        Some(file_key) => Response::FileKey { file_key },
                        None => Response::Undecryptable,
                    }
                }
                Some(_) => Response::Error { message: "not a post-quantum age key".into() },
                None => Response::UnknownKey,
            },
        }
    }

    /// Mirrors the app: paired peers, or anyone while nobody is paired yet.
    fn accepts_peer(&self, peer_id: String) -> bool {
        let paired = self.paired.lock();
        paired.is_empty() || paired.contains(&peer_id)
    }
}

/// `FAKE_PHONE_PUSH_ENDPOINT` is reported as the UnifiedPush endpoint.
fn push_endpoint() -> Option<String> {
    std::env::var("FAKE_PHONE_PUSH_ENDPOINT").ok().filter(|s| !s.is_empty())
}

fn main() {
    let secret = std::env::var("FAKE_PHONE_KEY")
        .ok()
        .map(|hex| hex_decode(&hex))
        .unwrap_or_else(phonetpm_mobile::generate_secret_key);
    let node = Node::start(secret, Box::new(FakePhone::new())).expect("start node");
    println!("{}", node.endpoint_id());
    loop {
        std::thread::park();
    }
}

fn hex_decode(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}
