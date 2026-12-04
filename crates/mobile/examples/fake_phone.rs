//! In-memory stand-in for the Android app: runs the real iroh node with
//! software keys (P-256 and ML-DSA-44 + Ed25519) and auto-approves
//! everything. For smoke tests only.
//! Like the app's pairing window, pairing is open until the first host pairs;
//! after that, unpaired peers are dropped right after the handshake.
//!
//! Usage: `cargo run -p phonetpm-mobile --example fake_phone` and pass the
//! printed endpoint id to `phonetpm pair`.

use std::collections::HashSet;
use parking_lot::Mutex;

use p256::ecdsa::{signature::Signer, Signature, SigningKey};
use p256::pkcs8::{DecodePublicKey, EncodePublicKey};
use p256::{PublicKey, SecretKey};
use phonetpm_mobile::{
    ed25519_public_key, ed25519_sign, mldsa44_ed25519_message, mldsa44_public_key, mldsa44_sign,
    Handler, KeyInfo, KeyKind, Node, Request, Response,
};

enum Secret {
    P256(SecretKey),
    /// ML-DSA-44 and Ed25519 seeds.
    Composite(Vec<u8>, Vec<u8>),
}

struct FakeKey {
    info: KeyInfo,
    secret: Secret,
}

struct FakePhone {
    keys: Vec<FakeKey>,
    paired: Mutex<HashSet<String>>,
}

impl FakePhone {
    fn new() -> Self {
        let mut rng = rand::thread_rng();
        let mut mk = |id: &str, label: &str, kind: KeyKind| {
            let (secret, public_key) = if kind == KeyKind::SshMldsa44Ed25519 {
                let mldsa = rand::random::<[u8; 32]>().to_vec();
                let ed25519 = rand::random::<[u8; 32]>().to_vec();
                let pk = [
                    mldsa44_public_key(mldsa.clone()).unwrap(),
                    ed25519_public_key(ed25519.clone()).unwrap(),
                ]
                .concat();
                (Secret::Composite(mldsa, ed25519), pk)
            } else {
                let secret = SecretKey::random(&mut rng);
                let pk = secret.public_key().to_public_key_der().unwrap().into_vec();
                (Secret::P256(secret), pk)
            };
            let storage = "software".into();
            let info = KeyInfo { id: id.into(), label: label.into(), kind, public_key, storage };
            FakeKey { info, secret }
        };
        FakePhone {
            keys: vec![
                mk("0123456789abcdef", "fake ssh", KeyKind::Ssh),
                mk("fedcba9876543210", "fake age", KeyKind::Age),
                mk("00112233445566ff", "fake pq ssh", KeyKind::SshMldsa44Ed25519),
            ],
            paired: Mutex::new(HashSet::new()),
        }
    }

    fn key(&self, id: &str) -> Option<(KeyKind, &Secret)> {
        self.keys.iter().find(|k| k.info.id == id).map(|k| (k.info.kind, &k.secret))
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
                Some((KeyKind::Ssh, Secret::P256(secret))) => {
                    let sig: Signature = SigningKey::from(secret).sign(&data);
                    Response::Signature { signature: sig.to_der().as_bytes().to_vec() }
                }
                Some((_, Secret::Composite(mldsa, ed25519))) => {
                    let m = mldsa44_ed25519_message(data);
                    let mldsa_sig = mldsa44_sign(mldsa.clone(), m.clone()).unwrap();
                    let ed25519_sig = ed25519_sign(ed25519.clone(), m).unwrap();
                    Response::Signature { signature: [mldsa_sig, ed25519_sig].concat() }
                }
                Some(_) => Response::Error { message: "not a signing key".into() },
                None => Response::UnknownKey,
            },
            Request::Ecdh { key_id, peer_public_key, .. } => match self.key(&key_id) {
                Some((KeyKind::Age, Secret::P256(secret))) => {
                    let peer = match PublicKey::from_public_key_der(&peer_public_key) {
                        Ok(p) => p,
                        Err(e) => return Response::Error { message: e.to_string() },
                    };
                    let shared =
                        p256::ecdh::diffie_hellman(secret.to_nonzero_scalar(), peer.as_affine());
                    Response::SharedSecret { secret: shared.raw_secret_bytes().to_vec() }
                }
                Some(_) => Response::Error { message: "not an agreement key".into() },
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
