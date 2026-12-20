//! Web Push (RFC 8030) with payload encryption (RFC 8291, aes128gcm) and VAPID (RFC 8292).
//!
//! Threat model / decisions:
//! - The push payload is ONLY the request number (`{"id":42}`) — no alias, no command. Details
//!   are visible only in the app after signing in with a passkey. A push can NOT approve anything.
//! - The payload is also end-to-end encrypted with the device key (the Apple/Google push server
//!   cannot see it), but we minimise what leaves the LAN at all.
//! - The subscription endpoint comes from the client → push-service host allowlist, https only,
//!   no redirects (the bridge must not become an SSRF proxy into the local network).
//! - The VAPID key and subscriptions live in 0600 files in airlock's `run/` directory. A leaked VAPID key
//!   only allows sending notifications to stored devices — it gives no access to secrets.
//!
//! Cryptography: `ring` (ECDH P-256, ECDSA P-256), `hkdf`/`sha2`, `aes-gcm` — no OpenSSL.

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes128Gcm, Nonce};
use anyhow::{anyhow, bail, Context, Result};
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use base64::Engine;
use hkdf::Hkdf;
use ring::agreement;
use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_FIXED_SIGNING};
use sha2::Sha256;
use std::collections::VecDeque;
use std::fs;
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::Mutex;

/// Browser push-service hosts (exact host or subdomain).
const ALLOWED_PUSH_HOSTS: &[&str] = &[
    "push.apple.com",            // Safari macOS / iOS (web.push.apple.com)
    "fcm.googleapis.com",        // Chrome / Edge
    "push.services.mozilla.com", // Firefox
];
const MAX_SUBSCRIPTIONS: usize = 8;
const MAX_ENDPOINT_LEN: usize = 1024;
/// A request expires on the daemon — an old push makes no sense.
const PUSH_TTL_SECS: u64 = 300;
const SENT_IDS_MEMORY: usize = 512;

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Subscription {
    pub endpoint: String,
    pub p256dh: String,
    pub auth: String,
}

/// `PushSubscription.toJSON()` format from the browser.
#[derive(serde::Deserialize)]
pub struct SubscriptionJson {
    pub endpoint: String,
    pub keys: SubscriptionKeys,
}

#[derive(serde::Deserialize)]
pub struct SubscriptionKeys {
    pub p256dh: String,
    pub auth: String,
}

impl Subscription {
    /// Validate everything that came from the client before we store anything.
    pub fn from_json(j: SubscriptionJson) -> Result<Self> {
        validate_endpoint(&j.endpoint)?;
        let ua_pub = B64
            .decode(j.keys.p256dh.trim_end_matches('='))
            .context("p256dh: base64url")?;
        if ua_pub.len() != 65 || ua_pub[0] != 0x04 {
            bail!("p256dh: oczekiwany nieskompresowany punkt P-256 (65 B)");
        }
        let auth = B64
            .decode(j.keys.auth.trim_end_matches('='))
            .context("auth: base64url")?;
        if auth.len() != 16 {
            bail!("auth: oczekiwane 16 B");
        }
        Ok(Self {
            endpoint: j.endpoint,
            p256dh: B64.encode(ua_pub),
            auth: B64.encode(auth),
        })
    }
}

pub fn validate_endpoint(endpoint: &str) -> Result<url::Url> {
    if endpoint.len() > MAX_ENDPOINT_LEN {
        bail!("endpoint too long");
    }
    let u = url::Url::parse(endpoint).context("endpoint: niepoprawny URL")?;
    if u.scheme() != "https" {
        bail!("endpoint: https only");
    }
    if u.port().is_some_and(|p| p != 443) || !u.username().is_empty() || u.password().is_some() {
        bail!("endpoint: port/credentials not allowed");
    }
    let Some(url::Host::Domain(host)) = u.host() else {
        bail!("endpoint: wymagana nazwa domenowa");
    };
    let host = host.to_ascii_lowercase();
    let ok = ALLOWED_PUSH_HOSTS
        .iter()
        .any(|a| host == *a || host.ends_with(&format!(".{a}")));
    if !ok {
        bail!("endpoint: host {host} is not in the push-service list");
    }
    Ok(u)
}

/// RFC 8291: encrypted body (aes128gcm header + one record).
pub fn encrypt_payload(sub: &Subscription, plaintext: &[u8]) -> Result<Vec<u8>> {
    let rng = SystemRandom::new();
    let ua_pub = B64.decode(&sub.p256dh)?;
    let auth = B64.decode(&sub.auth)?;

    let as_priv = agreement::EphemeralPrivateKey::generate(&agreement::ECDH_P256, &rng)
        .map_err(|_| anyhow!("ECDH: key generation"))?;
    let as_pub = as_priv
        .compute_public_key()
        .map_err(|_| anyhow!("ECDH: public key"))?;
    let as_pub = as_pub.as_ref().to_vec();
    let peer = agreement::UnparsedPublicKey::new(&agreement::ECDH_P256, &ua_pub);
    let ecdh_secret =
        agreement::agree_ephemeral(as_priv, &peer, |s| zeroize::Zeroizing::new(s.to_vec()))
            .map_err(|_| anyhow!("ECDH: key agreement (bad device key?)"))?;

    let mut salt = [0u8; 16];
    rng.fill(&mut salt).map_err(|_| anyhow!("RNG"))?;
    encrypt_with(&ua_pub, &auth, &as_pub, &ecdh_secret, &salt, plaintext)
}

/// Deterministic core (separate so it can be checked against the RFC 8291 §5 vector).
fn encrypt_with(
    ua_pub: &[u8],
    auth: &[u8],
    as_pub: &[u8],
    ecdh_secret: &[u8],
    salt: &[u8; 16],
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    let mut key_info = Vec::with_capacity(14 + 65 + 65);
    key_info.extend_from_slice(b"WebPush: info\0");
    key_info.extend_from_slice(ua_pub);
    key_info.extend_from_slice(as_pub);
    let mut ikm = zeroize::Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::new(Some(auth), ecdh_secret)
        .expand(&key_info, ikm.as_mut())
        .map_err(|_| anyhow!("HKDF ikm"))?;

    let prk = Hkdf::<Sha256>::new(Some(salt), ikm.as_ref());
    let mut cek = zeroize::Zeroizing::new([0u8; 16]);
    let mut nonce = [0u8; 12];
    prk.expand(b"Content-Encoding: aes128gcm\0", cek.as_mut())
        .map_err(|_| anyhow!("HKDF cek"))?;
    prk.expand(b"Content-Encoding: nonce\0", &mut nonce)
        .map_err(|_| anyhow!("HKDF nonce"))?;

    let mut record = Vec::with_capacity(plaintext.len() + 1);
    record.extend_from_slice(plaintext);
    record.push(0x02); // last-record delimiter
    let ct = Aes128Gcm::new_from_slice(cek.as_ref())
        .map_err(|_| anyhow!("AES key"))?
        .encrypt(Nonce::from_slice(&nonce), record.as_slice())
        .map_err(|_| anyhow!("AES-GCM"))?;

    let rs: u32 = 4096;
    let mut out = Vec::with_capacity(16 + 4 + 1 + as_pub.len() + ct.len());
    out.extend_from_slice(salt);
    out.extend_from_slice(&rs.to_be_bytes());
    out.push(as_pub.len() as u8);
    out.extend_from_slice(as_pub);
    out.extend_from_slice(&ct);
    Ok(out)
}

pub struct Vapid {
    key: EcdsaKeyPair,
    /// Public key (65 B, base64url) — `applicationServerKey` in the browser.
    pub public_b64: String,
    subject: String,
}

impl Vapid {
    pub fn load_or_create(path: &Path, subject: String) -> Result<Self> {
        let rng = SystemRandom::new();
        let pkcs8 = match fs::read(path) {
            Ok(b) => zeroize::Zeroizing::new(b),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
                    .map_err(|_| anyhow!("VAPID: key generation"))?;
                write_private(path, doc.as_ref())?;
                log::info!("push: generated VAPID key {}", path.display());
                zeroize::Zeroizing::new(doc.as_ref().to_vec())
            }
            Err(e) => return Err(e).context("VAPID: reading key"),
        };
        let mode = fs::metadata(path)?.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            bail!("VAPID: {} ma prawa {mode:o} — wymagane 600", path.display());
        }
        let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &pkcs8, &rng)
            .map_err(|_| anyhow!("VAPID: corrupted key {}", path.display()))?;
        let public_b64 = B64.encode(key.public_key().as_ref());
        Ok(Self {
            key,
            public_b64,
            subject,
        })
    }

    /// `Authorization: vapid t=<JWT ES256>, k=<public key>` header.
    fn authorization(&self, endpoint: &url::Url) -> Result<String> {
        let aud = endpoint.origin().ascii_serialization();
        let exp = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs() + 3600;
        let header = B64.encode(br#"{"typ":"JWT","alg":"ES256"}"#);
        let claims = B64
            .encode(serde_json::json!({ "aud": aud, "exp": exp, "sub": self.subject }).to_string());
        let signing_input = format!("{header}.{claims}");
        let sig = self
            .key
            .sign(&SystemRandom::new(), signing_input.as_bytes())
            .map_err(|_| anyhow!("VAPID: signature"))?;
        Ok(format!(
            "vapid t={signing_input}.{}, k={}",
            B64.encode(sig.as_ref()),
            self.public_b64
        ))
    }
}

fn write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir)?;
    }
    let tmp = path.with_extension("tmp");
    let _ = fs::remove_file(&tmp);
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)
        .with_context(|| format!("write {}", tmp.display()))?;
    f.write_all(bytes)?;
    f.sync_all()?;
    fs::rename(&tmp, path)?;
    Ok(())
}

pub struct WebPush {
    vapid: Vapid,
    subs_path: PathBuf,
    subs: Mutex<Vec<Subscription>>,
    sent: Mutex<VecDeque<u64>>,
    http: reqwest::Client,
}

pub enum PushOutcome {
    Delivered,
    /// Subscription expired (404/410) — remove it.
    Gone,
}

impl WebPush {
    pub fn init(run_dir: &Path) -> Result<Arc<Self>> {
        // Apple rejects a `sub` with a non-existent domain (403 BadJwtToken), so there is no
        // usable default: it must be a real mailto:/https: address. It is only ever sent to the
        // push service, inside the signed token.
        let subject = std::env::var("AIRLOCK_PUSH_SUBJECT")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .context(
                "AIRLOCK_PUSH_SUBJECT is not set (e.g. mailto:you@your-domain); web push disabled",
            )?;
        let vapid = Vapid::load_or_create(&run_dir.join("push_vapid.pk8"), subject)?;
        let subs_path = run_dir.join("push_subscriptions.json");
        let subs: Vec<Subscription> = fs::read(&subs_path)
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default();
        // The file may have been edited by hand — keep only what passes validation.
        let subs: Vec<Subscription> = subs
            .into_iter()
            .filter(|s| validate_endpoint(&s.endpoint).is_ok())
            .take(MAX_SUBSCRIPTIONS)
            .collect();
        let http = reqwest::Client::builder()
            .https_only(true)
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(15))
            .connect_timeout(Duration::from_secs(8))
            .user_agent("airlock-bridge")
            .build()
            .context("push: klient HTTP")?;
        log::info!("push: {} subskrypcji", subs.len());
        Ok(Arc::new(Self {
            vapid,
            subs_path,
            subs: Mutex::new(subs),
            sent: Mutex::new(VecDeque::new()),
            http,
        }))
    }

    pub fn public_key(&self) -> &str {
        &self.vapid.public_b64
    }

    async fn persist(&self, subs: &[Subscription]) {
        match serde_json::to_vec(subs) {
            Ok(b) => {
                if let Err(e) = write_private(&self.subs_path, &b) {
                    log::warn!("push: saving subscription: {e:#}");
                }
            }
            Err(e) => log::warn!("push: serializacja subskrypcji: {e}"),
        }
    }

    pub async fn subscribe(&self, sub: Subscription) {
        let mut g = self.subs.lock().await;
        g.retain(|s| s.endpoint != sub.endpoint);
        g.push(sub);
        // The oldest drop out — the limit protects against flooding the list.
        while g.len() > MAX_SUBSCRIPTIONS {
            g.remove(0);
        }
        let snapshot = g.clone();
        drop(g);
        self.persist(&snapshot).await;
    }

    pub async fn unsubscribe(&self, endpoint: &str) {
        let mut g = self.subs.lock().await;
        let before = g.len();
        g.retain(|s| s.endpoint != endpoint);
        if g.len() != before {
            let snapshot = g.clone();
            drop(g);
            self.persist(&snapshot).await;
        }
    }

    async fn send_one(
        &self,
        sub: &Subscription,
        payload: &[u8],
        urgency: &str,
    ) -> Result<PushOutcome> {
        let url = validate_endpoint(&sub.endpoint)?;
        let body = encrypt_payload(sub, payload)?;
        let resp = self
            .http
            .post(url.clone())
            .header("TTL", PUSH_TTL_SECS.to_string())
            .header("Urgency", urgency)
            .header("Content-Encoding", "aes128gcm")
            .header("Content-Type", "application/octet-stream")
            .header("Authorization", self.vapid.authorization(&url)?)
            .body(body)
            .send()
            .await
            .context("push: send")?;
        let st = resp.status();
        if st.is_success() {
            return Ok(PushOutcome::Delivered);
        }
        if st.as_u16() == 404 || st.as_u16() == 410 {
            return Ok(PushOutcome::Gone);
        }
        let text: String = resp
            .text()
            .await
            .unwrap_or_default()
            .chars()
            .take(200)
            .collect();
        bail!("push: HTTP {st} {text}")
    }

    /// Send to all devices; returns the number of deliveries.
    async fn broadcast(&self, payload: &[u8], urgency: &str) -> usize {
        let subs = self.subs.lock().await.clone();
        let mut delivered = 0;
        let mut gone = Vec::new();
        for s in &subs {
            let host = url::Url::parse(&s.endpoint)
                .ok()
                .and_then(|u| u.host_str().map(str::to_owned))
                .unwrap_or_default();
            match self.send_one(s, payload, urgency).await {
                Ok(PushOutcome::Delivered) => delivered += 1,
                Ok(PushOutcome::Gone) => {
                    log::info!("push: subscription expired ({host}) — removing");
                    gone.push(s.endpoint.clone());
                }
                Err(e) => log::warn!("push → {host}: {e:#}"),
            }
        }
        for ep in gone {
            self.unsubscribe(&ep).await;
        }
        delivered
    }

    /// New request: sends only the number. Each id at most once (the daemon replays pending
    /// requests after the bridge reconnects).
    pub async fn notify_request(&self, request_id: u64) {
        {
            let mut sent = self.sent.lock().await;
            if sent.contains(&request_id) {
                return;
            }
            sent.push_back(request_id);
            while sent.len() > SENT_IDS_MEMORY {
                sent.pop_front();
            }
        }
        let payload = serde_json::json!({ "id": request_id }).to_string();
        let n = self.broadcast(payload.as_bytes(), "high").await;
        log::info!("push: request #{request_id} → {n} devices");
    }

    /// Security event from the daemon (e.g. `passkey_registered`). Sends only the event
    /// kind from a known list — no alias and no details.
    pub async fn notify_notice(&self, kind: &str) {
        if !KNOWN_NOTICES.contains(&kind) {
            log::warn!("push: unknown notice kind '{kind}' — skipped");
            return;
        }
        let payload = serde_json::json!({ "notice": kind }).to_string();
        let n = self.broadcast(payload.as_bytes(), "high").await;
        log::info!("push: {kind} → {n} devices");
    }

    pub async fn send_test(&self) -> usize {
        self.broadcast(br#"{"test":true}"#, "normal").await
    }
}

/// Security notice kinds the service worker knows how to show.
const KNOWN_NOTICES: &[&str] = &["passkey_registered"];

#[cfg(test)]
mod tests {
    use super::*;

    fn d(s: &str) -> Vec<u8> {
        B64.decode(s).unwrap()
    }

    /// Wektor testowy z RFC 8291 §5 — bajt w bajt.
    #[test]
    fn rfc8291_test_vector() -> Result<()> {
        let plaintext = b"When I grow up, I want to be a watermelon";
        let ua_pub = d("BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcxaOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4");
        let auth = d("BTBZMqHH6r4Tts7J_aSIgg");
        let as_pub = d("BP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27mlmlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A8");
        let ecdh_secret = d("kyrL1jIIOHEzg3sM2ZWRHDRB62YACZhhSlknJ672kSs");
        let salt: [u8; 16] = d("DGv6ra1nlYgDCS1FRnbzlw").try_into().unwrap();
        let out = encrypt_with(&ua_pub, &auth, &as_pub, &ecdh_secret, &salt, plaintext)?;
        let expected = d("DGv6ra1nlYgDCS1FRnbzlwAAEABBBP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27mlmlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A_yl95bQpu6cVPTpK4Mqgkf1CXztLVBSt2Ks3oZwbuwXPXLWyouBWLVWGNWQexSgSxsj_Qulcy4a-fN");
        assert_eq!(out, expected);
        Ok(())
    }

    #[test]
    fn endpoint_allowlist() {
        assert!(validate_endpoint("https://web.push.apple.com/QGuQyavXutnMH").is_ok());
        assert!(validate_endpoint("https://fcm.googleapis.com/fcm/send/abc").is_ok());
        assert!(validate_endpoint("https://updates.push.services.mozilla.com/wpush/v2/x").is_ok());
        for bad in [
            "http://web.push.apple.com/x",
            "https://web.push.apple.com:8443/x",
            "https://evilpush.apple.com.attacker.net/x",
            "https://notpush.apple.com/x",
            "https://192.0.2.1/x",
            "https://user:pw@web.push.apple.com/x",
            "https://airlock.lan/x",
        ] {
            assert!(validate_endpoint(bad).is_err(), "{bad} should be rejected");
        }
    }

    #[test]
    fn subscription_key_validation() {
        let ok = SubscriptionJson {
            endpoint: "https://web.push.apple.com/x".into(),
            keys: SubscriptionKeys {
                p256dh: "BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcxaOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4".into(),
                auth: "BTBZMqHH6r4Tts7J_aSIgg".into(),
            },
        };
        assert!(Subscription::from_json(ok).is_ok());
        let bad = SubscriptionJson {
            endpoint: "https://web.push.apple.com/x".into(),
            keys: SubscriptionKeys {
                p256dh: "AAAA".into(),
                auth: "BTBZMqHH6r4Tts7J_aSIgg".into(),
            },
        };
        assert!(Subscription::from_json(bad).is_err());
    }

    #[test]
    fn vapid_jwt_verifies() -> Result<()> {
        let dir = std::env::temp_dir().join(format!("airlock-vapid-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let path = dir.join("k.pk8");
        let v = Vapid::load_or_create(&path, "mailto:t@example.invalid".into())?;
        assert_eq!(fs::metadata(&path)?.permissions().mode() & 0o777, 0o600);
        // The same key after reloading.
        let v2 = Vapid::load_or_create(&path, "mailto:t@example.invalid".into())?;
        assert_eq!(v.public_b64, v2.public_b64);
        let url = url::Url::parse("https://web.push.apple.com/abc")?;
        let h = v.authorization(&url)?;
        let t = h
            .strip_prefix("vapid t=")
            .unwrap()
            .split(", k=")
            .next()
            .unwrap();
        let (input, sig) = t.rsplit_once('.').unwrap();
        let pk = ring::signature::UnparsedPublicKey::new(
            &ring::signature::ECDSA_P256_SHA256_FIXED,
            d(&v.public_b64),
        );
        pk.verify(input.as_bytes(), &d(sig))
            .map_err(|_| anyhow!("bad signature"))?;
        let claims: serde_json::Value =
            serde_json::from_slice(&d(input.split('.').nth(1).unwrap()))?;
        assert_eq!(claims["aud"], "https://web.push.apple.com");
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }
}
