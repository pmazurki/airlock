//! Browser-side secret generation (seal in "generate" mode).
//!
//! The value is created in WASM memory, goes straight into envelope encryption (DEK → PRF)
//! and is zeroized. It never reaches the DOM, the agent or the daemon — only the public
//! part (public key or fingerprint) leaves.
//!
//! The module is pure (no `web_sys`): the caller supplies the randomness, so native
//! tests can check the format byte by byte.

use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine as _,
};
use curve25519_dalek::edwards::EdwardsPoint;
use sha2::{Digest, Sha256, Sha512};
use zeroize::{Zeroize, Zeroizing};

/// Supported kinds of generated secrets (same list as in the daemon).
pub const KINDS: &[&str] = &["ssh-ed25519", "token32"];

/// How many random bytes a given kind needs (`None` = unknown kind).
pub fn random_len(kind: &str) -> Option<usize> {
    match kind {
        // 32 B seed + 4 B checkint of the OpenSSH format
        "ssh-ed25519" => Some(36),
        "token32" => Some(32),
        _ => None,
    }
}

/// Generation result: the value to seal + the public part to display.
pub struct Generated {
    /// Value injected later by `airlock run` as an environment variable.
    pub value: Zeroizing<String>,
    /// Public part (a line `ssh-ed25519 AAAA… comment` or `sha256:…`).
    pub public: String,
}

/// Generates a secret of kind `kind` from the given randomness (`random.len() == random_len(kind)`).
pub fn generate(kind: &str, comment: &str, random: &[u8]) -> Result<Generated, String> {
    let need = random_len(kind).ok_or_else(|| format!("unknown key kind: {kind}"))?;
    if random.len() != need {
        return Err(format!("{kind}: needs {need} B of randomness"));
    }
    match kind {
        "ssh-ed25519" => {
            let mut seed = Zeroizing::new([0u8; 32]);
            seed.copy_from_slice(&random[..32]);
            let checkint = u32::from_be_bytes([random[32], random[33], random[34], random[35]]);
            Ok(openssh_ed25519(&seed, comment, checkint))
        }
        "token32" => {
            let value = Zeroizing::new(URL_SAFE_NO_PAD.encode(random));
            let public = token_fingerprint(&value);
            Ok(Generated { value, public })
        }
        _ => Err(format!("unknown key kind: {kind}")),
    }
}

/// Token fingerprint: `sha256:<base64url(SHA-256(value))>`.
pub fn token_fingerprint(value: &str) -> String {
    format!(
        "sha256:{}",
        URL_SAFE_NO_PAD.encode(Sha256::digest(value.as_bytes()))
    )
}

/// Ed25519 public key from a 32-byte seed (RFC 8032 §5.1.5).
pub fn ed25519_public(seed: &[u8; 32]) -> [u8; 32] {
    let mut h: [u8; 64] = Sha512::digest(seed).into();
    let mut scalar = [0u8; 32];
    scalar.copy_from_slice(&h[..32]);
    let pk = EdwardsPoint::mul_base_clamped(scalar).compress().to_bytes();
    h.zeroize();
    scalar.zeroize();
    pk
}

fn put_u32(buf: &mut Vec<u8>, v: u32) {
    buf.extend_from_slice(&v.to_be_bytes());
}

fn put_str(buf: &mut Vec<u8>, s: &[u8]) {
    put_u32(buf, s.len() as u32);
    buf.extend_from_slice(s);
}

/// Private key in unencrypted `openssh-key-v1` format (PEM), wrapped in single-line
/// base64 — the way `base64 -d | ssh-add -` reads it. Public part: the line
/// `ssh-ed25519 AAAA… <comment>`.
fn openssh_ed25519(seed: &[u8; 32], comment: &str, checkint: u32) -> Generated {
    let pk = ed25519_public(seed);

    let mut pub_blob = Vec::new();
    put_str(&mut pub_blob, b"ssh-ed25519");
    put_str(&mut pub_blob, &pk);

    let mut sk = Zeroizing::new([0u8; 64]);
    sk[..32].copy_from_slice(seed);
    sk[32..].copy_from_slice(&pk);

    let mut private = Zeroizing::new(Vec::with_capacity(160));
    put_u32(&mut private, checkint);
    put_u32(&mut private, checkint);
    put_str(&mut private, b"ssh-ed25519");
    put_str(&mut private, &pk);
    put_str(&mut private, sk.as_ref());
    put_str(&mut private, comment.as_bytes());
    // Padding 1, 2, 3… up to a multiple of the block size (8 for the "none" cipher).
    let mut pad = 1u8;
    while private.len() % 8 != 0 {
        private.push(pad);
        pad += 1;
    }

    let mut raw = Zeroizing::new(Vec::with_capacity(320));
    raw.extend_from_slice(b"openssh-key-v1\0");
    put_str(&mut raw, b"none"); // ciphername
    put_str(&mut raw, b"none"); // kdfname
    put_str(&mut raw, b""); // kdfoptions
    put_u32(&mut raw, 1); // number of keys
    put_str(&mut raw, &pub_blob);
    put_str(&mut raw, &private);

    let body = Zeroizing::new(STANDARD.encode(raw.as_slice()));
    let mut pem = Zeroizing::new(String::with_capacity(body.len() + 80));
    pem.push_str("-----BEGIN OPENSSH PRIVATE KEY-----\n");
    for line in body.as_bytes().chunks(70) {
        // base64 is pure ASCII — every chunk is valid UTF-8
        pem.push_str(std::str::from_utf8(line).unwrap_or_default());
        pem.push('\n');
    }
    pem.push_str("-----END OPENSSH PRIVATE KEY-----\n");

    let value = Zeroizing::new(STANDARD.encode(pem.as_bytes()));
    let public = if comment.is_empty() {
        format!("ssh-ed25519 {}", STANDARD.encode(&pub_blob))
    } else {
        format!("ssh-ed25519 {} {comment}", STANDARD.encode(&pub_blob))
    };
    Generated { value, public }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn ed25519_rfc8032_vector1() {
        let seed: [u8; 32] =
            hex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
                .try_into()
                .unwrap();
        assert_eq!(
            ed25519_public(&seed).to_vec(),
            hex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
        );
    }

    #[test]
    fn rejects_unknown_kind_and_bad_length() {
        assert!(generate("rsa", "", &[0u8; 32]).is_err());
        assert!(generate("ssh-ed25519", "", &[0u8; 32]).is_err());
        assert!(generate("token32", "", &[0u8; 31]).is_err());
    }

    #[test]
    fn token32_value_and_fingerprint() {
        let g = generate("token32", "", &[7u8; 32]).unwrap();
        assert_eq!(g.value.len(), 43); // 32 B base64url without padding
        assert_eq!(g.public, token_fingerprint(&g.value));
        assert!(g.public.starts_with("sha256:"));
    }

    fn read_str(b: &[u8], off: &mut usize) -> Vec<u8> {
        let n = u32::from_be_bytes(b[*off..*off + 4].try_into().unwrap()) as usize;
        *off += 4;
        let v = b[*off..*off + n].to_vec();
        *off += n;
        v
    }

    #[test]
    fn openssh_structure_roundtrip() {
        let mut rnd = [0u8; 36];
        rnd[..32].copy_from_slice(&hex(
            "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
        ));
        rnd[32..].copy_from_slice(&[1, 2, 3, 4]);
        let g = generate("ssh-ed25519", "example-release", &rnd).unwrap();

        let pem = String::from_utf8(STANDARD.decode(g.value.as_bytes()).unwrap()).unwrap();
        assert!(pem.starts_with("-----BEGIN OPENSSH PRIVATE KEY-----\n"));
        assert!(pem.ends_with("-----END OPENSSH PRIVATE KEY-----\n"));
        let body: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
        assert!(pem.lines().all(|l| l.len() <= 70 || l.starts_with("-----")));
        let raw = STANDARD.decode(body).unwrap();

        assert!(raw.starts_with(b"openssh-key-v1\0"));
        let mut off = 15;
        assert_eq!(read_str(&raw, &mut off), b"none");
        assert_eq!(read_str(&raw, &mut off), b"none");
        assert_eq!(read_str(&raw, &mut off), b"");
        assert_eq!(&raw[off..off + 4], &[0, 0, 0, 1]);
        off += 4;
        let pub_blob = read_str(&raw, &mut off);
        let private = read_str(&raw, &mut off);
        assert_eq!(off, raw.len());
        assert_eq!(private.len() % 8, 0);
        assert_eq!(&private[..8], &[1, 2, 3, 4, 1, 2, 3, 4]);

        let pk = hex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
        let mut p = 8;
        assert_eq!(read_str(&private, &mut p), b"ssh-ed25519");
        assert_eq!(read_str(&private, &mut p), pk);
        let sk = read_str(&private, &mut p);
        assert_eq!(&sk[..32], &rnd[..32]);
        assert_eq!(&sk[32..], pk.as_slice());
        assert_eq!(read_str(&private, &mut p), b"example-release");

        let mut q = 0;
        assert_eq!(read_str(&pub_blob, &mut q), b"ssh-ed25519");
        assert_eq!(read_str(&pub_blob, &mut q), pk);
        assert_eq!(
            g.public,
            format!("ssh-ed25519 {} example-release", STANDARD.encode(&pub_blob))
        );
    }

    /// A real `ssh-keygen` (if present on the host) must reproduce the same public key.
    #[test]
    fn ssh_keygen_accepts_generated_key() {
        let Ok(out) = std::process::Command::new("ssh-keygen").arg("-?").output() else {
            eprintln!("ssh-keygen unavailable — skipping compatibility test");
            return;
        };
        drop(out);
        let mut rnd = [0u8; 36];
        for (i, b) in rnd.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(37).wrapping_add(11);
        }
        let g = generate("ssh-ed25519", "test", &rnd).unwrap();
        let pem = STANDARD.decode(g.value.as_bytes()).unwrap();
        let path = std::env::temp_dir().join(format!("airlock-keygen-{}", std::process::id()));
        std::fs::write(&path, &pem).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let out = std::process::Command::new("ssh-keygen")
            .arg("-y")
            .arg("-f")
            .arg(&path)
            .output()
            .unwrap();
        let _ = std::fs::remove_file(&path);
        assert!(
            out.status.success(),
            "ssh-keygen -y: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let derived = String::from_utf8_lossy(&out.stdout);
        let ours: Vec<&str> = g.public.split(' ').take(2).collect();
        let theirs: Vec<&str> = derived.trim().split(' ').take(2).collect();
        assert_eq!(ours, theirs);
    }
}
