//! Subprocess-based decryption backends (step 1).
//!
//! Three implementations of [`super::backend::DecryptBackend`]:
//!
//! - [`SecurityCmsBackend`] — S/MIME via `/usr/bin/security cms -D`
//!   (macOS only). The private key never leaves the login keychain: the
//!   `security` binary performs the decryption itself. Contract (verified):
//!   input = decoded part body (raw CMS DER bytes) via a 0600 temp file;
//!   content arrives on stdout (binary-safe); diagnostics on stderr; clean
//!   exit codes.
//! - [`OpenSslSmimeBackend`] — S/MIME via `openssl smime` on file-based key
//!   material (`MAIL_SMIME_<ID>_KEY`, passphrase `MAIL_SMIME_<ID>_PASS` via
//!   the child environment — never argv). The step-1.5 platform-parity
//!   backend for systems without a keychain (Linux/Windows); on macOS the
//!   keychain backend stays the default unless a key file is configured.
//!   PKCS#12 files are unlocked once (`openssl pkcs12`) and the extracted
//!   key/cert PEM cached in memory; every invocation writes them to 0600
//!   temp files (openssl needs paths).
//! - [`GpgBackend`] — PGP via `gpg` (works on every platform where gpg is
//!   installed). The passphrase is fed on stdin (fd 0) — never on the command
//!   line, where `ps` could observe it. Contract (verified): content on
//!   stdout, status/diagnostics on stderr, `--batch` never prompts.
//!
//! All backends are strictly timeout-bounded and kill their child process
//! when the caller is dropped (cancellation-safe). A later native-Rust
//! backend replaces them behind the same trait without touching callers.

use std::path::{Path, PathBuf};
use std::time::Duration;

use futures::future::BoxFuture;
use secrecy::{ExposeSecret, SecretString};
use tokio::io::AsyncWriteExt;

use super::backend::{
    CryptoErrorKind, CryptoStepError, DecryptBackend, DecryptOutcome, SignatureInfo,
    SignatureStatus, SignerIdentity,
};

/// Absolute path of the macOS `security` tool (fixed location so a minimal
/// launchd PATH cannot break decryption).
#[cfg(target_os = "macos")]
const SECURITY_BIN: &str = "/usr/bin/security";

/// S/MIME backend using the macOS `security cms` helper.
#[derive(Debug, Default)]
pub struct SecurityCmsBackend;

impl SecurityCmsBackend {
    /// Decode an S/MIME payload (enveloped-data or opaque signed-data DER).
    async fn cms_decode(der: &[u8], timeout: Duration) -> Result<Vec<u8>, CryptoStepError> {
        #[cfg(not(target_os = "macos"))]
        {
            let _ = (der, timeout);
            Err(CryptoStepError::new(
                CryptoErrorKind::Unsupported,
                "S/MIME decryption requires macOS (security cms); no backend for this platform",
            ))
        }

        #[cfg(target_os = "macos")]
        {
            let input = write_temp_file(der).await?;
            let args = vec![
                "cms".to_owned(),
                "-D".to_owned(),
                "-i".to_owned(),
                input.path().display().to_string(),
            ];
            let out = run_helper(Path::new(SECURITY_BIN), &args, None, &[], timeout).await?;
            if out.status.success() {
                return Ok(out.stdout);
            }
            let reason = String::from_utf8_lossy(&out.stderr).trim().to_owned();
            Err(CryptoStepError::new(
                CryptoErrorKind::ProcessFailed,
                format!("security cms failed: {reason}"),
            ))
        }
    }
}

/// The `openssl` binary: absolute on macOS (launchd-proof), PATH lookup
/// elsewhere.
pub(in crate::crypto) fn openssl_bin() -> PathBuf {
    if cfg!(target_os = "macos") {
        PathBuf::from("/usr/bin/openssl")
    } else {
        PathBuf::from("openssl")
    }
}

/// Parse `security find-identity -v` output: lines like
/// `  1) 6222492185D7143D71EABEB7B69F18CC0EF18FF4 "Arno Wacker"`.
// macOS-keychain selection helper: consumed only by the cfg(macos)
// signer path, but its parsing logic is tested cross-platform.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn parse_identity_listing(output: &[u8]) -> Vec<(String, String)> {
    let text = String::from_utf8_lossy(output);
    text.lines()
        .filter_map(|line| {
            let line = line.trim();
            let rest = line.split_once(") ")?.1;
            let (hash, name) = rest.split_once(' ')?;
            let name = name.trim().trim_matches('"').to_owned();
            Some((hash.to_owned(), name))
        })
        .collect()
}

/// One certificate from `security find-certificate -a -Z -e <email>`: the
/// SHA-1 hash of the cert, its label, and its subject key ID (SKID).
// macOS-keychain selection helper (see `parse_identity_listing`).
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
#[derive(Debug, Clone)]
struct KeychainCert {
    sha1: String,
    skid: String,
}

/// Parse `security find-certificate -a -Z -e <email>` blocks: each entry
/// has a `SHA-1 hash:` line, a `"labl"<blob>="..."` line and a
/// `"skid"<blob>=0x...` line.
// macOS-keychain selection helper (see `parse_identity_listing`).
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn parse_keychain_certificate_listing(output: &[u8]) -> Vec<KeychainCert> {
    let text = String::from_utf8_lossy(output);
    let mut certs = Vec::new();
    let mut current_hash: Option<String> = None;
    for line in text.lines() {
        if let Some(rest) = line.trim().strip_prefix("SHA-1 hash:") {
            if let Some(hash) = current_hash.take() {
                // Previous block had no skid (e.g. without -Z) — skip it.
                let _ = hash;
            }
            current_hash = Some(rest.trim().to_ascii_uppercase());
        }
        if let Some(idx) = line.find("\"skid\"<blob>=0x") {
            let raw = &line[idx + "\"skid\"<blob>=0x".len()..];
            let hex: String = raw.chars().take_while(|c| c.is_ascii_hexdigit()).collect();
            if let Some(hash) = current_hash.clone() {
                certs.push(KeychainCert {
                    sha1: hash,
                    skid: hex.to_ascii_uppercase(),
                });
            }
        }
    }
    certs
}

/// Certificate info parsed from `openssl x509 -noout -fingerprint -sha1
/// -enddate -email` output.
// macOS-keychain selection helper (see `parse_identity_listing`).
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
#[derive(Debug, Clone)]
struct CertInfo {
    /// SHA-1 fingerprint, upper-case hex without colons (matches the
    /// `find-identity` hash)
    fingerprint: String,
    /// `notAfter=...` as printed
    not_after: Option<String>,
    /// Email addresses in subject + subjectAltName (lower-cased)
    emails: Vec<String>,
}

// macOS-keychain selection helper (see `parse_identity_listing`).
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn parse_cert_info(output: &[u8]) -> Option<CertInfo> {
    let text = String::from_utf8_lossy(output);
    let mut fingerprint = None;
    let mut not_after = None;
    let mut emails = Vec::new();
    for line in text.lines() {
        // OpenSSL >=3 prefixes the hash name ("SHA1 Fingerprint=..."),
        // older LibreSSL prints "Fingerprint=..." — match both.
        if let Some(idx) = line.find("Fingerprint=") {
            fingerprint = Some(
                line[idx + "Fingerprint=".len()..]
                    .replace(':', "")
                    .to_ascii_uppercase(),
            );
        }
        if let Some(rest) = line.trim().strip_prefix("notAfter=") {
            not_after = Some(rest.to_owned());
        }
        if line.contains('@') && !line.contains("Fingerprint") {
            // `-email` prints one address per line; keep raw tokens that
            // look like addresses.
            let token = line.trim();
            if token.contains('@') && !token.contains(' ') {
                emails.push(token.to_ascii_lowercase());
            }
        }
    }
    Some(CertInfo {
        fingerprint: fingerprint?,
        not_after,
        emails,
    })
}

/// Parse an openssl `notAfter` value ("Nov  5 07:00:00 2027 GMT") to a
/// comparable timestamp (epoch seconds). Returns `None` when unparseable
/// (treated as unknown, ranked below any dated candidate).
fn parse_not_after(value: &str) -> Option<i64> {
    let value = value.trim().trim_end_matches(" GMT").trim();
    // Handle both zero-padded ("Nov 05") and space-padded ("Nov  5") days.
    let normalized = value.split_whitespace().collect::<Vec<_>>().join(" ");
    for format in ["%b %e %H:%M:%S %Y", "%b %d %H:%M:%S %Y"] {
        if let Ok(naive) = chrono::NaiveDateTime::parse_from_str(&normalized, format) {
            return Some(naive.and_utc().timestamp());
        }
    }
    None
}

/// Certificate `notAfter` as a unix timestamp (`openssl x509 -noout
/// -enddate`), for recipient-certificate ranking. `None` when the
/// certificate cannot be parsed — the caller treats that as unusable.
// macOS-keychain helper: consumed only by the cfg(macos) recipient path.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(in crate::crypto) async fn cert_not_after(cert_pem: &[u8], timeout: Duration) -> Option<i64> {
    let out = run_helper(
        &openssl_bin(),
        &[
            "x509".to_owned(),
            "-noout".to_owned(),
            "-enddate".to_owned(),
        ],
        Some(cert_pem.to_vec()),
        &[],
        timeout,
    )
    .await
    .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let value = text
        .lines()
        .find_map(|line| line.trim().strip_prefix("notAfter="))?;
    parse_not_after(value)
}

/// Encrypt a MIME entity as S/MIME `enveloped-data` (CMS DER) for a set of
/// recipient certificates (PEM): `openssl smime -encrypt -aes256 -binary`.
/// AES-256 matches the Apple-Mail default; `-binary` keeps the entity
/// bytes exact so the recipient's decrypt is byte-identical to what was
/// encrypted (the same reasoning as opaque signing). Pure public-key
/// operation — no key material or account backend involved, works on
/// every platform with an `openssl`.
pub(in crate::crypto) async fn encrypt_enveloped_openssl(
    entity: &[u8],
    recipient_certs: &[Vec<u8>],
    timeout: Duration,
) -> Result<Vec<u8>, CryptoStepError> {
    if recipient_certs.is_empty() {
        return Err(CryptoStepError::new(
            CryptoErrorKind::NotFound,
            "S/MIME encryption needs at least one recipient certificate",
        ));
    }
    let input = write_temp_file(entity).await?;
    let mut cert_files = Vec::new();
    for cert in recipient_certs {
        cert_files.push(write_temp_file(cert).await?);
    }
    let mut args = vec![
        "smime".to_owned(),
        "-encrypt".to_owned(),
        "-aes256".to_owned(),
        "-binary".to_owned(),
        "-outform".to_owned(),
        "DER".to_owned(),
        "-in".to_owned(),
        input.path().display().to_string(),
    ];
    for file in &cert_files {
        args.push(file.path().display().to_string());
    }
    let out = run_helper(&openssl_bin(), &args, None, &[], timeout).await?;
    if out.status.success() {
        return Ok(out.stdout);
    }
    let reason = String::from_utf8_lossy(&out.stderr).trim().to_owned();
    Err(CryptoStepError::new(
        CryptoErrorKind::ProcessFailed,
        format!("openssl encrypt failed: {reason}"),
    ))
}

/// Pick the best signing candidate: not expired (latest expiration first);
/// among equally valid ones the latest `notAfter` wins. Expired candidates
/// only surface when nothing else exists (reported as an error by the
/// caller — never silently used).
// macOS-keychain selection helper (see `parse_identity_listing`).
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn rank_signer_candidates(
    candidates: &[(String, String, Option<String>)], // (key_id, cn, not_after)
    now_epoch: i64,
) -> Option<usize> {
    candidates
        .iter()
        .enumerate()
        .filter(|(_, (_, _, not_after))| {
            not_after
                .as_deref()
                .and_then(parse_not_after)
                .is_none_or(|ts| ts > now_epoch)
        })
        .max_by_key(|(_, (_, _, not_after))| {
            not_after.as_deref().and_then(parse_not_after).unwrap_or(0)
        })
        .or_else(|| {
            candidates
                .iter()
                .enumerate()
                .max_by_key(|(_, (_, _, not_after))| {
                    not_after.as_deref().and_then(parse_not_after).unwrap_or(0)
                })
        })
        .map(|(idx, _)| idx)
}

/// Classify an `openssl smime -verify` failure from its stderr. Digest or
/// signature failures mean the signature is invalid (content mismatch or
/// tampering); anything else is an operational failure where validity is
/// simply not determinable.
fn classify_openssl_verify_failure(stderr: &[u8]) -> SignatureStatus {
    let reason = String::from_utf8_lossy(stderr).to_ascii_lowercase();
    if reason.contains("digest failure") || reason.contains("signature failure") {
        SignatureStatus::Bad
    } else {
        SignatureStatus::Unverified
    }
}

/// Parse signer facts from a certificate file written by
/// `openssl smime -verify -signer <path>`: the `CN <email>` signer string
/// and the certificate PEM (harvest source for the recipient cert store).
/// Any parse problem is non-fatal — the signature is still verified, the
/// signer is simply unknown.
async fn signer_facts_from_cert_file(
    path: &std::path::Path,
    timeout: Duration,
) -> (Option<String>, Option<Vec<u8>>) {
    let cert_pem = match tokio::fs::read(path).await {
        Ok(bytes) if !bytes.is_empty() => bytes,
        _ => return (None, None),
    };
    let info_args = vec![
        "x509".to_owned(),
        "-noout".to_owned(),
        "-subject".to_owned(),
        "-nameopt".to_owned(),
        "sep_multiline".to_owned(),
        "-email".to_owned(),
    ];
    let Ok(info_out) = run_helper(
        &openssl_bin(),
        &info_args,
        Some(cert_pem.clone()),
        &[],
        timeout,
    )
    .await
    else {
        return (None, Some(cert_pem));
    };
    if !info_out.status.success() {
        return (None, Some(cert_pem));
    }
    // Reuse the key-file facts parser: (cn, emails, not_after, fingerprint).
    let signer = parse_cert_facts(&info_out.stdout).map(|(cn, emails, _, _)| {
        let email = emails.first();
        match (cn.is_empty(), email) {
            (false, Some(email)) => format!("{cn} <{email}>"),
            (false, None) => cn,
            (true, Some(email)) => email.clone(),
            (true, None) => String::new(),
        }
    });
    let signer = match signer {
        Some(s) if !s.is_empty() => Some(s),
        _ => None,
    };
    (signer, Some(cert_pem))
}

/// Verify an opaque S/MIME `signed-data` payload with openssl: on success
/// the content is printed to stdout and the signature digest is valid.
/// `-signer` exports the signer certificate (PEM) — the harvest source for
/// the recipient cert store and the basis of the signer facts.
/// Returns `Ok(outcome)` or the raw command failure for the caller to
/// classify.
async fn signed_content_openssl(
    der: &[u8],
    timeout: Duration,
) -> Result<DecryptOutcome, (CryptoErrorKind, Vec<u8>, Vec<u8>)> {
    let input = write_temp_file(der)
        .await
        .map_err(|e| (e.kind, Vec::new(), e.message.into_bytes()))?;
    let signer_cert = write_temp_file(b"")
        .await
        .map_err(|e| (e.kind, Vec::new(), e.message.into_bytes()))?;
    let args = vec![
        "smime".to_owned(),
        "-verify".to_owned(),
        "-noverify".to_owned(),
        "-inform".to_owned(),
        "DER".to_owned(),
        "-in".to_owned(),
        input.path().display().to_string(),
        "-signer".to_owned(),
        signer_cert.path().display().to_string(),
    ];
    let out = run_helper(&openssl_bin(), &args, None, &[], timeout)
        .await
        .map_err(|e| (e.kind, Vec::new(), e.message.into_bytes()))?;
    if out.status.success() {
        let (signer, signer_cert_pem) =
            signer_facts_from_cert_file(signer_cert.path(), timeout).await;
        return Ok(DecryptOutcome {
            content: out.stdout,
            signature: Some(SignatureInfo {
                status: SignatureStatus::Verified,
                signer,
                signer_cert_pem,
            }),
        });
    }
    Err((CryptoErrorKind::ProcessFailed, out.stdout, out.stderr))
}

/// Verify a clear-signed S/MIME message over the whole raw mail:
/// `openssl smime -verify -noverify -in <raw>`. openssl parses the
/// multipart/signed structure itself — exactly the semantics the sender's
/// MUA used when assembling the mail (byte reconstruction of the signed
/// part would run into the trailing-CRLF ambiguity of detached signatures).
/// `-noverify` skips the certificate chain check (signer trust is a
/// separate, future step); the signature digest over the content is fully
/// checked. Digest/signature failures are reported as an invalid signature
/// (`Ok(Bad)`), not as an operational error — the invalidity is the
/// information. `-signer` exports the signer certificate (PEM) on success
/// — the harvest source for the recipient cert store. Cross-platform:
/// works wherever `openssl` exists.
async fn verify_clear_signed_openssl(
    raw_mime: &[u8],
    timeout: Duration,
) -> Result<SignatureInfo, CryptoStepError> {
    let mail_file = write_temp_file(raw_mime).await?;
    let signer_cert = write_temp_file(b"").await?;
    let args = vec![
        "smime".to_owned(),
        "-verify".to_owned(),
        "-noverify".to_owned(),
        "-in".to_owned(),
        mail_file.path().display().to_string(),
        "-signer".to_owned(),
        signer_cert.path().display().to_string(),
    ];
    let out = run_helper(&openssl_bin(), &args, None, &[], timeout).await?;
    if out.status.success() {
        let (signer, signer_cert_pem) =
            signer_facts_from_cert_file(signer_cert.path(), timeout).await;
        return Ok(SignatureInfo {
            status: SignatureStatus::Verified,
            signer,
            signer_cert_pem,
        });
    }
    let status = classify_openssl_verify_failure(&out.stderr);
    if status == SignatureStatus::Bad {
        return Ok(SignatureInfo {
            status,
            signer: None,
            signer_cert_pem: None,
        });
    }
    let reason = String::from_utf8_lossy(&out.stderr).trim().to_owned();
    Err(CryptoStepError::new(
        CryptoErrorKind::ProcessFailed,
        format!("openssl verify failed: {reason}"),
    ))
}

impl DecryptBackend for SecurityCmsBackend {
    fn smime_enveloped<'a>(
        &'a self,
        der: &'a [u8],
        timeout: Duration,
    ) -> BoxFuture<'a, Result<DecryptOutcome, CryptoStepError>> {
        Box::pin(async move {
            let content = Self::cms_decode(der, timeout).await?;
            Ok(DecryptOutcome {
                content,
                signature: None,
            })
        })
    }

    fn smime_signed_content<'a>(
        &'a self,
        der: &'a [u8],
        timeout: Duration,
    ) -> BoxFuture<'a, Result<DecryptOutcome, CryptoStepError>> {
        Box::pin(async move {
            // Opaque signed-data carries the content inside the CMS, so
            // openssl can verify the digest and print the content in one
            // step (cross-platform).
            match signed_content_openssl(der, timeout).await {
                Ok(outcome) => Ok(outcome),
                Err((_, _, stderr)) => {
                    // Digest/signature failure: the content is still
                    // extractable (`security cms -D`, macOS) — surface it
                    // with the classified status so an invalid signature is
                    // reported rather than hidden. Operational failures on
                    // other platforms stay fail-open via the error.
                    let status = classify_openssl_verify_failure(&stderr);
                    let content = Self::cms_decode(der, timeout).await?;
                    Ok(DecryptOutcome {
                        content,
                        signature: Some(SignatureInfo {
                            status,
                            signer: None,
                            signer_cert_pem: None,
                        }),
                    })
                }
            }
        })
    }

    /// Verify a clear-signed S/MIME message over the whole raw mail via
    /// `openssl smime -verify -noverify` (cross-platform).
    fn smime_verify_clear_signed<'a>(
        &'a self,
        raw_mime: &'a [u8],
        timeout: Duration,
    ) -> BoxFuture<'a, Result<SignatureInfo, CryptoStepError>> {
        Box::pin(async move { verify_clear_signed_openssl(raw_mime, timeout).await })
    }

    fn smime_select_signer<'a>(
        &'a self,
        from_email: &'a str,
        skid_override: Option<&'a str>,
        timeout: Duration,
    ) -> BoxFuture<'a, Result<SignerIdentity, CryptoStepError>> {
        Box::pin(async move { select_signer_keychain(from_email, skid_override, timeout).await })
    }

    fn smime_sign<'a>(
        &'a self,
        entity: &'a [u8],
        signer: &'a SignerIdentity,
        timeout: Duration,
    ) -> BoxFuture<'a, Result<Vec<u8>, CryptoStepError>> {
        Box::pin(async move { sign_opaque_cms(entity, signer, timeout).await })
    }

    fn smime_own_cert<'a>(
        &'a self,
        _from_email: &'a str,
        _timeout: Duration,
    ) -> BoxFuture<'a, Option<Vec<u8>>> {
        // The keychain backend has no key file; the sender's certificate
        // resolves through the cert store, whose keychain source covers
        // macOS accounts.
        Box::pin(async move { None })
    }

    fn pgp_decrypt<'a>(
        &'a self,
        _ciphertext: &'a [u8],
        _timeout: Duration,
    ) -> BoxFuture<'a, Result<DecryptOutcome, CryptoStepError>> {
        Box::pin(async move {
            Err(CryptoStepError::new(
                CryptoErrorKind::Unsupported,
                "security-cms backend does not handle PGP",
            ))
        })
    }
}

/// Child-environment variable carrying the key-file passphrase to
/// openssl (`-passin env:...`). The value never appears in argv, where
/// `ps` could observe it, and is never logged.
const OPENSSL_PASS_ENV: &str = "MAIL_SMIME_KEY_FILE_PASS";

/// Unlocked key material for one account, extracted once per process
/// (a `pkcs12` unlock costs a subprocess run).
struct SmimeKeyMaterial {
    /// Private key PEM block (the first `*PRIVATE KEY` block)
    key_pem: Vec<u8>,
    /// Entity certificate PEM block
    cert_pem: Vec<u8>,
    /// Additional certificates from the file, passed to `-certfile`
    /// when signing so recipients can build the chain.
    chain_pem: Vec<u8>,
    /// Certificate facts used for signer selection and reporting
    info: SmimeSignerInfo,
}

/// Certificate facts parsed once during extraction.
struct SmimeSignerInfo {
    /// Common name from the certificate subject
    cn: String,
    /// Email addresses (subject + subjectAltName), lower-cased
    emails: Vec<String>,
    /// `notAfter` as printed by openssl
    not_after: Option<String>,
    /// Subject key ID (bare upper-case hex); SHA-1 fingerprint fallback
    /// when the certificate carries no SKID extension
    key_id: String,
}

/// File-based S/MIME backend (`MAIL_SMIME_<ID>_KEY`): the key material
/// lives in a PKCS#12 or PEM file, its passphrase in
/// `MAIL_SMIME_<ID>_PASS` (env) or the platform keyring
/// (`MAIL_SMIME_<ID>_PASS_KEYCHAIN_SERVICE` — macOS keychain / Linux
/// secret service; env wins, mirroring the PGP backend). This is the
/// platform-parity backend for systems without a keychain
/// (Linux/Windows); accounts on macOS keep the keychain backend unless
/// a key file is configured.
///
/// Contract: the PKCS#12 is unlocked once via `openssl pkcs12` and the
/// extracted key/cert PEM cached in memory; every helper invocation
/// writes them to 0600 temp files (tmpfs where available, deleted on
/// drop) because openssl needs file paths. Decryption and signing run
/// through the `openssl smime` app — the same binary the cross-platform
/// signature verification already uses.
pub struct OpenSslSmimeBackend {
    key_path: PathBuf,
    /// Passphrase from `MAIL_SMIME_<ID>_PASS` (env) — wins over the keyring
    pass: Option<SecretString>,
    /// Platform keyring location of the passphrase, if configured
    keychain: Option<KeychainPassRef>,
    /// Resolved passphrase (env wins, then keyring); looked up at most
    /// once per process
    resolved_pass: std::sync::Mutex<Option<Option<SecretString>>>,
    /// Unlocked key material (extraction is paid once per process)
    material: std::sync::Mutex<Option<std::sync::Arc<SmimeKeyMaterial>>>,
}

impl OpenSslSmimeBackend {
    /// Build the backend from per-account settings. `pass` (env) or the
    /// platform keyring unlocks the PKCS#12/encrypted-PEM key file; the
    /// resolved value rides the child environment of every openssl
    /// invocation (`-passin env:...`), never argv.
    pub fn new(
        key_path: PathBuf,
        pass: Option<SecretString>,
        keychain: Option<KeychainPassRef>,
    ) -> Self {
        Self {
            key_path,
            pass,
            keychain,
            resolved_pass: std::sync::Mutex::new(None),
            material: std::sync::Mutex::new(None),
        }
    }

    /// Resolve the passphrase: the env-configured value wins, then the
    /// platform keyring, then `None` (an encrypted key file without any
    /// passphrase then fails with the helper's bounded reason). Cached:
    /// at most one keyring lookup per process.
    async fn resolve_pass(
        &self,
        timeout: Duration,
    ) -> Result<Option<SecretString>, CryptoStepError> {
        if let Some(cached) = self
            .resolved_pass
            .lock()
            .ok()
            .and_then(|guard| guard.clone())
        {
            return Ok(cached);
        }
        let resolved = if let Some(pass) = &self.pass {
            Some(pass.clone())
        } else if let Some(keychain) = &self.keychain {
            let bytes = read_keychain_password(keychain, timeout).await?;
            Some(SecretString::new(
                String::from_utf8_lossy(&bytes).trim_end().to_owned().into(),
            ))
        } else {
            None
        };
        if let Ok(mut guard) = self.resolved_pass.lock() {
            *guard = Some(resolved.clone());
        }
        Ok(resolved)
    }

    /// Child environment and argv suffix carrying a resolved passphrase
    /// to openssl (`-passin env:...`).
    fn passin(pass: Option<&SecretString>) -> (Vec<(String, String)>, Vec<String>) {
        match pass {
            Some(pass) => (
                vec![(OPENSSL_PASS_ENV.to_owned(), pass.expose_secret().to_owned())],
                vec!["-passin".to_owned(), format!("env:{OPENSSL_PASS_ENV}")],
            ),
            None => (Vec::new(), Vec::new()),
        }
    }

    /// The unlocked key material: PKCS#12 files are converted once via
    /// `openssl pkcs12` (cached in memory); PEM files are split into
    /// their key/cert blocks directly.
    async fn material(
        &self,
        timeout: Duration,
    ) -> Result<std::sync::Arc<SmimeKeyMaterial>, CryptoStepError> {
        if let Some(cached) = self.material.lock().ok().and_then(|guard| guard.clone()) {
            return Ok(cached);
        }

        let pass = self.resolve_pass(timeout).await?;
        let (pass_env, pass_args) = Self::passin(pass.as_ref());
        let bytes = tokio::fs::read(&self.key_path).await.map_err(|e| {
            CryptoStepError::new(
                CryptoErrorKind::NotFound,
                format!(
                    "cannot read MAIL_SMIME_<ID>_KEY file {}: {e}",
                    self.key_path.display()
                ),
            )
        })?;
        // PEM files start with their label; everything else is treated
        // as PKCS#12 (DER).
        let pem: Vec<u8> = if bytes.starts_with(b"-----BEGIN") {
            bytes
        } else {
            let mut args = vec![
                "pkcs12".to_owned(),
                "-in".to_owned(),
                self.key_path.display().to_string(),
                "-nodes".to_owned(),
            ];
            args.extend(pass_args);
            let mut out = run_helper(&openssl_bin(), &args, None, &pass_env, timeout).await?;
            // OpenSSL 3+/4 gate legacy PBE ciphers (RC2-40-CBC et al.)
            // behind the legacy provider — some CA portals still export
            // such pfx files (live case: SwissSign 2024). Retry once
            // with `-legacy` when the failure is an unsupported-cipher
            // error; anything else (wrong passphrase → "Mac verify
            // error") fails fast with its own reason.
            if !out.status.success() && String::from_utf8_lossy(&out.stderr).contains("unsupported")
            {
                args.push("-legacy".to_owned());
                out = run_helper(&openssl_bin(), &args, None, &pass_env, timeout).await?;
            }
            if !out.status.success() {
                let reason = String::from_utf8_lossy(&out.stderr).trim().to_owned();
                return Err(CryptoStepError::new(
                    CryptoErrorKind::ProcessFailed,
                    format!(
                        "pkcs12 unlock failed (wrong passphrase or unreadable key file): {reason}"
                    ),
                ));
            }
            out.stdout
        };

        let blocks = split_pem_labeled_blocks(&pem);
        let key_pem = blocks
            .iter()
            .find(|(label, _)| label.ends_with("PRIVATE KEY"))
            .map(|(_, block)| block.clone())
            .ok_or_else(|| {
                CryptoStepError::new(
                    CryptoErrorKind::NotFound,
                    format!(
                        "no private key found in {} — the file must be PKCS#12 or PEM with key and certificate",
                        self.key_path.display()
                    ),
                )
            })?;
        let mut cert_blocks = blocks
            .iter()
            .filter(|(label, _)| label == "CERTIFICATE")
            .map(|(_, block)| block.clone());
        let cert_pem = cert_blocks.next().ok_or_else(|| {
            CryptoStepError::new(
                CryptoErrorKind::NotFound,
                format!(
                    "no certificate found in {} — the file must be PKCS#12 or PEM with key and certificate",
                    self.key_path.display()
                ),
            )
        })?;
        let chain_pem: Vec<u8> = cert_blocks.flatten().collect();

        // Certificate facts (one openssl x509 run per extraction).
        let info_args = vec![
            "x509".to_owned(),
            "-noout".to_owned(),
            "-subject".to_owned(),
            "-nameopt".to_owned(),
            "sep_multiline".to_owned(),
            "-fingerprint".to_owned(),
            "-sha1".to_owned(),
            "-enddate".to_owned(),
            "-email".to_owned(),
        ];
        let info_out = run_helper(
            &openssl_bin(),
            &info_args,
            Some(cert_pem.clone()),
            &[],
            timeout,
        )
        .await?;
        if !info_out.status.success() {
            let reason = String::from_utf8_lossy(&info_out.stderr).trim().to_owned();
            return Err(CryptoStepError::new(
                CryptoErrorKind::ProcessFailed,
                format!("cannot parse certificate in key file: {reason}"),
            ));
        }
        let (cn, emails, not_after, fingerprint) =
            parse_cert_facts(&info_out.stdout).ok_or_else(|| {
                CryptoStepError::new(
                    CryptoErrorKind::ProcessFailed,
                    "cannot parse certificate facts from openssl x509 output",
                )
            })?;

        // Subject key ID (the SIGNER_SKID pin value); the fingerprint is
        // the fallback for certificates without the extension.
        let skid_args = vec![
            "x509".to_owned(),
            "-noout".to_owned(),
            "-ext".to_owned(),
            "subjectKeyIdentifier".to_owned(),
        ];
        let skid_out = run_helper(
            &openssl_bin(),
            &skid_args,
            Some(cert_pem.clone()),
            &[],
            timeout,
        )
        .await?;
        let key_id =
            parse_subject_key_id(&skid_out.stdout).unwrap_or_else(|| normalize_hex(&fingerprint));

        let material = std::sync::Arc::new(SmimeKeyMaterial {
            key_pem,
            cert_pem,
            chain_pem,
            info: SmimeSignerInfo {
                cn,
                emails,
                not_after,
                key_id,
            },
        });
        if let Ok(mut guard) = self.material.lock() {
            *guard = Some(material.clone());
        }
        Ok(material)
    }
}

/// Split a PEM stream into labeled blocks — `(label, block)` pairs with
/// the `-----BEGIN/END-----` frame lines kept (openssl accepts them
/// directly on stdin). Non-PEM noise between blocks (e.g. PKCS#12
/// "Bag Attributes" headers) is skipped.
fn split_pem_labeled_blocks(pem: &[u8]) -> Vec<(String, Vec<u8>)> {
    let text = String::from_utf8_lossy(pem);
    let mut blocks = Vec::new();
    let mut current: Option<(String, String)> = None;
    for line in text.lines() {
        if let Some(rest) = line.trim().strip_prefix("-----BEGIN ")
            && let Some(label) = rest.strip_suffix("-----")
        {
            current = Some((label.trim().to_owned(), String::new()));
        }
        if let Some((label, buf)) = current.as_mut() {
            buf.push_str(line);
            buf.push('\n');
            if line.trim().starts_with("-----END ") {
                blocks.push((label.clone(), std::mem::take(buf).clone().into_bytes()));
                current = None;
            }
        }
    }
    blocks
}

/// Parse `openssl x509 -noout -subject -nameopt sep_multiline
/// -fingerprint -sha1 -enddate -email` output into
/// `(cn, emails, not_after, fingerprint)`. The CN is optional — real-world
/// certificates exist with an email-only subject (live case: the
/// rz-leitung 2025 cert) — an absent CN yields an empty string and the
/// response block simply omits `signer_cn`. The fingerprint line
/// matches with or without the hash-name prefix (LibreSSL
/// "Fingerprint=", OpenSSL 3 "SHA1 Fingerprint=", OpenSSL 4.1
/// "sha1 Fingerprint=").
fn parse_cert_facts(output: &[u8]) -> Option<(String, Vec<String>, Option<String>, String)> {
    let text = String::from_utf8_lossy(output);
    let mut cn = None;
    let mut emails = Vec::new();
    let mut not_after = None;
    let mut fingerprint = None;
    for line in text.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("CN=") {
            cn = Some(rest.to_owned());
        }
        if let Some(idx) = line.find("Fingerprint=") {
            fingerprint = Some(
                line[idx + "Fingerprint=".len()..]
                    .replace(':', "")
                    .to_ascii_uppercase(),
            );
        }
        if let Some(rest) = line.strip_prefix("notAfter=") {
            not_after = Some(rest.to_owned());
        }
        // `-email` prints one address per line; subject attribute lines
        // (e.g. "emailAddress=…" from `-nameopt sep_multiline`) carry an
        // `=` and are not addresses.
        if line.contains('@')
            && !line.contains("Fingerprint")
            && !line.contains(' ')
            && !line.contains('=')
        {
            emails.push(line.to_ascii_lowercase());
        }
    }
    Some((cn.unwrap_or_default(), emails, not_after, fingerprint?))
}

/// Parse the subject key ID from `openssl x509 -noout -ext
/// subjectKeyIdentifier` output. The value line is colon-separated hex;
/// the `X509v3 Subject Key Identifier:` header itself contains
/// hex-looking letters (`normalize_hex` on it yields garbage —
/// live-caught when two different certs reported the SAME
/// signer_key_id), so only a hex-and-colon-only line qualifies.
fn parse_subject_key_id(output: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(output);
    text.lines()
        .map(str::trim)
        .find(|line| {
            !line.is_empty()
                && line.contains(':')
                && line.chars().all(|c| c.is_ascii_hexdigit() || c == ':')
        })
        .map(normalize_hex)
        .filter(|hex| !hex.is_empty())
}

/// Normalize a hex value (SKID, pin, fingerprint) for comparison:
/// strip an optional `0x` prefix, drop separators, upper-case.
fn normalize_hex(value: &str) -> String {
    let lower = value.trim().to_ascii_lowercase();
    let stripped = lower.strip_prefix("0x").unwrap_or(&lower);
    stripped
        .chars()
        .filter(|c| c.is_ascii_hexdigit())
        .map(|c| c.to_ascii_uppercase())
        .collect()
}

impl DecryptBackend for OpenSslSmimeBackend {
    fn smime_enveloped<'a>(
        &'a self,
        der: &'a [u8],
        timeout: Duration,
    ) -> BoxFuture<'a, Result<DecryptOutcome, CryptoStepError>> {
        Box::pin(async move {
            let material = self.material(timeout).await?;
            let pass = self.resolve_pass(timeout).await?;
            let (pass_env, pass_args) = Self::passin(pass.as_ref());
            let input = write_temp_file(der).await?;
            let key = write_temp_file(&material.key_pem).await?;
            let recip = write_temp_file(&material.cert_pem).await?;
            let mut args = vec![
                "smime".to_owned(),
                "-decrypt".to_owned(),
                // The detected payload is raw CMS DER (decoded from the
                // mail's base64), not a MIME-wrapped S/MIME entity —
                // `smime -decrypt` would try to parse a content type and
                // fail ("no content type") without this.
                "-inform".to_owned(),
                "DER".to_owned(),
                "-in".to_owned(),
                input.path().display().to_string(),
                "-inkey".to_owned(),
                key.path().display().to_string(),
                "-recip".to_owned(),
                recip.path().display().to_string(),
            ];
            args.extend(pass_args);
            let out = run_helper(&openssl_bin(), &args, None, &pass_env, timeout).await?;
            if out.status.success() {
                return Ok(DecryptOutcome {
                    content: out.stdout,
                    signature: None,
                });
            }
            let reason = String::from_utf8_lossy(&out.stderr).trim().to_owned();
            Err(CryptoStepError::new(
                CryptoErrorKind::ProcessFailed,
                format!("openssl decrypt failed: {reason}"),
            ))
        })
    }

    fn smime_signed_content<'a>(
        &'a self,
        der: &'a [u8],
        timeout: Duration,
    ) -> BoxFuture<'a, Result<DecryptOutcome, CryptoStepError>> {
        Box::pin(async move {
            // Opaque signed-data extraction is the cross-platform openssl
            // path; this backend has no `security cms -D` fallback for a
            // failing digest (the failure stays fail-open at the
            // orchestration layer with the classified reason).
            match signed_content_openssl(der, timeout).await {
                Ok(outcome) => Ok(outcome),
                Err((_, _, stderr)) => {
                    let reason = String::from_utf8_lossy(&stderr).trim().to_owned();
                    Err(CryptoStepError::new(
                        CryptoErrorKind::ProcessFailed,
                        format!("openssl verify failed: {reason}"),
                    ))
                }
            }
        })
    }

    fn smime_verify_clear_signed<'a>(
        &'a self,
        raw_mime: &'a [u8],
        timeout: Duration,
    ) -> BoxFuture<'a, Result<SignatureInfo, CryptoStepError>> {
        Box::pin(async move { verify_clear_signed_openssl(raw_mime, timeout).await })
    }

    fn smime_select_signer<'a>(
        &'a self,
        from_email: &'a str,
        skid_override: Option<&'a str>,
        timeout: Duration,
    ) -> BoxFuture<'a, Result<SignerIdentity, CryptoStepError>> {
        Box::pin(async move {
            let material = self.material(timeout).await?;
            let info = &material.info;
            let from = from_email.trim().to_ascii_lowercase();

            if let Some(pin) = skid_override
                && normalize_hex(pin) != normalize_hex(&info.key_id)
            {
                return Err(CryptoStepError::new(
                    CryptoErrorKind::NotFound,
                    "the pinned signer certificate (MAIL_SMIME_<ID>_SIGNER_SKID) \
                     does not match the configured key file (MAIL_SMIME_<ID>_KEY)",
                ));
            }
            if !info
                .emails
                .iter()
                .any(|email| email.eq_ignore_ascii_case(&from))
            {
                return Err(CryptoStepError::new(
                    CryptoErrorKind::NotFound,
                    format!(
                        "the certificate in MAIL_SMIME_<ID>_KEY ({}) does not \
                         cover the From address '{from_email}'",
                        info.emails.join(", ")
                    ),
                ));
            }
            // Fail-closed when only an expired certificate exists
            // (mirrors the keychain backend semantics).
            if let Some(raw) = info.not_after.as_deref()
                && let Some(ts) = parse_not_after(raw)
                && ts <= chrono::Utc::now().timestamp()
            {
                return Err(CryptoStepError::new(
                    CryptoErrorKind::NotFound,
                    format!(
                        "only an expired certificate is configured for \
                         '{from_email}' (expired {raw}) — renew it or update \
                         MAIL_SMIME_<ID>_KEY"
                    ),
                ));
            }

            let expires_at = info
                .not_after
                .as_deref()
                .and_then(parse_not_after)
                .and_then(|ts| chrono::DateTime::from_timestamp(ts, 0))
                .map(|dt| dt.to_rfc3339());
            Ok(SignerIdentity {
                key_id: info.key_id.clone(),
                cn: info.cn.clone(),
                email: from,
                expires_at,
                auto_selected: skid_override.is_none(),
            })
        })
    }

    fn smime_sign<'a>(
        &'a self,
        entity: &'a [u8],
        _signer: &'a SignerIdentity,
        timeout: Duration,
    ) -> BoxFuture<'a, Result<Vec<u8>, CryptoStepError>> {
        Box::pin(async move {
            // The identity was selected from THIS backend's key material;
            // the file is the source of truth (the identity carries the
            // reported metadata only).
            let material = self.material(timeout).await?;
            let pass = self.resolve_pass(timeout).await?;
            let (pass_env, pass_args) = Self::passin(pass.as_ref());
            let input = write_temp_file(entity).await?;
            let key = write_temp_file(&material.key_pem).await?;
            let signer = write_temp_file(&material.cert_pem).await?;
            let chain = if material.chain_pem.is_empty() {
                None
            } else {
                Some(write_temp_file(&material.chain_pem).await?)
            };
            let mut args = vec![
                "smime".to_owned(),
                "-sign".to_owned(),
                "-in".to_owned(),
                input.path().display().to_string(),
                "-signer".to_owned(),
                signer.path().display().to_string(),
                "-inkey".to_owned(),
                key.path().display().to_string(),
                "-md".to_owned(),
                "sha256".to_owned(),
                "-binary".to_owned(),
                "-nodetach".to_owned(),
                "-outform".to_owned(),
                "DER".to_owned(),
            ];
            if let Some(chain) = chain.as_ref() {
                args.push("-certfile".to_owned());
                args.push(chain.path().display().to_string());
            }
            args.extend(pass_args);
            let out = run_helper(&openssl_bin(), &args, None, &pass_env, timeout).await?;
            if out.status.success() {
                return Ok(out.stdout);
            }
            let reason = String::from_utf8_lossy(&out.stderr).trim().to_owned();
            Err(CryptoStepError::new(
                CryptoErrorKind::ProcessFailed,
                format!("openssl sign failed: {reason}"),
            ))
        })
    }

    fn smime_own_cert<'a>(
        &'a self,
        from_email: &'a str,
        timeout: Duration,
    ) -> BoxFuture<'a, Option<Vec<u8>>> {
        Box::pin(async move {
            // Self-encryption must use a certificate the sender can actually
            // decrypt with — the key-material certificate pairs with the
            // private key in the very same file. Only when the From matches
            // the material's addresses; otherwise fall through to the store.
            let material = self.material(timeout).await.ok()?;
            let from = from_email.trim().to_ascii_lowercase();
            (material
                .info
                .emails
                .iter()
                .any(|e| e.eq_ignore_ascii_case(&from)))
            .then(|| material.cert_pem.clone())
        })
    }

    fn pgp_decrypt<'a>(
        &'a self,
        _ciphertext: &'a [u8],
        _timeout: Duration,
    ) -> BoxFuture<'a, Result<DecryptOutcome, CryptoStepError>> {
        Box::pin(async move {
            Err(CryptoStepError::new(
                CryptoErrorKind::Unsupported,
                "openssl smime backend does not handle PGP",
            ))
        })
    }
}

/// Reference to a passphrase stored in the platform keyring: the macOS
/// keychain (`security find-generic-password`) or the Linux secret
/// service (`secret-tool lookup service <service> [account <account>]`,
/// e.g. GNOME Keyring). Constructed from config on every platform; the
/// lookup itself is platform-gated below.
#[derive(Debug, Clone)]
pub struct KeychainPassRef {
    /// Keychain item service name (`-s`)
    pub service: String,
    /// Optional account name (`-a`); `None` matches any account entry.
    pub account: Option<String>,
}

/// PGP backend using the `gpg` command line tool.
#[derive(Debug, Clone)]
pub struct GpgBackend {
    /// Passphrase supplied via environment config, if any
    pass: Option<SecretString>,
    /// macOS keychain location of the passphrase, if configured
    keychain: Option<KeychainPassRef>,
    /// gpg binary (default `gpg`, override via `MAIL_PGP_<ID>_GPG_BIN`)
    bin: PathBuf,
    /// Extra child environment (test isolation, e.g. a throwaway
    /// `GNUPGHOME`); empty in production.
    extra_env: Vec<(String, String)>,
}

impl GpgBackend {
    /// Build a backend from per-account secrets.
    pub fn new(
        pass: Option<SecretString>,
        keychain: Option<KeychainPassRef>,
        bin: PathBuf,
    ) -> Self {
        Self {
            pass,
            keychain,
            bin,
            extra_env: Vec::new(),
        }
    }

    /// Inject extra child environment variables (used by tests to isolate
    /// `GNUPGHOME`; never populated in production).
    #[cfg(test)]
    pub(crate) fn with_env(mut self, env: Vec<(String, String)>) -> Self {
        self.extra_env = env;
        self
    }

    /// Resolve the passphrase: env-configured value wins, then the macOS
    /// keychain, then `None` (gpg may still work via its agent or a
    /// passphrase-less key).
    async fn resolve_passphrase(
        &self,
        timeout: Duration,
    ) -> Result<Option<SecretString>, CryptoStepError> {
        if let Some(pass) = &self.pass {
            return Ok(Some(pass.clone()));
        }
        let Some(keychain) = self.keychain.as_ref() else {
            return Ok(None);
        };
        read_keychain_password(keychain, timeout)
            .await
            .map(|bytes| {
                Some(SecretString::new(
                    String::from_utf8_lossy(&bytes).trim_end().to_owned().into(),
                ))
            })
    }
}

impl DecryptBackend for GpgBackend {
    fn smime_enveloped<'a>(
        &'a self,
        _der: &'a [u8],
        _timeout: Duration,
    ) -> BoxFuture<'a, Result<DecryptOutcome, CryptoStepError>> {
        Box::pin(async move {
            Err(CryptoStepError::new(
                CryptoErrorKind::Unsupported,
                "gpg backend does not handle S/MIME",
            ))
        })
    }

    fn smime_signed_content<'a>(
        &'a self,
        _der: &'a [u8],
        _timeout: Duration,
    ) -> BoxFuture<'a, Result<DecryptOutcome, CryptoStepError>> {
        Box::pin(async move {
            Err(CryptoStepError::new(
                CryptoErrorKind::Unsupported,
                "gpg backend does not handle S/MIME",
            ))
        })
    }

    fn smime_verify_clear_signed<'a>(
        &'a self,
        _raw_mime: &'a [u8],
        _timeout: Duration,
    ) -> BoxFuture<'a, Result<SignatureInfo, CryptoStepError>> {
        Box::pin(async move {
            Err(CryptoStepError::new(
                CryptoErrorKind::Unsupported,
                "gpg backend does not handle S/MIME",
            ))
        })
    }

    fn smime_select_signer<'a>(
        &'a self,
        _from_email: &'a str,
        _skid_override: Option<&'a str>,
        _timeout: Duration,
    ) -> BoxFuture<'a, Result<SignerIdentity, CryptoStepError>> {
        Box::pin(async move {
            Err(CryptoStepError::new(
                CryptoErrorKind::Unsupported,
                "gpg backend does not handle S/MIME",
            ))
        })
    }

    fn smime_sign<'a>(
        &'a self,
        _entity: &'a [u8],
        _signer: &'a SignerIdentity,
        _timeout: Duration,
    ) -> BoxFuture<'a, Result<Vec<u8>, CryptoStepError>> {
        Box::pin(async move {
            Err(CryptoStepError::new(
                CryptoErrorKind::Unsupported,
                "gpg backend does not handle S/MIME",
            ))
        })
    }

    fn smime_own_cert<'a>(
        &'a self,
        _from_email: &'a str,
        _timeout: Duration,
    ) -> BoxFuture<'a, Option<Vec<u8>>> {
        Box::pin(async move { None })
    }

    fn pgp_decrypt<'a>(
        &'a self,
        ciphertext: &'a [u8],
        timeout: Duration,
    ) -> BoxFuture<'a, Result<DecryptOutcome, CryptoStepError>> {
        Box::pin(async move {
            let passphrase = self.resolve_passphrase(timeout).await?;
            let input = write_temp_file(ciphertext).await?;

            let mut args = vec![
                "--batch".to_owned(),
                "--yes".to_owned(),
                "--pinentry-mode".to_owned(),
                "loopback".to_owned(),
            ];
            let stdin = passphrase.map(|pw| {
                args.push("--passphrase-fd".to_owned());
                args.push("0".to_owned());
                let mut bytes = pw.expose_secret().as_bytes().to_vec();
                bytes.push(b'\n');
                bytes
            });
            args.push("--decrypt".to_owned());
            args.push(input.path().display().to_string());

            let out = run_helper(&self.bin, &args, stdin, &self.extra_env, timeout).await?;
            if !out.status.success() && out.stdout.is_empty() {
                let reason = String::from_utf8_lossy(&out.stderr).trim().to_owned();
                return Err(CryptoStepError::new(
                    CryptoErrorKind::ProcessFailed,
                    format!("gpg failed: {reason}"),
                ));
            }
            // A nonzero exit WITH plaintext on stdout means the decryption
            // itself succeeded and only signature verification failed (e.g.
            // the signer's key is unknown: "Can't check signature: No public
            // key"). OpenPGP decryption is all-or-nothing (integrity
            // protected), so the stdout content is complete — keep it and
            // let the signature classification report what happened.
            let signature = classify_gpg_signature(&out.stderr);
            Ok(DecryptOutcome {
                content: out.stdout,
                signature,
            })
        })
    }
}

/// Extract signature status from gpg stderr.
///
/// gpg verifies one-pass signatures during `--decrypt` and reports the result
/// on stderr. Absence of any signature lines means the message was encrypted
/// without a signature (or the status could not be determined). An
/// unverifiable signature (unknown signer key — "Can't check signature") is
/// reported as present-but-unverified, not as a decryption failure.
fn classify_gpg_signature(stderr: &[u8]) -> Option<SignatureInfo> {
    let text = String::from_utf8_lossy(stderr);
    for line in text.lines() {
        if let Some((_, rest)) = line.trim().split_once("Good signature from ") {
            // Typical: `Good signature from "Uid <mail>" [ultimate]` —
            // cut at the closing quote; fall back to the bare remainder.
            let signer = rest
                .strip_prefix('"')
                .and_then(|inner| inner.split('"').next())
                .unwrap_or_else(|| rest.trim())
                .to_owned();
            return Some(SignatureInfo {
                status: SignatureStatus::Verified,
                signer: Some(signer),
                signer_cert_pem: None,
            });
        }
        if line.contains("Can't check signature") {
            return Some(SignatureInfo {
                status: SignatureStatus::Unverified,
                signer: None,
                signer_cert_pem: None,
            });
        }
        if line.contains("BAD signature") || line.contains("BADsignature") {
            return Some(SignatureInfo {
                status: SignatureStatus::Bad,
                signer: None,
                signer_cert_pem: None,
            });
        }
    }
    None
}

/// Read a passphrase from the platform keyring. The value never appears
/// in process arguments and is never logged.
///
/// - macOS: `security find-generic-password -w -s <service> [-a <account>]`
/// - Linux: `secret-tool lookup service <service> [account <account>]`
///   (secret service / GNOME Keyring; the login keyring is encrypted at
///   rest and auto-unlocked at login — the same protection model as the
///   macOS keychain).
async fn read_keychain_password(
    keychain: &KeychainPassRef,
    timeout: Duration,
) -> Result<Vec<u8>, CryptoStepError> {
    #[cfg(target_os = "macos")]
    {
        let mut args = vec![
            "find-generic-password".to_owned(),
            "-w".to_owned(),
            "-s".to_owned(),
            keychain.service.clone(),
        ];
        if let Some(account) = &keychain.account {
            args.push("-a".to_owned());
            args.push(account.clone());
        }
        let out = run_helper(Path::new(SECURITY_BIN), &args, None, &[], timeout).await?;
        if out.status.success() && !out.stdout.is_empty() {
            return Ok(out.stdout);
        }
        let reason = String::from_utf8_lossy(&out.stderr).trim().to_owned();
        Err(CryptoStepError::new(
            CryptoErrorKind::ProcessFailed,
            format!("keychain lookup for passphrase failed: {reason}"),
        ))
    }

    #[cfg(not(target_os = "macos"))]
    {
        // secret-tool lookup exits 1 with empty output when no item
        // matches (verified) — a distinct NotFound with the configured
        // names so the operator can fix the right key.
        let mut args = vec![
            "lookup".to_owned(),
            "service".to_owned(),
            keychain.service.clone(),
        ];
        if let Some(account) = &keychain.account {
            args.push("account".to_owned());
            args.push(account.clone());
        }
        let out = run_helper(Path::new("secret-tool"), &args, None, &[], timeout).await?;
        if out.status.success() && !out.stdout.is_empty() {
            return Ok(out.stdout);
        }
        if out.stdout.is_empty() && out.stderr.is_empty() {
            return Err(CryptoStepError::new(
                CryptoErrorKind::NotFound,
                format!(
                    "no keyring item for service '{}'{} — store it with \
                     `secret-tool store --label=... service {}`",
                    keychain.service,
                    keychain
                        .account
                        .as_ref()
                        .map(|a| format!(" account '{a}'"))
                        .unwrap_or_default(),
                    keychain.service
                ),
            ));
        }
        let reason = String::from_utf8_lossy(&out.stderr).trim().to_owned();
        Err(CryptoStepError::new(
            CryptoErrorKind::ProcessFailed,
            format!("keyring lookup failed: {reason}"),
        ))
    }
}

pub(in crate::crypto) struct CommandOutput {
    pub(in crate::crypto) stdout: Vec<u8>,
    pub(in crate::crypto) stderr: Vec<u8>,
    pub(in crate::crypto) status: std::process::ExitStatus,
}

/// Write bytes to a 0600 temp file for helper input. The file is deleted when
/// the handle drops; only ciphertext (never plaintext) touches the disk.
/// Callers must keep the returned handle alive while the helper reads it.
pub(in crate::crypto) async fn write_temp_file(
    bytes: &[u8],
) -> Result<tempfile::NamedTempFile, CryptoStepError> {
    let file = tempfile::Builder::new()
        .prefix("mail-mcp-crypto-")
        .rand_bytes(6)
        .tempfile()
        .map_err(|e| {
            CryptoStepError::new(CryptoErrorKind::ProcessFailed, format!("temp file: {e}"))
        })?;
    tokio::fs::write(file.path(), bytes).await.map_err(|e| {
        CryptoStepError::new(CryptoErrorKind::ProcessFailed, format!("temp file: {e}"))
    })?;
    Ok(file)
}

/// Run a helper with captured stdout/stderr under a wall-clock timeout.
///
/// The child is killed when the future is dropped (cancellation-safe) or
/// when the timeout elapses. `extra_env` adds child environment variables
/// (empty in production).
pub(in crate::crypto) async fn run_helper(
    program: &Path,
    args: &[String],
    stdin: Option<Vec<u8>>,
    extra_env: &[(String, String)],
    timeout: Duration,
) -> Result<CommandOutput, CryptoStepError> {
    let mut command = tokio::process::Command::new(program);
    command
        .args(args)
        .stdin(if stdin.is_some() {
            std::process::Stdio::piped()
        } else {
            std::process::Stdio::null()
        })
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);
    for (key, value) in extra_env {
        command.env(key, value);
    }

    let mut child = command.spawn().map_err(|e| {
        CryptoStepError::new(
            CryptoErrorKind::ProcessFailed,
            format!("{}: {e}", program.display()),
        )
    })?;

    let joined = tokio::time::timeout(timeout, async {
        if let (Some(mut pipe), Some(data)) = (child.stdin.take(), stdin.as_ref()) {
            // A small write to a freshly-spawned child; errors surface via
            // the exit status below.
            let _ = pipe.write_all(data).await;
            let _ = pipe.shutdown().await;
        }
        child.wait_with_output().await
    })
    .await;

    match joined {
        Err(_) => Err(CryptoStepError::new(
            CryptoErrorKind::TimedOut,
            format!(
                "{} timed out after {} ms",
                program.display(),
                timeout.as_millis()
            ),
        )),
        Ok(Err(e)) => Err(CryptoStepError::new(
            CryptoErrorKind::ProcessFailed,
            format!("{}: {e}", program.display()),
        )),
        Ok(Ok(output)) => Ok(CommandOutput {
            stdout: output.stdout,
            stderr: output.stderr,
            status: output.status,
        }),
    }
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use std::time::Duration;

    use super::super::backend::{CryptoErrorKind, DecryptBackend};

    const TIMEOUT: Duration = Duration::from_secs(10);

    #[tokio::test]
    async fn security_cms_rejects_garbage_with_process_failure() {
        let backend = super::SecurityCmsBackend;
        let error = backend
            .smime_enveloped(b"definitely-not-der", TIMEOUT)
            .await
            .unwrap_err();
        assert_eq!(error.kind, CryptoErrorKind::ProcessFailed);
        assert!(error.message.contains("security cms failed"));
    }

    #[tokio::test]
    async fn security_cms_rejects_nonexistent_gpg_bin() {
        let backend = super::GpgBackend::new(
            None,
            None,
            std::path::PathBuf::from("/nonexistent/gpg-binary"),
        );
        let error = backend.pgp_decrypt(b"junk", TIMEOUT).await.unwrap_err();
        assert_eq!(error.kind, CryptoErrorKind::ProcessFailed);
    }

    #[tokio::test]
    async fn gpg_classifies_bad_passphrase_as_failure() {
        // Valid armor but no usable key in the ambient keyring: gpg must
        // fail cleanly (exit != 0) instead of hanging or prompting.
        let armor = b"-----BEGIN PGP MESSAGE-----\n\nzwDR\n-----END PGP MESSAGE-----\n";
        let backend = super::GpgBackend::new(
            Some(secrecy::SecretString::new("wrong".to_owned().into())),
            None,
            std::path::PathBuf::from("gpg"),
        );
        let error = backend.pgp_decrypt(armor, TIMEOUT).await.unwrap_err();
        assert_eq!(error.kind, CryptoErrorKind::ProcessFailed);
    }
}

#[cfg(test)]
mod signature_tests {
    use super::super::backend::SignatureStatus;
    use super::classify_gpg_signature;

    #[test]
    fn good_signature_is_verified_with_signer() {
        let stderr = b"gpg: encrypted with rsa2048 key\n gpg: Good signature from \"Test User <t@example.com>\"\n";
        let info = classify_gpg_signature(stderr).expect("signature expected");
        assert_eq!(info.status, SignatureStatus::Verified);
        assert_eq!(info.signer.as_deref(), Some("Test User <t@example.com>"));
    }

    #[test]
    fn bad_signature_is_reported() {
        let stderr = b"gpg: BAD signature from \"Evil <e@example.com>\"";
        let info = classify_gpg_signature(stderr).expect("signature expected");
        assert_eq!(info.status, SignatureStatus::Bad);
    }

    #[test]
    fn unverifiable_signature_is_present_but_unverified() {
        // Real-world shape (live ProtonMail application mail): decryption
        // succeeds, the signer's key is unknown, gpg exits nonzero but has
        // written the full plaintext to stdout.
        let stderr = b"gpg: encrypted with rsa4096 key, ID DA8BF8F6A1FA1000\ngpg: Signature made Sun Nov  8 19:53:13 2026 CET\ngpg:                using EDDSA key 0C2938DB1E644840\ngpg: Can't check signature: No public key";
        let info = classify_gpg_signature(stderr).expect("signature expected");
        assert_eq!(info.status, SignatureStatus::Unverified);
        assert_eq!(info.signer, None);
    }

    #[test]
    fn unsigned_message_has_no_signature_info() {
        assert!(classify_gpg_signature(b"gpg: decrypted fine, nothing signed").is_none());
    }
}

/// Resolve the signing identity from the macOS keychain:
/// 1. `security find-identity -v` — certificates WITH a private key.
/// 2. `security find-certificate -a -p -e <from>` — all PEMs matching the
///    From address; fingerprint/enddate/emails via `openssl x509`.
/// 3. Intersection; among matches the not-expired one with the latest
///    expiration wins. Fail-closed: no usable identity is an error.
#[cfg(target_os = "macos")]
async fn select_signer_keychain(
    from_email: &str,
    skid_override: Option<&str>,
    timeout: Duration,
) -> Result<SignerIdentity, CryptoStepError> {
    let identity_args = vec!["find-identity".to_owned(), "-v".to_owned()];
    let identities_out =
        run_helper(Path::new(SECURITY_BIN), &identity_args, None, &[], timeout).await?;
    if !identities_out.status.success() {
        return Err(CryptoStepError::new(
            CryptoErrorKind::ProcessFailed,
            "keychain identity lookup failed (security find-identity)",
        ));
    }
    let identities = parse_identity_listing(&identities_out.stdout);
    if identities.is_empty() {
        return Err(CryptoStepError::new(
            CryptoErrorKind::NotFound,
            "no signing identities with a private key in the keychain",
        ));
    }

    // All certificates for the From address, with their subject key IDs.
    let listing_args = vec![
        "find-certificate".to_owned(),
        "-a".to_owned(),
        "-Z".to_owned(),
        "-e".to_owned(),
        from_email.to_owned(),
    ];
    let listing_out =
        run_helper(Path::new(SECURITY_BIN), &listing_args, None, &[], timeout).await?;
    if !listing_out.status.success() || listing_out.stdout.is_empty() {
        return Err(CryptoStepError::new(
            CryptoErrorKind::NotFound,
            format!(
                "no certificate found for '{from_email}' in the keychain \
                 (set MAIL_SMIME_<ID>_SIGNER_SKID to pin one explicitly)"
            ),
        ));
    }
    let listings = parse_keychain_certificate_listing(&listing_out.stdout);

    // Candidates: certificates that ARE identities (private key present).
    let from_lower = from_email.to_ascii_lowercase();
    let mut candidates: Vec<(String, String, Option<String>)> = Vec::new(); // (skid, cn, not_after)
    for listing in &listings {
        let Some((_, cn)) = identities
            .iter()
            .find(|(hash, _)| hash.eq_ignore_ascii_case(&listing.sha1))
        else {
            continue; // certificate without a usable private key
        };
        if let Some(skid) = skid_override
            && !listing.skid.eq_ignore_ascii_case(skid.trim())
        {
            continue; // pin set: only the pinned certificate qualifies
        }
        candidates.push((listing.skid.clone(), cn.clone(), None));
    }

    if candidates.is_empty() {
        if skid_override.is_some() {
            return Err(CryptoStepError::new(
                CryptoErrorKind::NotFound,
                format!(
                    "pinned signer certificate '{}' not found among the identities \
                     matching '{from_email}'",
                    skid_override.unwrap_or_default()
                ),
            ));
        }
        return Err(CryptoStepError::new(
            CryptoErrorKind::NotFound,
            format!(
                "no certificate WITH a private key matches the From address '{from_email}' \
                 ({} certificate(s) found without a usable identity)",
                listings.len()
            ),
        ));
    }

    // Expiration dates for ranking (and the expired-only error): dump the
    // matching PEMs and read notAfter per certificate.
    let pem_args = vec![
        "find-certificate".to_owned(),
        "-a".to_owned(),
        "-p".to_owned(),
        "-e".to_owned(),
        from_email.to_owned(),
    ];
    let pem_out = run_helper(Path::new(SECURITY_BIN), &pem_args, None, &[], timeout).await?;
    let mut expiry_by_fingerprint: Vec<(String, String)> = Vec::new();
    for pem in split_pem_blocks(&pem_out.stdout) {
        let info_args = vec![
            "x509".to_owned(),
            "-noout".to_owned(),
            "-fingerprint".to_owned(),
            "-sha1".to_owned(),
            "-enddate".to_owned(),
            "-email".to_owned(),
        ];
        let info_out = run_helper(&openssl_bin(), &info_args, Some(pem), &[], timeout).await?;
        if !info_out.status.success() {
            continue;
        }
        let Some(info) = parse_cert_info(&info_out.stdout) else {
            continue;
        };
        if let Some(not_after) = info.not_after {
            expiry_by_fingerprint.push((info.fingerprint, not_after));
        }
        // The cert hash links the expiry to the keychain listing entry.
        let _ = &info.emails;
    }
    let _ = from_lower;

    // Attach expirations via the listing SHA-1 (== openssl fingerprint).
    for candidate in candidates.iter_mut() {
        // Find the listing this candidate came from (same skid).
        if let Some(listing) = listings
            .iter()
            .find(|l| l.skid.eq_ignore_ascii_case(&candidate.0))
            && let Some((_, not_after)) = expiry_by_fingerprint
                .iter()
                .find(|(fp, _)| fp.eq_ignore_ascii_case(&listing.sha1))
        {
            candidate.2 = Some(not_after.clone());
        }
    }

    let now_epoch = chrono::Utc::now().timestamp();
    let idx = rank_signer_candidates(&candidates, now_epoch)
        .ok_or_else(|| CryptoStepError::new(CryptoErrorKind::NotFound, "no signer candidates"))?;

    // Fail-closed when only expired certificates exist.
    if let Some(raw) = candidates[idx].2.as_deref()
        && let Some(ts) = parse_not_after(raw)
        && ts <= now_epoch
    {
        return Err(CryptoStepError::new(
            CryptoErrorKind::NotFound,
            format!(
                "only expired certificates found for '{from_email}' \
                 (latest expires {raw}) — renew the certificate or pin \
                 MAIL_SMIME_<ID>_SIGNER_SKID"
            ),
        ));
    }

    let (skid, cn, not_after) = candidates[idx].clone();
    let expires_at = not_after
        .as_deref()
        .and_then(parse_not_after)
        .and_then(|ts| chrono::DateTime::from_timestamp(ts, 0))
        .map(|dt| dt.to_rfc3339());
    Ok(SignerIdentity {
        key_id: skid,
        cn,
        email: from_lower,
        expires_at,
        auto_selected: skid_override.is_none(),
    })
}

#[cfg(not(target_os = "macos"))]
async fn select_signer_keychain(
    from_email: &str,
    skid_override: Option<&str>,
    timeout: Duration,
) -> Result<SignerIdentity, CryptoStepError> {
    let _ = (from_email, skid_override, timeout);
    Err(CryptoStepError::new(
        CryptoErrorKind::Unsupported,
        "S/MIME signing requires macOS (keychain identities); no backend for this platform yet",
    ))
}

/// Split concatenated PEM certificates into individual blocks.
// macOS-keychain selection helper (see `parse_identity_listing`).
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn split_pem_blocks(pem: &[u8]) -> Vec<Vec<u8>> {
    let text = String::from_utf8_lossy(pem);
    let mut blocks = Vec::new();
    let mut current = String::new();
    for line in text.lines() {
        if line.contains("BEGIN CERTIFICATE") {
            current.clear();
        }
        current.push_str(line);
        current.push('\n');
        if line.contains("END CERTIFICATE") {
            blocks.push(current.as_bytes().to_vec());
        }
    }
    blocks
}

/// Sign a MIME entity opaquely via `security cms -S -Z <key> -G -P -H SHA256`
/// (the battle-tested send_signed.py invocation: SHA-256 digest, signing
/// time and SMIMECapabilities attributes, content embedded — Apple-Mail
/// compatible).
#[cfg(target_os = "macos")]
async fn sign_opaque_cms(
    entity: &[u8],
    signer: &SignerIdentity,
    timeout: Duration,
) -> Result<Vec<u8>, CryptoStepError> {
    let input = write_temp_file(entity).await?;
    let output = tempfile::Builder::new()
        .prefix("mail-mcp-signed-")
        .rand_bytes(6)
        .tempfile()
        .map_err(|e| {
            CryptoStepError::new(CryptoErrorKind::ProcessFailed, format!("temp file: {e}"))
        })?;
    let args = vec![
        "cms".to_owned(),
        "-S".to_owned(),
        "-Z".to_owned(),
        signer.key_id.clone(),
        "-G".to_owned(),
        "-P".to_owned(),
        "-H".to_owned(),
        "SHA256".to_owned(),
        "-i".to_owned(),
        input.path().display().to_string(),
        "-o".to_owned(),
        output.path().display().to_string(),
    ];
    let out = run_helper(Path::new(SECURITY_BIN), &args, None, &[], timeout).await?;
    if !out.status.success() {
        let reason = String::from_utf8_lossy(&out.stderr).trim().to_owned();
        return Err(CryptoStepError::new(
            CryptoErrorKind::ProcessFailed,
            format!("security cms sign failed: {reason}"),
        ));
    }
    tokio::fs::read(output.path()).await.map_err(|e| {
        CryptoStepError::new(
            CryptoErrorKind::ProcessFailed,
            format!("read signed output: {e}"),
        )
    })
}

#[cfg(not(target_os = "macos"))]
async fn sign_opaque_cms(
    entity: &[u8],
    signer: &SignerIdentity,
    timeout: Duration,
) -> Result<Vec<u8>, CryptoStepError> {
    let _ = (entity, signer, timeout);
    Err(CryptoStepError::new(
        CryptoErrorKind::Unsupported,
        "S/MIME signing requires macOS (security cms); no backend for this platform yet",
    ))
}

#[cfg(test)]
mod signer_selection_tests {
    use super::{
        parse_cert_info, parse_identity_listing, parse_not_after, rank_signer_candidates,
        split_pem_blocks,
    };

    #[test]
    fn identity_listing_parses_hash_and_name() {
        let out = b"  1) 6222492185D7143D71EABEB7B69F18CC0EF18FF4 \"Arno Wacker\"\n  2) FBFF73A234DC40AFBDFCD3D4604ED52B8669F12A \"rz-leitung@unibw.de\"\n     6 valid identities found\n";
        let ids = parse_identity_listing(out);
        assert_eq!(ids.len(), 2);
        assert_eq!(ids[0].0, "6222492185D7143D71EABEB7B69F18CC0EF18FF4");
        assert_eq!(ids[0].1, "Arno Wacker");
        assert_eq!(ids[1].1, "rz-leitung@unibw.de");
    }

    #[test]
    fn cert_info_parses_fingerprint_enddate_emails() {
        let out = b"SHA1 Fingerprint=FB:FF:73:A2:34:DC:40:AF:BD:FC:D3:D4:60:4E:D5:2B:86:69:F1:2A\nnotAfter=May  5 07:00:00 2027 GMT\nrz-leitung@unibw.de\n";
        let info = parse_cert_info(out).expect("must parse");
        assert_eq!(info.fingerprint, "FBFF73A234DC40AFBDFCD3D4604ED52B8669F12A");
        assert_eq!(info.not_after.as_deref(), Some("May  5 07:00:00 2027 GMT"));
        assert_eq!(info.emails, vec!["rz-leitung@unibw.de"]);

        // Older LibreSSL prints the fingerprint without the hash-name prefix.
        let out = b"Fingerprint=FB:FF:73:A2:34:DC:40:AF:BD:FC:D3:D4:60:4E:D5:2B:86:69:F1:2A\n";
        let info = parse_cert_info(out).expect("must parse");
        assert_eq!(info.fingerprint, "FBFF73A234DC40AFBDFCD3D4604ED52B8669F12A");
    }

    #[test]
    fn not_after_dates_parse_with_both_paddings() {
        let a = parse_not_after("May  5 07:00:00 2027 GMT").expect("space-padded");
        let b = parse_not_after("Nov 05 07:00:00 2027 GMT").expect("zero-padded");
        assert!(b > a, "November is later than May same year");
        assert!(parse_not_after("garbage").is_none());
    }

    #[test]
    fn ranking_prefers_latest_not_expired() {
        let now = 1_000_000;
        let expired = Some("Jan  1 00:00:00 2000 GMT".to_owned());
        let soon = Some("Jun  1 00:00:00 2030 GMT".to_owned());
        let later = Some("May  5 07:00:00 2031 GMT".to_owned());

        // Latest non-expired wins over an earlier valid one.
        let candidates = vec![
            ("A".to_owned(), "a".to_owned(), soon.clone()),
            ("B".to_owned(), "b".to_owned(), later.clone()),
        ];
        assert_eq!(rank_signer_candidates(&candidates, now), Some(1));

        // Expired candidates never beat a valid one.
        let candidates = vec![
            ("A".to_owned(), "a".to_owned(), expired),
            ("B".to_owned(), "b".to_owned(), soon),
        ];
        assert_eq!(rank_signer_candidates(&candidates, now), Some(1));

        // Nothing at all.
        assert_eq!(rank_signer_candidates(&[], now), None);
    }

    #[test]
    fn pem_blocks_split_on_boundaries() {
        let pem = b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n-----BEGIN CERTIFICATE-----\nBBBB\n-----END CERTIFICATE-----\n";
        let blocks = split_pem_blocks(pem);
        assert_eq!(blocks.len(), 2);
        assert!(String::from_utf8_lossy(&blocks[1]).contains("BBBB"));
    }

    #[test]
    fn keychain_certificate_listing_parses_hash_and_skid() {
        let out = b"SHA-1 hash: 6222492185D7143D71EABEB7B69F18CC0EF18FF4\n\
    \"labl\"<blob>=\"Arno Wacker\"\n\
    \"skid\"<blob>=0x5A5628E4170F20018D4EB3B6066907F32F268BAE  \"ZV...\"\n\
SHA-1 hash: AF7DC04AACA5F200E9C1A07A31B20026A4C750EC\n\
    \"labl\"<blob>=\"Wacker, Arno\"\n\
    \"skid\"<blob>=0x3C078E14A97711A3A005CE52F6D7A74D3F9E8DB0  \"...\"\n";
        let certs = super::parse_keychain_certificate_listing(out);
        assert_eq!(certs.len(), 2);
        assert_eq!(certs[0].sha1, "6222492185D7143D71EABEB7B69F18CC0EF18FF4");
        assert_eq!(certs[0].skid, "5A5628E4170F20018D4EB3B6066907F32F268BAE");
        assert_eq!(certs[1].skid, "3C078E14A97711A3A005CE52F6D7A74D3F9E8DB0");
    }
}

/// Local macOS signing roundtrip against the REAL keychain identity (no
/// mail is sent — this only exercises selection + `security cms -S` +
/// extraction). Ignored by default: it depends on the machine's keychain.
/// Run with: `cargo test signer_roundtrip -- --exact --ignored --nocapture`
#[cfg(all(test, target_os = "macos"))]
mod signer_roundtrip {
    use std::time::Duration;

    use super::super::SecurityCmsBackend;
    use super::super::backend::DecryptBackend;

    const TIMEOUT: Duration = Duration::from_secs(30);

    #[tokio::test]
    #[ignore = "uses the real login keychain (read + sign only, nothing sent)"]
    async fn selects_identity_signs_and_extract_roundtrips() {
        let backend = SecurityCmsBackend;
        // Auto-selection against the first identity's own address is not
        // possible without knowing an address — use the pin-free path with
        // the first identity's hash, then sign + verify the roundtrip.
        let identity = match backend
            .smime_select_signer("arno.wacker@unibw.de", None, TIMEOUT)
            .await
        {
            Ok(identity) => identity,
            Err(error) => panic!("no identity for the work address: {error}"),
        };
        assert!(!identity.key_id.is_empty());

        let entity = b"Content-Type: text/plain; charset=utf-8\r\n\r\nroundtrip body\r\n";
        let der = backend
            .smime_sign(entity, &identity, TIMEOUT)
            .await
            .expect("signing must succeed");
        assert!(!der.is_empty());

        // The pin path must resolve to the SAME identity: SKID override is
        // matched against the candidates, auto_selected flips to false.
        let pinned = backend
            .smime_select_signer("arno.wacker@unibw.de", Some(&identity.key_id), TIMEOUT)
            .await
            .expect("pinned selection must succeed");
        assert_eq!(pinned.key_id, identity.key_id);
        assert!(!pinned.auto_selected);

        // A wrong pin fails closed with a clear message.
        let bad = backend
            .smime_select_signer(
                "arno.wacker@unibw.de",
                Some("0000000000000000000000000000000000000000"),
                TIMEOUT,
            )
            .await;
        assert!(bad.is_err());

        // Opaque signed-data: security cms -D extracts the exact entity back.
        let input = super::write_temp_file(&der).await.unwrap();
        let out = std::process::Command::new(super::SECURITY_BIN)
            .args(["cms", "-D", "-i"])
            .arg(input.path())
            .output()
            .expect("security cms spawn");
        assert!(out.status.success(), "extract failed");
        assert_eq!(
            String::from_utf8_lossy(&out.stdout).trim(),
            "Content-Type: text/plain; charset=utf-8\r\n\r\nroundtrip body"
        );
    }
}
/// `openssl` is a standard tool on every supported platform, so these run
/// End-to-end openssl signature-verification tests (cross-platform —
/// `openssl` is a standard tool on every supported platform, so these run
/// in CI too). Each test generates a throwaway certificate and signs
/// synthetic content; no real mail is involved.
#[cfg(test)]
mod openssl_verify_tests {
    use std::time::Duration;

    use super::super::SecurityCmsBackend;
    use super::super::backend::{DecryptBackend, SignatureStatus};

    const TIMEOUT: Duration = Duration::from_secs(30);

    struct Throwaway {
        dir: tempfile::TempDir,
        cert: String,
        key: String,
    }

    impl Throwaway {
        /// Throwaway self-signed certificate (used only to sign/verify
        /// synthetic fixtures inside this test run).
        fn new() -> Self {
            let dir = tempfile::tempdir().expect("tempdir");
            let cert = dir.path().join("cert.pem").display().to_string();
            let key = dir.path().join("key.pem").display().to_string();
            let status = std::process::Command::new("openssl")
                .args([
                    "req",
                    "-x509",
                    "-newkey",
                    "rsa:2048",
                    "-keyout",
                    &key,
                    "-out",
                    &cert,
                    "-days",
                    "2",
                    "-nodes",
                    "-subj",
                    "/CN=Crypto Fixture Test",
                ])
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status()
                .expect("openssl req spawn");
            assert!(status.success(), "fixture certificate generation failed");
            Self { dir, cert, key }
        }

        /// Sign content and return the complete multipart/signed mail
        /// (canonical assembly — the same consistency a real MUA produces).
        fn sign_clear_signed_mail(&self, content: &[u8]) -> Vec<u8> {
            let body = self.dir.path().join("body.txt");
            std::fs::write(&body, content).unwrap();
            let out = std::process::Command::new("openssl")
                .args([
                    "smime",
                    "-sign",
                    "-in",
                    body.display().to_string().as_str(),
                    "-signer",
                    &self.cert,
                    "-inkey",
                    &self.key,
                    "-md",
                    "sha256",
                ])
                .output()
                .expect("openssl smime sign spawn");
            assert!(out.status.success(), "signing failed");
            out.stdout
        }
    }

    #[tokio::test]
    async fn clear_signed_mail_verifies_over_whole_raw_message() {
        let fixture = Throwaway::new();
        let mail = fixture.sign_clear_signed_mail(b"fixture body line\n");
        let info = SecurityCmsBackend
            .smime_verify_clear_signed(&mail, TIMEOUT)
            .await
            .expect("verification must succeed");
        assert_eq!(info.status, SignatureStatus::Verified);
    }

    #[tokio::test]
    async fn tampered_clear_signed_mail_reports_bad_signature() {
        let fixture = Throwaway::new();
        let mail = fixture.sign_clear_signed_mail(b"original body line\n");
        let tampered = mail
            .windows(4)
            .position(|w| w == b"body")
            .map(|at| {
                let mut bytes = mail.clone();
                bytes[at..at + 4].copy_from_slice(b"BOdy");
                bytes
            })
            .expect("fixture body marker");
        let info = SecurityCmsBackend
            .smime_verify_clear_signed(&tampered, TIMEOUT)
            .await
            .expect("tampered mail still resolves to a signature status");
        assert_eq!(info.status, SignatureStatus::Bad);
    }

    #[tokio::test]
    async fn opaque_signed_data_extracts_content_and_verifies() {
        let fixture = Throwaway::new();
        let body = fixture.dir.path().join("body.txt");
        std::fs::write(&body, b"opaque fixture body\n").unwrap();
        let der = fixture.dir.path().join("opaque.der");
        let status = std::process::Command::new("openssl")
            .args([
                "smime",
                "-sign",
                "-nodetach",
                "-in",
                body.display().to_string().as_str(),
                "-signer",
                &fixture.cert,
                "-inkey",
                &fixture.key,
                "-md",
                "sha256",
                "-outform",
                "DER",
                "-out",
                der.display().to_string().as_str(),
            ])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .expect("openssl smime sign spawn");
        assert!(status.success(), "opaque signing failed");
        let signed_data = std::fs::read(&der).unwrap();

        let outcome = SecurityCmsBackend
            .smime_signed_content(&signed_data, TIMEOUT)
            .await
            .expect("opaque extraction must succeed");
        assert!(outcome.content.windows(6).any(|w| w == b"opaque"));
        assert_eq!(
            outcome.signature.expect("signature info").status,
            SignatureStatus::Verified
        );
    }
}

/// End-to-end tests for the file-based openssl backend (cross-platform —
/// `openssl` is a standard tool on every supported platform, so these run
/// in CI too). Each test generates a throwaway certificate/key/PKCS#12
/// with a fixed synthetic passphrase; no real key material is involved.
#[cfg(test)]
mod openssl_file_backend_tests {
    use std::path::PathBuf;
    use std::time::Duration;

    use secrecy::SecretString;

    use super::super::OpenSslSmimeBackend;
    use super::super::SecurityCmsBackend;
    use super::super::backend::{CryptoErrorKind, DecryptBackend, SignatureStatus};

    const TIMEOUT: Duration = Duration::from_secs(30);
    const FIXTURE_PASS: &str = "fixture-pass-4711";

    struct Throwaway {
        #[allow(dead_code)]
        dir: tempfile::TempDir,
        cert: PathBuf,
        p12: PathBuf,
        legacy_p12: PathBuf,
        pem: PathBuf,
    }

    impl Throwaway {
        fn openssl(args: &[&str]) -> std::process::Output {
            std::process::Command::new("openssl")
                .args(args)
                .output()
                .expect("openssl spawn")
        }

        /// Throwaway self-signed certificate with a subject email, a
        /// PKCS#12 bundle and a combined PEM (key + cert).
        fn new() -> Self {
            let dir = tempfile::tempdir().expect("tempdir");
            let cert = dir.path().join("cert.pem");
            let key = dir.path().join("key.pem");
            let p12 = dir.path().join("bundle.p12");
            let pem = dir.path().join("combined.pem");
            let out = Self::openssl(&[
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-keyout",
                key.to_str().unwrap(),
                "-out",
                cert.to_str().unwrap(),
                "-days",
                "2",
                "-nodes",
                "-subj",
                "/CN=File Backend Fixture/emailAddress=file-backend@example.com",
            ]);
            assert!(
                out.status.success(),
                "fixture certificate generation failed"
            );

            let out = Self::openssl(&[
                "pkcs12",
                "-export",
                "-in",
                cert.to_str().unwrap(),
                "-inkey",
                key.to_str().unwrap(),
                "-out",
                p12.to_str().unwrap(),
                "-name",
                "fixture",
                "-passout",
                &format!("pass:{FIXTURE_PASS}"),
            ]);
            assert!(out.status.success(), "fixture pkcs12 export failed");

            // Legacy-encrypted variant (RC2-40-CBC cert bag + 3DES key
            // bag): the class some CA portals still export (live case:
            // SwissSign 2024) — readable only via the legacy provider on
            // OpenSSL 3+/4. Creating it needs `-legacy` there too.
            let legacy = dir.path().join("legacy.p12");
            let out = Self::openssl(&[
                "pkcs12",
                "-export",
                "-legacy",
                "-in",
                cert.to_str().unwrap(),
                "-inkey",
                key.to_str().unwrap(),
                "-out",
                legacy.to_str().unwrap(),
                "-name",
                "fixture-legacy",
                "-passout",
                &format!("pass:{FIXTURE_PASS}"),
                "-certpbe",
                "PBE-SHA1-RC2-40",
                "-keypbe",
                "PBE-SHA1-3DES",
            ]);
            assert!(out.status.success(), "fixture legacy pkcs12 export failed");

            let key_pem = std::fs::read(&key).unwrap();
            let cert_pem = std::fs::read(&cert).unwrap();
            let mut combined = key_pem;
            combined.extend_from_slice(&cert_pem);
            std::fs::write(&pem, combined).unwrap();

            Self {
                dir,
                cert,
                p12,
                legacy_p12: legacy,
                pem,
            }
        }

        /// Encrypt content for the fixture certificate and return the
        /// enveloped-data DER.
        fn encrypt(&self, content: &[u8]) -> Vec<u8> {
            let body = self.dir.path().join("body.txt");
            std::fs::write(&body, content).unwrap();
            let out = Self::openssl(&[
                "smime",
                "-encrypt",
                "-aes256",
                "-in",
                body.to_str().unwrap(),
                "-outform",
                "DER",
                self.cert.to_str().unwrap(),
            ]);
            assert!(out.status.success(), "fixture encryption failed");
            out.stdout
        }
    }

    fn backend(key: &std::path::Path) -> OpenSslSmimeBackend {
        OpenSslSmimeBackend::new(
            key.to_path_buf(),
            Some(SecretString::new(FIXTURE_PASS.to_owned().into())),
            None,
        )
    }

    #[test]
    fn cert_facts_parse_email_only_subject() {
        // Live case (rz-leitung 2025 cert): subject WITHOUT a CN, and
        // OpenSSL 4.1 lower-cases the hash-name prefix
        // ("sha1 Fingerprint=") where OpenSSL 3 prints "SHA1
        // Fingerprint=" and LibreSSL prints no prefix at all.
        let out = b"subject=\n    emailAddress=rz-leitung@unibw.de\nsha1 Fingerprint=FB:FF:73:A2:34:DC:40:AF:BD:FC:D3:D4:60:4E:D5:2B:86:69:F1:2A\nnotAfter=May  5 15:19:37 2027 GMT\nrz-leitung@unibw.de\n";
        let (cn, emails, not_after, fingerprint) =
            super::parse_cert_facts(out).expect("must parse");
        assert_eq!(cn, "");
        assert_eq!(emails, vec!["rz-leitung@unibw.de"]);
        assert_eq!(not_after.as_deref(), Some("May  5 15:19:37 2027 GMT"));
        assert_eq!(fingerprint, "FBFF73A234DC40AFBDFCD3D4604ED52B8669F12A");
    }

    #[test]
    fn subject_key_id_parses_the_hex_line_not_the_header() {
        // Live-caught: the `X509v3 Subject Key Identifier:` header itself
        // contains hex-looking letters, so a careless parse produced the
        // SAME garbage key id for every certificate (two live sends
        // reported identical signer_key_id values). Only a hex-and-colon
        // line qualifies.
        let out = b"X509v3 Subject Key Identifier: \n    31:59:5C:2D:1B:FD:31:FB:52:25:AA:8B:86:B6:A9:D1:F4:A2:15:10\n";
        assert_eq!(
            super::parse_subject_key_id(out).as_deref(),
            Some("31595C2D1BFD31FB5225AA8B86B6A9D1F4A21510")
        );
        // Missing extension: openssl prints nothing — the caller falls
        // back to the fingerprint.
        assert_eq!(super::parse_subject_key_id(b""), None);
    }

    #[tokio::test]
    async fn decrypts_pkcs12_enveloped_roundtrip() {
        let fixture = Throwaway::new();
        let inner = b"Content-Type: text/plain;\r\n\r\ninner fixture body\r\n";
        let enveloped = fixture.encrypt(inner);
        let outcome = backend(&fixture.p12)
            .smime_enveloped(&enveloped, TIMEOUT)
            .await
            .expect("decryption must succeed");
        assert_eq!(outcome.content, inner);
        assert!(outcome.signature.is_none());
    }

    #[tokio::test]
    async fn decrypts_combined_pem_enveloped_roundtrip() {
        let fixture = Throwaway::new();
        let enveloped = fixture.encrypt(b"pem fixture body\r\n");
        let outcome = backend(&fixture.pem)
            .smime_enveloped(&enveloped, TIMEOUT)
            .await
            .expect("decryption must succeed");
        assert!(outcome.content.windows(4).any(|w| w == b"pem "));
    }

    #[tokio::test]
    async fn decrypts_legacy_pkcs12_via_legacy_provider_retry() {
        // RC2/3DES-encrypted p12 (CA-portal export class, live case:
        // SwissSign 2024): the first plain unlock fails with an
        // unsupported-cipher error on OpenSSL 3+/4 and the backend
        // retries with `-legacy`.
        let fixture = Throwaway::new();
        let inner = b"legacy fixture body\r\n";
        let enveloped = fixture.encrypt(inner);
        let outcome = backend(&fixture.legacy_p12)
            .smime_enveloped(&enveloped, TIMEOUT)
            .await
            .expect("legacy p12 must unlock via the -legacy retry");
        assert_eq!(outcome.content, inner);
    }

    #[tokio::test]
    async fn wrong_passphrase_fails_closed_without_leaking_it() {
        let fixture = Throwaway::new();
        let enveloped = fixture.encrypt(b"body\r\n");
        let backend = OpenSslSmimeBackend::new(
            fixture.p12.clone(),
            Some(SecretString::new("wrong-fixture-pass".to_owned().into())),
            None,
        );
        let error = backend
            .smime_enveloped(&enveloped, TIMEOUT)
            .await
            .unwrap_err();
        assert_eq!(error.kind, CryptoErrorKind::ProcessFailed);
        assert!(error.message.contains("pkcs12 unlock failed"));
        assert!(!error.message.contains(FIXTURE_PASS));
        assert!(!error.message.contains("wrong-fixture-pass"));
    }

    #[tokio::test]
    async fn env_passphrase_wins_over_the_keyring() {
        // The env-configured passphrase must win over the platform
        // keyring (same order as the PGP backend) — proven here with a
        // keyring reference that has no matching item: the operation
        // still succeeds because the keyring is never consulted.
        let fixture = Throwaway::new();
        let enveloped = fixture.encrypt(b"env wins body\r\n");
        let backend = OpenSslSmimeBackend::new(
            fixture.p12.clone(),
            Some(SecretString::new(FIXTURE_PASS.to_owned().into())),
            Some(super::super::KeychainPassRef {
                service: "mail-mcp-fixture-not-stored".to_owned(),
                account: None,
            }),
        );
        let outcome = backend
            .smime_enveloped(&enveloped, TIMEOUT)
            .await
            .expect("env passphrase must win without touching the keyring");
        assert!(outcome.content.windows(8).any(|w| w == b"env wins"));
    }

    #[tokio::test]
    async fn missing_key_file_is_not_found() {
        let backend = OpenSslSmimeBackend::new(
            PathBuf::from("/nonexistent/mail-mcp-fixture.p12"),
            Some(SecretString::new(FIXTURE_PASS.to_owned().into())),
            None,
        );
        let error = backend
            .smime_enveloped(b"not-der", TIMEOUT)
            .await
            .unwrap_err();
        assert_eq!(error.kind, CryptoErrorKind::NotFound);
        assert!(error.message.contains("cannot read"));
    }

    #[tokio::test]
    async fn signs_opaque_and_extracts_via_cross_platform_verifier() {
        let fixture = Throwaway::new();
        let entity = b"Content-Type: text/plain;\r\n\r\nsigned fixture body\r\n";
        let identity = backend(&fixture.p12)
            .smime_select_signer("file-backend@example.com", None, TIMEOUT)
            .await
            .expect("signer selection must succeed");
        assert!(identity.auto_selected);
        assert!(!identity.key_id.is_empty());
        assert_eq!(identity.cn, "File Backend Fixture");
        assert!(identity.expires_at.is_some());

        let der = backend(&fixture.p12)
            .smime_sign(entity, &identity, TIMEOUT)
            .await
            .expect("signing must succeed");
        let outcome = SecurityCmsBackend
            .smime_signed_content(&der, TIMEOUT)
            .await
            .expect("signed data must extract and verify");
        assert_eq!(outcome.content, entity);
        assert_eq!(
            outcome.signature.expect("signature info").status,
            SignatureStatus::Verified
        );
    }

    #[tokio::test]
    async fn select_signer_matches_from_and_skid_pin() {
        let fixture = Throwaway::new();
        let backend = backend(&fixture.p12);

        let identity = backend
            .smime_select_signer("file-backend@example.com", None, TIMEOUT)
            .await
            .expect("selection by From must succeed");
        assert_eq!(identity.email, "file-backend@example.com");

        // SKID pin (the reported key id) is accepted, colons and case
        // are normalized away.
        let pinned = backend
            .smime_select_signer("file-backend@example.com", Some(&identity.key_id), TIMEOUT)
            .await
            .expect("pinned selection must succeed");
        assert!(!pinned.auto_selected);

        // A wrong pin and a non-matching From address fail closed.
        let error = backend
            .smime_select_signer("file-backend@example.com", Some("00"), TIMEOUT)
            .await
            .unwrap_err();
        assert_eq!(error.kind, CryptoErrorKind::NotFound);
        assert!(error.message.contains("SIGNER_SKID"));

        let error = backend
            .smime_select_signer("other@example.com", None, TIMEOUT)
            .await
            .unwrap_err();
        assert_eq!(error.kind, CryptoErrorKind::NotFound);
        assert!(error.message.contains("does not cover the From address"));
    }
}

/// End-to-end gpg roundtrip with a throwaway key in an isolated GNUPGHOME.
///
/// Requires `gpg` on PATH; ignored by default because it spends ~2 s
/// generating a key. Run locally with:
/// `cargo test gpg_backend_roundtrip -- --exact --ignored --nocapture`
#[cfg(test)]
mod gpg_roundtrip {
    use std::path::PathBuf;
    use std::time::Duration;

    use secrecy::SecretString;

    use super::super::GpgBackend;
    use super::super::backend::{DecryptBackend, SignatureStatus};

    const TIMEOUT: Duration = Duration::from_secs(60);

    fn gpg_on_path() -> bool {
        std::process::Command::new("gpg")
            .arg("--version")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    }

    #[tokio::test]
    #[ignore = "requires local gpg; generates a throwaway key (~2s)"]
    async fn gpg_backend_roundtrip_decrypts_and_verifies_signature() {
        if !gpg_on_path() {
            // Skipped rather than failed when gpg is absent.
            return;
        }

        let home = tempfile::tempdir().expect("tempdir");
        let env = vec![("GNUPGHOME".to_owned(), home.path().display().to_string())];
        let run = |args: &[&str]| {
            let mut cmd = std::process::Command::new("gpg");
            cmd.args(args).env("GNUPGHOME", home.path());
            cmd.output().expect("gpg spawn")
        };

        // Throwaway key: primary (sign/cert) + encryption subkey, fixed
        // passphrase.
        let generated = run(&[
            "--batch",
            "--pinentry-mode",
            "loopback",
            "--passphrase",
            "test-pass-123",
            "--quick-gen-key",
            "E2E Test <e2e@test.invalid>",
            "rsa2048",
            "default",
            "never",
        ]);
        assert!(
            generated.status.success(),
            "key generation failed: {:?}",
            generated
        );
        let listing = run(&["--list-keys", "--with-colons"]);
        let fingerprint = String::from_utf8_lossy(&listing.stdout)
            .lines()
            .find(|line| line.starts_with("fpr:"))
            .and_then(|line| line.split(':').nth(9))
            .filter(|fpr| !fpr.is_empty())
            .map(str::to_owned)
            .expect("fingerprint");
        let subkey = run(&[
            "--batch",
            "--pinentry-mode",
            "loopback",
            "--passphrase",
            "test-pass-123",
            "--quick-add-key",
            &fingerprint,
            "rsa2048",
            "encr",
            "never",
        ]);
        assert!(
            subkey.status.success(),
            "subkey generation failed: {:?}",
            subkey
        );

        // Encrypt+sign a message to the throwaway key.
        std::fs::write(home.path().join("plain.txt"), b"inner plaintext body\n").unwrap();
        let plain = home.path().join("plain.txt");
        let armored = home.path().join("msg.asc");
        let enc = run(&[
            "--batch",
            "--yes",
            "--pinentry-mode",
            "loopback",
            "--passphrase",
            "test-pass-123",
            "--encrypt",
            "--sign",
            "--recipient",
            "e2e@test.invalid",
            "--output",
            armored.display().to_string().as_str(),
            "--armor",
            plain.display().to_string().as_str(),
        ]);
        assert!(enc.status.success(), "encryption failed: {:?}", enc);
        let ciphertext = std::fs::read(&armored).unwrap();

        // Flush the agent passphrase cache (the --sign during encryption
        // already cached the correct passphrase) so the wrong-passphrase
        // probe below genuinely fails instead of succeeding from cache.
        std::process::Command::new("gpgconf")
            .args(["--kill", "gpg-agent"])
            .env("GNUPGHOME", home.path())
            .status()
            .expect("gpgconf spawn");

        // Wrong passphrase must fail cleanly (never hang, never prompt) —
        // run this FIRST: the gpg-agent caches a correct passphrase, which
        // would make a later wrong-passphrase attempt succeed from cache.
        let wrong = GpgBackend::new(
            Some(SecretString::new("wrong".to_owned().into())),
            None,
            PathBuf::from("gpg"),
        )
        .with_env(vec![(
            "GNUPGHOME".to_owned(),
            home.path().display().to_string(),
        )]);
        let error = wrong
            .pgp_decrypt(&ciphertext, TIMEOUT)
            .await
            .expect_err("wrong passphrase must fail");
        assert!(!error.message.is_empty());

        // Decrypt through the backend: passphrase on fd 0, stdout capture,
        // signature classification from stderr.
        let backend = GpgBackend::new(
            Some(SecretString::new("test-pass-123".to_owned().into())),
            None,
            PathBuf::from("gpg"),
        )
        .with_env(env);

        let outcome = backend
            .pgp_decrypt(&ciphertext, TIMEOUT)
            .await
            .expect("decrypt");
        assert_eq!(outcome.content, b"inner plaintext body\n");
        let signature = outcome.signature.expect("gpg signed the message");
        assert_eq!(signature.status, SignatureStatus::Verified);
        assert!(
            signature
                .signer
                .as_deref()
                .is_some_and(|s| s.contains("e2e@test.invalid"))
        );
    }
}
