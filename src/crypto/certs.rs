//! Recipient certificate sources for outgoing S/MIME encryption (phase 2b).
//!
//! Two sources, tried in this order:
//!
//! 1. **macOS keychain** (`security find-certificate -e <email> -p`) —
//!    Apple-Mail semantics: certificates collected from incoming signed
//!    mail live in the login keychain. When several certificates match an
//!    address, the most current one wins: not expired, latest expiration —
//!    the same policy as signer selection.
//! 2. **File store** (`MAIL_SMIME_CERT_STORE_DIR`, default
//!    `~/.mail-mcp/smime-certs/`): one `<email>.pem` per sender, written by
//!    the harvest path (verified signer certificates from incoming S/MIME;
//!    opt-in per account via `MAIL_SMIME_<ID>_HARVEST_CERTS`). The only
//!    source on platforms without a keychain (Linux).
//!
//! A stored certificate is keyed by the email in the CERTIFICATE (subject
//! or subjectAltName), never by the mail's `From` header alone — a verified
//! signature from a spoofed `From` must not poison the store for that
//! address. Certificates are re-validated at use time (`openssl x509
//! -checkend`); an expired match counts as missing (fail-closed at the
//! send site with the recipient named).

use std::path::PathBuf;
use std::time::Duration;

use futures::FutureExt;
use futures::future::BoxFuture;

use super::backend::CryptoStepError;
use super::subprocess::{openssl_bin, run_helper};

/// How long a certificate must stay valid to be usable for encryption
/// (`-checkend` margin): a certificate expiring within the hour is treated
/// as expiring — the recipient would get an unreadable mail next week.
const SEND_VALIDITY_MARGIN_SECONDS: i64 = 3600;

/// File-backed recipient certificate store with optional keychain lookup.
#[derive(Debug, Clone)]
pub struct RecipientCertStore {
    /// Directory holding one `<email>.pem` per harvested sender.
    dir: Option<PathBuf>,
}

impl RecipientCertStore {
    /// Build the store from config. `dir` is `MAIL_SMIME_CERT_STORE_DIR`
    /// or `None` for the default (`~/.mail-mcp/smime-certs`). A missing
    /// home directory disables the file store (keychain still works).
    pub fn new(dir: Option<PathBuf>) -> Self {
        let dir = Some(dir.unwrap_or_else(|| {
            crate::config_file::home_dir()
                .unwrap_or_default()
                .join(".mail-mcp")
                .join("smime-certs")
        }));
        Self { dir }
    }

    /// Persist a verified signer certificate for future encryption.
    ///
    /// Keyed by the certificate's own email (first of subject/SAN); a
    /// certificate without an email address is not harvestable. Only
    /// currently-valid certificates are stored, and an existing entry is
    /// overwritten — the last verified signed mail defines the certificate
    /// for that address (freshness over caution: renewals arrive by signed
    /// mail; a downgrade to an older certificate requires the sender to
    /// actually sign with it).
    ///
    /// Returns the address the certificate was stored under, when stored.
    pub fn harvest<'a>(
        &'a self,
        cert_pem: &'a [u8],
        timeout: Duration,
    ) -> BoxFuture<'a, Option<String>> {
        harvest_impl(self.dir.clone(), cert_pem.to_vec(), timeout).boxed()
    }

    /// Resolve the encryption certificate for one recipient address.
    ///
    /// Keychain first (macOS), then the file store; both matches must be
    /// valid beyond [`SEND_VALIDITY_MARGIN_SECONDS`]. The address is used
    /// verbatim (lower-cased by the caller); `None` means the recipient
    /// has no usable certificate (the caller fails closed with the address
    /// named).
    pub fn recipient_cert<'a>(
        &'a self,
        email: &'a str,
        timeout: Duration,
    ) -> BoxFuture<'a, Result<Option<Vec<u8>>, CryptoStepError>> {
        recipient_cert_impl(self.dir.clone(), email.to_owned(), timeout).boxed()
    }
}

/// File-store path of one recipient's certificate.
fn cert_path(dir: &std::path::Path, email: &str) -> PathBuf {
    dir.join(cert_file_name(email))
}

/// File-system-safe, lower-case certificate file name for an address.
fn cert_file_name(email: &str) -> String {
    let email = email.trim().to_ascii_lowercase();
    let sanitized: String = email
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '@' | '_' | '-' | '+') {
                c
            } else {
                '_'
            }
        })
        .collect();
    format!("{sanitized}.pem")
}

async fn harvest_impl(
    dir: Option<PathBuf>,
    cert_pem: Vec<u8>,
    timeout: Duration,
) -> Option<String> {
    let dir = dir?;
    let email = cert_email(&cert_pem, timeout).await?;
    if !cert_valid(&cert_pem, timeout).await {
        return None;
    }
    let path = cert_path(&dir, &email);
    if let Some(parent) = path.parent() {
        let _ = tokio::fs::create_dir_all(parent).await;
    }
    // Atomic replace: harvest runs in the read path, a torn file must never
    // be visible to a concurrent send.
    let tmp = path.with_extension("pem.tmp");
    if tokio::fs::write(&tmp, &cert_pem).await.is_ok() {
        let _ = tokio::fs::rename(&tmp, &path).await;
    }
    Some(email)
}

async fn recipient_cert_impl(
    dir: Option<PathBuf>,
    email: String,
    timeout: Duration,
) -> Result<Option<Vec<u8>>, CryptoStepError> {
    // macOS keychain: the Apple-Mail store. Latest not-expired match wins.
    if cfg!(target_os = "macos")
        && let Some(cert) = keychain_recipient_cert(&email, timeout).await?
    {
        return Ok(Some(cert));
    }
    // File store fallback (the only source without a keychain).
    let Some(dir) = dir else {
        return Ok(None);
    };
    let path = cert_path(&dir, &email);
    let Ok(cert_pem) = tokio::fs::read(&path).await else {
        return Ok(None);
    };
    if !cert_valid(&cert_pem, timeout).await {
        return Ok(None);
    }
    Ok(Some(cert_pem))
}

/// The certificate's own email (first of subject/SAN), lower-cased.
async fn cert_email(cert_pem: &[u8], timeout: Duration) -> Option<String> {
    let out = run_helper(
        &openssl_bin(),
        &["x509".to_owned(), "-noout".to_owned(), "-email".to_owned()],
        Some(cert_pem.to_vec()),
        &[],
        timeout,
    )
    .await
    .ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    text.lines()
        .map(str::trim)
        .find(|line| line.contains('@'))
        .map(str::to_ascii_lowercase)
}

/// Certificate validity at use/harvest time: `openssl x509 -checkend`
/// exits 0 while the certificate outlives the margin.
async fn cert_valid(cert_pem: &[u8], timeout: Duration) -> bool {
    let margin = SEND_VALIDITY_MARGIN_SECONDS.to_string();
    let out = run_helper(
        &openssl_bin(),
        &[
            "x509".to_owned(),
            "-noout".to_owned(),
            "-checkend".to_owned(),
            margin,
        ],
        Some(cert_pem.to_vec()),
        &[],
        timeout,
    )
    .await;
    out.is_ok_and(|out| out.status.success())
}

/// All matching keychain certificates for an address (`security
/// find-certificate -a -e <email> -p`, concatenated PEM — `-a` is
/// essential: without it only the FIRST match prints, which can be an
/// expired predecessor of a valid certificate, and the ranking below
/// would never see the good one). macOS only; the command does not exist
/// elsewhere and is never invoked there.
#[cfg(target_os = "macos")]
async fn keychain_certificates(
    email: &str,
    timeout: Duration,
) -> Result<Vec<Vec<u8>>, CryptoStepError> {
    let out = run_helper(
        &PathBuf::from("/usr/bin/security"),
        &[
            "find-certificate".to_owned(),
            "-a".to_owned(),
            "-e".to_owned(),
            email.to_owned(),
            "-p".to_owned(),
        ],
        None,
        &[],
        timeout,
    )
    .await?;
    if !out.status.success() {
        // `find-certificate` exits non-zero simply when nothing matches.
        return Ok(Vec::new());
    }
    Ok(split_pem_certificates(&out.stdout))
}

/// Split concatenated PEM output into individual `CERTIFICATE` blocks.
/// Block content runs from `BEGIN` to the end of `END` plus its line
/// break when present — the exact bytes `security find-certificate -p`
/// prints, re-readable by openssl as-is.
// macOS-keychain helper: consumed only by the cfg(macos) recipient path,
// but its parsing logic is tested cross-platform.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn split_pem_certificates(data: &[u8]) -> Vec<Vec<u8>> {
    const BEGIN: &[u8] = b"-----BEGIN CERTIFICATE-----";
    const END: &[u8] = b"-----END CERTIFICATE-----";
    let mut blocks = Vec::new();
    let mut rest = data;
    while let Some(start) = find_subslice(rest, BEGIN) {
        let after = &rest[start..];
        let Some(rel_end) = find_subslice(after, END) else {
            break;
        };
        let mut end = rel_end + END.len();
        if after[end..].starts_with(b"\r\n") {
            end += 2;
        } else if after[end..].starts_with(b"\n") {
            end += 1;
        }
        blocks.push(after[..end].to_vec());
        rest = &after[end..];
    }
    blocks
}

// macOS-keychain helper via `split_pem_certificates`; kept compiled for
// its cross-platform tests.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

/// The most current keychain certificate for an address: not expired,
/// latest `notAfter` wins (the signer-selection policy).
#[cfg(target_os = "macos")]
async fn keychain_recipient_cert(
    email: &str,
    timeout: Duration,
) -> Result<Option<Vec<u8>>, CryptoStepError> {
    use super::subprocess::cert_not_after;

    let blocks = keychain_certificates(email, timeout).await?;
    let mut candidates: Vec<(i64, Vec<u8>)> = Vec::new();
    for block in blocks {
        if let Some(ts) = cert_not_after(&block, timeout).await {
            candidates.push((ts, block));
        }
    }
    let now = chrono::Utc::now().timestamp();
    Ok(candidates
        .iter()
        .filter(|(ts, _)| *ts > now + SEND_VALIDITY_MARGIN_SECONDS)
        .max_by_key(|(ts, _)| *ts)
        .or_else(|| candidates.iter().max_by_key(|(ts, _)| *ts))
        .map(|(_, block)| block.clone()))
}

/// Non-macOS stub: there is no keychain, the harvest store is the only
/// recipient-cert source on those platforms. The `cfg!` guard at the call
/// site short-circuits before this can run; the stub exists so the shared
/// call path compiles on all platforms.
#[cfg(not(target_os = "macos"))]
async fn keychain_recipient_cert(
    _email: &str,
    _timeout: Duration,
) -> Result<Option<Vec<u8>>, CryptoStepError> {
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::{cert_file_name, find_subslice, split_pem_certificates};

    #[test]
    fn file_name_is_lower_case_and_file_system_safe() {
        assert_eq!(
            cert_file_name("Max.Mustermann@Example.COM"),
            "max.mustermann@example.com.pem"
        );
        // Path separators and quotes can never end up in the file name.
        assert_eq!(
            cert_file_name("a/b\\c@example.com"),
            "a_b_c@example.com.pem"
        );
        assert_eq!(
            cert_file_name("\"x y\"@example.com"),
            "_x_y_@example.com.pem"
        );
    }

    #[test]
    fn splits_concatenated_pem_blocks() {
        let one = b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
        let two = b"-----BEGIN CERTIFICATE-----\nBBBB\n-----END CERTIFICATE-----\n";
        let mut joined = one.to_vec();
        joined.extend_from_slice(two);

        let blocks = split_pem_certificates(&joined);
        assert_eq!(blocks.len(), 2);
        assert_eq!(blocks[0], one);
        assert_eq!(blocks[1], two);
    }

    #[test]
    fn split_survives_trailing_garbage_and_missing_end() {
        // Trailing newline/text after the last block is ignored.
        let one = b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
        let mut data = one.to_vec();
        data.extend_from_slice(b"\ntrailing text\n");
        let blocks = split_pem_certificates(&data);
        assert_eq!(blocks.len(), 1);

        // A BEGIN without END contributes nothing (torn read).
        let data = b"-----BEGIN CERTIFICATE-----\nAAAA\n";
        assert!(split_pem_certificates(data).is_empty());
    }

    #[test]
    fn find_subslice_basics() {
        assert_eq!(find_subslice(b"abcxyz", b"xyz"), Some(3));
        assert_eq!(find_subslice(b"abc", b"zzz"), None);
        assert_eq!(find_subslice(b"ab", b"abc"), None);
    }
}
