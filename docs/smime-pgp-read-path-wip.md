# WIP: Transparent S/MIME + PGP read-path decryption

> **WORK IN PROGRESS — not for upstream.** This branch is an in-progress
> feature branch on the fork. Do not open a PR against
> `tecnologicachile/mail-mcp` until the checklist below is complete
> (platform parity is a hard precondition — see the roadmap). Remove this
> file before any upstream PR.

## What this branch adds (opt-in, presence-gated)

When an account sets `MAIL_SMIME_<ID>_ENABLED` / `MAIL_PGP_<ID>_ENABLED`:

- `imap_get_message` transparently decrypts/digests detected crypto
  structures and returns the message as if it had never been encrypted
  (Apple-Mail semantics), plus a `crypto` metadata block:
  `{scheme, encrypted, decrypted, signed?, verified?, signer_cn?,
  signer_email?, failure_reason?, original_part_id, inner_part_prefix}`.
- `imap_get_attachment` resolves attachment parts inside decrypted content
  (`d`-prefixed part ids, e.g. `d1.2`).
- Failures are fail-open: the original view plus a bounded
  `failure_reason`; decryption never fails a tool call.
- **Inert without config:** no crypto code path, no subprocess, unchanged
  tool schema (37 tools), byte-identical responses — covered by tests.

Without any `MAIL_SMIME_*` / `MAIL_PGP_*` settings the build behaves
exactly like `main`.

## Status (updated as work progresses)

| Area | State |
|---|---|
| S/MIME enveloped-data decrypt (macOS `security cms -D`, keychain identity) | ✅ live-verified 22.11. (CipherMail/Proxmox gateway mail) |
| PGP/MIME + inline decrypt (`gpg`, passphrase on stdin fd 0) | ✅ live-verified 22.11. (ProtonMail application mail incl. inner attachments) |
| ProtonMail flat-sibling PGP/MIME detection (no RFC-3156 wrapper) | ✅ live-found + fixed |
| gpg signature classification (Good/BAD/can't-check) | ✅ live-verified |
| Opaque `signed-data` content extraction + signature verification (`openssl smime -verify`) | ✅ live-verified 22.11. (own opaque-signed sent mail: extracted + `verified: true`) |
| Clear-signed `multipart/signed` detection + verification (whole raw message, no byte reconstruction) | ✅ fixture-verified (canonical openssl-signed mails) + live in sign-then-envelop inner |
| Sign-then-envelop inner signature (Ruhl "double layer") | ✅ live-verified 22.11. (`decrypted+signed+verified` all true on real incoming mail) |
| **Outgoing S/MIME signing (phase 2a)** — `smtp_send/reply/forward` gain `smime_sign`, opaque SHA-256 via `security cms -S`, Apple-Mail structure (`send_signed.py` reference layout) | ✅ implemented 28.11., keychain roundtrip live-verified (auto-selection → sign → byte-identical extract) |
| Signer auto-selection (From-address match + private key, latest not-expired wins) + `MAIL_SMIME_<ID>_SIGNER_SKID` pin | ✅ implemented 28.11. (real-world fix included: OpenSSL ≥3 prints `SHA1 Fingerprint=…`, and `security cms -Z` needs the SUBJECT KEY ID, not the cert SHA-1 — two different hashes, now handled explicitly) |
| Signer cert/trust-chain validation (macOS keychain `verify-certificate`) | ⬜ planned (digest validity only for now) |
| **Outgoing signing LIVE (28.11.)** | ✅ full loop: signed send work→default (`smime_sign: true`, crypto block with signer/SKID/expiry), received transparent `verified: true`, sent-copy reads back — two more live bugs fixed on the way (lettre folds Content-Type headers + LF endings; OpenSSL ≥3 fingerprint prefix; `security cms -Z` needs the SUBJECT KEY ID, not the cert SHA-1) |
| `text/calendar` invitations (28.11.) | ✅ structured `calendar` block (method/summary/dtstart/dtend/location/organizer/uid, folded lines, TZID kept); empty alternative parts no longer block content — live-verified on a previously invisible save-the-date mail |
| Anti-"empty mail" guidance (25.12.) | ✅ content-aware `imap_get_message` envelope summary (names calendar/crypto/HTML/attachments as the content carrier when body_text is empty) + tool description + schema field docs + tool-contract entry — agents stopped inspecting the structured objects and reported invitation mails as empty |
| **Cutover (28.11.)** | ✅ `MAIL_SMIME_<ID>_SIGN_DEFAULT=true` on all five accounts (old binaries ignore the keys silently — safe until each machine updates) |
| Platform capability downgrade (28.11.) | ✅ default-signing downgrades to unsigned on platforms without a signer backend (Linux until 1.5) — sending never breaks; explicit `smime_sign: true` still fails closed; one-time startup warning |
| **Linux backend (step 1.5, 28.11.)** — `OpenSslSmimeBackend`: enveloped decrypt + signer selection + opaque SHA-256 signing via `openssl smime` on file-based key material (`MAIL_SMIME_<ID>_KEY` PKCS#12/PEM; passphrase from `MAIL_SMIME_<ID>_PASS` or platform keyring `MAIL_SMIME_<ID>_PASS_KEYCHAIN_SERVICE` — env wins; child-env `-passin env:...`, never argv; p12 unlocked once, cached in memory; 0600 temp files per invocation) | ✅ **live-verified 29.11. (Nova)**: real Ruhl sign-then-envelop mail decrypts transparent (`decrypted+signed+verified` all true — identical to macOS); signed sends work→default (explicit) and default→work (SIGN_DEFAULT, SwissSign legacy-p12 via `-legacy`), both received `verified: true` |
| Outgoing S/MIME encryption (phase 2b: enveloped-data, recipient certs) | ✅ implemented 25.12.: `smime_encrypt` on `smtp_send/reply/forward`, sign-then-envelop composition, AES-256 via `openssl smime -encrypt -binary` (cross-platform, public-key only). Recipient certs: macOS keychain first (`security find-certificate -a -e`, most current match wins), then harvest store (`MAIL_SMIME_CERT_STORE_DIR`, `~/.mail-mcp/smime-certs/` default; harvest is AUTOMATIC in the S/MIME-enabled read path, `HARVEST_CERTS=false` opts out; ONE server-wide pool shared by all accounts). **The sender is always an encryption recipient** (sent copy stays readable; own key material first via `smime_own_cert`, then the store). **LIVE-VERIFIED 25.12. evening, two loops**: work↔rzleitung (Mail 1 sign+envelop → transparent decrypt+verified on read → harvest; Mail 2 reply back, sender-first recipients, decrypt+verified, harvest — both certs in the store, both the valid ones despite expired keychain predecessors); work↔default cross-provider (Mail 4 work→privat delivered+decrypt+verified, sent copy on BOTH accounts readable — the sender-encryption proof; Mail 3 privat→work sent, sent copy readable, inbound delayed by greylisting). Two live-found bugs fixed on the way: `security find-certificate` needs `-a` (first match can be an expired predecessor), and replies to bracket-only From addresses (`<a@b>`, lettre's own serialization without FROM_NAME) failed lettre validation. Fail-closed verified by tests (sender-missing and recipient-missing branches named separately). The old "Lektion 1+2 tests" roadmap note was replaced by the roundtrip test (dual decrypt: recipient + sender). | Harvest is AUTOMATIC in the S/MIME-enabled read path since 25.12. evening (`HARVEST_CERTS=false` opts out) — correspondents read only via mail-mcp never reach the macOS keychain, the store closes that gap. The old "Lektion 1+2 tests" roadmap note was replaced by that roundtrip. |
| Signer cert/trust-chain validation (macOS keychain `verify-certificate`) | ⬜ planned (digest validity only for now) |
| Upstream design issue / PR | ⬜ only after macOS + Linux both work |

Signature-verification semantics: `verified: true` means the **signature
digest is valid** (`openssl smime -verify -noverify` for S/MIME — computed
over the whole raw message for clear-signed mail; over the embedded content
for opaque signed-data; gpg for PGP). Certificate chain/trust is NOT
validated yet (`-noverify`) — that is a separate, planned step. `verified:
null` = present but not determinable (e.g. unknown PGP signer key, or an
operational verification error, reported via `failure_reason`).

## Design (the seam for later phases)

- `src/crypto/backend.rs` — `DecryptBackend` trait. Step-1 backends are
  subprocesses (`security cms` for macOS keychain decryption, `gpg` for
  PGP, `openssl smime` for signature verification — the latter is already
  cross-platform). A native-Rust backend (`cryptographic-message-syntax` /
  `sequoia-openpgp`) later implements the same trait.
- `src/crypto/detect.rs` — pure structure detection, no IO, runs on every
  platform (fixture-tested).
- `src/crypto/mod.rs` — config discovery, orchestration, bounded in-memory
  cache for decrypted content (TTL 600 s, max 16 entries).
- Env vars: `MAIL_SMIME_<ID>_ENABLED`, `MAIL_PGP_<ID>_ENABLED`,
  `MAIL_PGP_<ID>_PASS` / `MAIL_PGP_<ID>_PASS_KEYCHAIN_SERVICE` /
  `_PASS_KEYCHAIN_ACCOUNT`, `MAIL_PGP_<ID>_GPG_BIN`,
  `MAIL_CRYPTO_TIMEOUT_MS` (default 30 000). Step 1.5 adds the
  file-based S/MIME backend: `MAIL_SMIME_<ID>_KEY` (PKCS#12 or PEM with
  key + certificate — selects the `openssl smime` backend for the
  account on any platform) and its passphrase sources
  `MAIL_SMIME_<ID>_PASS` (env) or `MAIL_SMIME_<ID>_PASS_KEYCHAIN_SERVICE`
  / `_ACCOUNT` (platform keyring: macOS keychain / Linux secret service
  via `secret-tool`; env wins) — injected into the openssl child
  environment, referenced via `-passin env:...`, never argv/log.

## Verification log (keep appending)

- 22.11. (Sirius): full matrix live — S/MIME CipherMail mail transparent
  decrypt; PGP/MIME ProtonMail application mail transparent decrypt with
  all six inner attachments downloadable via `d`-prefixed part ids;
  plaintext mails unchanged (no `crypto` field); tool schema unchanged.
  Two real-world fixes resulted (ProtonMail flat siblings; gpg nonzero
  exit with valid plaintext when the signer key is unknown).
- 22.11.: rebased onto upstream v0.7.1 (base `7fb7267`), validation green
  (fmt, clippy `-D warnings`, full test suite).
- 28.11.: rebased onto upstream v0.7.2 (MAIL_DOTENV/MAIL_UPDATE_CHECK
  opt-outs; three small conflicts resolved). Live-found and fixed: some
  Ruhl sign-then-envelop mails showed `decrypted+verified` all true but an
  EMPTY body — the decrypted content was a single-part `text/markdown`
  body, which general body extraction skipped (not crypto-specific; fixed
  in `src/mime.rs` for all `text/*` bodies, upstream-relevant on its own).
- 22.11.: signature verification added (`openssl smime -verify -noverify`)
  and live-verified: own opaque-signed sent mail extracts + `verified:
  true`; real incoming Ruhl sign-then-envelop mail reports
  `decrypted+signed+verified` all true. Clear-signed verification runs
  over the whole raw message (byte reconstruction of the signed part is
  the classic trailing-CRLF pitfall — canonical openssl-signed fixture
  mails verify; tampered ones report `verified: false`).
- 28.11. (Nova/Linux): step 1.5 — `OpenSslSmimeBackend` implemented and
  fixture-tested cross-platform. Real bug caught by the fixture tests:
  `openssl smime -decrypt` on the detected payload (raw CMS DER) needs
  `-inform DER` — without it openssl tries to parse a MIME content type
  and fails ("no content type"); `security cms -D` accepts raw DER
  directly, which is why the macOS path never hit this. Also fixed two
  pre-existing Linux-only clippy lints in the cfg-gated blocks
  (`needless_return` — invisible on macOS where the blocks vanish).
  Keyring parity added same day (user security review): the
  `*_PASS_KEYCHAIN_SERVICE` lookup is now cross-platform (macOS
  `security find-generic-password` / Linux `secret-tool lookup service
  <name>`, GNOME Keyring — encrypted at rest, auto-unlocked at login) —
  keeps passphrases OFF plaintext env files on Linux; the pre-existing
  global `MAIL_PGP_WORK_PASS_KEYCHAIN_SERVICE` now works on Linux
  unchanged. env-pass wins over the keyring (tested hermetically).
- 29.11. (Nova/Linux): **step 1.5 LIVE-VERIFIED.** Read path: real Ruhl
  sign-then-envelop mail (rzleitung INBOX) decrypts transparent,
  `decrypted+signed+verified` all true — identical to the macOS result.
  Write path: signed send work→default (explicit `smime_sign: true`,
  signer "Arno Wacker", SHA-256 opaque) and default→work (SIGN_DEFAULT
  config path, SwissSign legacy p12 unlocked via the `-legacy` retry) —
  both received `verified: true`. SKID cross-check: the work cert
  reports `5A5628E4…`, the same subject key id the macOS live test
  documented. Four live-found bugs fixed on the way (each with a
  regression test): the env suffix filter dropped the new
  `MAIL_SMIME_*_KEY/PASS*` keys before config load (unit tests built
  Settings directly and bypassed it); `parse_cert_facts` demanded a CN
  (the rzleitung 2025 cert has an email-only subject); subject
  attribute lines (`emailAddress=…`) were collected as addresses; the
  SKID parser read the extension header instead of the hex line (every
  cert reported the same garbage key id). Passphrases live in the GNOME
  Keyring (secret-tool), no plaintext env files.
- 28.12. (Nova/Linux): **branch compiles on non-macOS again** — the
  phase-2b `keychain_recipient_cert` call in `recipient_cert_impl` is
  guarded by a runtime `cfg!` while the function itself is
  `#[cfg(target_os = "macos")]`, so every non-macOS build failed with
  E0425 (invisible on the macOS dev machine that produced phase 2b).
  Fixed with a non-macOS stub returning `Ok(None)` (the `cfg!` guard
  short-circuits before it can run; the harvest store stays the only
  recipient-cert source on those platforms; macOS path untouched) and
  `cfg_attr(allow(dead_code))` on the three keychain-only helpers,
  mirroring the established `parse_identity_listing` pattern. No
  behavior change; compile-time fix, regression guard is any Linux
  build. Validated on Nova: fmt clean, clippy --all-targets clean,
  318 tests green.

## Living tracker

Fine-grained decisions, gotchas, and session history live in the private
`mail-triage` repo (`tasks/mail-mcp-smime-pgp-integration.md`,
git.unibw.de) — this file tracks only the branch-level status.
