# MCP Tool Contract

This document defines the first build artifact for `mail-mcp`: the server-facing MCP contract.
It is the source of truth for tool names, input/output shapes, validation bounds, and safety rules.

## Design Decisions

- Transport: stdio by default; opt-in streamable HTTP has no built-in authentication. See [remote HTTP transport](advanced-configuration.md#remote-http-transport).
- Auth/config: TOML configuration with process environment overrides; environment-only setup remains supported. See the [configuration reference](advanced-configuration.md#toml-configuration).
- Message locator: stable `message_id` format `imap:{account_id}:{mailbox}:{uidvalidity}:{uid}`.
- Destructive/write operations: disabled by default and explicitly gated.
- Tool annotations: every tool declares `readOnlyHint`, `destructiveHint`, `idempotentHint` and `openWorldHint`; a test fails if a tool is missing one, or if a read-only tool claims to be destructive or non-idempotent.
- Send gate: every tool that sends mail (`smtp_send_message`, `smtp_reply_message`, `smtp_forward_message`, `graph_send_message`, `ews_send_message`, `draft_send`) refuses unless `MAIL_SMTP_WRITE_ENABLED=true`; a test checks all six.
- Output style: concise summaries with bounded structured data.
- Compatibility: no backward compatibility requirement with earlier implementations.

## Shared Input Types

### `account_id`

- Type: string
- Pattern: `^[A-Za-z0-9_-]{1,64}$`
- Default: `"default"`

### `mailbox`

- Type: string
- Length: 1..256

### `message_id`

- Type: string
- Format: `imap:{account_id}:{mailbox}:{uidvalidity}:{uid}`
- Validation rules:
  - Prefix must be `imap`.
  - `uidvalidity` and `uid` must be non-negative integers.
  - Parsed `account_id` must match requested account.

### `limit`

- Type: integer
- Range: 1..50
- Default: 10

## Shared Output Envelope

All tools return:

```json
{
  "summary": "human-readable one-line outcome",
  "data": {},
  "meta": {
    "now_utc": "ISO-8601 UTC timestamp",
    "duration_ms": 0
  }
}
```

Error responses use a consistent shape:

```json
{
  "error": {
    "code": "invalid_input|auth_failed|not_found|timeout|conflict|internal",
    "message": "actionable message",
    "details": {}
  },
  "meta": {
    "now_utc": "ISO-8601 UTC timestamp",
    "duration_ms": 0
  }
}
```

Runtime IMAP command failures are returned in successful `data` payloads whenever
possible (to preserve partial results for the LLM), using:

- `status`: `ok|partial|failed`
- `issues`: array of `{ code, stage, message, retryable, uid?, message_id? }`
- `next_action`: `{ instruction, tool, arguments }`

Hard MCP errors are reserved for validation/precondition failures (for example:
invalid input, malformed ids, conflicting cursor state, write-gate disabled).

## Tool Set

### 1) `imap_list_accounts`

Purpose: list configured accounts without exposing secrets.

Input:
- none

Output `data`:
- `accounts`: array (max 50) of `{ account_id, host, port, secure }`
- `next_action`: `{ instruction, tool, arguments }` (recommended follow-up is `imap_list_mailboxes`)

### 2) `imap_verify_account`

Purpose: verify account connectivity, auth, and capabilities.

Input:
- `account_id` (optional, default `default`)

Output `data`:
- `status`: `ok|partial|failed`
- `issues`: array of diagnostic issues
- `next_action`: `{ instruction, tool, arguments }`
- `account_id`
- `ok` (boolean; true unless `status=failed`)
- `latency_ms` (integer)
- `server`: `{ host, port, secure }`
- `capabilities`: string[] (max 256)

### 3) `imap_list_mailboxes`

Purpose: list visible mailboxes/folders.

Input:
- `account_id` (optional)

Output `data`:
- `status`: `ok|partial|failed`
- `issues`: array of diagnostic issues
- `next_action`: `{ instruction, tool, arguments }`
- `account_id`
- `mailboxes`: array (max `MAIL_IMAP_MAX_MAILBOXES`, default 200) of `{ name, delimiter? }`
- `total`: number of mailboxes the server listed before the cap
- `truncated`: `true` when `total` exceeds the cap and some mailboxes are not returned

### 4) `imap_search_messages`

Purpose: search mailbox and return paginated message summaries.

Input:
- `account_id` (optional)
- `mailbox` (required)
- one of:
  - `cursor` (string, opaque), or
  - search criteria fields:
    - `query?` (1..256)
    - `from?` (1..256)
    - `to?` (1..256)
    - `subject?` (1..256)
    - `thread_message_id?` (1..256): an RFC 5322 Message-ID (`<id@host>`, brackets optional); matches that message and every message whose `In-Reply-To` or `References` carries it
    - `unread_only?` (boolean)
    - `last_days?` (1..365)
    - `start_date?` (`YYYY-MM-DD`)
    - `end_date?` (`YYYY-MM-DD`)
- `limit` (optional)
- `include_snippet?` (boolean, default false)
- `snippet_max_chars?` (50..500, default 200; only valid if `include_snippet=true`)

Validation:
- `cursor` cannot be combined with search criteria.
- `last_days` cannot be combined with `start_date`/`end_date`.
- `start_date <= end_date`.
- `thread_message_id` must be a single token without whitespace; it is always searched in its bracketed `<id@host>` form, because some servers (iCloud) match HEADER searches on whole tokens only.
- Search text fields and mailbox values must not contain ASCII control characters.
- Searches matching more than 20,000 messages are rejected; narrow filters and retry.

Output `data`:
- `status`: `ok|partial|failed`
- `issues`: array of diagnostic issues
- `next_action`: `{ instruction, tool, arguments }`
- `account_id`
- `mailbox`
- `total` (integer)
- `attempted` (integer)
- `returned` (integer)
- `failed` (integer)
- `messages`: array (max 50) of:
  - `message_id`
  - `mailbox`
  - `uidvalidity`
  - `uid`
  - `date?`
  - `from?`
  - `subject?`
  - `flags?` (string[])
  - `snippet?`
- `next_cursor?` (string)
- `has_more` (boolean)

### 4b) `imap_search_all_mailboxes`

Purpose: run one search in every selectable mailbox of an account and return the newest matches, each labelled with its mailbox. Built for providers without an "All Mail" folder (iCloud), where one conversation is spread over INBOX, Sent Messages and project folders.

Input:
- `account_id` (optional)
- search criteria, same fields and validation as `imap_search_messages` (`query`, `from`, `to`, `subject`, `thread_message_id`, `unread_only`, `last_days`, `start_date`, `end_date`); at least one is required
- `include_mailboxes?` (string[]): only these mailboxes and their sub-mailboxes (exact names)
- `exclude_mailboxes?` (string[]): skip these mailboxes and their sub-mailboxes; wins over `include_mailboxes`
- `limit` (optional, 1..200, default 50)
- `include_snippet?`, `snippet_max_chars?` as in `imap_search_messages`

Behaviour:
- Mailboxes marked `\Noselect` are skipped.
- The work is spread over `MAIL_IMAP_SEARCH_CONCURRENCY` connections; each runs EXAMINE + UID SEARCH per mailbox. A mailbox that fails is reported in `mailboxes_failed` and `issues` and does not abort the search.
- No cursor: each mailbox contributes at most `limit` newest matches, and the merged list is sorted by Date header (newest first) and cut to `limit`.

Output `data`:
- `status`: `ok|partial|failed`
- `issues`: array of diagnostic issues
- `account_id`
- `mailboxes_in_scope`: selectable mailboxes after include/exclude
- `mailboxes_searched`: mailboxes searched successfully
- `mailboxes_failed`: string[]
- `total`: matches across all searched mailboxes
- `returned`, `truncated` (`true` when `total` exceeds `returned`)
- `messages`: array of message summaries (same shape as `imap_search_messages`; `mailbox` names the folder, `message_id` works with `imap_get_message`)

### 5) `imap_get_message`

Purpose: return parsed message details with optional bounded enrichments.

Input:
- `account_id` (optional)
- `message_id` (required)
- `body_max_chars?` (100..20000, default 2000)
- `include_headers?` (boolean, default true)
- `include_all_headers?` (boolean, default false)
- `include_html?` (boolean, default false; returned HTML is sanitized)
- `extract_attachment_text?` (boolean, default false)
- `attachment_text_max_chars?` (100..50000, default 10000; only valid when extraction is enabled)

Output `data`:
- `status`: `ok|partial|failed`
- `issues`: array of diagnostic issues
- `account_id`
- `message`:
  - `message_id`
  - `mailbox`
  - `uidvalidity`
  - `uid`
  - `date?`
  - `from?`
  - `to?`
  - `cc?`
  - `subject?`
  - `flags?`
  - `headers?` (curated by default; full when requested)
  - `body_text?` (bounded; empty/absent does NOT mean the mail is empty — see below)
  - `body_html?` (sanitized and bounded)
  - `attachments?`: array (max 50) of:
    - `filename?`
    - `content_type`
    - `size_bytes`
    - `part_id`
    - `extracted_text?` (bounded)
  - `calendar?`: structured invitation (`method`, `summary`, `dtstart`, `dtend`, `location`, `organizer`, `uid`) when a `text/calendar` part exists — for invitation mails this is typically the entire content, `body_text` is often empty
  - `crypto?`: S/MIME/PGP status block when an encrypted/signed structure was detected for a crypto-configured account (see the crypto section below)

Envelope `summary` is content-aware: when `body_text` is empty, it names the
field the content lives in (calendar invitation, crypto object, HTML body, or
attachments) instead of a bare "Message retrieved", so clients do not mistake
an invitation for an empty mail.

PDF extraction rules:
- only `application/pdf`
- max attachment size for extraction: 5 MB
- extraction failures do not fail the whole tool call

### 6) `imap_get_message_raw`

Purpose: return bounded RFC822 source for diagnostics.

Input:
- `account_id` (optional)
- `message_id` (required)
- `max_bytes?` (1024..1000000, default 200000)

Output `data`:
- `status`: `ok|partial|failed`
- `issues`: array of diagnostic issues
- `account_id`
- `message_id`
- `size_bytes`
- `raw_source_base64` (byte-faithful RFC822 source, base64 encoded)
- `raw_source_encoding` (`"base64"` on success)

### 7) `imap_update_message_flags`

Purpose: add/remove IMAP flags on a message.

Write gate: requires `MAIL_IMAP_WRITE_ENABLED=true`.

Input:
- `account_id` (optional)
- `message_id` (required)
- `add_flags?`: string[] (1..20)
- `remove_flags?`: string[] (1..20)

Validation:
- at least one of `add_flags` or `remove_flags` is required.

Output `data`:
- `status`: `ok|partial|failed`
- `issues`: array of diagnostic issues
- `account_id`
- `message_id`
- `flags`: string[] (nullable when flag fetch fails)
- `requested_add_flags`: string[]
- `requested_remove_flags`: string[]
- `applied_add_flags`: boolean
- `applied_remove_flags`: boolean

### 8) `imap_copy_message`

Purpose: copy message to mailbox in same or different account.

Write gate: requires `MAIL_IMAP_WRITE_ENABLED=true`.

Input:
- `account_id` (optional, source)
- `message_id` (required)
- `destination_mailbox` (required)
- `destination_account_id?` (defaults to source account)

Output `data`:
- `status`: `ok|partial|failed`
- `issues`: array of diagnostic issues
- `source_account_id`
- `destination_account_id`
- `source_mailbox`
- `destination_mailbox`
- `message_id`
- `new_message_id?` (present when server returns UID mapping)
- `steps_attempted`: integer
- `steps_succeeded`: integer

### 9) `imap_move_message`

Purpose: move message to mailbox in same account.

Write gate: requires `MAIL_IMAP_WRITE_ENABLED=true`.

Input:
- `account_id` (optional)
- `message_id` (required)
- `destination_mailbox` (required)

Behavior:
- prefer IMAP MOVE capability
- fallback to COPY + DELETE when MOVE unsupported

Output `data`:
- `status`: `ok|partial|failed`
- `issues`: array of diagnostic issues
- `account_id`
- `source_mailbox`
- `destination_mailbox`
- `message_id`
- `new_message_id?`
- `steps_attempted`: integer
- `steps_succeeded`: integer

### 10) `imap_delete_message`

Purpose: delete message from mailbox.

Write gate: requires `MAIL_IMAP_WRITE_ENABLED=true`.

Input:
- `account_id` (optional)
- `message_id` (required)
- `confirm` (required literal `true`)

Output `data`:
- `status`: `ok|partial|failed`
- `issues`: array of diagnostic issues
- `account_id`
- `mailbox`
- `message_id`
- `steps_attempted`: integer
- `steps_succeeded`: integer

### 11) Draft tools: `draft_create`, `draft_update`, `draft_send`, `draft_delete`, `draft_list`

Purpose: let an agent prepare email for a person to review, on any account type.

Gate: all five require `MAIL_DRAFTS_ENABLED=true`, independent of `MAIL_IMAP_WRITE_ENABLED`. `draft_send` also requires `MAIL_SMTP_WRITE_ENABLED=true`.

Backend (per account, reported as `drafts_with` by `list_all_accounts` and as `backend` in every response):
- `ews` when the account has an EWS config (`MAIL_EWS_<ID>_*`)
- else `graph` when it has a Graph config (`MAIL_GRAPH_<ID>_*`; needs the `Mail.ReadWrite` scope)
- else `imap` (drafts in the IMAP Drafts folder; sending needs an SMTP config)

`draft_id`:
- IMAP: the regular `message_id` of the draft in the Drafts folder (works with `imap_get_message`)
- EWS: the EWS `ItemId` (works with `ews_get_message`)
- Graph: the Graph message id
- IMAP ids are rejected on EWS/Graph accounts.

Guard: every operation on an existing `draft_id` checks that it is a draft before acting (IMAP: the message is in the Drafts folder and still exists; EWS: `IsDraft`; Graph: `isDraft`). A non-draft id fails with `invalid_input`; a missing one with `not_found`.

`draft_create` input:
- `account_id` (optional)
- `to` (1..50), `cc?`, `bcc?` (max 50 each)
- `subject` (1..998 chars)
- `body_text?`, `body_html?` (at least one)
- `reply_to?`, `in_reply_to?`, `references?`
- `attachments?` (same shape as the send tools)

Output `data`: `status` (`ok|partial`), `issues`, `account_id`, `backend`, `draft_id` (null with `partial` when an IMAP draft was saved but could not be found again), `message_id` (RFC 5322 Message-ID; IMAP only).

`draft_update` input: `account_id`, `draft_id`, and the same fields as `draft_create`. Full replacement: attachments not listed again are dropped. The new version is created first and the old one deleted second, so a failure in between leaves two drafts, never none (`status: partial`, `previous_draft_removed: false`). Removed versions are expunged on IMAP and hard-deleted on EWS; Graph moves them to Deleted Items.

Output `data`: `status`, `issues`, `account_id`, `backend`, `draft_id` (new), `previous_draft_id`, `previous_draft_removed`, `message_id`.

`draft_send` input: `account_id`, `draft_id`.
- IMAP: sends the stored bytes through SMTP with `Bcc` removed and `Date` refreshed (envelope from `From`, `To`, `Cc`, `Bcc`), archives them to Sent when `should_save_sent` applies, then removes the draft. Failures after the message is sent are reported in `issues` (`status: partial`), never raised, so the caller does not send twice.
- EWS: `SendItem`, saved to Sent Items. Graph: `/send`, filed in Sent Items.

Output `data`: `status`, `issues`, `account_id`, `backend`, `draft_id`, `message_id` (IMAP), `recipients_count` (IMAP), `saved_to_sent`, `draft_removed`.

`draft_delete` input: `account_id`, `draft_id`, `confirm` (required literal `true`).

`draft_list` input: `account_id`, `limit?` (1..50, default 20). Output `data`: `status`, `issues`, `account_id`, `backend`, `returned`, `drafts[]` with `draft_id`, `subject`, `to`, `cc`, `date`.

## Security and Guardrails

- Never return secrets (`*_PASS`, tokens, cookies, auth headers).
- Redact secret-like keys in logs.
- Enforce all bounds before IMAP fetch/download when possible.
- Limit attachment bytes and text extraction output.
- Use TLS certificate and hostname verification by default.
- Reject ambiguous or conflicting inputs with explicit `invalid_input` errors.

## Environment Variables

These names also identify the environment equivalents of
[TOML fields](advanced-configuration.md#supported-fields). Recognized process
variables override matching file fields. An empty or whitespace-only value
counts as unset.

Configuration file selection:

- `MAIL_CONFIG_FILE`: optional TOML path, overridden by `--config PATH`; defaults
  to `~/.mail-mcp/config.toml` (`HOME`, or `USERPROFILE` as fallback). The
  value `none` selects no file: the server uses only the process environment
  and the legacy `.env` fallback, and config/account commands need `--config`.
- An explicitly selected missing file is a startup error. Malformed or
  unreadable files fail rather than falling back.
- Implicit `.env` discovery runs only without an explicit TOML path or an
  existing default file; process variables take precedence. Recognized
  `MAIL_*` settings are read from it and its other variables are exported to
  the process environment; the first occurrence of a variable wins.
- With no home directory and no explicit path, runtime environment-only setup
  still works. Configuration/account management commands need a home directory
  or an explicit path.

`config init`, `config validate`, and `accounts add|edit|list|remove|test` are
local CLI commands, not MCP tools. With no subcommand, the server starts without
prompts; stdio stdout is reserved for MCP protocol output.

Per account:

- `MAIL_IMAP_<ACCOUNT>_HOST` (required)
- `MAIL_IMAP_<ACCOUNT>_PORT` (default `993`)
- `MAIL_IMAP_<ACCOUNT>_SECURE` (default `true`)
- `MAIL_IMAP_<ACCOUNT>_USER` (required)
- `MAIL_IMAP_<ACCOUNT>_PASS` (required unless matching generic OAuth2 credentials are configured)
- `MAIL_OAUTH2_<ACCOUNT>_PROVIDER` (`google` or `microsoft`; declares the OAuth2 account)
- `MAIL_OAUTH2_<ACCOUNT>_CLIENT_ID`, `MAIL_OAUTH2_<ACCOUNT>_REFRESH_TOKEN` (required unless `ACCESS_TOKEN` is set)
- `MAIL_OAUTH2_<ACCOUNT>_CLIENT_SECRET` (optional; missing, empty or `none` = public client, no `client_secret` in the refresh)
- `MAIL_OAUTH2_<ACCOUNT>_ACCESS_TOKEN` (optional; environment or `.env` only, not a TOML field): host-managed access token used as is for IMAP/SMTP XOAUTH2, never refreshed. A rejected token fails with `auth_failed`; the message names the variable and never contains the token

- `MAIL_SMTP_<ACCOUNT>_FROM_NAME` (optional): display name for the From header of SMTP sends, replies and forwards and of IMAP drafts (Graph and EWS use the mailbox's own name); at most 200 characters, no control characters

Server-wide:

- `MAIL_IMAP_WRITE_ENABLED` (default `false`)
- `MAIL_DRAFTS_ENABLED` (default `false`): enables the draft tools; `draft_send` also needs `MAIL_SMTP_WRITE_ENABLED`
- `MAIL_IMAP_CONNECT_TIMEOUT_MS` (default `30000`)
- `MAIL_IMAP_GREETING_TIMEOUT_MS` (default `15000`)
- `MAIL_IMAP_SOCKET_TIMEOUT_MS` (default `300000`)
- `MAIL_IMAP_MAX_MAILBOXES` (default `200`, clamped to `1..=10000`): cap for `imap_list_mailboxes`
- `MAIL_IMAP_SEARCH_CONCURRENCY` (default `4`, clamped to `1..=8`): parallel connections for `imap_search_all_mailboxes`
- `MAIL_OAUTH2_TOKEN_STORE` (default unset): file path where rotated OAuth2 refresh tokens are persisted; see `docs/advanced-configuration.md#oauth2-token-store`
- `MAIL_TLS_USE_NATIVE_CERTS` (default `false`): also trust the operating system certificate store for IMAP, SMTP and HTTPS
- `MAIL_TLS_CA_BUNDLE` (default unset): PEM file with extra root certificates; an unreadable or empty file fails startup. Both settings add to the bundled Mozilla roots and never disable verification; see `docs/advanced-configuration.md#custom-ca-and-os-trust-store`
- `MAIL_ATTACHMENT_DOWNLOAD_DIR` (default: system temp dir): where `imap_get_attachment` saves files. Its `output_dir` argument may only name a subdirectory: relative paths resolve under the download dir, absolute paths must point inside it, and `..` or symlinks leaving it fail with `invalid_input`
- `MAIL_CRYPTO_TIMEOUT_MS` (default `30000`): wall-clock budget for one crypto helper subprocess (S/MIME `security cms` / PGP `gpg`); decryption failures are reported per message, never fatal

Optional S/MIME + PGP read path (per account; all default off — see
[the section below](#smime-and-pgp-read-path-optional)):

- `MAIL_SMIME_<ACCOUNT>_ENABLED` (default `false`): transparent decryption of incoming S/MIME in `imap_get_message`/`imap_get_attachment`
- `MAIL_SMIME_<ACCOUNT>_SIGN` (default `false`): S/MIME signing capability for the SMTP send tools (`smtp_send_message`/`smtp_reply_message`/`smtp_forward_message` gain the optional `smime_sign` parameter)
- `MAIL_SMIME_<ACCOUNT>_SIGN_DEFAULT` (default `false`): sign outgoing mail automatically when the agent does not pass `smime_sign`
- `MAIL_SMIME_<ACCOUNT>_ENCRYPT_DEFAULT` (default `false`): encrypt outgoing mail automatically (enveloped-data, AES-256) when the agent does not pass `smime_encrypt`. **Fail-closed:** when a recipient has no usable certificate, the send is aborted with the addresses named — a default never silently falls back to plaintext.
- `MAIL_SMIME_<ACCOUNT>_HARVEST_CERTS` (default `true`, opt-out with `false`): automatically store the verified signer certificate of incoming S/MIME mail in the recipient cert store (`<cert-email>.pem`, keyed by the certificate's own email address — never the `From` header; only currently-valid certificates are stored, the last verified signed mail wins). Runs inside the S/MIME-enabled read path; this is how correspondents whose mail you only read via mail-mcp (and whose certificates therefore never reach the macOS keychain) become encryptable.
- `MAIL_SMIME_CERT_STORE_DIR` (default `~/.mail-mcp/smime-certs/`): recipient certificate store directory. At send time the certificate for a recipient is resolved from the macOS keychain first (`security find-certificate -e <email> -p`; with several matches the most current certificate wins: not expired, latest expiration) and then from this directory — the only source on Linux.
- `MAIL_SMIME_<ACCOUNT>_SIGNER_SKID` (optional): pin the signer certificate by subject key ID (`security find-certificate -Z` value); unset = auto-selection (certificate matching the From address with a private key, not expired, latest expiration wins). **Fail-closed:** a requested-but-impossible signature aborts the send — never a silent unsigned fallback.
- `MAIL_SMIME_<ACCOUNT>_KEY` (optional): path to file-based key material — a PKCS#12 bundle or a PEM file containing private key and certificate. Selects the `openssl smime` file backend for the account on any platform (the platform parity backend for Linux/Windows; accounts without it keep the macOS keychain backend). The PKCS#12 is unlocked once per process, the extracted key/cert PEM cached in memory; every helper invocation writes them to 0600 temp files (openssl needs paths).
- `MAIL_SMIME_<ACCOUNT>_PASS` (optional): passphrase for the key file from the environment (fed to the openssl child via its environment for `-passin env:...` — never in argv, never logged).
- `MAIL_SMIME_<ACCOUNT>_PASS_KEYCHAIN_SERVICE` (optional): platform keyring item holding the passphrase — macOS keychain (`security find-generic-password`) or Linux secret service (`secret-tool lookup service <service>`, e.g. GNOME Keyring; encrypted at rest, auto-unlocked at login). `MAIL_SMIME_<ACCOUNT>_PASS` wins when both are set. Prefer this over the env value: no plaintext secrets on disk.
- `MAIL_SMIME_<ACCOUNT>_PASS_KEYCHAIN_ACCOUNT` (optional): account attribute for the keyring item lookup.
- `MAIL_PGP_<ACCOUNT>_ENABLED` (default `false`): same for PGP/MIME and inline PGP, via `gpg`
- `MAIL_PGP_<ACCOUNT>_PASS` (optional): PGP key passphrase from the environment
- `MAIL_PGP_<ACCOUNT>_PASS_KEYCHAIN_SERVICE` (optional): keyring item holding the passphrase — macOS keychain via `security find-generic-password -w -s <service>`, Linux secret service via `secret-tool lookup service <service>` (e.g. GNOME Keyring); `MAIL_PGP_<ACCOUNT>_PASS` wins when both are set
- `MAIL_PGP_<ACCOUNT>_PASS_KEYCHAIN_ACCOUNT` (optional): account name for the keyring item lookup
- `MAIL_PGP_<ACCOUNT>_GPG_BIN` (default `gpg`): gpg binary override

Transport (see `docs/advanced-configuration.md#remote-http-transport`):

- `MAIL_MCP_TRANSPORT` (default `stdio`; `http` serves MCP streamable HTTP)
- `MAIL_MCP_HTTP_HOST` (default `127.0.0.1`)
- `MAIL_MCP_HTTP_PORT` (default `8000`)
- `MAIL_MCP_HTTP_PATH` (default `/mcp`)

Authentication errors: any NO/BAD reply to IMAP LOGIN or AUTHENTICATE, and an SMTP 534/535 or other auth rejection, is `auth_failed` (not retryable) with the server text kept and secrets removed. `imap_verify_account`, `imap_list_mailboxes`, `imap_search_messages`, `imap_get_message`, `imap_get_attachment`, `imap_get_message_raw`, `imap_update_message_flags`, `imap_copy_message`, `imap_move_message` and `imap_delete_message` report it as an issue (`data.issues[]` with `stage: "connect_authenticated"`, `data.status: "failed"`). The other tools, including `imap_search_all_mailboxes`, `imap_mailbox_status`, the bulk and search-and tools and every `smtp_*` tool, return a JSON-RPC error whose `data.code` is `auth_failed`. Clients should handle both.

Startup:

- `MAIL_DOTENV` (default `true`): `false` (or `0`, `off`) turns off legacy `.env` discovery in the working directory and its parents; nothing is read or exported from it. Process environment only.
- `MAIL_UPDATE_CHECK` (default `true`): at startup the server asks the GitHub releases API for the latest release, waiting at most 2 seconds, and appends an update notice to the server instructions when a newer one exists. `false` (or `0`, `off`) skips the request entirely. Environment or `.env` only, not a TOML field.

## S/MIME and PGP Read Path (Optional)

Opt-in, presence-based decryption of encrypted mail. Without the
`MAIL_SMIME_<ACCOUNT>_ENABLED` / `MAIL_PGP_<ACCOUNT>_ENABLED` settings the
server registers no crypto code path at all: behavior, responses, and the
tool schema are byte-identical to a build without the feature.

With an account opted in:

- `imap_get_message` detects S/MIME enveloped-data, S/MIME opaque
  signed-data, PGP/MIME, and inline PGP. Encrypted messages are decrypted
  transparently and returned as if they had never been encrypted (body and
  attachments from the inner content; envelope headers preserved). The raw
  `smime.p7m` / `encrypted.asc` part stays downloadable via
  `imap_get_attachment` for manual fallback.
- The response carries a `crypto` block: `{ scheme, encrypted, decrypted,
  signed?, verified?, signer_cn?, signer_email?, failure_reason?,
  original_part_id, inner_part_prefix }`. `decrypted: false` plus a bounded
  `failure_reason` explains a fail-open fallback to the original view; the
  tool call itself never fails because of decryption.
- Attachment parts inside decrypted content get part ids with the
  `inner_part_prefix` (`d1.2`); `imap_get_attachment` resolves them (and
  falls back to inner filename matching) transparently.
- Sign-then-envelop nesting (an opaque `signed-data` part inside the
  decrypted MIME, or a clear-signed `multipart/signed` entity) is unwrapped
  or verified automatically. Signature digests are checked: S/MIME via
  `openssl smime -verify -noverify` (cross-platform — over the whole raw
  message for clear-signed mail, over the embedded content for opaque
  signed-data), PGP via gpg. `verified: true` means the digest is valid;
  the certificate chain/trust is NOT validated (`-noverify`, trust checks
  are a future step). `verified: null` means present but not determinable
  (unknown PGP signer key, or an operational verification error, reported
  via `failure_reason`).

### Outgoing S/MIME signing (optional, phase 2a)

With `MAIL_SMIME_<ACCOUNT>_SIGN=true`, the SMTP send tools accept an
optional `smime_sign` parameter:

- `smime_sign: null` follows the account default
  (`MAIL_SMIME_<ACCOUNT>_SIGN_DEFAULT`); `true` requires signing;
  `false` disables it for this message even when the account signs by
  default.
- The message is signed opaquely (SHA-256, content embedded, signing time
  + SMIMECapabilities attributes — Apple-Mail compatible, the same
  structure battle-tested by the reference script). The response carries
  a `crypto` block: `{scheme, signed, signer_cn, signer_email,
  signer_key_id, digest, opaque, auto_selected, expires_at?}`.
- **Signer selection** (Apple-Mail semantics): the certificate must match
  the From address and have a private key. `MAIL_SMIME_<ACCOUNT>_
  SIGNER_SKID` pins a specific certificate (the subject key ID as shown
  by `security find-certificate -Z`; the file backend normalizes case,
  colons and `0x` prefixes); when unset, the backend auto-selects among
  the matching identities preferring not-expired with the latest
  expiration. A pinned-but-unknown SKID, a missing identity or an
  all-expired set aborts the send with an actionable message.
- **Fail-closed:** signing never degrades to plaintext. Signing failures
  (identity, keychain, helper) return a tool error before anything is
  sent. The unsigned flow stays byte-identical to a build without the
  feature.
- Signing applies to `smtp_send_message`, `smtp_reply_message` and
  `smtp_forward_message` (EWS/Graph send paths and draft_send are not
  covered yet).
- **Platform note:** the signing backend is the macOS keychain, or — on
  any platform — the file backend when key material is configured
  (`MAIL_SMIME_<ACCOUNT>_KEY`). Config-driven default signing
  (`SIGN_DEFAULT`) downgrades to unsigned only for accounts without a
  backend (sending never breaks; a one-time warning is logged at
  startup). An explicit `smime_sign: true` still fails closed with a
  clear message for such accounts.

### Outgoing S/MIME Encryption (Optional)

`smtp_send_message`, `smtp_reply_message` and `smtp_forward_message` gain
the optional `smime_encrypt` parameter (mirroring `smime_sign`):

- `smime_encrypt: null` follows the account default
  (`MAIL_SMIME_<ACCOUNT>_ENCRYPT_DEFAULT`).
- `smime_encrypt: true` encrypts the message (enveloped-data, AES-256,
  Apple-Mail pkcs7-mime structure) for every recipient — To, CC and BCC
  alike — **and always for the sender**: the sent copy must stay
  readable for the sender (Apple-Mail semantics), even when the sender
  is not among the recipients. The sender's certificate resolves from
  the account's own key material first (file backend — its certificate
  pairs with its private key), then from the cert store; the sender is
  the first entry of the response's `recipients` list. `smime_sign:
  true` at the same time signs first and then encrypts the signed
  message (sign-then-envelop, the Apple-Mail flow and the mirror image
  of the Ruhl-style double layer the read path decrypts).
- **Fail-closed:** a missing certificate — the sender's or any
  recipient's — aborts the send before anything is sent, with the
  addresses named. The agent decides: harvest the certificate (receive
  one signed mail, `MAIL_SMIME_<ACCOUNT>_HARVEST_CERTS` defaults to on),
  or send plaintext explicitly (`smime_encrypt: false`). A partial
  encryption (encrypted for some recipients only) is never attempted.
- Recipient certificates resolve from the macOS keychain first
  (`security find-certificate -e <email> -p`, most current match wins),
  then from the harvest store (`MAIL_SMIME_CERT_STORE_DIR`, the only
  source on Linux). Certificates must be valid with a one-hour margin.
- The send response's `crypto` block gains `encrypted: true` and the
  `recipients` list it was encrypted for; the unencrypted flow is
  byte-identical to a build without the feature.

Platform backends: S/MIME uses `/usr/bin/security cms -D` (macOS; the
private key never leaves the login keychain) or `openssl smime` on
file-based key material (`MAIL_SMIME_<ACCOUNT>_KEY`, any platform —
step 1.5 platform parity; the passphrase rides the child environment,
never argv). PGP uses `gpg` with the passphrase fed on stdin (fd 0) —
from `MAIL_PGP_<ACCOUNT>_PASS` or the platform keyring (macOS keychain /
Linux secret service). On platforms without a backend, detected
structures get a `crypto` block with a clear `failure_reason`.
Decrypted content is never logged; successful decryptions are cached in
memory (bounded) so a body read plus attachment downloads decrypt once.

## Implementation Notes for Next Artifact

Next artifact will generate Rust types and schema definitions from this contract, then register all tools in an `rmcp` stdio server skeleton with unified error handling.
