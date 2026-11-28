//! Message parsing and MIME handling
//!
//! Parses RFC822 messages using `mailparse`, extracts body text/HTML,
//! and handles attachments. Sanitizes HTML with `ammonia` and supports
//! optional PDF text extraction.

use std::collections::BTreeMap;

use mailparse::{DispositionType, MailHeader, ParsedMail};

use crate::errors::{AppError, AppResult};
use crate::models::{AttachmentInfo, CalendarInfo};

/// Parsed message representation
///
/// Contains extracted headers, body content, and attachment metadata.
/// Bodies are truncated by caller to configured limits.
#[derive(Debug, Clone)]
pub struct ParsedMessage {
    /// Parsed Date header
    pub date: Option<String>,
    /// Parsed From header
    pub from: Option<String>,
    /// Parsed To header
    pub to: Option<String>,
    /// Parsed Cc header
    pub cc: Option<String>,
    /// Parsed Subject header
    pub subject: Option<String>,
    /// All headers as key-value pairs
    pub headers_all: Vec<(String, String)>,
    /// Plain text body (untruncated)
    pub body_text: Option<String>,
    /// Sanitized HTML body (untruncated)
    pub body_html_sanitized: Option<String>,
    /// Attachment metadata
    pub attachments: Vec<AttachmentInfo>,
    /// Structured calendar invitation (text/calendar part), if any
    pub calendar: Option<CalendarInfo>,
}

/// Parse RFC822 message into structured representation
///
/// Extracts headers, body text/HTML, and attachment info. Sanitizes
/// HTML and optionally extracts text from PDF attachments.
///
/// # Parameters
///
/// - `raw`: RFC822 message bytes
/// - `body_max_chars`: Maximum characters for body text/HTML (caller truncates)
/// - `include_html`: Whether to include HTML body
/// - `extract_attachment_text`: Whether to extract text from PDFs
/// - `attachment_text_max_chars`: Maximum characters for extracted PDF text
///
/// # Errors
///
/// - `Internal` if `mailparse` fails
pub fn parse_message(
    raw: &[u8],
    body_max_chars: usize,
    include_html: bool,
    extract_attachment_text: bool,
    attachment_text_max_chars: usize,
) -> AppResult<ParsedMessage> {
    let parsed = mailparse::parse_mail(raw)
        .map_err(|e| AppError::Internal(format!("failed to parse RFC822 message: {e}")))?;

    let headers = parse_all_headers(raw)?;
    let mut parts = PartsCollector {
        body_text: None,
        body_html: None,
        attachments: Vec::new(),
        calendar: None,
    };

    walk_parts(
        &parsed,
        "1".to_owned(),
        &mut parts,
        extract_attachment_text,
        attachment_text_max_chars,
    )?;

    let text = parts.body_text.map(|t| truncate_chars(t, body_max_chars));
    let html = if include_html {
        parts.body_html.map(|h| truncate_chars(h, body_max_chars))
    } else {
        None
    };

    let header_map = to_header_map(&headers);
    Ok(ParsedMessage {
        date: header_map.get("date").cloned(),
        from: header_map.get("from").cloned(),
        to: header_map.get("to").cloned(),
        cc: header_map.get("cc").cloned(),
        subject: header_map.get("subject").cloned(),
        headers_all: headers,
        body_text: text,
        body_html_sanitized: html,
        attachments: parts.attachments,
        calendar: parts.calendar,
    })
}

/// Walk MIME part tree recursively
///
/// Traverses all MIME parts to extract text/plain, text/html bodies,
/// and attachment metadata. Handles multipart structures correctly.
/// Mutable extraction targets for the MIME walk.
struct PartsCollector {
    body_text: Option<String>,
    body_html: Option<String>,
    attachments: Vec<AttachmentInfo>,
    calendar: Option<CalendarInfo>,
}

fn walk_parts(
    part: &ParsedMail<'_>,
    part_id: String,
    parts: &mut PartsCollector,
    extract_attachment_text: bool,
    attachment_text_max_chars: usize,
) -> AppResult<()> {
    let PartsCollector {
        body_text,
        body_html,
        attachments,
        calendar,
    } = parts;
    if part.subparts.is_empty() {
        let ctype = part.ctype.mimetype.to_ascii_lowercase();
        let disp = part.get_content_disposition();
        let filename = attachment_filename(part, &disp.params);
        let is_attachment = disp.disposition == DispositionType::Attachment || filename.is_some();

        if !is_attachment {
            // Empty text parts do not occupy the body slot: Exchange/Outlook
            // invitations ship an EMPTY text/plain + EMPTY text/html as
            // alternatives with the actual content only in text/calendar —
            // a Some("") body must not hide the real content parts.
            if ctype == "text/plain"
                && body_text.is_none()
                && let Ok(text) = part.get_body()
                && !text.trim().is_empty()
            {
                *body_text = Some(text);
            }

            if ctype == "text/html"
                && body_html.is_none()
                && let Ok(html) = part.get_body()
                && !html.trim().is_empty()
            {
                *body_html = Some(ammonia::clean(&html));
            }

            // Calendar invitations: parse the iCal into a structured block
            // (method, summary, start/end, location, organizer, uid) so
            // invites are no longer invisible "empty" mails.
            if calendar.is_none()
                && (ctype == "text/calendar" || ctype == "text/x-calendar")
                && let Ok(raw) = part.get_body()
            {
                *calendar = Some(parse_ical_invitation(
                    &raw,
                    part.ctype.params.get("method").map(String::as_str),
                ));
            }

            // Other text/* bodies (text/markdown is real-world S/MIME mail
            // content; text/csv and friends usually come as attachments
            // with filenames and are caught above) are message content, not
            // noise — surface them as the plain text body when no
            // text/plain part exists.
            if ctype.starts_with("text/")
                && ctype != "text/plain"
                && ctype != "text/html"
                && ctype != "text/calendar"
                && ctype != "text/x-calendar"
                && body_text.is_none()
                && let Ok(text) = part.get_body()
                && !text.trim().is_empty()
            {
                *body_text = Some(text);
            }
        }

        if is_attachment {
            let raw_body = part
                .get_body_raw()
                .map_err(|e| AppError::Internal(format!("failed decoding attachment body: {e}")))?;
            let mut extracted_text = None;
            if extract_attachment_text
                && ctype == "application/pdf"
                && raw_body.len() <= 5_000_000
                && let Ok(text) = pdf_extract::extract_text_from_mem(&raw_body)
            {
                extracted_text = Some(truncate_chars(text, attachment_text_max_chars));
            }

            attachments.push(AttachmentInfo {
                filename,
                content_type: ctype,
                size_bytes: raw_body.len(),
                part_id,
                extracted_text,
            });
        }

        return Ok(());
    }

    for (idx, sub) in part.subparts.iter().enumerate() {
        let next_id = format!("{part_id}.{}", idx + 1);
        walk_parts(
            sub,
            next_id,
            parts,
            extract_attachment_text,
            attachment_text_max_chars,
        )?;
    }
    Ok(())
}

/// Extract attachment filename from part
///
/// Checks Content-Disposition parameter first, falls back to Content-Type
/// name parameter.
fn attachment_filename(
    part: &ParsedMail<'_>,
    disp_params: &BTreeMap<String, String>,
) -> Option<String> {
    disp_params
        .get("filename")
        .cloned()
        .or_else(|| part.ctype.params.get("name").cloned())
}

/// Parse the core fields of an iCal VEVENT invitation into a structured
/// block. Values are raw iCal values (dates stay in their native
/// `YYYYMMDDTHHMMSS[Z]` or TZID-qualified form); long folded lines
/// (continuation lines starting with a space) are joined first. Unknown
/// properties are ignored — the block is triage metadata, not a full
/// RFC 5545 implementation.
fn parse_ical_invitation(raw: &str, method: Option<&str>) -> CalendarInfo {
    let mut info = CalendarInfo {
        method: method.map(str::to_owned),
        summary: None,
        dtstart: None,
        dtend: None,
        location: None,
        organizer: None,
        uid: None,
    };
    let mut in_vevent = false;

    for line in unfolded_ical_lines(raw) {
        let line = line.trim_end();
        if line.eq_ignore_ascii_case("BEGIN:VEVENT") {
            in_vevent = true;
            continue;
        }
        if line.eq_ignore_ascii_case("END:VEVENT") {
            in_vevent = false;
            continue;
        }
        if !in_vevent {
            continue;
        }
        // Property lines are `NAME[;params]:value` — split at the first
        // colon; the name itself may carry parameters (e.g.
        // `DTSTART;TZID=Europe/Berlin:...`).
        let Some((head, value)) = line.split_once(':') else {
            continue;
        };
        let name = head
            .split(';')
            .next()
            .unwrap_or_default()
            .to_ascii_uppercase();
        let target = match name.as_str() {
            "SUMMARY" => &mut info.summary,
            "DTSTART" => &mut info.dtstart,
            "DTEND" => &mut info.dtend,
            "LOCATION" => &mut info.location,
            "ORGANIZER" => &mut info.organizer,
            "UID" => &mut info.uid,
            _ => continue,
        };
        // Keep parameters for datetime values (TZID matters for triage).
        let full_value = if head.contains(';') {
            format!("{}:{}", head.split_once(';').unwrap_or_default().1, value)
        } else {
            value.to_owned()
        };
        if target.is_none() {
            *target = Some(full_value);
        }
    }
    info
}

/// Join RFC 5545 folded lines (a line starting with a space continues the
/// previous one) into logical lines.
fn unfolded_ical_lines(raw: &str) -> Vec<String> {
    let mut lines: Vec<String> = Vec::new();
    for line in raw.lines() {
        if let Some(rest) = line.strip_prefix(' ').or_else(|| line.strip_prefix('\t'))
            && let Some(last) = lines.last_mut()
        {
            last.push_str(rest);
            continue;
        }
        lines.push(line.to_owned());
    }
    lines
}

/// A single attachment with its decoded (binary) bytes.
///
/// Used by `imap_get_attachment` to hand a specific part's content to the
/// caller without loading the whole message into the response. The `part_id`
/// uses the same numbering scheme as `parse_message` (e.g. `1`, `1.2`), so a
/// caller can select an attachment by the `part_id` it saw in
/// `imap_get_message`.
#[derive(Debug, Clone)]
pub struct ExtractedAttachment {
    /// Filename if present in Content-Disposition or Content-Type
    pub filename: Option<String>,
    /// MIME content type (e.g., `application/pdf`, `image/jpeg`)
    pub content_type: String,
    /// Part ID for MIME structure (matches `parse_message`)
    pub part_id: String,
    /// Decoded attachment bytes (transfer-encoding already undone)
    pub bytes: Vec<u8>,
}

/// Parse an RFC822 message and return every attachment part with its decoded
/// bytes.
///
/// Part IDs match those returned by [`parse_message`], so a caller can select
/// an attachment by the `part_id` seen in `imap_get_message`.
///
/// # Errors
///
/// - `Internal` if `mailparse` fails or an attachment body cannot be decoded
pub fn collect_attachments(raw: &[u8]) -> AppResult<Vec<ExtractedAttachment>> {
    let parsed = mailparse::parse_mail(raw)
        .map_err(|e| AppError::Internal(format!("failed to parse RFC822 message: {e}")))?;
    let mut out = Vec::new();
    walk_attachment_parts(&parsed, "1".to_owned(), &mut out)?;
    Ok(out)
}

/// Walk MIME parts collecting attachment bodies with decoded bytes.
///
/// Mirrors [`walk_parts`]'s part-id numbering and attachment detection so the
/// `part_id` values line up with what `imap_get_message` reports.
fn walk_attachment_parts(
    part: &ParsedMail<'_>,
    part_id: String,
    out: &mut Vec<ExtractedAttachment>,
) -> AppResult<()> {
    if part.subparts.is_empty() {
        let ctype = part.ctype.mimetype.to_ascii_lowercase();
        let disp = part.get_content_disposition();
        let filename = attachment_filename(part, &disp.params);
        let is_attachment = disp.disposition == DispositionType::Attachment || filename.is_some();

        if is_attachment {
            let bytes = part
                .get_body_raw()
                .map_err(|e| AppError::Internal(format!("failed decoding attachment body: {e}")))?;
            out.push(ExtractedAttachment {
                filename,
                content_type: ctype,
                part_id,
                bytes,
            });
        }
        return Ok(());
    }

    for (idx, sub) in part.subparts.iter().enumerate() {
        let next_id = format!("{part_id}.{}", idx + 1);
        walk_attachment_parts(sub, next_id, out)?;
    }
    Ok(())
}

/// Return headers, either curated or all
///
/// If `include_all=true`, returns all headers. Otherwise, returns only
/// a safe subset (Date, From, To, Cc, Subject, Message-ID).
pub fn curated_headers(headers: &[(String, String)], include_all: bool) -> Vec<(String, String)> {
    if include_all {
        return headers.to_vec();
    }

    let allowed = ["date", "from", "to", "cc", "subject", "message-id"];
    headers
        .iter()
        .filter(|(k, _)| allowed.contains(&k.to_ascii_lowercase().as_str()))
        .cloned()
        .collect()
}

/// Parse header bytes into key-value pairs
pub fn parse_header_bytes(header_bytes: &[u8]) -> AppResult<Vec<(String, String)>> {
    let (headers, _) = mailparse::parse_headers(header_bytes)
        .map_err(|e| AppError::Internal(format!("failed to parse message headers: {e}")))?;
    Ok(to_tuples(headers))
}

/// Parse all headers from raw message
fn parse_all_headers(raw: &[u8]) -> AppResult<Vec<(String, String)>> {
    let (headers, _) = mailparse::parse_headers(raw)
        .map_err(|e| AppError::Internal(format!("failed to parse message headers: {e}")))?;
    Ok(to_tuples(headers))
}

/// Convert mailparse headers to key-value tuples
///
/// Extracts header keys and values using mailparse's `get_key()` and `get_value()`
/// methods, which handle encoding and whitespace normalization.
fn to_tuples(headers: Vec<MailHeader<'_>>) -> Vec<(String, String)> {
    headers
        .into_iter()
        .map(|h| (h.get_key(), h.get_value()))
        .collect()
}

/// Convert header tuples to case-insensitive map
///
/// Returns the first value for each header key (case-insensitive). If a header
/// appears multiple times, only the first value is retained. Keys are normalized
/// to lowercase for case-insensitive lookup.
fn to_header_map(headers: &[(String, String)]) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for (k, v) in headers {
        let key = k.to_ascii_lowercase();
        map.entry(key).or_insert_with(|| v.clone());
    }
    map
}

/// Truncate string to maximum characters (Unicode-aware)
///
/// Preserves complete characters, never splitting multi-byte sequences.
/// Extract plain text body from a parsed email message.
///
/// Walks the MIME parts and returns the first `text/plain` body found.
/// Returns `None` if no text/plain part exists.
pub fn extract_body_text(parsed: &mailparse::ParsedMail<'_>) -> Option<String> {
    if parsed.subparts.is_empty() {
        let ct = parsed.ctype.mimetype.to_ascii_lowercase();
        if ct == "text/plain" || ct == "text" {
            return parsed.get_body().ok();
        }
        return None;
    }
    for sub in &parsed.subparts {
        if let Some(text) = extract_body_text(sub) {
            return Some(text);
        }
    }
    None
}

pub fn truncate_chars(input: String, max_chars: usize) -> String {
    input.chars().take(max_chars).collect()
}

#[cfg(test)]
mod tests {
    use super::{curated_headers, parse_message, truncate_chars};

    /// Tests that Unicode strings are truncated by character, not byte.
    #[test]
    fn truncates_unicode_by_character() {
        let input = "a😀b😀c".to_owned();
        let out = truncate_chars(input, 4);
        assert_eq!(out, "a😀b😀");
    }

    /// Other `text/*` bodies (real world: `text/markdown` inside S/MIME
    /// signed-data) are surfaced as the text body — they are message
    /// content, not invisible parts.
    #[test]
    fn extracts_markdown_and_other_text_bodies() {
        let raw = b"From: a@example.com\r\n\
Subject: markdown body\r\n\
Content-Type: text/markdown; charset=\"UTF-8\"\r\n\
Content-Transfer-Encoding: quoted-printable\r\n\
\r\n\
Hi Arno,\r\n\
\r\n\
l=C3=BCuft.\r\n";
        let parsed = parse_message(raw, 1_000, false, false, 10_000).unwrap();
        assert_eq!(
            parsed.body_text.as_deref(),
            Some("Hi Arno,\r\n\r\nlüuft.\r\n")
        );
        assert!(parsed.attachments.is_empty());

        // In a multipart/alternative, the first candidate wins in walk
        // order (single-pass extraction, matching the existing text/plain
        // semantics). The real-world shape for this bug was a SINGLE-part
        // text/markdown S/MIME body; mixed markdown+plain alternatives are
        // exotic, and either alternative is readable content.
        let raw_alt = b"Content-Type: multipart/alternative; boundary=BB\r\n\
\r\n\
--BB\r\n\
Content-Type: text/markdown\r\n\
\r\n\
markdown variant\r\n\
--BB\r\n\
Content-Type: text/plain\r\n\
\r\n\
plain variant\r\n\
--BB--\r\n";
        let parsed = parse_message(raw_alt, 1_000, false, false, 10_000).unwrap();
        assert_eq!(parsed.body_text.as_deref(), Some("markdown variant"));
    }

    /// Tests that `curated_headers` filters headers unless `include_all` is true.
    #[test]
    fn curated_headers_filters_unless_include_all() {
        let headers = vec![
            (
                "Date".to_owned(),
                "Wed, 1 Jan 2025 00:00:00 +0000".to_owned(),
            ),
            ("From".to_owned(), "sender@example.com".to_owned()),
            ("X-Custom".to_owned(), "value".to_owned()),
        ];

        let curated = curated_headers(&headers, false);
        assert_eq!(curated.len(), 2);
        assert!(curated.iter().any(|(k, _)| k.eq_ignore_ascii_case("date")));
        assert!(curated.iter().any(|(k, _)| k.eq_ignore_ascii_case("from")));

        let all = curated_headers(&headers, true);
        assert_eq!(all.len(), 3);
    }

    /// Tests parsing of a simple plain text message and verifies header and body extraction.
    #[test]
    fn parses_simple_plain_text_message() {
        let raw = b"From: sender@example.com\r\nTo: user@example.com\r\nSubject: Hi\r\nDate: Wed, 1 Jan 2025 00:00:00 +0000\r\n\r\nHello there";
        let parsed = parse_message(raw, 2000, false, false, 10000).expect("parse should succeed");

        assert_eq!(parsed.subject.as_deref(), Some("Hi"));
        assert_eq!(parsed.from.as_deref(), Some("sender@example.com"));
        assert_eq!(parsed.to.as_deref(), Some("user@example.com"));
        assert_eq!(parsed.body_text.as_deref(), Some("Hello there"));
        assert!(parsed.attachments.is_empty());
    }

    /// Tests that `collect_attachments` decodes a base64 part and that its
    /// `part_id` matches what `parse_message` reports for the same message.
    #[test]
    fn collect_attachments_decodes_and_matches_part_ids() {
        use super::collect_attachments;
        // multipart/mixed with a text body (1.1) and a base64 attachment (1.2)
        let raw = b"From: a@example.com\r\nTo: b@example.com\r\nSubject: With file\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=BND\r\n\r\n--BND\r\nContent-Type: text/plain\r\n\r\nbody text\r\n--BND\r\nContent-Type: application/pdf; name=\"report.pdf\"\r\nContent-Disposition: attachment; filename=\"report.pdf\"\r\nContent-Transfer-Encoding: base64\r\n\r\naGVsbG8gd29ybGQ=\r\n--BND--\r\n";

        let parsed = parse_message(raw, 2000, false, false, 10000).expect("parse ok");
        assert_eq!(parsed.attachments.len(), 1);
        let meta_part_id = parsed.attachments[0].part_id.clone();

        let atts = collect_attachments(raw).expect("collect ok");
        assert_eq!(atts.len(), 1);
        let att = &atts[0];
        assert_eq!(att.filename.as_deref(), Some("report.pdf"));
        assert_eq!(att.content_type, "application/pdf");
        assert_eq!(att.bytes, b"hello world");
        // The part_id from collect_attachments lines up with parse_message's.
        assert_eq!(att.part_id, meta_part_id);
    }

    /// Exchange/Outlook invitations: multipart/alternative with EMPTY
    /// text/plain + EMPTY text/html and the actual content only in a
    /// text/calendar part (method=REQUEST). Formerly invisible — the empty
    /// plain part occupied the body slot and the calendar part was dropped.
    #[test]
    fn extracts_calendar_invitation_from_empty_alternatives() {
        let raw = b"From: a@example.com\r\n\
Subject: Einladung\r\n\
MIME-Version: 1.0\r\n\
Content-Type: multipart/alternative; boundary=BB\r\n\
\r\n\
\r\n\
--BB\r\n\
Content-Type: text/plain; charset=utf-8\r\n\
\r\n\
\r\n\
--BB\r\n\
Content-Type: text/html; charset=utf-8\r\n\
\r\n\
\r\n\
--BB\r\n\
Content-Type: text/calendar; method=REQUEST; charset=UTF-8\r\n\
Content-Transfer-Encoding: quoted-printable\r\n\
\r\n\
BEGIN:VCALENDAR\r\n\
METHOD:REQUEST\r\n\
BEGIN:VEVENT\r\n\
UID:20261203A1@example.com\r\n\
SUMMARY:RZ Strategie\r\n\
DTSTART;TZID=Europe/Berlin:20261203T090000\r\n\
DTEND;TZID=Europe/Berlin:20261203T110000\r\n\
LOCATION:Besprechungsraum 1\r\n\
ORGANIZER;CN=Engstler:mailto:engstler@example.com\r\n\
END:VEVENT\r\n\
END:VCALENDAR\r\n\
--BB--\r\n";
        let parsed = parse_message(raw, 1_000, false, false, 10_000).unwrap();
        // The empty parts no longer hide the content: no fake empty body…
        assert_eq!(parsed.body_text, None);
        // …and the structured invitation is visible.
        let calendar = parsed.calendar.as_ref().expect("calendar block");
        assert_eq!(calendar.method.as_deref(), Some("REQUEST"));
        assert_eq!(calendar.summary.as_deref(), Some("RZ Strategie"));
        assert_eq!(
            calendar.dtstart.as_deref(),
            Some("TZID=Europe/Berlin:20261203T090000")
        );
        assert_eq!(calendar.location.as_deref(), Some("Besprechungsraum 1"));
        assert_eq!(
            calendar.organizer.as_deref(),
            Some("CN=Engstler:mailto:engstler@example.com")
        );
        assert_eq!(calendar.uid.as_deref(), Some("20261203A1@example.com"));
    }

    /// iCal folding: long lines continue on the next line after a space.
    #[test]
    fn ical_folded_summary_lines_join() {
        let raw = b"Content-Type: text/calendar; method=REQUEST\r\n\
\r\n\
BEGIN:VCALENDAR\r\n\
BEGIN:VEVENT\r\n\
SUMMARY:Save the Date CODE-Jahrestagung \r\n 2027/Annual Conference\r\n\
DTSTART:20270601T090000Z\r\n\
END:VEVENT\r\n\
END:VCALENDAR\r\n";
        let parsed = parse_message(raw, 1_000, false, false, 10_000).unwrap();
        let calendar = parsed.calendar.as_ref().expect("calendar block");
        assert_eq!(
            calendar.summary.as_deref(),
            Some("Save the Date CODE-Jahrestagung 2027/Annual Conference")
        );
        assert_eq!(calendar.dtstart.as_deref(), Some("20270601T090000Z"));
    }

    /// Calendar parts as ATTACHMENTS (filename present, e.g. invite.ics)
    /// stay attachments — they are not body content and not double-parsed.
    #[test]
    fn calendar_attachment_stays_attachment() {
        let raw = b"Content-Type: multipart/mixed; boundary=BB\r\n\
\r\n\
--BB\r\n\
Content-Type: text/plain\r\n\
\r\n\
Please see the attached invitation.\r\n\
--BB\r\n\
Content-Type: text/calendar; method=REQUEST; name=\"invite.ics\"\r\n\
Content-Disposition: attachment; filename=\"invite.ics\"\r\n\
\r\n\
BEGIN:VCALENDAR\r\n\
BEGIN:VEVENT\r\n\
SUMMARY:X\r\n\
END:VEVENT\r\n\
END:VCALENDAR\r\n\
--BB--\r\n";
        let parsed = parse_message(raw, 1_000, false, false, 10_000).unwrap();
        assert_eq!(
            parsed.body_text.as_deref(),
            Some("Please see the attached invitation.")
        );
        assert_eq!(
            parsed.calendar, None,
            "attachment calendar is not parsed into the block"
        );
        assert_eq!(parsed.attachments.len(), 1);
        assert_eq!(
            parsed.attachments[0].filename.as_deref(),
            Some("invite.ics")
        );
    }
}
