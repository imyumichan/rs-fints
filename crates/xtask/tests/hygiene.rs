//! Repository security & privacy hygiene checks (`hygiene_*`):
//! - Tier 1: `.expose(` / `::expose(` confined to `src/wire/envelope.rs` in non-test `src/`.
//! - Tier 4: No tracked `.json` files outside an explicit allowlist, no real (Mod-97-valid)
//!   IBANs outside documented dummy test fixtures, and no unmasked FinTS `HNSHA` credential
//!   segments (including Base64-encoded `HNHBK` blobs and allowlisted JSON trace payloads).

use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Allowlisted tracked `.json` files (empty by default; seam for reviewed replay fixtures).
const ALLOWED_TRACKED_JSON_FILES: &[&str] = &[];

/// Documented public dummy IBANs permitted in unit/integration tests and docs.
const ALLOWED_DUMMY_IBANS: &[&str] = &[
    "DE02120300000000202051",
    "DE12500105170648489890",
    "DE27100777770209299700",
    "DE44500105175407324931",
    "DE75512108001245126199",
    "DE89370400440532013000",
];

/// Exact synthetic unit-test assertions exercising wire envelope serialization of `HNSHA` DE 3.
const ALLOWED_SYNTHETIC_HNSHA: &[(&str, &str)] = &[
    ("src/wire/envelope.rs", "12345"),
    ("src/wire/envelope.rs", "12345:678901"),
    ("tests/wire_tests.rs", "p?+i?:n?'9??8?@7"),
    ("tests/wire_tests.rs", "p?+i?:n?'9??8?@7:654321"),
];

/// Base64 prefix of ASCII `"HNHBK"` (`0x48 0x4E 0x48 0x42 0x4B`).
const BASE64_HNHBK_PREFIX: &str = "SE5IQks";

fn repo_root() -> PathBuf {
    xtask::workspace_root().expect("workspace root must resolve")
}

fn normalize_rel_path(path: &Path, root: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/")
}

fn git_tracked_files(root: &Path) -> Vec<String> {
    let output = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(["ls-files", "-z"])
        .output()
        .expect("`git ls-files -z` must execute");
    assert!(
        output.status.success(),
        "`git ls-files -z` failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    output
        .stdout
        .split(|&b| b == 0)
        .filter(|slice| !slice.is_empty())
        .map(|slice| {
            std::str::from_utf8(slice)
                .expect("git tracked path must be valid UTF-8")
                .replace('\\', "/")
        })
        .collect()
}

fn walk_rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            walk_rs_files(&path, out);
        } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            out.push(path);
        }
    }
}

fn read_utf8_file(path: &Path) -> Option<String> {
    match fs::read(path) {
        Ok(bytes) => String::from_utf8(bytes).ok(),
        Err(err) if err.kind() == ErrorKind::NotFound => None,
        Err(err) => panic!("failed to read {}: {err}", path.display()),
    }
}

fn bytes_to_iso8859_1(bytes: &[u8]) -> String {
    bytes.iter().map(|&b| char::from(b)).collect()
}

// ---------------------------------------------------------------------------
// Tier 1: `.expose(` / `::expose(` confinement scanner
// ---------------------------------------------------------------------------

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn push_blank_preserving_newlines(out: &mut Vec<u8>, slice: &[u8]) {
    for &b in slice {
        out.push(if b == b'\n' { b'\n' } else { b' ' });
    }
}

/// Try to match a Rust raw string (`r"..."`, `r#"..."#`, `br#"..."#`, `cr#"..."#`) starting at `i`.
/// Returns `Some((open_end, hashes))` if a raw string starts at `i`.
fn match_raw_string_start(bytes: &[u8], i: usize) -> Option<(usize, usize)> {
    if i > 0 && is_ident_byte(bytes[i - 1]) {
        return None;
    }
    let after_prefix = match bytes[i..] {
        [b'b' | b'c', b'r', ..] => i + 2,
        [b'r', ..] => i + 1,
        _ => return None,
    };
    let hashes = bytes[after_prefix..]
        .iter()
        .take_while(|&&b| b == b'#')
        .count();
    let quote_idx = after_prefix + hashes;
    (bytes.get(quote_idx) == Some(&b'"')).then_some((quote_idx + 1, hashes))
}

/// Try to match a Rust character or byte-character literal (`'a'`, `'\''`, `'\x41'`, `'\u{...}'`, `b'a'`)
/// without confusing Rust lifetimes (`'a`, `'static`, `'_`).
/// Returns `Some(end_exclusive)` when `bytes[i]` starts a valid char literal.
fn match_char_literal(bytes: &[u8], i: usize) -> Option<usize> {
    let rest = bytes.get(i..)?.strip_prefix(b"'")?;
    let end = if let Some(esc) = rest.strip_prefix(b"\\") {
        match esc {
            [b'u', b'{', tail @ ..] => {
                let len = tail.iter().position(|&b| b == b'}' || b == b'\n')?;
                if tail[len] != b'}' {
                    return None;
                }
                i + 4 + len + 1
            }
            [b'x', _, _, ..] => i + 5,
            [_, ..] => i + 3,
            [] => return None,
        }
    } else {
        let ch = std::str::from_utf8(rest).ok()?.chars().next()?;
        if matches!(ch, '\'' | '\n' | '\r') {
            return None;
        }
        i + 1 + ch.len_utf8()
    };
    (bytes.get(end) == Some(&b'\'')).then_some(end + 1)
}

/// Strip Rust `//` line comments, nested `/* ... */` block comments, and string/char literal
/// interiors while preserving line numbers (`\n`).
fn strip_comments_and_strings(src: &str) -> String {
    let bytes = src.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;

    while i < bytes.len() {
        // Line comment `//...`
        if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            let start = i;
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            push_blank_preserving_newlines(&mut out, &bytes[start..i]);
            continue;
        }

        // Nested block comment `/* ... */`
        if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            let start = i;
            i += 2;
            let mut depth = 1usize;
            while i < bytes.len() && depth > 0 {
                if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
                    depth += 1;
                    i += 2;
                } else if bytes[i] == b'*' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
                    depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
            }
            push_blank_preserving_newlines(&mut out, &bytes[start..i]);
            continue;
        }

        // Raw string literal `r#"..."#`, `br#"..."#`, `cr#"..."#`
        if let Some((content_start, hashes)) = match_raw_string_start(bytes, i) {
            push_blank_preserving_newlines(&mut out, &bytes[i..content_start - 1]);
            out.push(b'"');
            let mut j = content_start;
            let mut closed = false;
            while j < bytes.len() {
                if bytes[j] == b'"'
                    && j + 1 + hashes <= bytes.len()
                    && bytes[j + 1..j + 1 + hashes].iter().all(|&b| b == b'#')
                {
                    push_blank_preserving_newlines(&mut out, &bytes[content_start..j]);
                    out.push(b'"');
                    push_blank_preserving_newlines(&mut out, &bytes[j + 1..j + 1 + hashes]);
                    j += 1 + hashes;
                    closed = true;
                    break;
                }
                j += 1;
            }
            if !closed {
                push_blank_preserving_newlines(&mut out, &bytes[content_start..]);
            }
            i = j;
            continue;
        }

        // Normal string literal `"..."` (including `b"..."`, `c"..."`)
        if bytes[i] == b'"' {
            out.push(b'"');
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    push_blank_preserving_newlines(&mut out, &bytes[i..i + 2]);
                    i += 2;
                } else if bytes[i] == b'"' {
                    out.push(b'"');
                    i += 1;
                    break;
                } else {
                    out.push(if bytes[i] == b'\n' { b'\n' } else { b' ' });
                    i += 1;
                }
            }
            continue;
        }

        // Character literal `'x'` (preserving lifetimes like `'a` or `'static`)
        if bytes[i] == b'\''
            && let Some(end) = match_char_literal(bytes, i)
        {
            out.push(b'\'');
            push_blank_preserving_newlines(&mut out, &bytes[i + 1..end - 1]);
            out.push(b'\'');
            i = end;
            continue;
        }

        out.push(bytes[i]);
        i += 1;
    }

    String::from_utf8(out).expect("stripped Rust source remains valid UTF-8")
}

/// Match `#[cfg(test)]` (allowing whitespace between tokens) starting at `i`.
/// Returns `Some(end_exclusive)` pointing right after the closing `]`.
fn match_cfg_test_attr(bytes: &[u8], i: usize) -> Option<usize> {
    let mut rest = bytes.get(i..)?.strip_prefix(b"#[")?.trim_ascii_start();
    rest = rest.strip_prefix(b"cfg")?;
    if rest.first().is_some_and(|&b| is_ident_byte(b)) {
        return None;
    }
    rest = rest
        .trim_ascii_start()
        .strip_prefix(b"(")?
        .trim_ascii_start();
    rest = rest.strip_prefix(b"test")?;
    if rest.first().is_some_and(|&b| is_ident_byte(b)) {
        return None;
    }
    rest = rest
        .trim_ascii_start()
        .strip_prefix(b")")?
        .trim_ascii_start()
        .strip_prefix(b"]")?;
    Some(bytes.len() - rest.len())
}

/// Strip every `#[cfg(test)]`-annotated item (braced `{ ... }` or `;`-terminated) from already
/// comment- and string-stripped Rust source, preserving line numbers (`\n`).
fn strip_cfg_test_items(stripped: &str) -> String {
    let bytes = stripped.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;

    while i < bytes.len() {
        if let Some(attr_end) = match_cfg_test_attr(bytes, i) {
            push_blank_preserving_newlines(&mut out, &bytes[i..attr_end]);
            i = attr_end;

            // Skip whitespace and any additional chained outer attributes `#[...]` on the same item.
            loop {
                while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                    out.push(if bytes[i] == b'\n' { b'\n' } else { b' ' });
                    i += 1;
                }
                if i + 1 < bytes.len() && bytes[i] == b'#' && bytes[i + 1] == b'[' {
                    let start = i;
                    i += 2;
                    let mut bracket_depth = 1usize;
                    while i < bytes.len() && bracket_depth > 0 {
                        match bytes[i] {
                            b'[' => bracket_depth += 1,
                            b']' => bracket_depth -= 1,
                            _ => {}
                        }
                        i += 1;
                    }
                    push_blank_preserving_newlines(&mut out, &bytes[start..i]);
                } else {
                    break;
                }
            }

            // Skip the annotated item until matching `}` (for braced items) or top-level `;`.
            let mut brace_depth = 0usize;
            let mut paren_bracket_depth = 0usize;
            let mut seen_brace = false;
            while i < bytes.len() {
                let b = bytes[i];
                out.push(if b == b'\n' { b'\n' } else { b' ' });
                i += 1;
                match b {
                    b'(' | b'[' => paren_bracket_depth += 1,
                    b')' | b']' => paren_bracket_depth = paren_bracket_depth.saturating_sub(1),
                    b'{' => {
                        brace_depth += 1;
                        if paren_bracket_depth == 0 {
                            seen_brace = true;
                        }
                    }
                    b'}' => {
                        brace_depth = brace_depth.saturating_sub(1);
                        if seen_brace && brace_depth == 0 && paren_bracket_depth == 0 {
                            break;
                        }
                    }
                    b';' if !seen_brace && paren_bracket_depth == 0 => break,
                    _ => {}
                }
            }
            continue;
        }

        out.push(bytes[i]);
        i += 1;
    }

    String::from_utf8(out).expect("cfg(test)-stripped Rust source remains valid UTF-8")
}

/// Find 1-based line numbers of non-test `.expose(` or `::expose(` calls in Rust source.
fn find_non_test_expose_calls(src: &str) -> Vec<usize> {
    let cleaned = strip_cfg_test_items(&strip_comments_and_strings(src));
    let bytes = cleaned.as_bytes();
    let mut hits = Vec::new();
    let mut line = 1usize;
    let mut i = 0;

    while i < bytes.len() {
        if bytes[i] == b'\n' {
            line += 1;
            i += 1;
            continue;
        }

        let after_prefix = if bytes[i] == b'.' && (i == 0 || bytes[i - 1] != b'.') {
            Some(i + 1)
        } else if bytes[i..].starts_with(b"::") {
            Some(i + 2)
        } else {
            None
        };

        if let Some(j) = after_prefix
            && let Some(rest) = bytes[j..].trim_ascii_start().strip_prefix(b"expose")
            && !rest.first().is_some_and(|&b| is_ident_byte(b))
            && let Some(after_paren) = rest.trim_ascii_start().strip_prefix(b"(")
        {
            hits.push(line);
            let next_i = bytes.len() - after_paren.len();
            line += bytes[i..next_i].iter().filter(|&&b| b == b'\n').count();
            i = next_i;
            continue;
        }

        i += 1;
    }

    hits
}

// ---------------------------------------------------------------------------
// Compact pure-Rust standard Base64 decoder & JSON field extractor
// ---------------------------------------------------------------------------

fn decode_base64_char(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

fn decode_base64_standard(input: &str) -> Option<Vec<u8>> {
    let cleaned: Vec<u8> = input.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    let mut out = Vec::with_capacity((cleaned.len() / 4) * 3);
    let mut chunks = cleaned.chunks(4);
    while let Some(chunk) = chunks.next() {
        if chunk.len() < 2 {
            return None;
        }
        let (b0, b1) = (decode_base64_char(chunk[0])?, decode_base64_char(chunk[1])?);
        out.push((b0 << 2) | (b1 >> 4));
        if chunk.len() == 2 || (chunk.len() == 4 && chunk[2] == b'=' && chunk[3] == b'=') {
            return chunks.next().is_none().then_some(out);
        }
        let b2 = decode_base64_char(chunk[2])?;
        out.push((b1 << 4) | (b2 >> 2));
        if chunk.len() == 3 || (chunk.len() == 4 && chunk[3] == b'=') {
            return chunks.next().is_none().then_some(out);
        }
        let b3 = decode_base64_char(chunk[3])?;
        out.push((b2 << 6) | b3);
    }
    Some(out)
}

/// Unescape RFC 8259 `\/` and strip `\r`/`\n`/`\t` escapes inside a JSON Base64 string.
fn unescape_json_b64(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = String::with_capacity(raw.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 1 < bytes.len() {
            match bytes[i + 1] {
                b'/' => out.push('/'),
                b'r' | b'n' | b't' => {}
                other => {
                    out.push('\\');
                    out.push(char::from(other));
                }
            }
            i += 2;
        } else {
            out.push(char::from(bytes[i]));
            i += 1;
        }
    }
    out
}

/// Extract decoded payloads for `"request_b64"` and `"response_b64"` JSON string fields.
fn extract_json_b64_payloads(json: &str) -> Vec<String> {
    let bytes = json.as_bytes();
    let mut decoded_payloads = Vec::new();

    for key in [r#""request_b64""#, r#""response_b64""#] {
        let mut search_from = 0;
        while let Some(pos) = json[search_from..].find(key) {
            let after_key = search_from + pos + key.len();
            let rest = bytes[after_key..].trim_ascii_start();
            if let Some(after_colon) = rest.strip_prefix(b":")
                && let Some(after_quote) = after_colon.trim_ascii_start().strip_prefix(b"\"")
            {
                let val_start = bytes.len() - after_quote.len();
                let mut j = val_start;
                while j < bytes.len() {
                    if bytes[j] == b'\\' && j + 1 < bytes.len() {
                        j += 2;
                    } else if bytes[j] == b'"' {
                        break;
                    } else {
                        j += 1;
                    }
                }
                if j < bytes.len() && bytes[j] == b'"' {
                    let unescaped = unescape_json_b64(&json[val_start..j]);
                    if let Some(raw_bytes) = decode_base64_standard(&unescaped) {
                        decoded_payloads.push(bytes_to_iso8859_1(&raw_bytes));
                    }
                    search_from = j + 1;
                    continue;
                }
            }
            search_from = after_key;
        }
    }

    decoded_payloads
}

/// Extract standalone Base64-encoded `HNHBK` blobs (`SE5IQks...`), including line-wrapped
/// Base64 (single `\r`/`\n` breaks between consecutive Base64 lines).
fn extract_base64_hnhbk_payloads(text: &str) -> Vec<String> {
    let bytes = text.as_bytes();
    let is_b64_byte = |b: u8| b.is_ascii_alphanumeric() || b == b'+' || b == b'/' || b == b'=';
    let mut payloads = Vec::new();
    let mut offset = 0;

    while let Some(pos) = text[offset..].find(BASE64_HNHBK_PREFIX) {
        let start = offset + pos;
        let boundary_before = start == 0 || !is_b64_byte(bytes[start - 1]);
        if boundary_before {
            let mut end = start + BASE64_HNHBK_PREFIX.len();
            while end < bytes.len() && is_b64_byte(bytes[end]) {
                end += 1;
            }
            let first_end = end;
            while end < bytes.len() && bytes[end - 1] != b'=' {
                let lb_end = match bytes[end] {
                    b'\r' if end + 1 < bytes.len() && bytes[end + 1] == b'\n' => end + 2,
                    b'\n' | b'\r' => end + 1,
                    _ => break,
                };
                let mut line_end = lb_end;
                while line_end < bytes.len() && bytes[line_end] != b'\n' && bytes[line_end] != b'\r'
                {
                    line_end += 1;
                }
                if line_end == lb_end || !bytes[lb_end..line_end].iter().all(|&b| is_b64_byte(b)) {
                    break;
                }
                end = line_end;
            }
            let decoded = decode_base64_standard(&text[start..end]).or_else(|| {
                (end != first_end)
                    .then(|| decode_base64_standard(&text[start..first_end]))
                    .flatten()
            });
            if end - start >= 16
                && let Some(raw_bytes) = decoded
                && raw_bytes.starts_with(b"HNHBK")
            {
                payloads.push(bytes_to_iso8859_1(&raw_bytes));
            }
            offset = end;
        } else {
            offset = start + 1;
        }
    }

    payloads
}

/// Extract decoded payloads from both JSON `request_b64`/`response_b64` fields (for `.json`
/// files) and standalone Base64-encoded `HNHBK` blobs (for any file).
fn extract_encoded_payloads(rel_path: &str, content: &str) -> Vec<(&'static str, usize, String)> {
    let mut payloads = Vec::new();
    if rel_path.to_ascii_lowercase().ends_with(".json") {
        for (idx, payload) in extract_json_b64_payloads(content).into_iter().enumerate() {
            payloads.push(("json b64 payload", idx, payload));
        }
    }
    for (idx, payload) in extract_base64_hnhbk_payloads(content)
        .into_iter()
        .enumerate()
    {
        payloads.push(("base64 HNHBK blob", idx, payload));
    }
    payloads
}

// ---------------------------------------------------------------------------
// Tier 4a: ISO 13616 / ISO 7064 Mod-97-10 IBAN scanner
// ---------------------------------------------------------------------------

/// Official ISO 13616 IBAN lengths for SEPA and SWIFT IBAN Registry countries.
fn iban_country_length(cc: &str) -> Option<usize> {
    match cc {
        "NO" => Some(15),
        "BE" => Some(16),
        "DK" | "FO" | "FI" | "GL" | "NL" | "SD" => Some(18),
        "MK" | "SI" => Some(19),
        "AT" | "BA" | "EE" | "KZ" | "XK" | "LT" | "LU" => Some(20),
        "CR" | "HR" | "LV" | "LI" | "CH" => Some(21),
        "BH" | "BG" | "DE" | "GE" | "IE" | "ME" | "RS" | "GB" | "VA" => Some(22),
        "GI" | "IL" | "IQ" | "TL" | "AE" => Some(23),
        "AD" | "CZ" | "MD" | "PK" | "RO" | "SA" | "SK" | "ES" | "SE" | "TN" | "VG" => Some(24),
        "LY" | "PT" | "ST" => Some(25),
        "IS" | "TR" => Some(26),
        "FR" | "GR" | "IT" | "MR" | "MC" | "SM" => Some(27),
        "AL" | "AZ" | "BY" | "CY" | "DO" | "GT" | "HU" | "LB" | "PL" | "SV" => Some(28),
        "BR" | "EG" | "PS" | "QA" | "UA" => Some(29),
        "JO" | "KW" | "MU" => Some(30),
        "MT" | "SC" => Some(31),
        "LC" => Some(32),
        _ => None,
    }
}

/// ISO 7064 Mod-97-10 remainder over an uppercase ASCII-alphanumeric IBAN (`1` = valid).
fn iban_mod97(normalized: &str) -> u32 {
    let bytes = normalized.as_bytes();
    let mut rem = 0u32;
    for &b in bytes[4..].iter().chain(&bytes[..4]) {
        if b.is_ascii_digit() {
            rem = (rem * 10 + u32::from(b - b'0')) % 97;
        } else {
            let val = u32::from(b - b'A') + 10;
            rem = (rem * 100 + val) % 97;
        }
    }
    rem
}

/// Scan `text` for ISO 13616 + Mod-97-10 valid IBANs not in `ALLOWED_DUMMY_IBANS`.
/// Returns `(line_number, normalized_iban)` pairs.
fn find_disallowed_ibans_in_text(text: &str) -> Vec<(usize, String)> {
    let bytes = text.as_bytes();
    let mut findings = Vec::new();
    let mut line = 1usize;
    let mut i = 0;

    while i + 15 <= bytes.len() {
        if bytes[i] == b'\n' {
            line += 1;
            i += 1;
            continue;
        }

        let boundary_before = i == 0 || !bytes[i - 1].is_ascii_alphanumeric();
        if boundary_before
            && bytes[i].is_ascii_alphabetic()
            && bytes[i + 1].is_ascii_alphabetic()
            && bytes[i + 2].is_ascii_digit()
            && bytes[i + 3].is_ascii_digit()
        {
            let cc = [
                bytes[i].to_ascii_uppercase(),
                bytes[i + 1].to_ascii_uppercase(),
            ];
            let cc_str = std::str::from_utf8(&cc).unwrap_or("");
            if let Some(expected_len) = iban_country_length(cc_str) {
                let mut norm = String::with_capacity(expected_len);
                norm.push_str(cc_str);
                norm.push(char::from(bytes[i + 2]));
                norm.push(char::from(bytes[i + 3]));

                let mut j = i + 4;
                let mut prev_sep = false;
                while j < bytes.len() && norm.len() < expected_len {
                    let b = bytes[j];
                    if b.is_ascii_alphanumeric() {
                        norm.push(char::from(b.to_ascii_uppercase()));
                        prev_sep = false;
                        j += 1;
                    } else if (b == b' ' || b == b'-') && !prev_sep {
                        prev_sep = true;
                        j += 1;
                    } else {
                        break;
                    }
                }

                let boundary_after = j >= bytes.len() || !bytes[j].is_ascii_alphanumeric();
                if norm.len() == expected_len
                    && boundary_after
                    && iban_mod97(&norm) == 1
                    && !ALLOWED_DUMMY_IBANS.contains(&norm.as_str())
                {
                    findings.push((line, norm));
                }
            }
        }

        i += 1;
    }

    findings
}

fn scan_file_for_disallowed_ibans(rel_path: &str, content: &str) -> Vec<String> {
    let mut violations = Vec::new();
    for (line, iban) in find_disallowed_ibans_in_text(content) {
        violations.push(format!("{rel_path}:{line}: disallowed valid IBAN {iban}"));
    }
    for (kind, idx, payload) in extract_encoded_payloads(rel_path, content) {
        for (_, iban) in find_disallowed_ibans_in_text(&payload) {
            violations.push(format!(
                "{rel_path} ({kind} #{idx}): disallowed valid IBAN {iban}"
            ));
        }
    }
    violations
}

// ---------------------------------------------------------------------------
// Tier 4b: FinTS `HNSHA` unmasked credential scanner (`?`-escape aware)
// ---------------------------------------------------------------------------

/// Advance past one FinTS data element (respecting `?` escapes) up to an unescaped delimiter.
/// Returns `Some((element_slice, next_index, delimiter_byte))` or `None` on line break / EOF.
fn read_fints_de(bytes: &[u8], start: usize) -> Option<(&[u8], usize, u8)> {
    let mut j = start;
    while j < bytes.len() {
        let b = bytes[j];
        if b == b'?' {
            if j + 1 >= bytes.len() {
                return None;
            }
            j += 2;
            continue;
        }
        if b == b'\n' || b == b'\r' {
            return None;
        }
        if b == b'+' || b == b'\'' {
            return Some((&bytes[start..j], j + 1, b));
        }
        j += 1;
    }
    None
}

/// Split a FinTS DEG on unescaped `:` separators (respecting `?:` and `??`).
fn split_fints_deg(de: &str) -> Vec<&str> {
    let bytes = de.as_bytes();
    let mut parts = Vec::new();
    let mut start = 0;
    let mut i = 0;

    while i < bytes.len() {
        if bytes[i] == b'?' && i + 1 < bytes.len() {
            i += 2;
            continue;
        }
        if bytes[i] == b':' {
            parts.push(&de[start..i]);
            start = i + 1;
        }
        i += 1;
    }
    parts.push(&de[start..]);
    parts
}

fn skip_digits(bytes: &[u8], mut j: usize) -> Option<usize> {
    let start = j;
    while j < bytes.len() && bytes[j].is_ascii_digit() {
        j += 1;
    }
    (j > start).then_some(j)
}

/// Scan `text` for FinTS `HNSHA:<num>:<ver>+<de1>+<de2>+<de3>'` segments where any non-empty
/// `:`-component of `<de3>` differs from `"****"`.
/// Returns `(line_number, raw_de3)` pairs.
fn find_unmasked_hnsha_in_text(text: &str) -> Vec<(usize, String)> {
    let bytes = text.as_bytes();
    let mut findings = Vec::new();
    let mut offset = 0;

    while let Some(pos) = text[offset..].find("HNSHA:") {
        let start = offset + pos;
        let Some(after_num) = skip_digits(bytes, start + "HNSHA:".len()) else {
            offset = start + 1;
            continue;
        };
        if bytes.get(after_num) != Some(&b':') {
            offset = start + 1;
            continue;
        }
        let Some(mut j) = skip_digits(bytes, after_num + 1) else {
            offset = start + 1;
            continue;
        };
        // Optional reference segment number `:<digits>`
        if bytes.get(j) == Some(&b':') {
            let Some(after_ref) = skip_digits(bytes, j + 1) else {
                offset = start + 1;
                continue;
            };
            j = after_ref;
        }
        if bytes.get(j) != Some(&b'+') {
            offset = start + 1;
            continue;
        }

        // DE 1 (control reference), DE 2 (validation result), DE 3 (`<pin>` or `<pin>:<tan>`)
        let Some((_, after_de1, b'+')) = read_fints_de(bytes, j + 1) else {
            offset = start + 1;
            continue;
        };
        let Some((_, after_de2, b'+')) = read_fints_de(bytes, after_de1) else {
            offset = after_de1;
            continue;
        };
        let Some((de3_bytes, after_de3, _)) = read_fints_de(bytes, after_de2) else {
            offset = after_de2;
            continue;
        };
        let de3 = std::str::from_utf8(de3_bytes).unwrap_or("");
        if split_fints_deg(de3)
            .into_iter()
            .any(|part| !part.is_empty() && part != "****")
        {
            let line = bytes[..start].iter().filter(|&&b| b == b'\n').count() + 1;
            findings.push((line, de3.to_owned()));
        }

        offset = after_de3;
    }

    findings
}

fn scan_file_for_unmasked_hnsha(rel_path: &str, content: &str) -> Vec<String> {
    let mut violations = Vec::new();
    for (line, de3) in find_unmasked_hnsha_in_text(content) {
        if !ALLOWED_SYNTHETIC_HNSHA.contains(&(rel_path, de3.as_str())) {
            violations.push(format!(
                "{rel_path}:{line}: unmasked HNSHA DE 3 (len {})",
                de3.len()
            ));
        }
    }
    for (kind, idx, payload) in extract_encoded_payloads(rel_path, content) {
        for (_, de3) in find_unmasked_hnsha_in_text(&payload) {
            violations.push(format!(
                "{rel_path} ({kind} #{idx}): unmasked HNSHA DE 3 (len {})",
                de3.len()
            ));
        }
    }
    violations
}

fn scan_tracked_files(scanner: impl Fn(&str, &str) -> Vec<String>) -> Vec<String> {
    let root = repo_root();
    let mut violations = Vec::new();
    for rel in git_tracked_files(&root) {
        if let Some(content) = read_utf8_file(&root.join(&rel)) {
            violations.extend(scanner(&rel, &content));
        }
    }
    violations
}

// ---------------------------------------------------------------------------
// Repo-wide hygiene tests
// ---------------------------------------------------------------------------

#[test]
fn hygiene_expose_confined_to_envelope() {
    let root = repo_root();
    let mut rs_files = Vec::new();
    walk_rs_files(&root.join("src"), &mut rs_files);
    rs_files.sort();
    assert!(!rs_files.is_empty(), "expected Rust files under src/");

    let mut violations = Vec::new();
    for file in rs_files {
        let rel = normalize_rel_path(&file, &root);
        if rel == "src/tests.rs" || rel.ends_with("/tests.rs") || rel == "src/wire/envelope.rs" {
            continue;
        }
        let content = fs::read_to_string(&file)
            .unwrap_or_else(|e| panic!("failed to read {}: {e}", file.display()));
        for line in find_non_test_expose_calls(&content) {
            violations.push(format!(
                "{rel}:{line}: `.expose(` / `::expose(` is only permitted in src/wire/envelope.rs"
            ));
        }
    }

    assert!(
        violations.is_empty(),
        "found secret `.expose(` outside src/wire/envelope.rs:\n{}",
        violations.join("\n")
    );
}

#[test]
fn hygiene_no_tracked_json_files() {
    let root = repo_root();
    let violations: Vec<String> = git_tracked_files(&root)
        .into_iter()
        .filter(|rel| {
            rel.to_ascii_lowercase().ends_with(".json")
                && !ALLOWED_TRACKED_JSON_FILES.contains(&rel.as_str())
        })
        .collect();

    assert!(
        violations.is_empty(),
        "found disallowed tracked .json files (traces/sessions must never be committed):\n{}",
        violations.join("\n")
    );
}

#[test]
fn hygiene_no_real_ibans_in_tracked_files() {
    let violations = scan_tracked_files(scan_file_for_disallowed_ibans);
    assert!(
        violations.is_empty(),
        "found Mod-97-valid IBANs outside ALLOWED_DUMMY_IBANS:\n{}",
        violations.join("\n")
    );
}

#[test]
fn hygiene_no_unmasked_hnsha_in_tracked_files() {
    let violations = scan_tracked_files(scan_file_for_unmasked_hnsha);
    assert!(
        violations.is_empty(),
        "found unmasked FinTS HNSHA credentials in tracked files:\n{}",
        violations.join("\n")
    );
}

// ---------------------------------------------------------------------------
// Dynamic unit self-tests (constructed at runtime so hygiene.rs stays clean)
// ---------------------------------------------------------------------------

fn encode_base64_standard(input: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let (b0, b1, b2) = (
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        );
        out.push(char::from(T[usize::from(b0 >> 2)]));
        out.push(char::from(T[usize::from(((b0 & 0x03) << 4) | (b1 >> 4))]));
        out.push(if chunk.len() > 1 {
            char::from(T[usize::from(((b1 & 0x0F) << 2) | (b2 >> 6))])
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            char::from(T[usize::from(b2 & 0x3F)])
        } else {
            '='
        });
    }
    out
}

fn wrap_lines(s: &str, width: usize, sep: &str) -> String {
    s.as_bytes()
        .chunks(width)
        .map(|c| std::str::from_utf8(c).unwrap())
        .collect::<Vec<_>>()
        .join(sep)
}

fn make_valid_iban(country: &str, bban: &str) -> String {
    let seed = format!("{country}00{bban}");
    let check = 98 - iban_mod97(&seed);
    format!("{country}{check:02}{bban}")
}

#[test]
fn hygiene_self_test_expose_detector() {
    let expose_word = ["ex", "pose"].concat();

    // Positive detections: dot call, whitespace before `(`, path call `::expose(`, and after `"/*"` string
    let bad_src = format!(
        r#"
pub fn leak_a(p: &Pin) {{
    let _ = p.{expose_word}();
}}
pub fn leak_b(p: &Pin) {{
    let _ = p.{expose_word} ();
}}
pub fn leak_c(p: &Pin) {{
    let _ = Pin::{expose_word}(p);
}}
pub fn after_comment_like_string(p: &Pin) {{
    let _marker = "/* not a block comment";
    let _ = p.{expose_word}();
}}
"#
    );
    let hits = find_non_test_expose_calls(&bad_src);
    assert_eq!(
        hits,
        vec![3, 6, 9, 13],
        "expected exact 1-based line numbers for all 4 expose calls, got {hits:?}"
    );

    // Negative / safe cases: definition, comments (nested too), strings, and #[cfg(test)] items
    // (including a const-block `{ ... }` inside `[...]` in the signature).
    let safe_src = format!(
        r##"
pub fn {expose_word}(&self) -> &str {{ "" }}
// p.{expose_word}()
/* p.{expose_word}() /* nested p.{expose_word}() */ still comment p.{expose_word}() */
pub fn uses_string() -> &'static str {{
    let _r = r#"p.{expose_word}()"#;
    let _c = '"';
    "p.{expose_word}()"
}}
#[cfg(test)]
#[allow(unused)]
mod tests {{
    fn ok(p: &Pin) {{
        let _brace = "}}";
        let _ = p.{expose_word}();
    }}
}}
#[cfg(test)]
fn const_param_helper(_arr: [u8; {{ 1 + 1 }}], p: &Pin) {{
    let _ = p.{expose_word}();
}}
#[cfg(test)]
mod external_tests;
"##
    );
    assert!(
        find_non_test_expose_calls(&safe_src).is_empty(),
        "safe definitions, comments, strings, and #[cfg(test)] items must not trigger"
    );

    // Raw string with hashes ending at exact EOF must preserve line count without duplicating newlines.
    let eof_raw = "let s = r#\"line1\nline2\"#";
    assert_eq!(
        strip_comments_and_strings(eof_raw).matches('\n').count(),
        1,
        "multiline raw string at EOF must not duplicate newlines"
    );
}

#[test]
fn hygiene_self_test_iban_detector() {
    let valid_de = make_valid_iban("DE", "500500009876543210");
    let valid_at = make_valid_iban("AT", "1904300234573201");
    assert_eq!(iban_mod97(&valid_de), 1);
    assert_eq!(iban_mod97(&valid_at), 1);

    let grouped_spaces = format!(
        "Account {} {} {} {} {} {} is active",
        &valid_de[0..4],
        &valid_de[4..8],
        &valid_de[8..12],
        &valid_de[12..16],
        &valid_de[16..20],
        &valid_de[20..22]
    );
    let grouped_hyphens = format!(
        "{}-{}-{}-{}-{}",
        &valid_at[0..4],
        &valid_at[4..8],
        &valid_at[8..12],
        &valid_at[12..16],
        &valid_at[16..20]
    );
    let lowercase_de = valid_de.to_ascii_lowercase();

    for sample in [&valid_de, &grouped_spaces, &lowercase_de] {
        let hits = find_disallowed_ibans_in_text(sample);
        assert_eq!(hits.len(), 1, "expected 1 DE IBAN hit in '{sample}'");
        assert_eq!(hits[0].1, valid_de);
    }
    let at_hits = find_disallowed_ibans_in_text(&grouped_hyphens);
    assert_eq!(at_hits.len(), 1);
    assert_eq!(at_hits[0].1, valid_at);

    // Inside allowlisted JSON `response_b64` payload
    let json_with_b64_iban = format!(
        r#"{{"response_b64":"{}"}}"#,
        encode_base64_standard(format!("<IBAN>{valid_de}</IBAN>").as_bytes())
    );
    assert_eq!(
        scan_file_for_disallowed_ibans("fixtures/sample.json", &json_with_b64_iban).len(),
        1,
        "expected IBAN hit inside JSON b64"
    );

    // Inside standalone Base64-encoded HNHBK blob (even in non-JSON files)
    let hnhbk = ["HN", "HBK"].concat();
    let b64_hnhbk_iban = encode_base64_standard(
        format!("{hnhbk}:1:3+000000000080+300+0+1'HIUPD:5:6+123::{valid_de}'").as_bytes(),
    );
    assert_eq!(
        scan_file_for_disallowed_ibans("docs/example.md", &b64_hnhbk_iban).len(),
        1,
        "expected IBAN hit inside standalone Base64 HNHBK blob"
    );

    // Non-matches: bad checksum, embedded token, wrong length, and allowlisted dummy IBANs
    let bad_checksum = format!("DE00{}", &valid_de[4..]);
    let embedded = format!("PREFIX{valid_de}SUFFIX");
    for safe in [bad_checksum.as_str(), embedded.as_str(), &valid_de[..18]] {
        assert!(find_disallowed_ibans_in_text(safe).is_empty());
    }
    for dummy in ALLOWED_DUMMY_IBANS {
        assert_eq!(iban_mod97(dummy), 1);
        assert!(find_disallowed_ibans_in_text(dummy).is_empty());
    }
}

#[test]
fn hygiene_self_test_hnsha_detector() {
    let seg = ["HN", "SHA"].concat();
    let hnhbk = ["HN", "HBK"].concat();

    // 1. Plaintext unmasked PIN, partial mask PIN:TAN, and FinTS `?`-escaped PIN
    let unmasked_pin = format!("{seg}:4:2+12345678901234++99999'");
    let unmasked_tan = format!("{seg}:4:2+12345678901234++****:888888'");
    let escaped_pin = format!("{seg}:4:2+12345678901234++p?'1?+2?:3??4'");
    for sample in [&unmasked_pin, &unmasked_tan, &escaped_pin] {
        assert_eq!(find_unmasked_hnsha_in_text(sample).len(), 1);
    }

    // 2. Masked variants and empty DE 3 are permitted
    let masked_pin = format!("{seg}:4:2+12345678901234++****'");
    let masked_pin_tan = format!("{seg}:4:2+12345678901234++****:****'");
    let empty_de3 = format!("{seg}:4:2+12345678901234++'");
    for safe in [&masked_pin, &masked_pin_tan, &empty_de3] {
        assert!(find_unmasked_hnsha_in_text(safe).is_empty());
    }

    // 3. Exact allowlist `(path, de3)` is scoped strictly by both file path and DE 3 value
    let envelope_allowed = format!("{seg}:5:2+12345678901234++12345'");
    assert!(scan_file_for_unmasked_hnsha("src/wire/envelope.rs", &envelope_allowed).is_empty());
    assert_eq!(
        scan_file_for_unmasked_hnsha("src/other.rs", &envelope_allowed).len(),
        1
    );
    assert_eq!(
        scan_file_for_unmasked_hnsha("src/wire/envelope.rs", &unmasked_pin).len(),
        1
    );

    // 4. Standalone Base64 HNHBK blob (single-line and 76-column line-wrapped with \n and \r\n)
    let long_unmasked_msg =
        format!("{hnhbk}:1:3+000000000120+300+0+1'HKIDN:3:2+280:10000000+alice+0+1'{unmasked_pin}");
    let raw_masked_msg = format!("{hnhbk}:1:3+000000000050+300+0+1'{masked_pin}");
    let b64_unmasked = encode_base64_standard(long_unmasked_msg.as_bytes());
    let b64_masked = encode_base64_standard(raw_masked_msg.as_bytes());
    assert!(b64_unmasked.starts_with(BASE64_HNHBK_PREFIX));
    assert!(b64_unmasked.len() > 76, "fixture must span >76 Base64 cols");

    assert_eq!(
        scan_file_for_unmasked_hnsha("docs/example.md", &format!("blob: {b64_unmasked}")).len(),
        1
    );
    assert!(
        scan_file_for_unmasked_hnsha("docs/example.md", &format!("blob: {b64_masked}")).is_empty()
    );

    for sep in ["\n", "\r\n"] {
        let wrapped = format!(
            "```text{sep}{}{sep}{sep}Trailing prose line{sep}```",
            wrap_lines(&b64_unmasked, 76, sep)
        );
        assert_eq!(
            scan_file_for_unmasked_hnsha("docs/wrapped.md", &wrapped).len(),
            1,
            "76-column line-wrapped Base64 HNHBK ({sep:?}) with unmasked HNSHA must be caught"
        );
    }

    // 5. JSON `request_b64` carrying unmasked HNSHA, including RFC 8259 `\/` and `\n` escapes
    //    `???` (0x3F 0x3F 0x3F) guarantees `/` in Base64 output.
    let slash_msg = format!("{hnhbk}:1:3+000000000060+300+0+1'???'{unmasked_pin}");
    let b64_with_slash = encode_base64_standard(slash_msg.as_bytes());
    assert!(
        b64_with_slash.contains('/'),
        "fixture Base64 must contain '/' to exercise JSON \\/ unescaping"
    );
    let escaped_json_val = wrap_lines(&b64_with_slash.replace('/', r"\/"), 40, r"\n");
    let json_escaped = format!(r#"{{"request_b64": "{escaped_json_val}"}}"#);
    assert!(
        !scan_file_for_unmasked_hnsha("fixtures/trace.json", &json_escaped).is_empty(),
        "JSON request_b64 with \\/-escaped '/' and \\n escapes must be caught"
    );
}

#[test]
fn hygiene_self_test_hygiene_file_itself_is_clean() {
    let rel = "crates/xtask/tests/hygiene.rs";
    let content = fs::read_to_string(repo_root().join(rel)).expect("hygiene.rs must be readable");
    assert!(scan_file_for_disallowed_ibans(rel, &content).is_empty());
    assert!(scan_file_for_unmasked_hnsha(rel, &content).is_empty());
}
