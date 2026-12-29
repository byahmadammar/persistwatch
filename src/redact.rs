//! Privacy redaction helpers and restrictive file output for `PersistWatch`.
//!
//! Provides opt-in `--redact` scrubbing of hostnames, OS usernames, user profile
//! paths, task principals, Firefox profile salts, and inline CLI/URL secrets so
//! snapshots and HTML/JSON/table reports can be shared safely.

use std::io;
use std::path::Path;

use crate::model::{PersistenceEntry, ScanSnapshot};
use crate::snapshot::{DiffItem, DiffReport};

const REDACTED: &str = "<REDACTED>";

/// Writes `content` to `path` atomically with user-private permissions (`0600`) on Unix.
pub fn write_private_file(path: &Path, content: &str) -> io::Result<()> {
    crate::write_bytes_atomic(path, content.as_bytes()).map_err(|err| match err {
        crate::error::PersistWatchError::Io { source, .. } => source,
        other => io::Error::other(other.to_string()),
    })
}

/// Returns a privacy-redacted clone of `snapshot` safe for external sharing.
pub fn redact_snapshot(snapshot: &ScanSnapshot) -> ScanSnapshot {
    let mut out = snapshot.clone();
    if out.hostname != "offline-image" {
        out.hostname = "<REDACTED-HOST>".to_string();
    }
    if out.username != "offline" {
        out.username = "<REDACTED-USER>".to_string();
    }
    for entry in &mut out.entries {
        redact_entry(entry);
    }
    for warning in &mut out.warnings {
        warning.location = redact_text(&warning.location);
        warning.message = redact_text(&warning.message);
    }
    out
}

/// Returns a privacy-redacted clone of `diff` safe for external sharing.
pub fn redact_diff(diff: &DiffReport) -> DiffReport {
    let mut out = diff.clone();
    if out.baseline_hostname != "offline-image" {
        out.baseline_hostname = "<REDACTED-HOST>".to_string();
    }
    if out.current_hostname != "offline-image" {
        out.current_hostname = "<REDACTED-HOST>".to_string();
    }
    for item in &mut out.items {
        redact_diff_item(item);
    }
    out
}

fn redact_diff_item(item: &mut DiffItem) {
    item.id = redact_text(&item.id);
    item.location = redact_text(&item.location);
    if let Some(ref mut base) = item.baseline {
        redact_entry(base);
    }
    if let Some(ref mut curr) = item.current {
        redact_entry(curr);
    }
    for change in &mut item.field_changes {
        if let Some(ref mut before) = change.before {
            *before = redact_text(before);
        }
        if let Some(ref mut after) = change.after {
            *after = redact_text(after);
        }
    }
    for hint in &mut item.diff_risk_hints {
        hint.description = redact_text(&hint.description);
    }
}

fn redact_entry(entry: &mut PersistenceEntry) {
    entry.id = redact_text(&entry.id);
    entry.location = redact_text(&entry.location);
    if let Some(ref mut cmd) = entry.command {
        *cmd = redact_text(cmd);
    }
    if let Some(ref mut args) = entry.arguments {
        *args = redact_text(args);
    }
    if let Some(ref mut target) = entry.target_path {
        *target = redact_text(target);
    }
    if let Some(ref mut ev) = entry.evidence {
        ev.path = redact_text(&ev.path);
    }
    for hint in &mut entry.risk_hints {
        hint.description = redact_text(&hint.description);
    }
    for (key, val) in &mut entry.metadata {
        let lower_key = key.to_ascii_lowercase();
        if matches!(
            lower_key.as_str(),
            "author" | "user_id" | "principal_user" | "account" | "profile" | "profile_dir"
        ) {
            *val = redact_principal(&redact_text(val));
        } else {
            *val = redact_text(val);
        }
    }
}

/// Redacts OS user profile paths, Firefox salted profile IDs, URL credentials,
/// sensitive query parameters, and common CLI secret arguments inside free-form text.
pub fn redact_text(input: &str) -> String {
    let step1 = redact_user_profile_paths(input);
    let step2 = redact_firefox_profile_salts(&step1);
    let step3 = redact_url_credentials(&step2);
    let step4 = redact_query_secrets(&step3);
    redact_cli_secrets(&step4)
}

/// Redacts non-system Windows/domain user principals (`DOMAIN\User`, SIDs, or custom profile names).
fn redact_principal(value: &str) -> String {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let upper = trimmed.to_ascii_uppercase();
    let is_builtin_service_account = matches!(
        upper.as_str(),
        "LOCALSYSTEM"
            | "SYSTEM"
            | "NT AUTHORITY\\SYSTEM"
            | "NT AUTHORITY\\LOCALSERVICE"
            | "NT AUTHORITY\\NETWORKSERVICE"
            | "LOCALSERVICE"
            | "NETWORKSERVICE"
            | "S-1-5-18"
            | "S-1-5-19"
            | "S-1-5-20"
            | "DEFAULT"
            | "PUBLIC"
            | "ALL USERS"
    );
    if is_builtin_service_account {
        return trimmed.to_string();
    }
    if let Some((domain, _user)) = trimmed.split_once('\\') {
        return format!("{domain}\\{REDACTED}");
    }
    if upper.starts_with("S-1-5-21-") {
        return "S-1-5-21-<REDACTED>".to_string();
    }
    if trimmed.contains(REDACTED) {
        return trimmed.to_string();
    }
    REDACTED.to_string()
}

fn is_system_profile_name(seg: &str) -> bool {
    matches!(
        seg.to_ascii_lowercase().as_str(),
        "public" | "default" | "default user" | "all users" | "shared"
    )
}

fn redact_user_profile_paths(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;

    while i < bytes.len() {
        // Match `<Drive>:\Users\<name>` or `<Drive>:/Users/<name>` strictly on bytes
        // so multi-byte UTF-8 paths like `C:\مجلد\app.exe` never panic on char boundaries.
        if i + 9 <= bytes.len()
            && bytes[i].is_ascii_alphabetic()
            && bytes[i + 1] == b':'
            && (bytes[i + 2] == b'\\' || bytes[i + 2] == b'/')
            && bytes[i + 3..i + 8].eq_ignore_ascii_case(b"users")
            && (bytes[i + 8] == b'\\' || bytes[i + 8] == b'/')
        {
            let prefix_end = i + 9;
            let seg_end = scan_path_segment(input, prefix_end);
            let seg = &input[prefix_end..seg_end];
            if !seg.is_empty() && seg != REDACTED && !is_system_profile_name(seg) {
                out.push_str(&input[i..prefix_end]);
                out.push_str(REDACTED);
                i = seg_end;
                continue;
            }
        }

        // Match Unix `/Users/<name>` or `/home/<name>` at start or non-path-char boundary
        let prev_is_boundary = i == 0
            || !bytes[i - 1].is_ascii_alphanumeric()
                && bytes[i - 1] != b'_'
                && bytes[i - 1] != b'-';
        if prev_is_boundary && bytes[i] == b'/' {
            let mut matched_unix = false;
            for marker in ["/Users/", "/home/"] {
                if input[i..].starts_with(marker) {
                    let prefix_end = i + marker.len();
                    let seg_end = scan_path_segment(input, prefix_end);
                    let seg = &input[prefix_end..seg_end];
                    if !seg.is_empty() && seg != REDACTED && !is_system_profile_name(seg) {
                        out.push_str(marker);
                        out.push_str(REDACTED);
                        i = seg_end;
                        matched_unix = true;
                        break;
                    }
                }
            }
            if matched_unix {
                continue;
            }
        }

        let ch = input[i..].chars().next().unwrap_or('\0');
        out.push(ch);
        i += ch.len_utf8();
    }

    out
}

fn scan_path_segment(input: &str, start: usize) -> usize {
    let bytes = input.as_bytes();
    let mut end = start;
    while end < bytes.len() {
        let b = bytes[end];
        if matches!(
            b,
            b'\\' | b'/' | b'"' | b'\'' | b'\r' | b'\n' | b',' | b';' | b')' | b']' | b'>' | b'|'
        ) {
            break;
        }
        // Stop at whitespace unless it looks like a single space inside a multi-word path
        // followed by a path separator shortly after (bounded to avoid swallowing sentences).
        if b.is_ascii_whitespace() {
            break;
        }
        end += 1;
    }
    end
}

fn redact_firefox_profile_salts(input: &str) -> String {
    // Matches `<8-alnum>.default-release` / `<8-alnum>.default` profile directory names.
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    while i < bytes.len() {
        let at_sep = i == 0 || matches!(bytes[i - 1], b'\\' | b'/' | b' ' | b'=' | b':' | b'"');
        if at_sep
            && i + 9 < bytes.len()
            && bytes[i..i + 8].iter().all(u8::is_ascii_alphanumeric)
            && bytes[i + 8] == b'.'
        {
            let rest = &input[i + 9..];
            if rest.starts_with("default") {
                out.push_str(REDACTED);
                i += 8;
                continue;
            }
        }
        let ch = input[i..].chars().next().unwrap_or('\0');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn redact_url_credentials(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut cursor = 0usize;

    while let Some(rel) = input[cursor..].find("://") {
        let scheme_end = cursor + rel + 3;
        out.push_str(&input[cursor..scheme_end]);

        let rest = &input[scheme_end..];
        let auth_end = rest
            .find(|c: char| c.is_ascii_whitespace() || matches!(c, '/' | '?' | '#' | '"' | '\''))
            .unwrap_or(rest.len());
        let authority = &rest[..auth_end];

        if let Some(at_pos) = authority.rfind('@') {
            let userinfo = &authority[..at_pos];
            let host = &authority[at_pos..];
            if let Some(colon_pos) = userinfo.find(':') {
                out.push_str(&userinfo[..=colon_pos]);
                out.push_str(REDACTED);
                out.push_str(host);
            } else {
                out.push_str(REDACTED);
                out.push_str(host);
            }
            cursor = scheme_end + auth_end;
        } else {
            cursor = scheme_end;
        }
    }
    out.push_str(&input[cursor..]);
    out
}

fn redact_query_secrets(input: &str) -> String {
    const SENSITIVE_PARAMS: &[&str] = &[
        "api_key=",
        "apikey=",
        "access_token=",
        "auth_token=",
        "token=",
        "secret=",
        "password=",
        "passwd=",
        "sig=",
        "signature=",
        "key=",
    ];

    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;

    while i < bytes.len() {
        let at_param_start = i > 0 && matches!(bytes[i - 1], b'?' | b'&');
        if at_param_start {
            let rest = &input[i..];
            let rest_lower = rest.to_ascii_lowercase();
            let mut matched_len = None;
            for param in SENSITIVE_PARAMS {
                if rest_lower.starts_with(param) {
                    matched_len = Some(param.len());
                    break;
                }
            }
            if let Some(plen) = matched_len {
                out.push_str(&input[i..i + plen]);
                out.push_str(REDACTED);
                i += plen;
                while i < bytes.len()
                    && !matches!(bytes[i], b'&' | b'#' | b'"' | b'\'')
                    && !bytes[i].is_ascii_whitespace()
                {
                    i += 1;
                }
                continue;
            }
        }
        let ch = input[i..].chars().next().unwrap_or('\0');
        out.push(ch);
        i += ch.len_utf8();
    }

    out
}

fn redact_cli_secrets(input: &str) -> String {
    const SECRET_FLAGS: &[&str] = &[
        "--password",
        "--passwd",
        "--pass",
        "--token",
        "--api-key",
        "--apikey",
        "--secret",
        "--auth-token",
        "--access-token",
        "-password",
        "/password",
        "/pass",
        "/token",
        "/key",
        "bearer",
        "basic",
    ];

    let mut out = String::with_capacity(input.len());
    let mut chars_done = 0usize;
    let bytes = input.as_bytes();

    while chars_done < bytes.len() {
        // Copy leading whitespace verbatim
        while chars_done < bytes.len() && bytes[chars_done].is_ascii_whitespace() {
            out.push(bytes[chars_done] as char);
            chars_done += 1;
        }
        if chars_done >= bytes.len() {
            break;
        }
        let tok_start = chars_done;
        while chars_done < bytes.len() && !bytes[chars_done].is_ascii_whitespace() {
            chars_done += 1;
        }
        let tok = &input[tok_start..chars_done];
        let tok_lower = tok.to_ascii_lowercase();

        // Form 1: `--flag=value` or `/KEY=value` or `/KEY:value`
        if let Some(sep_idx) = tok.find(['=', ':']) {
            let lhs_lower = tok[..sep_idx].to_ascii_lowercase();
            let trimmed_lhs = lhs_lower.trim_matches(|c| c == '"' || c == '\'');
            let is_secret_lhs = SECRET_FLAGS.contains(&trimmed_lhs)
                || trimmed_lhs.ends_with("_key")
                || trimmed_lhs.ends_with("_token")
                || trimmed_lhs.ends_with("_secret")
                || trimmed_lhs.ends_with("_password")
                || trimmed_lhs == "password"
                || trimmed_lhs == "token"
                || trimmed_lhs == "api_key";
            if is_secret_lhs && sep_idx + 1 < tok.len() {
                out.push_str(&tok[..=sep_idx]);
                out.push_str(REDACTED);
                continue;
            }
        }

        // Form 2: `--flag <value>` or `Bearer <value>`
        let trimmed_tok = tok_lower.trim_matches(|c| c == '"' || c == '\'' || c == ':');
        if SECRET_FLAGS.contains(&trimmed_tok) {
            out.push_str(tok);
            // Peek next token if separated by spaces/tabs (not newline)
            let ws_start = chars_done;
            while chars_done < bytes.len() && matches!(bytes[chars_done], b' ' | b'\t') {
                chars_done += 1;
            }
            if chars_done > ws_start && chars_done < bytes.len() && bytes[chars_done] != b'\n' {
                out.push_str(&input[ws_start..chars_done]);
                while chars_done < bytes.len() && !bytes[chars_done].is_ascii_whitespace() {
                    chars_done += 1;
                }
                out.push_str(REDACTED);
            } else {
                chars_done = ws_start;
            }
            continue;
        }

        out.push_str(tok);
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_user_paths_firefox_salts_urls_and_cli_secrets() {
        let raw = r"C:\Users\alice.smith\AppData\Roaming\Mozilla\Firefox\Profiles\ab12cd34.default-release\extensions\x.xpi --token synth_secret_99 --api-key=synth_key_88 https://user:SynthPass!@api.example/hook?access_token=synth_q_77&mode=1";
        let scrubbed = redact_text(raw);

        assert!(!scrubbed.contains("alice.smith"));
        assert!(!scrubbed.contains("ab12cd34"));
        assert!(!scrubbed.contains("synth_secret_99"));
        assert!(!scrubbed.contains("synth_key_88"));
        assert!(!scrubbed.contains("SynthPass!"));
        assert!(!scrubbed.contains("synth_q_77"));
        assert!(scrubbed.contains(r"C:\Users\<REDACTED>\AppData"));
        assert!(scrubbed.contains("<REDACTED>.default-release"));
        assert!(scrubbed.contains("--token <REDACTED>"));
        assert!(scrubbed.contains("--api-key=<REDACTED>"));
        assert!(scrubbed
            .contains("https://user:<REDACTED>@api.example/hook?access_token=<REDACTED>&mode=1"));
    }

    #[test]
    fn preserves_builtin_system_profiles_and_service_accounts() {
        assert_eq!(
            redact_text(r"C:\Users\Public\Documents\readme.txt"),
            r"C:\Users\Public\Documents\readme.txt"
        );
        assert_eq!(
            redact_principal(r"NT AUTHORITY\SYSTEM"),
            r"NT AUTHORITY\SYSTEM"
        );
        assert_eq!(redact_principal(r"CORP\Alice"), r"CORP\<REDACTED>");
        assert_eq!(redact_principal("S-1-5-18"), "S-1-5-18");
        assert_eq!(redact_principal("S-1-5-19"), "S-1-5-19");
        assert_eq!(redact_principal("S-1-5-20"), "S-1-5-20");
    }

    #[test]
    fn redacts_principal_user_metadata_and_handles_non_ascii_paths_without_panicking() {
        use crate::model::Category;
        use chrono::Utc;

        // Multi-byte UTF-8 spanning byte index 8 inside `<Drive>:\...` must not panic,
        // and non-ASCII / symbol usernames followed by `/` must never infinite-loop.
        assert_eq!(redact_text(r"C:\مجلد\app.exe"), r"C:\مجلد\app.exe");
        assert_eq!(
            redact_text(r"C:\Users\أحمد\AppData\Local\run.exe"),
            r"C:\Users\<REDACTED>\AppData\Local\run.exe"
        );
        assert_eq!(
            redact_text(r"C:\Users\أحمد/AppData/run.exe"),
            r"C:\Users\<REDACTED>/AppData/run.exe"
        );
        assert_eq!(
            redact_text(r"C:\Users\alice!/run.exe"),
            r"C:\Users\<REDACTED>/run.exe"
        );

        let mut domain_task =
            PersistenceEntry::new(Category::ScheduledTasks, r"\Custom", "DomainTask");
        domain_task
            .metadata
            .insert("principal_user".to_string(), r"CORP\jdoe".to_string());

        let mut sid_task = PersistenceEntry::new(Category::ScheduledTasks, r"\Custom", "SidTask");
        sid_task.metadata.insert(
            "principal_user".to_string(),
            "S-1-5-21-3623811015-3361044348-30300820-1013".to_string(),
        );

        let mut local_task =
            PersistenceEntry::new(Category::ScheduledTasks, r"\Custom", "LocalTask");
        local_task
            .metadata
            .insert("principal_user".to_string(), "alice".to_string());

        let mut sys_task =
            PersistenceEntry::new(Category::ScheduledTasks, r"\Microsoft", "SysTask");
        sys_task
            .metadata
            .insert("principal_user".to_string(), "S-1-5-18".to_string());

        let snap = ScanSnapshot::new(
            Utc::now(),
            "HOST-1",
            "windows",
            "jdoe",
            "live",
            vec![Category::ScheduledTasks],
            vec![domain_task, sid_task, local_task, sys_task],
            vec![],
        );

        let redacted = redact_snapshot(&snap);
        let by_name = |name: &str| {
            redacted
                .entries
                .iter()
                .find(|e| e.name == name)
                .and_then(|e| e.metadata.get("principal_user"))
                .map(String::as_str)
        };
        assert_eq!(by_name("DomainTask"), Some(r"CORP\<REDACTED>"));
        assert_eq!(by_name("SidTask"), Some("S-1-5-21-<REDACTED>"));
        assert_eq!(by_name("LocalTask"), Some("<REDACTED>"));
        assert_eq!(by_name("SysTask"), Some("S-1-5-18"));
    }
}
