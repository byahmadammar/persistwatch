//! Pure-Rust, strictly read-only parsers for Windows Shell Link (`.lnk`)
//! binary shortcuts (MS-SHLLINK) and Internet Shortcut (`.url`) files.

use std::fs;
use std::path::Path;

use crate::error::{PersistWatchError, Result};

/// Expected Shell Link header size per MS-SHLLINK specification (`0x0000004C`).
const LNK_HEADER_SIZE: u32 = 0x4C;

/// Expected Shell Link CLSID (`00021401-0000-0000-C000-000000000046`).
const LNK_CLSID: [u8; 16] = [
    0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46,
];

const FLAG_HAS_LINK_TARGET_ID_LIST: u32 = 1 << 0;
const FLAG_HAS_LINK_INFO: u32 = 1 << 1;
const FLAG_HAS_NAME: u32 = 1 << 2;
const FLAG_HAS_RELATIVE_PATH: u32 = 1 << 3;
const FLAG_HAS_WORKING_DIR: u32 = 1 << 4;
const FLAG_HAS_ARGUMENTS: u32 = 1 << 5;
const FLAG_HAS_ICON_LOCATION: u32 = 1 << 6;
const FLAG_IS_UNICODE: u32 = 1 << 7;

const LINK_INFO_VOLUME_ID_AND_LOCAL_BASE_PATH: u32 = 1 << 0;

/// Parsed metadata extracted from a Windows `.lnk` file.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LnkInfo {
    pub target_path: Option<String>,
    pub relative_path: Option<String>,
    pub working_dir: Option<String>,
    pub arguments: Option<String>,
    pub description: Option<String>,
    pub icon_location: Option<String>,
}

/// Parsed metadata extracted from a Windows `.url` Internet Shortcut file.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UrlShortcutInfo {
    pub url: Option<String>,
    pub icon_file: Option<String>,
}

/// Maximum shortcut file size (`.lnk` / `.url`) read into memory (4 MiB).
const MAX_SHORTCUT_BYTES: usize = 4 * 1024 * 1024;

fn read_shortcut_bounded(path: &Path) -> Result<Vec<u8>> {
    use std::io::Read;

    let file = fs::File::open(path).map_err(|source| PersistWatchError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let mut buf = Vec::new();
    let limit = (MAX_SHORTCUT_BYTES as u64) + 1;
    file.take(limit)
        .read_to_end(&mut buf)
        .map_err(|source| PersistWatchError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    if buf.len() > MAX_SHORTCUT_BYTES {
        return Err(PersistWatchError::Parse {
            source_name: path.display().to_string(),
            message: format!("Shortcut file exceeds {MAX_SHORTCUT_BYTES}-byte safety limit"),
        });
    }
    Ok(buf)
}

/// Parses a `.lnk` file from disk in strict read-only mode.
pub fn parse_lnk_file(path: &Path) -> Result<LnkInfo> {
    let bytes = read_shortcut_bounded(path)?;
    parse_lnk_bytes(&bytes, &path.display().to_string())
}

/// Parses raw bytes of a Windows `.lnk` Shell Link file.
pub fn parse_lnk_bytes(data: &[u8], source_name: &str) -> Result<LnkInfo> {
    if data.len() < LNK_HEADER_SIZE as usize {
        return Err(PersistWatchError::Parse {
            source_name: source_name.to_string(),
            message: "File shorter than 76-byte Shell Link header".to_string(),
        });
    }

    let header_size = read_u32_le(data, 0)?;
    if header_size != LNK_HEADER_SIZE {
        return Err(PersistWatchError::Parse {
            source_name: source_name.to_string(),
            message: format!("Invalid Shell Link header size: {header_size:#x}"),
        });
    }

    if data[4..20] != LNK_CLSID {
        return Err(PersistWatchError::Parse {
            source_name: source_name.to_string(),
            message: "Invalid Shell Link CLSID".to_string(),
        });
    }

    let link_flags = read_u32_le(data, 20)?;
    let is_unicode = (link_flags & FLAG_IS_UNICODE) != 0;

    let mut cursor = LNK_HEADER_SIZE as usize;
    let mut info = LnkInfo::default();

    // 1. Optional LinkTargetIDList
    if (link_flags & FLAG_HAS_LINK_TARGET_ID_LIST) != 0 {
        if cursor + 2 > data.len() {
            return Ok(info);
        }
        let id_list_size = usize::from(read_u16_le(data, cursor)?);
        cursor = cursor.saturating_add(2).saturating_add(id_list_size);
        if cursor > data.len() {
            return Ok(info);
        }
    }

    // 2. Optional LinkInfo (contains LocalBasePath / LocalBasePathUnicode)
    if (link_flags & FLAG_HAS_LINK_INFO) != 0 && cursor + 4 <= data.len() {
        let link_info_size = read_u32_le(data, cursor)? as usize;
        if link_info_size >= 28 && cursor.saturating_add(link_info_size) <= data.len() {
            let section = &data[cursor..cursor + link_info_size];
            info.target_path = parse_link_info_local_path(section);
        }
        cursor = cursor.saturating_add(link_info_size);
        if cursor > data.len() {
            return Ok(info);
        }
    }

    // 3. Optional StringData sections (fixed MS-SHLLINK ordering)
    if (link_flags & FLAG_HAS_NAME) != 0 {
        if let Some((val, next)) = read_counted_string(data, cursor, is_unicode) {
            info.description = non_empty(&val);
            cursor = next;
        }
    }
    if (link_flags & FLAG_HAS_RELATIVE_PATH) != 0 {
        if let Some((val, next)) = read_counted_string(data, cursor, is_unicode) {
            info.relative_path = non_empty(&val);
            cursor = next;
        }
    }
    if (link_flags & FLAG_HAS_WORKING_DIR) != 0 {
        if let Some((val, next)) = read_counted_string(data, cursor, is_unicode) {
            info.working_dir = non_empty(&val);
            cursor = next;
        }
    }
    if (link_flags & FLAG_HAS_ARGUMENTS) != 0 {
        if let Some((val, next)) = read_counted_string(data, cursor, is_unicode) {
            info.arguments = non_empty(&val);
            cursor = next;
        }
    }
    if (link_flags & FLAG_HAS_ICON_LOCATION) != 0 {
        if let Some((val, _next)) = read_counted_string(data, cursor, is_unicode) {
            info.icon_location = non_empty(&val);
        }
    }

    // Fallback: if LinkInfo had no local path, reconstruct from WorkingDir + RelativePath.
    if info.target_path.is_none() {
        if let Some(rel) = &info.relative_path {
            if rel.contains(':') || rel.starts_with(r"\\") {
                info.target_path = Some(rel.clone());
            } else if let Some(wd) = &info.working_dir {
                let wd_clean = wd.trim_end_matches(['\\', '/']);
                let rel_clean = rel.trim_start_matches(".\\").trim_start_matches("./");
                info.target_path = Some(format!(r"{wd_clean}\{rel_clean}"));
            } else {
                info.target_path = Some(rel.clone());
            }
        }
    }

    Ok(info)
}

fn parse_link_info_local_path(section: &[u8]) -> Option<String> {
    let header_size = read_u32_le(section, 4).ok()? as usize;
    let flags = read_u32_le(section, 8).ok()?;
    if (flags & LINK_INFO_VOLUME_ID_AND_LOCAL_BASE_PATH) == 0 {
        return None;
    }

    // Prefer Unicode offsets when LinkInfoHeaderSize >= 0x24.
    if header_size >= 0x24 && section.len() >= 36 {
        let local_base_u_off = read_u32_le(section, 28).ok()? as usize;
        let common_suffix_u_off = read_u32_le(section, 32).ok()? as usize;
        if let Some(base) = read_utf16_nul(section, local_base_u_off) {
            let suffix = read_utf16_nul(section, common_suffix_u_off).unwrap_or_default();
            return non_empty(&combine_base_and_suffix(&base, &suffix));
        }
    }

    let local_base_off = read_u32_le(section, 16).ok()? as usize;
    let common_suffix_off = read_u32_le(section, 24).ok()? as usize;
    let base = read_ansi_nul(section, local_base_off)?;
    let suffix = read_ansi_nul(section, common_suffix_off).unwrap_or_default();
    non_empty(&combine_base_and_suffix(&base, &suffix))
}

fn combine_base_and_suffix(base: &str, suffix: &str) -> String {
    if suffix.is_empty() {
        base.to_string()
    } else if base.ends_with('\\') {
        format!("{base}{suffix}")
    } else {
        format!(r"{base}\{suffix}")
    }
}

fn read_counted_string(data: &[u8], offset: usize, is_unicode: bool) -> Option<(String, usize)> {
    if offset + 2 > data.len() {
        return None;
    }
    let char_count = usize::from(u16::from_le_bytes([data[offset], data[offset + 1]]));
    let start = offset + 2;

    if is_unicode {
        let byte_len = char_count.checked_mul(2)?;
        let end = start.checked_add(byte_len)?;
        if end > data.len() {
            return None;
        }
        let units: Vec<u16> = data[start..end]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        let text = String::from_utf16_lossy(&units);
        Some((text, end))
    } else {
        let end = start.checked_add(char_count)?;
        if end > data.len() {
            return None;
        }
        let text = String::from_utf8_lossy(&data[start..end]).into_owned();
        Some((text, end))
    }
}

fn read_ansi_nul(data: &[u8], offset: usize) -> Option<String> {
    if offset == 0 || offset >= data.len() {
        return None;
    }
    let slice = &data[offset..];
    let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    Some(String::from_utf8_lossy(&slice[..end]).into_owned())
}

fn read_utf16_nul(data: &[u8], offset: usize) -> Option<String> {
    if offset == 0 || offset + 2 > data.len() {
        return None;
    }
    let mut units = Vec::new();
    let mut i = offset;
    while i + 1 < data.len() {
        let u = u16::from_le_bytes([data[i], data[i + 1]]);
        if u == 0 {
            break;
        }
        units.push(u);
        i += 2;
    }
    Some(String::from_utf16_lossy(&units))
}

fn read_u16_le(data: &[u8], offset: usize) -> Result<u16> {
    let bytes: [u8; 2] = data
        .get(offset..offset + 2)
        .and_then(|s| s.try_into().ok())
        .ok_or_else(|| PersistWatchError::Parse {
            source_name: "lnk".to_string(),
            message: "Unexpected EOF reading u16".to_string(),
        })?;
    Ok(u16::from_le_bytes(bytes))
}

fn read_u32_le(data: &[u8], offset: usize) -> Result<u32> {
    let bytes: [u8; 4] = data
        .get(offset..offset + 4)
        .and_then(|s| s.try_into().ok())
        .ok_or_else(|| PersistWatchError::Parse {
            source_name: "lnk".to_string(),
            message: "Unexpected EOF reading u32".to_string(),
        })?;
    Ok(u32::from_le_bytes(bytes))
}

fn non_empty(value: &str) -> Option<String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

/// Parses a Windows `.url` Internet Shortcut file in read-only mode, supporting UTF-8,
/// UTF-16LE/BE (with BOM), and legacy ANSI/Windows-1252 encodings.
pub fn parse_url_shortcut_file(path: &Path) -> Result<UrlShortcutInfo> {
    let bytes = read_shortcut_bounded(path)?;
    let content = decode_url_shortcut_bytes(&bytes);
    Ok(parse_url_shortcut_str(&content))
}

fn decode_url_shortcut_bytes(bytes: &[u8]) -> String {
    if let Some(rest) = bytes.strip_prefix(&[0xFF, 0xFE]) {
        let units: Vec<u16> = rest
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        return String::from_utf16_lossy(&units);
    }
    if let Some(rest) = bytes.strip_prefix(&[0xFE, 0xFF]) {
        let units: Vec<u16> = rest
            .chunks_exact(2)
            .map(|c| u16::from_be_bytes([c[0], c[1]]))
            .collect();
        return String::from_utf16_lossy(&units);
    }
    let trimmed = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    match std::str::from_utf8(trimmed) {
        Ok(s) => s.to_string(),
        Err(_) => trimmed.iter().map(|&b| char::from(b)).collect(),
    }
}

/// Parses `.url` INI content extracting `URL=` and `IconFile=`.
pub fn parse_url_shortcut_str(content: &str) -> UrlShortcutInfo {
    let mut info = UrlShortcutInfo::default();
    for line in content.lines() {
        let trimmed = line.trim();
        if let Some((key, val)) = trimmed.split_once('=') {
            let key_lower = key.trim().to_ascii_lowercase();
            let val = val.trim();
            if val.is_empty() {
                continue;
            }
            match key_lower.as_str() {
                "url" => info.url = Some(val.to_string()),
                "iconfile" => info.icon_file = Some(val.to_string()),
                _ => {}
            }
        }
    }
    info
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Helper to build a valid synthetic MS-SHLLINK byte buffer for unit tests.
    pub(crate) fn build_test_lnk(
        target: &str,
        working_dir: Option<&str>,
        args: Option<&str>,
    ) -> Vec<u8> {
        let mut buf = vec![0u8; 76];
        buf[0..4].copy_from_slice(&LNK_HEADER_SIZE.to_le_bytes());
        buf[4..20].copy_from_slice(&LNK_CLSID);

        let mut flags = FLAG_HAS_LINK_INFO | FLAG_IS_UNICODE;
        if working_dir.is_some() {
            flags |= FLAG_HAS_WORKING_DIR;
        }
        if args.is_some() {
            flags |= FLAG_HAS_ARGUMENTS;
        }
        buf[20..24].copy_from_slice(&flags.to_le_bytes());

        // Minimal LinkInfo section (header_size = 28, flags = VolumeIDAndLocalBasePath)
        let mut target_bytes = target.as_bytes().to_vec();
        target_bytes.push(0); // NUL terminator
        let local_base_offset: u32 = 28;
        let common_suffix_offset: u32 = 28 + target_bytes.len() as u32;
        let link_info_size: u32 = common_suffix_offset + 1;

        let mut li = Vec::new();
        li.extend_from_slice(&link_info_size.to_le_bytes());
        li.extend_from_slice(&28u32.to_le_bytes()); // LinkInfoHeaderSize
        li.extend_from_slice(&LINK_INFO_VOLUME_ID_AND_LOCAL_BASE_PATH.to_le_bytes());
        li.extend_from_slice(&0u32.to_le_bytes()); // VolumeIDOffset
        li.extend_from_slice(&local_base_offset.to_le_bytes());
        li.extend_from_slice(&0u32.to_le_bytes()); // CommonNetworkRelativeLinkOffset
        li.extend_from_slice(&common_suffix_offset.to_le_bytes());
        li.extend_from_slice(&target_bytes);
        li.push(0); // Empty CommonPathSuffix NUL
        buf.extend_from_slice(&li);

        let push_unicode = |out: &mut Vec<u8>, s: &str| {
            let units: Vec<u16> = s.encode_utf16().collect();
            out.extend_from_slice(&(units.len() as u16).to_le_bytes());
            for u in units {
                out.extend_from_slice(&u.to_le_bytes());
            }
        };

        if let Some(wd) = working_dir {
            push_unicode(&mut buf, wd);
        }
        if let Some(a) = args {
            push_unicode(&mut buf, a);
        }

        buf
    }

    #[test]
    fn parses_synthetic_lnk_with_target_and_args() {
        let bytes = build_test_lnk(
            r"C:\Users\Public\updater.exe",
            Some(r"C:\Users\Public"),
            Some("--silent --persist"),
        );
        let parsed = parse_lnk_bytes(&bytes, "test.lnk").expect("valid lnk");
        assert_eq!(
            parsed.target_path.as_deref(),
            Some(r"C:\Users\Public\updater.exe")
        );
        assert_eq!(parsed.working_dir.as_deref(), Some(r"C:\Users\Public"));
        assert_eq!(parsed.arguments.as_deref(), Some("--silent --persist"));
    }

    #[test]
    fn rejects_invalid_lnk_header() {
        let err = parse_lnk_bytes(b"not a valid lnk file at all", "bad.lnk").unwrap_err();
        assert!(err.to_string().contains("shorter than 76-byte"));
    }

    #[test]
    fn parses_url_shortcut() {
        let raw = "[InternetShortcut]\r\nURL=file:///C:/Users/Public/dropper.exe\r\nIconFile=C:\\Windows\\System32\\shell32.dll\r\n";
        let info = parse_url_shortcut_str(raw);
        assert_eq!(
            info.url.as_deref(),
            Some("file:///C:/Users/Public/dropper.exe")
        );
        assert_eq!(
            info.icon_file.as_deref(),
            Some(r"C:\Windows\System32\shell32.dll")
        );
    }
}
