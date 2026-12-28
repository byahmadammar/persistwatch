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
const FLAG_FORCE_NO_LINK_INFO: u32 = 1 << 8;

const LINK_INFO_VOLUME_ID_AND_LOCAL_BASE_PATH: u32 = 1 << 0;
const LINK_INFO_COMMON_NETWORK_RELATIVE_LINK_AND_PATH_SUFFIX: u32 = 1 << 1;

/// `ExtraData` block signature for `EnvironmentVariableDataBlock` (MS-SHLLINK 2.5.4).
const EXTRA_DATA_ENV_VARIABLE_SIG: u32 = 0xA000_0001;
/// Exact size of an `EnvironmentVariableDataBlock` (4 + 4 + 260 + 520 = 788 bytes).
const ENV_VARIABLE_BLOCK_MIN_SIZE: usize = 0x0314;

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
    let force_no_link_info = (link_flags & FLAG_FORCE_NO_LINK_INFO) != 0;

    let mut cursor = LNK_HEADER_SIZE as usize;
    let mut info = LnkInfo::default();
    let mut id_list_slice: Option<&[u8]> = None;

    // 1. Optional LinkTargetIDList
    if (link_flags & FLAG_HAS_LINK_TARGET_ID_LIST) != 0 {
        if cursor + 2 > data.len() {
            return Ok(info);
        }
        let id_list_size = usize::from(read_u16_le(data, cursor)?);
        let list_start = cursor.saturating_add(2);
        let list_end = list_start.saturating_add(id_list_size);
        if list_end > data.len() {
            return Ok(info);
        }
        id_list_slice = Some(&data[list_start..list_end]);
        cursor = list_end;
    }

    // 2. Optional LinkInfo (contains LocalBasePath and/or CommonNetworkRelativeLink UNC path)
    if (link_flags & FLAG_HAS_LINK_INFO) != 0 && cursor + 4 <= data.len() {
        let link_info_size = read_u32_le(data, cursor)? as usize;
        if link_info_size < 4 || cursor.saturating_add(link_info_size) > data.len() {
            return Ok(info);
        }
        if !force_no_link_info && link_info_size >= 28 {
            let section = &data[cursor..cursor + link_info_size];
            info.target_path = parse_link_info_path(section);
        }
        cursor = cursor.saturating_add(link_info_size);
    }

    // 3. Optional StringData sections (fixed MS-SHLLINK ordering; abort on any bounds failure
    //    so malformed/truncated files never read subsequent sections from a stale cursor).
    let mut string_data_ok = true;
    if (link_flags & FLAG_HAS_NAME) != 0 {
        if let Some((val, next)) = read_counted_string(data, cursor, is_unicode) {
            info.description = non_empty(&val);
            cursor = next;
        } else {
            string_data_ok = false;
        }
    }
    if string_data_ok && (link_flags & FLAG_HAS_RELATIVE_PATH) != 0 {
        if let Some((val, next)) = read_counted_string(data, cursor, is_unicode) {
            info.relative_path = non_empty(&val);
            cursor = next;
        } else {
            string_data_ok = false;
        }
    }
    if string_data_ok && (link_flags & FLAG_HAS_WORKING_DIR) != 0 {
        if let Some((val, next)) = read_counted_string(data, cursor, is_unicode) {
            info.working_dir = non_empty(&val);
            cursor = next;
        } else {
            string_data_ok = false;
        }
    }
    if string_data_ok && (link_flags & FLAG_HAS_ARGUMENTS) != 0 {
        if let Some((val, next)) = read_counted_string(data, cursor, is_unicode) {
            info.arguments = non_empty(&val);
            cursor = next;
        } else {
            string_data_ok = false;
        }
    }
    if string_data_ok && (link_flags & FLAG_HAS_ICON_LOCATION) != 0 {
        if let Some((val, next)) = read_counted_string(data, cursor, is_unicode) {
            info.icon_location = non_empty(&val);
            cursor = next;
        } else {
            string_data_ok = false;
        }
    }

    // 4. Optional ExtraData TLV blocks (e.g., 0xA0000001 EnvironmentVariableDataBlock).
    if string_data_ok {
        if let Some(env_target) = parse_extra_data_env_target(data, cursor) {
            if info.target_path.is_none() || force_no_link_info {
                info.target_path = Some(env_target);
            }
        }
    }

    // 5. Fallback: reconstruct from WorkingDir + RelativePath, or LinkTargetIDList items.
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
        } else if let Some(idlist) = id_list_slice {
            info.target_path = parse_idlist_fallback_path(idlist);
        }
    }

    Ok(info)
}

fn parse_link_info_path(section: &[u8]) -> Option<String> {
    let header_size = read_u32_le(section, 4).ok()? as usize;
    let flags = read_u32_le(section, 8).ok()?;

    // 1. Local volume path (VolumeIDAndLocalBasePath)
    if (flags & LINK_INFO_VOLUME_ID_AND_LOCAL_BASE_PATH) != 0 {
        if header_size >= 0x24 && section.len() >= 36 {
            let local_base_u_off = read_u32_le(section, 28).ok()? as usize;
            let common_suffix_u_off = read_u32_le(section, 32).ok()? as usize;
            if let Some(base) = read_utf16_nul(section, local_base_u_off) {
                let suffix = read_utf16_nul(section, common_suffix_u_off).unwrap_or_default();
                if let Some(combined) = non_empty(&combine_base_and_suffix(&base, &suffix)) {
                    return Some(combined);
                }
            }
        }

        let local_base_off = read_u32_le(section, 16).ok()? as usize;
        let common_suffix_off = read_u32_le(section, 24).ok()? as usize;
        if let Some(base) = read_ansi_nul(section, local_base_off) {
            let suffix = read_ansi_nul(section, common_suffix_off).unwrap_or_default();
            if let Some(combined) = non_empty(&combine_base_and_suffix(&base, &suffix)) {
                return Some(combined);
            }
        }
    }

    // 2. Network UNC share path (CommonNetworkRelativeLinkAndPathSuffix)
    if (flags & LINK_INFO_COMMON_NETWORK_RELATIVE_LINK_AND_PATH_SUFFIX) != 0 {
        let cnrl_off = read_u32_le(section, 20).ok()? as usize;
        if cnrl_off >= 28 && cnrl_off.saturating_add(20) <= section.len() {
            let cnrl_slice = &section[cnrl_off..];
            let cnrl_size = read_u32_le(cnrl_slice, 0).ok()? as usize;
            if cnrl_size >= 20 && cnrl_size <= cnrl_slice.len() {
                let cnrl = &cnrl_slice[..cnrl_size];
                let net_name_off = read_u32_le(cnrl, 8).ok()? as usize;
                let net_name = if net_name_off > 0x14 && cnrl.len() >= 24 {
                    let net_name_u_off = read_u32_le(cnrl, 20).ok()? as usize;
                    read_utf16_nul(cnrl, net_name_u_off)
                        .or_else(|| read_ansi_nul(cnrl, net_name_off))
                } else {
                    read_ansi_nul(cnrl, net_name_off)
                };

                if let Some(share) = net_name.and_then(|s| non_empty(&s)) {
                    let suffix = if header_size >= 0x24 && section.len() >= 36 {
                        let common_suffix_u_off = read_u32_le(section, 32).ok()? as usize;
                        read_utf16_nul(section, common_suffix_u_off).or_else(|| {
                            let common_suffix_off = read_u32_le(section, 24).ok()? as usize;
                            read_ansi_nul(section, common_suffix_off)
                        })
                    } else {
                        let common_suffix_off = read_u32_le(section, 24).ok()? as usize;
                        read_ansi_nul(section, common_suffix_off)
                    }
                    .unwrap_or_default();

                    return non_empty(&combine_base_and_suffix(&share, &suffix));
                }
            }
        }
    }

    None
}

/// Scans MS-SHLLINK `ExtraData` TLV blocks starting at `offset` and extracts the target
/// path from an `EnvironmentVariableDataBlock` (`0xA0000001`), preferring Unicode.
fn parse_extra_data_env_target(data: &[u8], mut cursor: usize) -> Option<String> {
    while cursor.saturating_add(4) <= data.len() {
        let block_size = read_u32_le(data, cursor).ok()? as usize;
        // TerminalBlock has BlockSize < 4 (normally 0x00000000).
        if block_size < 4 {
            break;
        }
        if block_size < 8 || cursor.saturating_add(block_size) > data.len() {
            break;
        }
        let block_sig = read_u32_le(data, cursor + 4).ok()?;
        if block_sig == EXTRA_DATA_ENV_VARIABLE_SIG && block_size >= ENV_VARIABLE_BLOCK_MIN_SIZE {
            let block = &data[cursor..cursor + block_size];
            // Offset 268..788 = TargetUnicode (260 UTF-16LE code units); 8..268 = TargetAnsi.
            if let Some(u) = read_utf16_nul_bounded(&block[268..788]).and_then(|s| non_empty(&s)) {
                return Some(u);
            }
            if let Some(a) = read_ansi_nul_bounded(&block[8..268]).and_then(|s| non_empty(&s)) {
                return Some(a);
            }
        }
        cursor = cursor.saturating_add(block_size);
    }
    None
}

/// Best-effort fallback extracting drive + file/directory segments from a `LinkTargetIDList`
/// when `LinkInfo`, `EnvironmentVariableDataBlock`, and `RelativePath` are all absent.
fn parse_idlist_fallback_path(idlist: &[u8]) -> Option<String> {
    let mut cursor = 0usize;
    let mut segments: Vec<String> = Vec::new();

    while cursor + 2 <= idlist.len() {
        let item_size = usize::from(u16::from_le_bytes([idlist[cursor], idlist[cursor + 1]]));
        if item_size == 0 {
            break;
        }
        if item_size < 3 || cursor.saturating_add(item_size) > idlist.len() {
            break;
        }
        let item = &idlist[cursor..cursor + item_size];
        let kind = item[2] & 0x70;
        if kind == 0x20 {
            // Volume / drive root item (e.g., `C:\`)
            if let Some(drive) = read_ansi_nul_bounded(&item[3..]).and_then(|s| non_empty(&s)) {
                if drive.len() >= 2 && drive.as_bytes()[1] == b':' {
                    segments.push(drive.trim_end_matches('\\').to_string());
                }
            }
        } else if kind == 0x30 && item.len() > 14 {
            // File / directory entry: prefer BEEF0004 Unicode long name, fallback to ANSI short name.
            let name = extract_beef0004_unicode_name(item)
                .or_else(|| read_ansi_nul_bounded(&item[14..]))
                .and_then(|s| non_empty(&s));
            if let Some(n) = name {
                segments.push(n);
            }
        }
        cursor = cursor.saturating_add(item_size);
    }

    if segments.is_empty() {
        None
    } else {
        Some(segments.join("\\"))
    }
}

fn extract_beef0004_unicode_name(item: &[u8]) -> Option<String> {
    // Look for the Windows Shell extension block signature `0xBEEF0004` (LE: 04 00 EF BE).
    let sig = [0x04u8, 0x00, 0xEF, 0xBE];
    let pos = item.windows(4).position(|w| w == sig)?;
    // Extension block layout starting at `pos - 4`:
    //   0..2: ext_size, 2..4: ext_version, 4..8: signature (0xBEEF0004)
    if pos < 4 {
        return None;
    }
    let ext_start = pos - 4;
    let ext_version = u16::from_le_bytes([item[ext_start + 2], item[ext_start + 3]]);
    let name_rel = match ext_version {
        0x0003 => 20,
        0x0007 => 38,
        0x0008 => 42,
        0x0009 => 46,
        _ => return None,
    };
    let name_off = ext_start.checked_add(name_rel)?;
    if name_off >= item.len() {
        return None;
    }
    read_utf16_nul_bounded(&item[name_off..])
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

fn read_ansi_nul_bounded(slice: &[u8]) -> Option<String> {
    let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    if end == 0 {
        return None;
    }
    Some(String::from_utf8_lossy(&slice[..end]).into_owned())
}

fn read_utf16_nul_bounded(slice: &[u8]) -> Option<String> {
    let mut units = Vec::new();
    for pair in slice.chunks_exact(2) {
        let u = u16::from_le_bytes([pair[0], pair[1]]);
        if u == 0 {
            break;
        }
        units.push(u);
    }
    if units.is_empty() {
        None
    } else {
        Some(String::from_utf16_lossy(&units))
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

    #[test]
    fn parses_common_network_relative_link_unc_and_extra_data_env_block() {
        // 1. CommonNetworkRelativeLink (UNC path `\\attacker\share\payload.exe`)
        let mut unc_buf = vec![0u8; 76];
        unc_buf[0..4].copy_from_slice(&LNK_HEADER_SIZE.to_le_bytes());
        unc_buf[4..20].copy_from_slice(&LNK_CLSID);
        unc_buf[20..24].copy_from_slice(&FLAG_HAS_LINK_INFO.to_le_bytes());

        let share = b"\\\\attacker\\share\0";
        let suffix = b"payload.exe\0";
        let mut cnrl = Vec::new();
        let cnrl_size: u32 = 20 + share.len() as u32;
        cnrl.extend_from_slice(&cnrl_size.to_le_bytes());
        cnrl.extend_from_slice(&0x0000_0002u32.to_le_bytes()); // ValidNetType
        cnrl.extend_from_slice(&20u32.to_le_bytes()); // NetNameOffset
        cnrl.extend_from_slice(&0u32.to_le_bytes()); // DeviceNameOffset
        cnrl.extend_from_slice(&0x0002_0000u32.to_le_bytes()); // WNNC_NET_LANMAN
        cnrl.extend_from_slice(share);

        let cnrl_offset: u32 = 28;
        let common_suffix_offset: u32 = cnrl_offset + cnrl.len() as u32;
        let link_info_size: u32 = common_suffix_offset + suffix.len() as u32;
        let mut li = Vec::new();
        li.extend_from_slice(&link_info_size.to_le_bytes());
        li.extend_from_slice(&28u32.to_le_bytes());
        li.extend_from_slice(&LINK_INFO_COMMON_NETWORK_RELATIVE_LINK_AND_PATH_SUFFIX.to_le_bytes());
        li.extend_from_slice(&0u32.to_le_bytes());
        li.extend_from_slice(&0u32.to_le_bytes());
        li.extend_from_slice(&cnrl_offset.to_le_bytes());
        li.extend_from_slice(&common_suffix_offset.to_le_bytes());
        li.extend_from_slice(&cnrl);
        li.extend_from_slice(suffix);
        unc_buf.extend_from_slice(&li);

        let unc_parsed = parse_lnk_bytes(&unc_buf, "unc.lnk").expect("valid unc lnk");
        assert_eq!(
            unc_parsed.target_path.as_deref(),
            Some(r"\\attacker\share\payload.exe")
        );

        // 2. ExtraData 0xA0000001 EnvironmentVariableDataBlock (no LinkInfo!)
        let mut env_buf = vec![0u8; 76];
        env_buf[0..4].copy_from_slice(&LNK_HEADER_SIZE.to_le_bytes());
        env_buf[4..20].copy_from_slice(&LNK_CLSID);
        env_buf[20..24].copy_from_slice(&(FLAG_IS_UNICODE | FLAG_HAS_ARGUMENTS).to_le_bytes());

        // StringData: Arguments = "--stealth"
        let arg_units: Vec<u16> = "--stealth".encode_utf16().collect();
        env_buf.extend_from_slice(&(arg_units.len() as u16).to_le_bytes());
        for u in arg_units {
            env_buf.extend_from_slice(&u.to_le_bytes());
        }

        // ExtraData: 0xA0000001 EnvironmentVariableDataBlock (788 bytes) + terminal 0
        let mut block = vec![0u8; ENV_VARIABLE_BLOCK_MIN_SIZE];
        block[0..4].copy_from_slice(&(ENV_VARIABLE_BLOCK_MIN_SIZE as u32).to_le_bytes());
        block[4..8].copy_from_slice(&EXTRA_DATA_ENV_VARIABLE_SIG.to_le_bytes());
        let env_target = r"%APPDATA%\Hidden\beacon.exe";
        for (i, &b) in env_target.as_bytes().iter().enumerate() {
            block[8 + i] = b;
        }
        for (i, u) in env_target.encode_utf16().enumerate() {
            let off = 268 + i * 2;
            block[off..off + 2].copy_from_slice(&u.to_le_bytes());
        }
        env_buf.extend_from_slice(&block);
        env_buf.extend_from_slice(&0u32.to_le_bytes()); // TerminalBlock

        let env_parsed = parse_lnk_bytes(&env_buf, "env.lnk").expect("valid env lnk");
        assert_eq!(env_parsed.target_path.as_deref(), Some(env_target));
        assert_eq!(env_parsed.arguments.as_deref(), Some("--stealth"));

        // 3. Truncated StringData must abort parsing subsequent sections instead of reading garbage
        let mut corrupt = vec![0u8; 76];
        corrupt[0..4].copy_from_slice(&LNK_HEADER_SIZE.to_le_bytes());
        corrupt[4..20].copy_from_slice(&LNK_CLSID);
        corrupt[20..24].copy_from_slice(&(FLAG_HAS_NAME | FLAG_HAS_ARGUMENTS).to_le_bytes());
        // Name declares 500 bytes when only 4 bytes follow -> must abort, leaving arguments = None.
        corrupt.extend_from_slice(&500u16.to_le_bytes());
        corrupt.extend_from_slice(&[1u8, 0, b'X', b'Y']);
        let corrupt_parsed = parse_lnk_bytes(&corrupt, "corrupt.lnk").expect("graceful abort");
        assert!(corrupt_parsed.description.is_none());
        assert!(corrupt_parsed.arguments.is_none());
    }
}
