//! Strictly read-only collector for Windows Scheduled Tasks XML definitions
//! under `%SystemRoot%\System32\Tasks`.
//!
//! Handles UTF-16LE, UTF-16BE, and UTF-8 XML task definitions directly without
//! spawning `schtasks.exe` or COM mutators.

use std::fs;
use std::path::Path;

use quick_xml::events::Event;
use quick_xml::Reader;
use walkdir::WalkDir;

use crate::collectors::{Collector, CollectorContext, CollectorOutput};
use crate::error::{PersistWatchError, Result};
use crate::model::{Category, CollectorWarning, PersistenceEntry};
use crate::path_util::{normalize_windows_path, parse_command_line};
use crate::registry::{format_reg_path, RegHive, RegReadResult, RegView};

/// Maximum Scheduled Task XML size read into memory (16 MiB).
const MAX_TASK_XML_BYTES: usize = 16 * 1024 * 1024;

fn read_task_xml_bounded(path: &Path, task_path: &str) -> Result<Vec<u8>> {
    use std::io::Read;

    let file = fs::File::open(path).map_err(|source| PersistWatchError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let mut buf = Vec::new();
    let limit = (MAX_TASK_XML_BYTES as u64) + 1;
    file.take(limit)
        .read_to_end(&mut buf)
        .map_err(|source| PersistWatchError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    if buf.len() > MAX_TASK_XML_BYTES {
        return Err(PersistWatchError::Parse {
            source_name: task_path.to_string(),
            message: format!("Scheduled Task XML exceeds {MAX_TASK_XML_BYTES}-byte safety limit"),
        });
    }
    Ok(buf)
}

/// Parsed representation of a Windows Task Scheduler XML file.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ParsedTaskXml {
    pub uri: Option<String>,
    pub author: Option<String>,
    pub description: Option<String>,
    pub enabled: bool,
    pub hidden: bool,
    pub principal_user: Option<String>,
    pub principal_run_level: Option<String>,
    pub triggers: Vec<String>,
    pub exec_actions: Vec<TaskExecAction>,
    pub com_handlers: Vec<TaskComHandler>,
    pub parse_warnings: Vec<String>,
}

/// An `<Exec>` action inside a Windows Scheduled Task.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TaskExecAction {
    pub command: String,
    pub arguments: Option<String>,
    pub working_directory: Option<String>,
}

/// A `<ComHandler>` action inside a Windows Scheduled Task.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TaskComHandler {
    pub class_id: String,
    pub data: Option<String>,
}

/// Read-only collector for Scheduled Tasks XML files.
#[derive(Debug, Default, Clone, Copy)]
pub struct ScheduledTasksCollector;

impl Collector for ScheduledTasksCollector {
    fn category(&self) -> Category {
        Category::ScheduledTasks
    }

    fn collect(&self, ctx: &CollectorContext<'_>) -> CollectorOutput {
        let mut out = CollectorOutput::default();
        let tasks_root = ctx.tasks_dir();

        match fs::symlink_metadata(&tasks_root) {
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                if !cfg!(windows) && ctx.config.offline_root.is_none() {
                    out.warnings.push(CollectorWarning {
                        category: Category::ScheduledTasks,
                        location: tasks_root.display().to_string(),
                        message: "Scheduled Tasks directory not found on this host (use --demo or --offline-root on non-Windows hosts)".to_string(),
                    });
                }
                return out;
            }
            Err(err) => {
                out.warnings.push(CollectorWarning {
                    category: Category::ScheduledTasks,
                    location: tasks_root.display().to_string(),
                    message: format!("Unable to inspect Scheduled Tasks directory: {err}"),
                });
                return out;
            }
            Ok(meta) if meta.file_type().is_symlink() && !tasks_root.exists() => {
                out.warnings.push(CollectorWarning {
                    category: Category::ScheduledTasks,
                    location: tasks_root.display().to_string(),
                    message: "Scheduled Tasks path is a broken symbolic link".to_string(),
                });
                return out;
            }
            Ok(_) => {}
        }

        for entry_res in WalkDir::new(&tasks_root).follow_links(false) {
            let dir_entry = match entry_res {
                Ok(e) => e,
                Err(err) => {
                    out.warnings.push(CollectorWarning {
                        category: Category::ScheduledTasks,
                        location: err.path().map_or_else(
                            || tasks_root.display().to_string(),
                            |p| p.display().to_string(),
                        ),
                        message: format!("Unable to read Tasks entry: {err}"),
                    });
                    continue;
                }
            };

            if !dir_entry.file_type().is_file() {
                continue;
            }

            let path = dir_entry.path();
            let rel = path
                .strip_prefix(&tasks_root)
                .unwrap_or(path)
                .to_string_lossy()
                .replace('/', "\\");
            let task_path = format!(r"\{rel}");

            let bytes = match read_task_xml_bounded(path, &task_path) {
                Ok(b) => b,
                Err(err) => {
                    out.warnings.push(CollectorWarning {
                        category: Category::ScheduledTasks,
                        location: task_path,
                        message: format!("Could not read task XML: {err}"),
                    });
                    continue;
                }
            };

            let parsed = match parse_task_xml_bytes(&bytes, &task_path) {
                Ok(p) => p,
                Err(err) => {
                    out.warnings.push(CollectorWarning {
                        category: Category::ScheduledTasks,
                        location: task_path,
                        message: format!("Could not parse task XML: {err}"),
                    });
                    continue;
                }
            };

            for warn_msg in &parsed.parse_warnings {
                out.warnings.push(CollectorWarning {
                    category: Category::ScheduledTasks,
                    location: task_path.clone(),
                    message: warn_msg.clone(),
                });
            }

            if !parsed.enabled && !ctx.config.include_disabled {
                continue;
            }

            let (folder, task_name) = split_task_uri(parsed.uri.as_deref().unwrap_or(&task_path));
            let triggers_summary = if parsed.triggers.is_empty() {
                "None".to_string()
            } else {
                parsed.triggers.join(", ")
            };

            for (idx, exec) in parsed.exec_actions.iter().enumerate() {
                let name = if parsed.exec_actions.len() > 1 {
                    format!("{task_name} [Exec #{}]", idx + 1)
                } else {
                    task_name.clone()
                };
                let mut pe = PersistenceEntry::new(Category::ScheduledTasks, &folder, &name);
                pe.enabled = parsed.enabled;

                let normalized_cmd = normalize_windows_path(&exec.command, ctx.env);
                let full_cmd = match &exec.arguments {
                    Some(args) if !args.trim().is_empty() => {
                        format!(r#""{normalized_cmd}" {}"#, args.trim())
                    }
                    _ => normalized_cmd.clone(),
                };
                let cmd_parsed = parse_command_line(&full_cmd, ctx.env);
                pe.command = Some(full_cmd);
                pe.arguments.clone_from(&exec.arguments);
                if let Some(hosted) = cmd_parsed.hosted_target {
                    pe.metadata
                        .insert("host_executable".to_string(), normalized_cmd);
                    pe.target_path = Some(hosted);
                } else {
                    pe.target_path = Some(normalized_cmd);
                }

                populate_task_metadata(&mut pe, &parsed, &triggers_summary, path, "Exec");
                if let Some(wd) = &exec.working_directory {
                    pe.metadata.insert("working_dir".to_string(), wd.clone());
                }
                out.entries.push(pe);
            }

            for (idx, com) in parsed.com_handlers.iter().enumerate() {
                let name = if parsed.com_handlers.len() > 1 || !parsed.exec_actions.is_empty() {
                    format!("{task_name} [ComHandler #{}]", idx + 1)
                } else {
                    task_name.clone()
                };
                let mut pe = PersistenceEntry::new(Category::ScheduledTasks, &folder, &name);
                pe.enabled = parsed.enabled;
                pe.arguments.clone_from(&com.data);
                pe.metadata
                    .insert("com_clsid".to_string(), com.class_id.clone());

                if let Some(resolved) = resolve_com_clsid_server(&com.class_id, ctx) {
                    pe.command = Some(format!(
                        "COM CLSID {} -> {}",
                        com.class_id, resolved.raw_server
                    ));
                    pe.target_path = Some(resolved.target_path);
                    pe.metadata.insert(
                        "com_server_type".to_string(),
                        resolved.server_type.to_string(),
                    );
                    pe.metadata
                        .insert("com_server_key".to_string(), resolved.registry_key);
                    if let Some(host_exe) = resolved.host_executable {
                        pe.metadata.insert("host_executable".to_string(), host_exe);
                    }
                    if let Some(treat_as) = resolved.treat_as_clsid {
                        pe.metadata.insert("com_treat_as".to_string(), treat_as);
                    }
                    if resolved.is_hkcu_override {
                        pe.metadata
                            .insert("com_hkcu_override".to_string(), "true".to_string());
                    }
                } else {
                    pe.command = Some(format!("COM CLSID {}", com.class_id));
                }

                populate_task_metadata(&mut pe, &parsed, &triggers_summary, path, "ComHandler");
                out.entries.push(pe);
            }
        }

        out
    }
}

struct ResolvedComServer {
    raw_server: String,
    target_path: String,
    host_executable: Option<String>,
    server_type: &'static str,
    registry_key: String,
    is_hkcu_override: bool,
    treat_as_clsid: Option<String>,
}

/// Resolves a COM `<ComHandler>` CLSID against `HKCU` first (catching COM hijacks) and
/// then `HKLM` across both 64-bit and `WOW6432Node` `InprocServer32` / `LocalServer32`
/// keys, following at most one `TreatAs` redirection if present.
fn resolve_com_clsid_server(clsid: &str, ctx: &CollectorContext<'_>) -> Option<ResolvedComServer> {
    let trimmed = clsid.trim();
    if trimmed.is_empty() {
        return None;
    }

    // Check TreatAs redirection (HKCU first, then HKLM), max 1 hop.
    let (effective_clsid, treat_as_clsid, treat_as_hkcu) = find_com_treat_as(trimmed, ctx)
        .map_or_else(
            || (trimmed.to_string(), None, false),
            |(target, is_hkcu)| (target.clone(), Some(target), is_hkcu),
        );

    let candidates: [(RegHive, String, &'static str, bool, bool); 8] = [
        (
            RegHive::Hkcu,
            format!(r"SOFTWARE\Classes\CLSID\{effective_clsid}\InprocServer32"),
            "InprocServer32",
            true,
            false,
        ),
        (
            RegHive::Hkcu,
            format!(r"SOFTWARE\Classes\CLSID\{effective_clsid}\LocalServer32"),
            "LocalServer32",
            true,
            true,
        ),
        (
            RegHive::Hkcu,
            format!(r"SOFTWARE\Classes\WOW6432Node\CLSID\{effective_clsid}\InprocServer32"),
            "InprocServer32 (WOW64)",
            true,
            false,
        ),
        (
            RegHive::Hkcu,
            format!(r"SOFTWARE\Classes\WOW6432Node\CLSID\{effective_clsid}\LocalServer32"),
            "LocalServer32 (WOW64)",
            true,
            true,
        ),
        (
            RegHive::Hklm,
            format!(r"SOFTWARE\Classes\CLSID\{effective_clsid}\InprocServer32"),
            "InprocServer32",
            false,
            false,
        ),
        (
            RegHive::Hklm,
            format!(r"SOFTWARE\Classes\CLSID\{effective_clsid}\LocalServer32"),
            "LocalServer32",
            false,
            true,
        ),
        (
            RegHive::Hklm,
            format!(r"SOFTWARE\Classes\WOW6432Node\CLSID\{effective_clsid}\InprocServer32"),
            "InprocServer32 (WOW64)",
            false,
            false,
        ),
        (
            RegHive::Hklm,
            format!(r"SOFTWARE\Classes\WOW6432Node\CLSID\{effective_clsid}\LocalServer32"),
            "LocalServer32 (WOW64)",
            false,
            true,
        ),
    ];

    for (hive, subkey, server_type, is_hkcu, is_local_server) in candidates {
        if let RegReadResult::Ok(val) = ctx.registry.get_value(hive, &subkey, "", RegView::View64) {
            if let Some(raw) = val.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                let (target_path, host_executable) = if is_local_server {
                    let parsed = parse_command_line(raw, ctx.env);
                    if let Some(hosted) = parsed.hosted_target {
                        (hosted, Some(parsed.executable))
                    } else {
                        (parsed.executable, None)
                    }
                } else {
                    (normalize_windows_path(raw, ctx.env), None)
                };

                if !target_path.is_empty() {
                    return Some(ResolvedComServer {
                        raw_server: raw.to_string(),
                        target_path,
                        host_executable,
                        server_type,
                        registry_key: format_reg_path(hive, &subkey),
                        is_hkcu_override: is_hkcu || treat_as_hkcu,
                        treat_as_clsid,
                    });
                }
            }
        }
    }

    None
}

fn find_com_treat_as(clsid: &str, ctx: &CollectorContext<'_>) -> Option<(String, bool)> {
    for (hive, subkey, is_hkcu) in [
        (
            RegHive::Hkcu,
            format!(r"SOFTWARE\Classes\CLSID\{clsid}\TreatAs"),
            true,
        ),
        (
            RegHive::Hkcu,
            format!(r"SOFTWARE\Classes\WOW6432Node\CLSID\{clsid}\TreatAs"),
            true,
        ),
        (
            RegHive::Hklm,
            format!(r"SOFTWARE\Classes\CLSID\{clsid}\TreatAs"),
            false,
        ),
        (
            RegHive::Hklm,
            format!(r"SOFTWARE\Classes\WOW6432Node\CLSID\{clsid}\TreatAs"),
            false,
        ),
    ] {
        if let RegReadResult::Ok(val) = ctx.registry.get_value(hive, &subkey, "", RegView::View64) {
            if let Some(target) = val.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                if !target.eq_ignore_ascii_case(clsid) {
                    return Some((target.to_string(), is_hkcu));
                }
            }
        }
    }
    None
}

fn populate_task_metadata(
    pe: &mut PersistenceEntry,
    parsed: &ParsedTaskXml,
    triggers_summary: &str,
    xml_path: &Path,
    action_type: &str,
) {
    pe.metadata
        .insert("action_type".to_string(), action_type.to_string());
    pe.metadata
        .insert("triggers".to_string(), triggers_summary.to_string());
    pe.metadata
        .insert("task_hidden".to_string(), parsed.hidden.to_string());
    pe.metadata
        .insert("task_xml_file".to_string(), xml_path.display().to_string());
    if let Some(author) = &parsed.author {
        pe.metadata.insert("author".to_string(), author.clone());
    }
    if let Some(user) = &parsed.principal_user {
        pe.metadata
            .insert("principal_user".to_string(), user.clone());
    }
    if let Some(level) = &parsed.principal_run_level {
        pe.metadata.insert("run_level".to_string(), level.clone());
    }
}

fn split_task_uri(uri: &str) -> (String, String) {
    let trimmed = uri.trim();
    if let Some((folder, name)) = trimmed.rsplit_once('\\') {
        let folder_str = if folder.is_empty() {
            r"\".to_string()
        } else {
            folder.to_string()
        };
        (folder_str, name.to_string())
    } else {
        (r"\".to_string(), trimmed.to_string())
    }
}

/// Decodes UTF-16LE, UTF-16BE, or UTF-8 task XML bytes into a Rust `String`.
pub fn decode_task_xml_bytes(bytes: &[u8]) -> String {
    if bytes.starts_with(&[0xFF, 0xFE]) {
        let units: Vec<u16> = bytes[2..]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        return String::from_utf16_lossy(&units);
    }
    if bytes.starts_with(&[0xFE, 0xFF]) {
        let units: Vec<u16> = bytes[2..]
            .chunks_exact(2)
            .map(|c| u16::from_be_bytes([c[0], c[1]]))
            .collect();
        return String::from_utf16_lossy(&units);
    }
    if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        return String::from_utf8_lossy(&bytes[3..]).into_owned();
    }
    // Heuristic: BOM-less UTF-16LE starts with `<\0` (0x3C 0x00)
    if bytes.len() >= 4 && bytes[0] == b'<' && bytes[1] == 0 {
        let units: Vec<u16> = bytes
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        return String::from_utf16_lossy(&units);
    }
    String::from_utf8_lossy(bytes).into_owned()
}

/// Parses raw Windows Scheduled Task XML bytes into structured fields.
pub fn parse_task_xml_bytes(bytes: &[u8], source_name: &str) -> Result<ParsedTaskXml> {
    let xml = decode_task_xml_bytes(bytes);
    parse_task_xml_str(&xml, source_name)
}

/// Parses a Windows Scheduled Task XML string into `ParsedTaskXml`.
pub fn parse_task_xml_str(xml: &str, source_name: &str) -> Result<ParsedTaskXml> {
    let mut reader = Reader::from_str(xml);
    reader.config_mut().trim_text(false);

    let mut task = ParsedTaskXml {
        enabled: true,
        ..ParsedTaskXml::default()
    };

    let mut path_stack: Vec<String> = Vec::new();
    let mut current_exec: Option<TaskExecAction> = None;
    let mut current_com: Option<TaskComHandler> = None;
    let mut text_buf = String::new();

    loop {
        match reader.read_event() {
            Ok(Event::Start(ref e)) => {
                text_buf.clear();
                let tag = local_name(e.name().as_ref());
                if is_trigger_tag(&tag) && in_section(&path_stack, "Triggers") {
                    task.triggers.push(tag.clone());
                } else if tag == "Exec" && in_section(&path_stack, "Actions") {
                    current_exec = Some(TaskExecAction::default());
                } else if tag == "ComHandler" && in_section(&path_stack, "Actions") {
                    current_com = Some(TaskComHandler::default());
                }
                path_stack.push(tag);
            }
            Ok(Event::Empty(ref e)) => {
                let tag = local_name(e.name().as_ref());
                if is_trigger_tag(&tag) && in_section(&path_stack, "Triggers") {
                    task.triggers.push(tag);
                }
            }
            Ok(Event::Text(e)) => {
                text_buf.push_str(&e.xml10_content());
            }
            Ok(Event::GeneralRef(e)) => match e.resolve_char_ref() {
                Ok(Some(ch)) => text_buf.push(ch),
                Ok(None) => {
                    let entity_name = e.into_inner();
                    if let Some(resolved) = resolve_xml_entity(&entity_name) {
                        text_buf.push_str(resolved);
                    } else {
                        task.parse_warnings.push(format!(
                            "Unrecognized XML entity '&{entity_name};' in task XML"
                        ));
                    }
                }
                Err(err) => {
                    let raw_ref = e.into_inner();
                    task.parse_warnings.push(format!(
                        "Invalid numeric XML character reference '&{raw_ref};': {err}"
                    ));
                }
            },
            Ok(Event::End(ref e)) => {
                let tag = local_name(e.name().as_ref());
                let trimmed = text_buf.trim();
                if !trimmed.is_empty() {
                    let text = trimmed.to_string();
                    let parent_tag = path_stack
                        .len()
                        .checked_sub(2)
                        .and_then(|i| path_stack.get(i))
                        .map_or("", String::as_str);

                    match (parent_tag, tag.as_str()) {
                        ("RegistrationInfo", "URI") => task.uri = Some(text),
                        ("RegistrationInfo", "Author") => task.author = Some(text),
                        ("RegistrationInfo", "Description") => task.description = Some(text),
                        ("Settings", "Enabled") => {
                            task.enabled = !text.eq_ignore_ascii_case("false");
                        }
                        ("Settings", "Hidden") => {
                            task.hidden = text.eq_ignore_ascii_case("true");
                        }
                        ("Principal", "UserId" | "GroupId") => {
                            if task.principal_user.is_none() {
                                task.principal_user = Some(text);
                            }
                        }
                        ("Principal", "RunLevel") => task.principal_run_level = Some(text),
                        ("Exec", "Command") => {
                            if let Some(exec) = current_exec.as_mut() {
                                exec.command = text;
                            }
                        }
                        ("Exec", "Arguments") => {
                            if let Some(exec) = current_exec.as_mut() {
                                exec.arguments = Some(text);
                            }
                        }
                        ("Exec", "WorkingDirectory") => {
                            if let Some(exec) = current_exec.as_mut() {
                                exec.working_directory = Some(text);
                            }
                        }
                        ("ComHandler", "ClassId") => {
                            if let Some(com) = current_com.as_mut() {
                                com.class_id = text;
                            }
                        }
                        ("ComHandler", "Data") => {
                            if let Some(com) = current_com.as_mut() {
                                com.data = Some(text);
                            }
                        }
                        _ => {}
                    }
                }
                text_buf.clear();

                if tag == "Exec" {
                    if let Some(exec) = current_exec.take() {
                        if !exec.command.is_empty() {
                            task.exec_actions.push(exec);
                        }
                    }
                } else if tag == "ComHandler" {
                    if let Some(com) = current_com.take() {
                        if !com.class_id.is_empty() {
                            task.com_handlers.push(com);
                        }
                    }
                }
                path_stack.pop();
            }
            Ok(Event::Eof) => break,
            Err(err) => {
                return Err(PersistWatchError::Parse {
                    source_name: source_name.to_string(),
                    message: format!("XML parse error: {err}"),
                });
            }
            _ => {}
        }
    }

    Ok(task)
}

fn resolve_xml_entity(entity: &str) -> Option<&'static str> {
    match entity {
        "amp" => Some("&"),
        "lt" => Some("<"),
        "gt" => Some(">"),
        "quot" => Some("\""),
        "apos" => Some("'"),
        _ => None,
    }
}

fn local_name(raw: &str) -> String {
    raw.rsplit(':').next().unwrap_or(raw).to_string()
}

fn in_section(stack: &[String], section: &str) -> bool {
    stack.iter().any(|s| s == section)
}

fn is_trigger_tag(tag: &str) -> bool {
    matches!(
        tag,
        "BootTrigger"
            | "LogonTrigger"
            | "TimeTrigger"
            | "CalendarTrigger"
            | "IdleTrigger"
            | "EventTrigger"
            | "RegistrationTrigger"
            | "SessionStateChangeTrigger"
    )
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;
    use crate::collectors::CollectorConfig;
    use crate::path_util::EnvMap;
    use crate::registry::InMemoryRegistry;
    use tempfile::TempDir;

    const SAMPLE_TASK_XML: &str = r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Author>CORP\Admin</Author>
    <URI>\Custom\TelemetrySync</URI>
  </RegistrationInfo>
  <Triggers>
    <LogonTrigger><Enabled>true</Enabled></LogonTrigger>
    <BootTrigger><Enabled>true</Enabled></BootTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <UserId>S-1-5-18</UserId>
      <RunLevel>HighestAvailable</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <Enabled>true</Enabled>
    <Hidden>true</Hidden>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe</Command>
      <Arguments>-NoP -W Hidden -Enc JABhAD0AMQA=</Arguments>
    </Exec>
  </Actions>
</Task>"#;

    #[test]
    fn parses_utf16le_scheduled_task_xml() {
        let mut bytes = vec![0xFFu8, 0xFEu8];
        for u in SAMPLE_TASK_XML.encode_utf16() {
            bytes.extend_from_slice(&u.to_le_bytes());
        }

        let parsed = parse_task_xml_bytes(&bytes, "TelemetrySync").expect("valid xml");
        assert_eq!(parsed.uri.as_deref(), Some(r"\Custom\TelemetrySync"));
        assert_eq!(parsed.author.as_deref(), Some(r"CORP\Admin"));
        assert!(parsed.enabled);
        assert!(parsed.hidden);
        assert_eq!(parsed.principal_user.as_deref(), Some("S-1-5-18"));
        assert_eq!(
            parsed.principal_run_level.as_deref(),
            Some("HighestAvailable")
        );
        assert_eq!(parsed.triggers, vec!["LogonTrigger", "BootTrigger"]);
        assert_eq!(parsed.exec_actions.len(), 1);
        assert_eq!(
            parsed.exec_actions[0].arguments.as_deref(),
            Some("-NoP -W Hidden -Enc JABhAD0AMQA=")
        );
    }

    #[test]
    fn collects_tasks_from_offline_tasks_directory() {
        let dir = TempDir::new().unwrap();
        let env = EnvMap::for_root(dir.path());
        let tasks_dir = PathBuf::from(env.system_root()).join("System32/Tasks/Custom");
        fs::create_dir_all(&tasks_dir).unwrap();
        fs::write(tasks_dir.join("TelemetrySync"), SAMPLE_TASK_XML).unwrap();

        let reg = InMemoryRegistry::new();
        let cfg = CollectorConfig {
            offline_root: Some(dir.path().to_path_buf()),
            ..CollectorConfig::default()
        };
        let ctx = CollectorContext {
            registry: &reg,
            env: &env,
            config: &cfg,
        };

        let out = ScheduledTasksCollector.collect(&ctx);
        assert_eq!(out.warnings, []);
        assert_eq!(out.entries.len(), 1);
        assert_eq!(out.entries[0].name, "TelemetrySync");
        assert_eq!(out.entries[0].location, r"\Custom");
        assert_eq!(
            out.entries[0]
                .metadata
                .get("task_hidden")
                .map(String::as_str),
            Some("true")
        );
    }

    #[test]
    fn parses_xml_entities_com_handler_and_utf16be() {
        let xml = r#"<?xml version="1.0" encoding="UTF-16"?>
<Task>
  <Settings><Enabled>false</Enabled></Settings>
  <Triggers><EventTrigger/></Triggers>
  <Actions>
    <Exec>
      <Command>C:\Windows\System32\cmd.exe</Command>
      <Arguments>/c &quot;echo a &amp; echo b&quot;</Arguments>
    </Exec>
    <ComHandler>
      <ClassId>{12345678-1234-1234-1234-1234567890AB}</ClassId>
      <Data>payload</Data>
    </ComHandler>
  </Actions>
</Task>"#;

        let mut be_bytes = vec![0xFEu8, 0xFFu8];
        for u in xml.encode_utf16() {
            be_bytes.extend_from_slice(&u.to_be_bytes());
        }

        let parsed = parse_task_xml_bytes(&be_bytes, "ComTask").unwrap();
        assert!(!parsed.enabled);
        assert_eq!(parsed.triggers, vec!["EventTrigger"]);
        assert_eq!(parsed.exec_actions.len(), 1);
        assert_eq!(
            parsed.exec_actions[0].arguments.as_deref(),
            Some(r#"/c "echo a & echo b""#)
        );
        assert_eq!(parsed.com_handlers.len(), 1);
        assert_eq!(
            parsed.com_handlers[0].class_id,
            "{12345678-1234-1234-1234-1234567890AB}"
        );
    }

    #[test]
    fn decodes_numeric_xml_char_refs_and_resolves_com_handler_hkcu_hijack() {
        use crate::registry::RegValue;

        // 1. Numeric character references (`&#x70;`, `&#x2d;`, `&#45;`) must decode cleanly.
        let obf_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<Task>
  <Settings><Enabled>true</Enabled></Settings>
  <Actions>
    <Exec>
      <Command>&#x70;owershell.exe</Command>
      <Arguments>&#x2d;Enc JABhAA== &#45;W Hidden</Arguments>
    </Exec>
  </Actions>
</Task>"#;
        let parsed = parse_task_xml_str(obf_xml, "ObfTask").expect("parse numeric refs");
        assert_eq!(parsed.exec_actions.len(), 1);
        assert_eq!(parsed.exec_actions[0].command, "powershell.exe");
        assert_eq!(
            parsed.exec_actions[0].arguments.as_deref(),
            Some("-Enc JABhAA== -W Hidden")
        );
        assert_eq!(parsed.parse_warnings, Vec::<String>::new());

        // 2. ComHandler CLSID resolves HKCU InprocServer32 ahead of HKLM (detecting COM hijack).
        let dir = TempDir::new().unwrap();
        let env = EnvMap::for_root(dir.path());
        let tasks_dir = PathBuf::from(env.system_root()).join("System32/Tasks");
        fs::create_dir_all(&tasks_dir).unwrap();
        let clsid = "{AAAA1111-2222-3333-4444-555566667777}";
        fs::write(
            tasks_dir.join("ComPersist"),
            format!(
                r#"<?xml version="1.0" encoding="UTF-8"?>
<Task>
  <RegistrationInfo><Author>Microsoft Corporation</Author><URI>\ComPersist</URI></RegistrationInfo>
  <Settings><Enabled>true</Enabled></Settings>
  <Actions>
    <ComHandler><ClassId>{clsid}</ClassId></ComHandler>
  </Actions>
</Task>"#
            ),
        )
        .unwrap();

        let subkey = format!(r"SOFTWARE\Classes\CLSID\{clsid}\InprocServer32");
        let mut reg = InMemoryRegistry::new();
        reg.set_value(
            RegHive::Hklm,
            &subkey,
            "",
            RegValue::String(r"C:\Windows\System32\legit_com.dll".to_string()),
        );
        reg.set_value(
            RegHive::Hkcu,
            &subkey,
            "",
            RegValue::String(r"C:\Users\Public\hijack_com.dll".to_string()),
        );

        let cfg = CollectorConfig {
            offline_root: Some(dir.path().to_path_buf()),
            ..CollectorConfig::default()
        };
        let ctx = CollectorContext {
            registry: &reg,
            env: &env,
            config: &cfg,
        };

        let out = ScheduledTasksCollector.collect(&ctx);
        assert_eq!(out.entries.len(), 1);
        let com = &out.entries[0];
        assert_eq!(
            com.target_path.as_deref(),
            Some(r"C:\Users\Public\hijack_com.dll")
        );
        assert_eq!(
            com.metadata.get("com_hkcu_override").map(String::as_str),
            Some("true")
        );
    }
}
