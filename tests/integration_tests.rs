//! End-to-end integration tests for `PersistWatch` v1 covering:
//! - Offline root filesystem auditing across Startup, Tasks, and Browser Extensions
//! - Strict read-only invariant (zero mutations to audited directories/files)
//! - Full 7-category scan with Registry + Filesystem + Verifier + Risk Engine
//! - Baseline snapshot save/load, schema validation, and diff escalations
//! - CLI command execution (`scan`, `snapshot`, `diff`, `report`)
//! - JSON & HTML report integrity and XSS escaping

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use chrono::{Duration, Utc};
use clap::Parser;
use persistwatch::cli::{execute, Cli};
use persistwatch::collectors::CollectorConfig;
use persistwatch::engine::{run_live_scan, run_scan_with_providers, HostIdentity};
use persistwatch::error::PersistWatchError;
use persistwatch::model::{
    Category, CollectorWarning, FileEvidence, PersistenceEntry, RiskLevel, ScanSnapshot,
    SignatureInfo, SignatureStatus,
};
use persistwatch::path_util::EnvMap;
use persistwatch::registry::{InMemoryRegistry, RegHive, RegValue};
use persistwatch::report::html::{render_diff_html, render_snapshot_html};
use persistwatch::safety::READ_ONLY_MODE;
use persistwatch::snapshot::{diff_snapshots, load_diff_report, load_snapshot, DiffKind};
use persistwatch::verify::{compute_sha256, MockFileVerifier};
use tempfile::TempDir;
use walkdir::WalkDir;

/// Captures `(relative_path -> (size, sha256))` for every file under `root` to verify
/// strict read-only behavior across a scan.
fn capture_tree_fingerprints(root: &Path) -> BTreeMap<PathBuf, (u64, String)> {
    let mut map = BTreeMap::new();
    for entry in WalkDir::new(root).into_iter().flatten() {
        if entry.file_type().is_file() {
            let rel = entry.path().strip_prefix(root).unwrap().to_path_buf();
            let size = fs::metadata(entry.path()).unwrap().len();
            let hash = compute_sha256(entry.path()).unwrap();
            map.insert(rel, (size, hash));
        }
    }
    map
}

#[test]
fn offline_root_scan_is_strictly_read_only_and_hashes_artifacts() {
    let dir = TempDir::new().unwrap();
    let root = dir.path();

    // 1. Startup folder script + desktop.ini (which must be ignored)
    let startup_dir =
        root.join("Users/User/AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup");
    fs::create_dir_all(&startup_dir).unwrap();
    let script_path = startup_dir.join("auto_beacon.vbs");
    fs::write(&script_path, "WScript.Echo \"beacon\"").unwrap();
    fs::write(startup_dir.join("desktop.ini"), "[LocalizedFileNames]\n").unwrap();

    // 2. Scheduled Task XML referencing a binary inside the offline image
    let payload_path = root.join("Users/Public/helper.exe");
    fs::create_dir_all(payload_path.parent().unwrap()).unwrap();
    fs::write(&payload_path, b"MZ-synthetic-pe-payload-content").unwrap();
    let expected_payload_sha = compute_sha256(&payload_path).unwrap();

    let tasks_dir = root.join("Windows/System32/Tasks/Custom");
    fs::create_dir_all(&tasks_dir).unwrap();
    fs::write(
        tasks_dir.join("NightlyHelper"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo><Author>CORP\User</Author><URI>\Custom\NightlyHelper</URI></RegistrationInfo>
  <Triggers><LogonTrigger><Enabled>true</Enabled></LogonTrigger></Triggers>
  <Principals><Principal><UserId>S-1-5-18</UserId><RunLevel>HighestAvailable</RunLevel></Principal></Principals>
  <Settings><Enabled>true</Enabled><Hidden>true</Hidden></Settings>
  <Actions><Exec><Command>C:\Users\Public\helper.exe</Command><Arguments>--bg</Arguments></Exec></Actions>
</Task>"#,
    )
    .unwrap();

    // 3. Chromium Browser Extension
    let ext_dir = root.join(
        "Users/User/AppData/Local/Google/Chrome/User Data/Default/Extensions/fedcbafedcbafedc/1.0.0_0",
    );
    fs::create_dir_all(&ext_dir).unwrap();
    fs::write(
        ext_dir.join("manifest.json"),
        r#"{
          "manifest_version": 3,
          "name": "Exfil Helper",
          "version": "1.0.0",
          "permissions": ["cookies", "nativeMessaging"],
          "host_permissions": ["<all_urls>"],
          "update_url": "https://rogue-updates.example/ext.xml"
        }"#,
    )
    .unwrap();

    let before_tree = capture_tree_fingerprints(root);

    let cfg = CollectorConfig {
        categories: vec![
            Category::StartupFolders,
            Category::ScheduledTasks,
            Category::BrowserExtensions,
        ],
        include_disabled: false,
        offline_root: Some(root.to_path_buf()),
    };

    let snap = run_live_scan(&cfg);
    let after_tree = capture_tree_fingerprints(root);

    // Strict read-only verification: every file, size, and SHA-256 is completely unchanged.
    assert_eq!(before_tree, after_tree);
    assert!(snap.read_only);
    const { assert!(READ_ONLY_MODE) };
    assert_eq!(snap.mode, "offline");
    assert_eq!(snap.entries.len(), 3);

    let task = snap
        .entries
        .iter()
        .find(|e| e.category == Category::ScheduledTasks)
        .unwrap();
    assert_eq!(task.name, "NightlyHelper");
    assert_eq!(task.sha256(), Some(expected_payload_sha.as_str()));
    assert!(task.risk_hints.iter().any(|h| h.code == "TASK_HIDDEN"));
    assert!(task.risk_hints.iter().any(|h| h.code == "SUSPICIOUS_PATH"));

    let ext = snap
        .entries
        .iter()
        .find(|e| e.category == Category::BrowserExtensions)
        .unwrap();
    assert!(ext.risk_level >= RiskLevel::High);
    assert!(ext
        .risk_hints
        .iter()
        .any(|h| h.code == "EXT_NON_STORE_UPDATE_URL"));
    assert!(ext
        .risk_hints
        .iter()
        .any(|h| h.code == "EXT_EXCESSIVE_PERMISSIONS"));
}

#[test]
fn full_seven_category_scan_and_access_denied_warning_handling() {
    let dir = TempDir::new().unwrap();
    let env = EnvMap::for_root(dir.path());
    let now = Utc::now();

    // Filesystem fixtures for Startup, Tasks, Browser Extensions
    let startup_dir = PathBuf::from(env.get("APPDATA").unwrap())
        .join("Microsoft/Windows/Start Menu/Programs/Startup");
    fs::create_dir_all(&startup_dir).unwrap();
    fs::write(startup_dir.join("runme.cmd"), "@echo hello\n").unwrap();

    let tasks_dir = PathBuf::from(env.system_root()).join("System32/Tasks");
    fs::create_dir_all(&tasks_dir).unwrap();
    fs::write(
        tasks_dir.join("UpdateCheck"),
        r"<Task><Settings><Enabled>true</Enabled></Settings><Actions><Exec><Command>C:\Program Files\App\upd.exe</Command></Exec></Actions></Task>",
    )
    .unwrap();

    let ext_dir = PathBuf::from(env.get("LOCALAPPDATA").unwrap())
        .join("Microsoft/Edge/User Data/Default/Extensions/aaaaaaaaaaaaaaaa/1.0_0");
    fs::create_dir_all(&ext_dir).unwrap();
    fs::write(
        ext_dir.join("manifest.json"),
        r#"{"manifest_version":3,"name":"Docs Helper","version":"1.0","update_url":"https://edge.microsoft.com/extensionwebstorebase/v1/crx"}"#,
    )
    .unwrap();

    // Registry fixtures for RunKeys, Services, Winlogon, IFEO + one AccessDenied key
    let mut reg = InMemoryRegistry::new();
    reg.set_value(
        RegHive::Hklm,
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
        "App",
        RegValue::String(r"C:\Program Files\App\app.exe".to_string()),
    );
    reg.set_access_denied(
        RegHive::Hklm,
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
    );
    reg.set_value(
        RegHive::Hklm,
        r"SYSTEM\CurrentControlSet\Services\CustomSvc",
        "Start",
        RegValue::Dword(2),
    );
    reg.set_value(
        RegHive::Hklm,
        r"SYSTEM\CurrentControlSet\Services\CustomSvc",
        "ImagePath",
        RegValue::String(r"C:\Program Files\App\svc.exe".to_string()),
    );
    reg.set_value(
        RegHive::Hklm,
        r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon",
        "Shell",
        RegValue::String("explorer.exe".to_string()),
    );
    reg.set_value(
        RegHive::Hklm,
        r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\utilman.exe",
        "Debugger",
        RegValue::String(r"C:\Windows\System32\cmd.exe".to_string()),
    );

    let mut verifier = MockFileVerifier::new();
    verifier.insert(
        r"C:\Program Files\App\app.exe",
        FileEvidence {
            path: r"C:\Program Files\App\app.exe".to_string(),
            exists: true,
            size_bytes: Some(4096),
            sha256: Some("1".repeat(64)),
            created_at: Some(now - Duration::days(90)),
            modified_at: Some(now - Duration::days(90)),
            age_days: Some(90),
            signature: SignatureInfo {
                status: SignatureStatus::Valid,
                publisher: Some("Trusted Vendor".to_string()),
                issuer: Some("DigiCert".to_string()),
                is_microsoft: false,
                catalog_path: None,
                error_detail: None,
            },
        },
    );

    let cfg = CollectorConfig {
        categories: Category::all().to_vec(),
        include_disabled: false,
        offline_root: Some(dir.path().to_path_buf()),
    };
    let host = HostIdentity {
        hostname: "TEST-WIN11".to_string(),
        os: "windows".to_string(),
        username: "tester".to_string(),
        mode: "test".to_string(),
    };

    let snap = run_scan_with_providers(&reg, &verifier, &env, &cfg, &host, now);

    // Every single one of the 7 categories must be represented.
    for cat in Category::all() {
        assert!(
            snap.summary
                .by_category
                .get(cat.cli_name())
                .copied()
                .unwrap_or(0)
                >= 1,
            "missing category {cat:?}"
        );
    }
    // Non-fatal warning recorded for access-denied Policies\Explorer\Run key.
    assert!(snap
        .warnings
        .iter()
        .any(|w| w.category == Category::RunKeys && w.message.contains("Access denied")));
}

#[test]
fn cli_end_to_end_snapshot_diff_scan_and_report_workflow() {
    let dir = TempDir::new().unwrap();
    let base_json = dir.path().join("baseline.json");
    let curr_json = dir.path().join("current.json");
    let diff_json = dir.path().join("diff.json");
    let diff_html = dir.path().join("diff.html");
    let diff_txt = dir.path().join("diff.txt");
    let scan_html = dir.path().join("scan.html");
    let scan_json = dir.path().join("scan.json");
    let scan_txt = dir.path().join("scan.txt");
    let report_html = dir.path().join("from_report.html");
    let report_diff_html = dir.path().join("from_diff_report.html");

    // 1. Capture baseline demo snapshot
    execute(
        &Cli::try_parse_from([
            "persistwatch",
            "snapshot",
            base_json.to_str().unwrap(),
            "--demo",
            "--demo-baseline",
        ])
        .unwrap(),
    )
    .unwrap();

    // 2. Capture current demo snapshot
    execute(
        &Cli::try_parse_from([
            "persistwatch",
            "snapshot",
            curr_json.to_str().unwrap(),
            "--demo",
        ])
        .unwrap(),
    )
    .unwrap();

    // 3. Diff baseline vs current -> JSON, HTML, and Table output
    execute(
        &Cli::try_parse_from([
            "persistwatch",
            "diff",
            base_json.to_str().unwrap(),
            curr_json.to_str().unwrap(),
            "--json",
            diff_json.to_str().unwrap(),
            "--html",
            diff_html.to_str().unwrap(),
            "--output",
            diff_txt.to_str().unwrap(),
        ])
        .unwrap(),
    )
    .unwrap();

    let loaded_diff = load_diff_report(&diff_json).unwrap();
    assert!(loaded_diff.read_only);
    assert!(loaded_diff.summary.added >= 5);
    assert!(loaded_diff.summary.changed >= 1);
    assert!(loaded_diff.summary.high_or_critical_changes >= 4);

    let diff_html_body = fs::read_to_string(&diff_html).unwrap();
    assert!(diff_html_body.contains("Baseline Diff Summary"));
    assert!(diff_html_body.contains("CorpAgent"));
    assert!(diff_html_body.contains("sethc.exe"));

    let diff_txt_body = fs::read_to_string(&diff_txt).unwrap();
    assert!(diff_txt_body.contains("ADDED"));
    assert!(diff_txt_body.contains("CHANGED"));

    // 4. Scan with baseline overlay + filters + HTML/JSON export
    execute(
        &Cli::try_parse_from([
            "persistwatch",
            "scan",
            "--demo",
            "--baseline",
            base_json.to_str().unwrap(),
            "--min-risk",
            "high",
            "--json",
            scan_json.to_str().unwrap(),
            "--html",
            scan_html.to_str().unwrap(),
            "--output",
            scan_txt.to_str().unwrap(),
        ])
        .unwrap(),
    )
    .unwrap();

    let filtered_snap = load_snapshot(&scan_json).unwrap();
    assert!(filtered_snap
        .entries
        .iter()
        .all(|e| e.risk_level >= RiskLevel::High));
    assert!(fs::read_to_string(&scan_html)
        .unwrap()
        .contains("READ-ONLY AUDIT"));

    // 5. Render offline reports from saved snapshot JSON & diff JSON
    execute(
        &Cli::try_parse_from([
            "persistwatch",
            "report",
            curr_json.to_str().unwrap(),
            "--baseline",
            base_json.to_str().unwrap(),
            "--html",
            report_html.to_str().unwrap(),
        ])
        .unwrap(),
    )
    .unwrap();
    assert!(fs::read_to_string(&report_html)
        .unwrap()
        .contains("PersistWatch"));

    execute(
        &Cli::try_parse_from([
            "persistwatch",
            "report",
            diff_json.to_str().unwrap(),
            "--html",
            report_diff_html.to_str().unwrap(),
        ])
        .unwrap(),
    )
    .unwrap();
    assert!(fs::read_to_string(&report_diff_html)
        .unwrap()
        .contains("READ-ONLY DIFF"));
}

#[test]
fn rejects_unsupported_snapshot_schema_version() {
    let dir = TempDir::new().unwrap();
    let bad_path = dir.path().join("future.json");
    let snap = ScanSnapshot::new(
        Utc::now(),
        "HOST",
        "windows",
        "user",
        "live",
        vec![Category::RunKeys],
        vec![],
        vec![],
    );
    let mut val = serde_json::to_value(&snap).unwrap();
    val["schema_version"] = serde_json::json!(99);
    fs::write(&bad_path, serde_json::to_string(&val).unwrap()).unwrap();

    let err = load_snapshot(&bad_path).unwrap_err();
    assert!(matches!(
        err,
        PersistWatchError::UnsupportedSchemaVersion {
            found: 99,
            supported: 1
        }
    ));
}

#[test]
fn html_reports_escape_all_untrusted_xss_inputs() {
    let xss = r#"<script>alert('pwn')</script><img src=x onerror="evil()">"#;
    let mut entry = PersistenceEntry::new(Category::RunKeys, format!(r"HKCU\Run\{xss}"), xss);
    entry.command = Some(xss.to_string());
    entry.target_path = Some(xss.to_string());
    entry
        .metadata
        .insert("custom_key".to_string(), xss.to_string());

    let snap = ScanSnapshot::new(
        Utc::now(),
        xss,
        "windows",
        xss,
        "live",
        vec![Category::RunKeys],
        vec![entry],
        vec![CollectorWarning {
            category: Category::RunKeys,
            location: xss.to_string(),
            message: xss.to_string(),
        }],
    );

    let empty = ScanSnapshot::new(
        Utc::now(),
        "clean-host",
        "windows",
        "user",
        "live",
        vec![Category::RunKeys],
        vec![],
        vec![],
    );
    let diff = diff_snapshots(&empty, &snap, false);
    assert_eq!(diff.items[0].kind, DiffKind::Added);

    let snap_html = render_snapshot_html(&snap, Some(&diff));
    let diff_html = render_diff_html(&diff);

    for rendered in [snap_html, diff_html] {
        assert!(!rendered.contains("<script>alert"));
        assert!(!rendered.contains("<img src=x"));
        assert!(rendered.contains("&lt;script&gt;alert(&#x27;pwn&#x27;)&lt;/script&gt;"));
    }
}

#[test]
fn offline_root_verifies_startup_and_env_expanded_task_targets_without_double_prefix() {
    let dir = TempDir::new().unwrap();
    let root = dir.path();

    let startup_dir =
        root.join("Users/User/AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup");
    fs::create_dir_all(&startup_dir).unwrap();
    let startup_script = startup_dir.join("auto_beacon.vbs");
    fs::write(&startup_script, b"WScript.Echo \"synthetic\"").unwrap();

    let sys32 = root.join("Windows/System32");
    let tasks_dir = sys32.join("Tasks");
    fs::create_dir_all(&tasks_dir).unwrap();
    let cmd_exe = sys32.join("cmd.exe");
    fs::write(&cmd_exe, b"SYNTHETIC_CMD_BINARY").unwrap();

    let task_xml = r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <Settings><Enabled>true</Enabled></Settings>
  <Actions Context="Author">
    <Exec><Command>%SystemRoot%\System32\cmd.exe</Command></Exec>
  </Actions>
</Task>"#;
    fs::write(tasks_dir.join("EnvTask"), task_xml).unwrap();

    let cfg = CollectorConfig {
        offline_root: Some(root.to_path_buf()),
        categories: vec![Category::StartupFolders, Category::ScheduledTasks],
        ..CollectorConfig::default()
    };

    let snap = run_live_scan(&cfg);
    let startup_entry = snap
        .entries
        .iter()
        .find(|e| e.category == Category::StartupFolders && e.name == "auto_beacon.vbs")
        .expect("startup entry");
    assert_eq!(
        startup_entry.evidence.as_ref().map(|ev| ev.exists),
        Some(true),
        "startup file must be found without double-prefixing offline_root"
    );
    assert_eq!(
        startup_entry.sha256(),
        Some(compute_sha256(&startup_script).unwrap().as_str())
    );

    let task_entry = snap
        .entries
        .iter()
        .find(|e| e.category == Category::ScheduledTasks && e.name == "EnvTask")
        .expect("task entry");
    assert_eq!(
        task_entry.evidence.as_ref().map(|ev| ev.exists),
        Some(true),
        "env-expanded %SystemRoot% task target must resolve without double-prefixing"
    );
    assert_eq!(
        task_entry.sha256(),
        Some(compute_sha256(&cmd_exe).unwrap().as_str())
    );
}

#[test]
fn runonce_prefix_variants_keep_distinct_ids_and_multibyte_sha_does_not_panic_table() {
    use persistwatch::collectors::run_keys::RunKeysCollector;
    use persistwatch::collectors::{Collector, CollectorContext};
    use persistwatch::report::table::render_snapshot_table;

    let mut reg = InMemoryRegistry::new();
    let runonce_path = r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce";
    reg.set_value(
        RegHive::Hkcu,
        runonce_path,
        "Updater",
        RegValue::String(r"C:\Apps\legit.exe".to_string()),
    );
    reg.set_value(
        RegHive::Hkcu,
        runonce_path,
        "!Updater",
        RegValue::String(r"C:\Apps\evil.exe".to_string()),
    );

    let cfg = CollectorConfig::default();
    let env = EnvMap::default();
    let ctx = CollectorContext {
        registry: &reg,
        env: &env,
        config: &cfg,
    };

    let out = RunKeysCollector.collect(&ctx);
    assert_eq!(out.entries.len(), 2);
    assert_ne!(
        out.entries[0].id, out.entries[1].id,
        "RunOnce Updater and !Updater must have distinct IDs"
    );

    let base_snap = ScanSnapshot::new(
        Utc::now(),
        "H",
        "windows",
        "u",
        "live",
        vec![Category::RunKeys],
        vec![out.entries[0].clone()],
        vec![],
    );
    let curr_snap = ScanSnapshot::new(
        Utc::now(),
        "H",
        "windows",
        "u",
        "live",
        vec![Category::RunKeys],
        out.entries,
        vec![],
    );
    let diff = diff_snapshots(&base_snap, &curr_snap, false);
    assert_eq!(diff.summary.added, 1);
    assert_eq!(diff.summary.unchanged, 1);

    // Non-ASCII UTF-8 in sha256 field (e.g. edited/corrupt JSON) must not panic table rendering.
    let mut weird = PersistenceEntry::new(Category::RunKeys, r"HKCU\Run", "Weird");
    weird.evidence = Some(FileEvidence {
        path: r"C:\test.exe".to_string(),
        exists: true,
        size_bytes: Some(10),
        sha256: Some("أ".repeat(16)),
        created_at: None,
        modified_at: None,
        age_days: None,
        signature: SignatureInfo::from_status(SignatureStatus::Unsigned),
    });
    let weird_snap = ScanSnapshot::new(
        Utc::now(),
        "H",
        "windows",
        "u",
        "live",
        vec![Category::RunKeys],
        vec![weird],
        vec![],
    );
    let rendered = render_snapshot_table(&weird_snap);
    assert!(rendered.contains("SHA-256:"));
}

#[test]
fn url_shortcut_decodes_windows1252_and_utf16le_and_atomic_write_cleans_temps() {
    use persistwatch::lnk::parse_url_shortcut_file;
    use persistwatch::snapshot::save_snapshot;

    let dir = TempDir::new().unwrap();

    // Windows-1252 / Latin-1 .url file
    let ansi_url = dir.path().join("legacy.url");
    fs::write(
        &ansi_url,
        b"[InternetShortcut]\r\nURL=file:///C:/Users/Ren\xe9/app.exe\r\n",
    )
    .unwrap();
    let parsed_ansi = parse_url_shortcut_file(&ansi_url).expect("decode Latin-1 .url");
    assert_eq!(
        parsed_ansi.url.as_deref(),
        Some("file:///C:/Users/René/app.exe")
    );

    // UTF-16LE BOM .url file
    let utf16_url = dir.path().join("unicode.url");
    let text = "[InternetShortcut]\r\nURL=file:///C:/Apps/tool.exe\r\n";
    let mut raw = vec![0xFFu8, 0xFEu8];
    for u in text.encode_utf16() {
        raw.extend_from_slice(&u.to_le_bytes());
    }
    fs::write(&utf16_url, &raw).unwrap();
    let parsed_utf16 = parse_url_shortcut_file(&utf16_url).expect("decode UTF-16LE .url");
    assert_eq!(
        parsed_utf16.url.as_deref(),
        Some("file:///C:/Apps/tool.exe")
    );

    // Atomic save_snapshot refuses overwriting a directory and leaves no temp files.
    let target_dir = dir.path().join("existing_dir");
    fs::create_dir(&target_dir).unwrap();
    let snap = ScanSnapshot::new(
        Utc::now(),
        "H",
        "windows",
        "u",
        "live",
        vec![],
        vec![],
        vec![],
    );
    assert!(save_snapshot(&target_dir, &snap).is_err());
    let leaked: Vec<_> = fs::read_dir(dir.path())
        .unwrap()
        .filter_map(Result::ok)
        .filter(|e| e.file_name().to_string_lossy().contains("persistwatch-tmp"))
        .collect();
    assert!(leaked.is_empty(), "temp file leaked: {leaked:?}");
}

#[cfg(unix)]
#[test]
fn verifier_and_collectors_report_permission_denied_and_non_file_errors() {
    use persistwatch::collectors::browser_ext::BrowserExtensionsCollector;
    use persistwatch::collectors::tasks::ScheduledTasksCollector;
    use persistwatch::collectors::{Collector, CollectorContext};
    use persistwatch::verify::{DefaultFileVerifier, FileVerifier};
    use std::os::unix::fs::PermissionsExt;

    let dir = TempDir::new().unwrap();
    let verifier = DefaultFileVerifier::new();

    // 1. Directory target -> SignatureStatus::Error (not MissingFile)
    let sub_dir = dir.path().join("a_directory");
    fs::create_dir(&sub_dir).unwrap();
    let dir_ev = verifier.verify("a_directory", &sub_dir, Utc::now());
    assert_eq!(dir_ev.signature.status, SignatureStatus::Error);
    assert!(dir_ev.signature.error_detail.is_some());

    // 2. Unreadable file -> exists == true, sha256 == None, SignatureStatus::Error with detail
    let secret_bin = dir.path().join("locked.exe");
    fs::write(&secret_bin, b"BINARY").unwrap();
    fs::set_permissions(&secret_bin, fs::Permissions::from_mode(0o000)).unwrap();
    let locked_ev = verifier.verify("locked.exe", &secret_bin, Utc::now());
    fs::set_permissions(&secret_bin, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(locked_ev.exists);
    assert!(locked_ev.sha256.is_none());
    assert_eq!(locked_ev.signature.status, SignatureStatus::Error);
    assert!(locked_ev.signature.error_detail.is_some());

    // 3. Unreadable parent dir -> SignatureStatus::Error (not MissingFile)
    let locked_parent = dir.path().join("locked_parent");
    fs::create_dir(&locked_parent).unwrap();
    let hidden_bin = locked_parent.join("hidden.exe");
    fs::write(&hidden_bin, b"BIN").unwrap();
    fs::set_permissions(&locked_parent, fs::Permissions::from_mode(0o000)).unwrap();
    let parent_ev = verifier.verify("hidden.exe", &hidden_bin, Utc::now());
    fs::set_permissions(&locked_parent, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(!parent_ev.exists);
    assert_eq!(parent_ev.signature.status, SignatureStatus::Error);

    // 4. Unreadable browser extension dir and broken Tasks symlink emit CollectorWarnings
    let offline = dir.path().join("offline");
    let chrome_ext =
        offline.join("Users/User/AppData/Local/Google/Chrome/User Data/Default/Extensions");
    fs::create_dir_all(&chrome_ext).unwrap();
    fs::set_permissions(&chrome_ext, fs::Permissions::from_mode(0o000)).unwrap();

    let sys32 = offline.join("Windows/System32");
    fs::create_dir_all(&sys32).unwrap();
    std::os::unix::fs::symlink("/nonexistent_tasks_target", sys32.join("Tasks")).unwrap();

    let reg = InMemoryRegistry::new();
    let cfg = CollectorConfig {
        offline_root: Some(offline.clone()),
        ..CollectorConfig::default()
    };
    let env = EnvMap::for_root(&offline);
    let ctx = CollectorContext {
        registry: &reg,
        env: &env,
        config: &cfg,
    };

    let ext_out = BrowserExtensionsCollector.collect(&ctx);
    fs::set_permissions(&chrome_ext, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(
        !ext_out.warnings.is_empty(),
        "unreadable Chromium Extensions dir must emit a warning"
    );

    let tasks_out = ScheduledTasksCollector.collect(&ctx);
    assert!(
        !tasks_out.warnings.is_empty(),
        "broken Tasks symlink must emit a warning"
    );
}

#[test]
fn offline_root_scan_does_not_leak_analyst_identity_and_redact_scrubs_exports() {
    use persistwatch::collectors::CollectorConfig;
    use persistwatch::engine::run_live_scan;
    use persistwatch::redact::{redact_diff, redact_snapshot};
    use persistwatch::report::json::write_snapshot_json;

    // 1. Offline-root scan must never stamp the analyst's own hostname/username.
    let dir = TempDir::new().unwrap();
    let offline_cfg = CollectorConfig {
        categories: vec![Category::StartupFolders],
        include_disabled: false,
        offline_root: Some(dir.path().to_path_buf()),
    };
    let offline_snap = run_live_scan(&offline_cfg);
    assert_eq!(offline_snap.hostname, "offline-image");
    assert_eq!(offline_snap.username, "offline");
    assert_eq!(offline_snap.mode, "offline");

    // 2. Redaction scrubs hostname, username, user paths, Firefox salts, principals, and CLI/URL secrets.
    let mut entry = PersistenceEntry::new(
        Category::ScheduledTasks,
        r"C:\Users\synthetic.analyst\AppData\Roaming\Mozilla\Firefox\Profiles\zx98cv76.default-release\task.xml",
        "SyntheticSync",
    );
    entry.command = Some(r"C:\Users\synthetic.analyst\bin\sync.exe".to_string());
    entry.arguments = Some(
        "--token synth_tok_999 https://svc:SynthPass123@sync.example/v1?api_key=synth_q_444"
            .to_string(),
    );
    entry.target_path = Some(r"C:\Users\synthetic.analyst\bin\sync.exe".to_string());
    entry
        .metadata
        .insert("author".to_string(), r"CORP\synthetic.analyst".to_string());
    entry.risk_hints.push(persistwatch::model::RiskHint {
        code: "USER_PATH".to_string(),
        severity: RiskLevel::Low,
        title: "Runs from user directory".to_string(),
        description: r"Runs from C:\Users\synthetic.analyst\bin\sync.exe".to_string(),
        mitre_attack: None,
    });

    let raw_snap = ScanSnapshot::new(
        Utc::now(),
        "WORKSTATION-SYNTH-99",
        "windows",
        r"CORP\synthetic.analyst",
        "live",
        vec![Category::ScheduledTasks],
        vec![entry],
        vec![CollectorWarning {
            category: Category::ScheduledTasks,
            location: r"C:\Users\synthetic.analyst\secret".to_string(),
            message: r"Denied reading C:\Users\synthetic.analyst\secret".to_string(),
        }],
    );

    let redacted_snap = redact_snapshot(&raw_snap);
    let json_path = dir.path().join("redacted.json");
    write_snapshot_json(&json_path, &redacted_snap).unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&json_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            mode, 0o600,
            "exported snapshot JSON must be owner-only (0600)"
        );
    }

    let json_text = fs::read_to_string(&json_path).unwrap();
    let html_text = render_snapshot_html(&redacted_snap, None);
    for text in [&json_text, &html_text] {
        assert!(!text.contains("WORKSTATION-SYNTH-99"));
        assert!(!text.contains("synthetic.analyst"));
        assert!(!text.contains("zx98cv76"));
        assert!(!text.contains("synth_tok_999"));
        assert!(!text.contains("SynthPass123"));
        assert!(!text.contains("synth_q_444"));
    }

    // 3. Diff redaction scrubs baseline/current hostnames and field changes.
    let empty_base = ScanSnapshot::new(
        Utc::now(),
        "OLD-HOST-01",
        "windows",
        "olduser",
        "live",
        vec![Category::ScheduledTasks],
        vec![],
        vec![],
    );
    let diff = redact_diff(&diff_snapshots(&empty_base, &raw_snap, false));
    let diff_html = render_diff_html(&diff);
    assert!(!diff_html.contains("OLD-HOST-01"));
    assert!(!diff_html.contains("WORKSTATION-SYNTH-99"));
    assert!(!diff_html.contains("synthetic.analyst"));
    assert!(!diff_html.contains("synth_tok_999"));
}

#[test]
fn offline_root_never_queries_live_registry_and_records_clear_warnings() {
    use persistwatch::registry::{
        OfflineRegistryUnavailable, RegReadResult, RegView, RegistryReader,
    };

    // OfflineRegistryUnavailable directly reports OfflineUnavailable for every read API.
    let stub = OfflineRegistryUnavailable;
    assert_eq!(
        stub.enum_values(RegHive::Hklm, r"SOFTWARE\Test", RegView::View64),
        RegReadResult::OfflineUnavailable
    );
    assert_eq!(
        stub.enum_subkeys(RegHive::Hklm, r"SOFTWARE\Test", RegView::View64),
        RegReadResult::OfflineUnavailable
    );
    assert_eq!(
        stub.get_value(RegHive::Hklm, r"SOFTWARE\Test", "Val", RegView::View64),
        RegReadResult::OfflineUnavailable
    );

    // Full 7-category scan against an empty offline_root must yield ZERO live host registry
    // entries (even on Windows) and record explicit offline-mode warnings.
    let dir = TempDir::new().unwrap();
    let cfg = CollectorConfig {
        categories: Category::all().to_vec(),
        include_disabled: false,
        offline_root: Some(dir.path().to_path_buf()),
    };
    let snap = run_live_scan(&cfg);
    assert_eq!(snap.mode, "offline");
    assert_eq!(
        snap.entries.len(),
        0,
        "offline-root scan must never merge live host registry entries"
    );

    for cat in [
        Category::RunKeys,
        Category::Services,
        Category::Winlogon,
        Category::Ifeo,
        Category::BrowserExtensions,
    ] {
        assert!(
            snap.warnings
                .iter()
                .any(|w| w.category == cat && w.message.contains("--offline-root")),
            "expected explicit offline-mode registry warning for {cat:?}, got {:?}",
            snap.warnings
        );
    }
    assert!(
        snap.warnings
            .iter()
            .all(|w| !w.message.contains("requires Windows")),
        "offline-root warnings should explain offline mode rather than non-Windows host error"
    );
}

#[test]
fn report_command_preserves_unsupported_schema_version_error() {
    let dir = TempDir::new().unwrap();
    let future_path = dir.path().join("future_snapshot.json");
    let snap = ScanSnapshot::new(
        Utc::now(),
        "HOST",
        "windows",
        "user",
        "live",
        vec![Category::RunKeys],
        vec![],
        vec![],
    );
    let mut val = serde_json::to_value(&snap).unwrap();
    val["schema_version"] = serde_json::json!(99);
    fs::write(&future_path, serde_json::to_string(&val).unwrap()).unwrap();

    let err = execute(
        &Cli::try_parse_from(["persistwatch", "report", future_path.to_str().unwrap()]).unwrap(),
    )
    .unwrap_err();

    let msg = format!("{err:#}");
    assert!(
        msg.contains("Unsupported snapshot schema version 99"),
        "expected explicit schema version error, got: {msg}"
    );
}
