//! Realistic synthetic Windows persistence dataset used for `--demo` mode,
//! cross-platform UI/report previews, and integration tests.

use chrono::{DateTime, Duration, Utc};

use crate::collectors::CollectorConfig;
use crate::engine::{run_scan_with_providers, HostIdentity};
use crate::model::{
    Category, FileEvidence, PersistenceEntry, ScanSnapshot, SignatureInfo, SignatureStatus,
};
use crate::path_util::EnvMap;
use crate::registry::{InMemoryRegistry, RegHive, RegValue};
use crate::risk::evaluate_all;
use crate::verify::MockFileVerifier;

fn demo_env() -> EnvMap {
    let mut env = EnvMap::default();
    env.insert("SystemRoot", r"C:\Windows");
    env.insert("ProgramFiles", r"C:\Program Files");
    env.insert("ProgramFiles(x86)", r"C:\Program Files (x86)");
    env.insert("ProgramData", r"C:\ProgramData");
    env.insert("APPDATA", r"C:\Users\Analyst\AppData\Roaming");
    env.insert("LOCALAPPDATA", r"C:\Users\Analyst\AppData\Local");
    env
}

#[allow(clippy::too_many_arguments)]
fn mk_ev(
    path: &str,
    sha256: &str,
    size: u64,
    age_days: i64,
    now: DateTime<Utc>,
    status: SignatureStatus,
    publisher: Option<&str>,
    issuer: Option<&str>,
) -> FileEvidence {
    let ts = now - Duration::days(age_days);
    let is_ms = status.is_trusted() && publisher.is_some_and(SignatureInfo::publisher_is_microsoft);
    FileEvidence {
        path: path.to_string(),
        exists: status != SignatureStatus::MissingFile,
        size_bytes: (status != SignatureStatus::MissingFile).then_some(size),
        sha256: (status != SignatureStatus::MissingFile).then(|| sha256.to_string()),
        created_at: (status != SignatureStatus::MissingFile).then_some(ts),
        modified_at: (status != SignatureStatus::MissingFile).then_some(ts),
        age_days: (status != SignatureStatus::MissingFile).then_some(age_days),
        signature: SignatureInfo {
            status,
            publisher: publisher.map(ToOwned::to_owned),
            issuer: issuer.map(ToOwned::to_owned),
            is_microsoft: is_ms,
            catalog_path: (status == SignatureStatus::CatalogSigned)
                .then(|| r"C:\Windows\System32\CatRoot\{F750E6C3-38EE-11D1-85E5-00C04FC295EE}\Microsoft-Windows-Client-Desktop-Required-Package.cat".to_string()),
            error_detail: None,
        },
    }
}

/// Generates a clean baseline Windows snapshot representing a known-good state.
pub fn generate_demo_baseline(config: &CollectorConfig) -> ScanSnapshot {
    let now = Utc::now() - Duration::days(14);
    let env = demo_env();
    let mut reg = InMemoryRegistry::new();
    let mut verifier = MockFileVerifier::new();

    // Run keys
    reg.set_value(
        RegHive::Hklm,
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
        "SecurityHealth",
        RegValue::ExpandString(r"%SystemRoot%\System32\SecurityHealthSystray.exe".to_string()),
    );
    reg.set_value(
        RegHive::Hkcu,
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
        "OneDrive",
        RegValue::String(
            r#""%LOCALAPPDATA%\Microsoft\OneDrive\OneDrive.exe" /background"#.to_string(),
        ),
    );
    reg.set_value(
        RegHive::Hklm,
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
        "CorpAgent",
        RegValue::String(r#""%ProgramFiles%\CorpSec\agent.exe" --watch"#.to_string()),
    );

    // Services
    reg.set_value(
        RegHive::Hklm,
        r"SYSTEM\CurrentControlSet\Services\WinDefend",
        "Start",
        RegValue::Dword(2),
    );
    reg.set_value(
        RegHive::Hklm,
        r"SYSTEM\CurrentControlSet\Services\WinDefend",
        "Type",
        RegValue::Dword(0x10),
    );
    reg.set_value(
        RegHive::Hklm,
        r"SYSTEM\CurrentControlSet\Services\WinDefend",
        "ImagePath",
        RegValue::ExpandString(
            r#""%ProgramData%\Microsoft\Windows Defender\Platform\MsMpEng.exe""#.to_string(),
        ),
    );
    reg.set_value(
        RegHive::Hklm,
        r"SYSTEM\CurrentControlSet\Services\EventLog",
        "Start",
        RegValue::Dword(2),
    );
    reg.set_value(
        RegHive::Hklm,
        r"SYSTEM\CurrentControlSet\Services\EventLog",
        "Type",
        RegValue::Dword(0x20),
    );
    reg.set_value(
        RegHive::Hklm,
        r"SYSTEM\CurrentControlSet\Services\EventLog",
        "ImagePath",
        RegValue::ExpandString(
            r"%SystemRoot%\System32\svchost.exe -k LocalServiceNetworkRestricted".to_string(),
        ),
    );
    reg.set_value(
        RegHive::Hklm,
        r"SYSTEM\CurrentControlSet\Services\EventLog\Parameters",
        "ServiceDll",
        RegValue::ExpandString(r"%SystemRoot%\System32\wevtsvc.dll".to_string()),
    );

    // Winlogon (clean defaults)
    reg.set_value(
        RegHive::Hklm,
        r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon",
        "Shell",
        RegValue::String("explorer.exe".to_string()),
    );
    reg.set_value(
        RegHive::Hklm,
        r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon",
        "Userinit",
        RegValue::String(r"C:\Windows\system32\userinit.exe,".to_string()),
    );

    // Populate verifier with known-good binaries
    insert_common_ms_binaries(&mut verifier, now);
    verifier.insert(
        r"C:\Program Files\CorpSec\agent.exe",
        mk_ev(
            r"C:\Program Files\CorpSec\agent.exe",
            "4e07408562bedb8b60ce05c1decfe3ad16b72230967de01f640b7e4729b49fce",
            1_482_240,
            180,
            now,
            SignatureStatus::Valid,
            Some("CorpSec Inc."),
            Some("DigiCert Trusted G4 Code Signing RSA4096 SHA384 2021 CA1"),
        ),
    );

    let host = HostIdentity {
        hostname: "WIN11-FINANCE-04".to_string(),
        os: "windows 11 (x86_64) [demo]".to_string(),
        username: "CORP\\Analyst".to_string(),
        mode: "demo".to_string(),
    };

    let mut snap = run_demo_registry_scan(&reg, &verifier, &env, config, &host, now);
    add_synthetic_fs_entries(&mut snap, config, now, false);
    snap
}

/// Generates a current Windows demo snapshot containing both legitimate entries
/// and realistic persistence anomalies across all 7 categories (ideal for diffing
/// against `generate_demo_baseline`).
pub fn generate_demo_current(config: &CollectorConfig) -> ScanSnapshot {
    let now = Utc::now();
    let env = demo_env();
    let mut reg = InMemoryRegistry::new();
    let mut verifier = MockFileVerifier::new();

    // Run keys (clean + modified CorpAgent + new unsigned RunOnce rundll32!)
    reg.set_value(
        RegHive::Hklm,
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
        "SecurityHealth",
        RegValue::ExpandString(r"%SystemRoot%\System32\SecurityHealthSystray.exe".to_string()),
    );
    reg.set_value(
        RegHive::Hkcu,
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
        "OneDrive",
        RegValue::String(
            r#""%LOCALAPPDATA%\Microsoft\OneDrive\OneDrive.exe" /background"#.to_string(),
        ),
    );
    reg.set_value(
        RegHive::Hklm,
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
        "CorpAgent",
        RegValue::String(r#""%ProgramFiles%\CorpSec\agent.exe" --watch"#.to_string()),
    );
    reg.set_value(
        RegHive::Hkcu,
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
        "!CloudSyncHelper",
        RegValue::String(r#"rundll32.exe "C:\Users\Public\sync_helper.dll",DllMain"#.to_string()),
    );

    // Services (clean WinDefend + EventLog + suspicious svchost ServiceDll!)
    reg.set_value(
        RegHive::Hklm,
        r"SYSTEM\CurrentControlSet\Services\WinDefend",
        "Start",
        RegValue::Dword(2),
    );
    reg.set_value(
        RegHive::Hklm,
        r"SYSTEM\CurrentControlSet\Services\WinDefend",
        "Type",
        RegValue::Dword(0x10),
    );
    reg.set_value(
        RegHive::Hklm,
        r"SYSTEM\CurrentControlSet\Services\WinDefend",
        "ImagePath",
        RegValue::ExpandString(
            r#""%ProgramData%\Microsoft\Windows Defender\Platform\MsMpEng.exe""#.to_string(),
        ),
    );
    reg.set_value(
        RegHive::Hklm,
        r"SYSTEM\CurrentControlSet\Services\EventLog",
        "Start",
        RegValue::Dword(2),
    );
    reg.set_value(
        RegHive::Hklm,
        r"SYSTEM\CurrentControlSet\Services\EventLog",
        "Type",
        RegValue::Dword(0x20),
    );
    reg.set_value(
        RegHive::Hklm,
        r"SYSTEM\CurrentControlSet\Services\EventLog",
        "ImagePath",
        RegValue::ExpandString(
            r"%SystemRoot%\System32\svchost.exe -k LocalServiceNetworkRestricted".to_string(),
        ),
    );
    reg.set_value(
        RegHive::Hklm,
        r"SYSTEM\CurrentControlSet\Services\EventLog\Parameters",
        "ServiceDll",
        RegValue::ExpandString(r"%SystemRoot%\System32\wevtsvc.dll".to_string()),
    );
    reg.set_value(
        RegHive::Hklm,
        r"SYSTEM\CurrentControlSet\Services\DiagNetHelper",
        "Start",
        RegValue::Dword(2),
    );
    reg.set_value(
        RegHive::Hklm,
        r"SYSTEM\CurrentControlSet\Services\DiagNetHelper",
        "Type",
        RegValue::Dword(0x20),
    );
    reg.set_value(
        RegHive::Hklm,
        r"SYSTEM\CurrentControlSet\Services\DiagNetHelper",
        "DelayedAutostart",
        RegValue::Dword(1),
    );
    reg.set_value(
        RegHive::Hklm,
        r"SYSTEM\CurrentControlSet\Services\DiagNetHelper",
        "ImagePath",
        RegValue::ExpandString(r"%SystemRoot%\System32\svchost.exe -k netsvcs".to_string()),
    );
    reg.set_value(
        RegHive::Hklm,
        r"SYSTEM\CurrentControlSet\Services\DiagNetHelper\Parameters",
        "ServiceDll",
        RegValue::ExpandString(r"%ProgramData%\DiagNet\nethelper.dll".to_string()),
    );

    // Winlogon (Userinit hijacked with appended binary!)
    reg.set_value(
        RegHive::Hklm,
        r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon",
        "Shell",
        RegValue::String("explorer.exe".to_string()),
    );
    reg.set_value(
        RegHive::Hklm,
        r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon",
        "Userinit",
        RegValue::String(
            r"C:\Windows\system32\userinit.exe, C:\ProgramData\SysInit\initcheck.exe,".to_string(),
        ),
    );

    // IFEO (sethc.exe accessibility hijack!)
    reg.set_value(
        RegHive::Hklm,
        r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\sethc.exe",
        "Debugger",
        RegValue::String(r"C:\Windows\System32\cmd.exe".to_string()),
    );

    // Verifier entries (note: CorpAgent hash changed AND signature degraded Valid -> Invalid!)
    insert_common_ms_binaries(&mut verifier, now);
    verifier.insert(
        r"C:\Program Files\CorpSec\agent.exe",
        mk_ev(
            r"C:\Program Files\CorpSec\agent.exe",
            "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
            1_512_960,
            2,
            now,
            SignatureStatus::Invalid,
            None,
            None,
        ),
    );
    verifier.insert(
        r"C:\Users\Public\sync_helper.dll",
        mk_ev(
            r"C:\Users\Public\sync_helper.dll",
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            215_040,
            1,
            now,
            SignatureStatus::Unsigned,
            None,
            None,
        ),
    );
    verifier.insert(
        r"C:\ProgramData\DiagNet\nethelper.dll",
        mk_ev(
            r"C:\ProgramData\DiagNet\nethelper.dll",
            "b5bb9d8014a0f9b1d61e21e796d78dccdf1352f23cd32812f4850b878ae4944c",
            344_576,
            3,
            now,
            SignatureStatus::UntrustedRoot,
            Some("SelfSigned Internal Dev"),
            Some("SelfSigned Internal Dev"),
        ),
    );
    verifier.insert(
        r"C:\ProgramData\SysInit\initcheck.exe",
        mk_ev(
            r"C:\ProgramData\SysInit\initcheck.exe",
            "7d865e959b2466918c9863afca942d0fb89d7c9ac0c99bafc3749504ded97730",
            98_304,
            2,
            now,
            SignatureStatus::Unsigned,
            None,
            None,
        ),
    );

    let host = HostIdentity {
        hostname: "WIN11-FINANCE-04".to_string(),
        os: "windows 11 (x86_64) [demo]".to_string(),
        username: "CORP\\Analyst".to_string(),
        mode: "demo".to_string(),
    };

    let mut snap = run_demo_registry_scan(&reg, &verifier, &env, config, &host, now);
    add_synthetic_fs_entries(&mut snap, config, now, true);
    snap
}

fn run_demo_registry_scan(
    reg: &InMemoryRegistry,
    verifier: &MockFileVerifier,
    env: &EnvMap,
    config: &CollectorConfig,
    host: &HostIdentity,
    now: DateTime<Utc>,
) -> ScanSnapshot {
    let requested = if config.categories.is_empty() {
        Category::all().to_vec()
    } else {
        config.categories.clone()
    };
    let reg_only: Vec<Category> = requested
        .iter()
        .copied()
        .filter(|c| {
            matches!(
                c,
                Category::RunKeys | Category::Services | Category::Winlogon | Category::Ifeo
            )
        })
        .collect();

    if reg_only.is_empty() {
        return ScanSnapshot::new(
            now,
            &host.hostname,
            &host.os,
            &host.username,
            &host.mode,
            requested,
            Vec::new(),
            Vec::new(),
        );
    }

    let reg_cfg = CollectorConfig {
        categories: reg_only,
        include_disabled: config.include_disabled,
        offline_root: None,
    };
    let mut snap = run_scan_with_providers(reg, verifier, env, &reg_cfg, host, now);
    snap.collectors = requested;
    snap
}

fn insert_common_ms_binaries(verifier: &mut MockFileVerifier, now: DateTime<Utc>) {
    for (path, sha, size, age) in [
        (
            r"C:\Windows\System32\SecurityHealthSystray.exe",
            "11aabbccddeeff00112233445566778899aabbccddeeff001122334455667788",
            148_992,
            310,
        ),
        (
            r"C:\Users\Analyst\AppData\Local\Microsoft\OneDrive\OneDrive.exe",
            "22aabbccddeeff00112233445566778899aabbccddeeff001122334455667788",
            4_215_808,
            45,
        ),
        (
            r"C:\ProgramData\Microsoft\Windows Defender\Platform\MsMpEng.exe",
            "33aabbccddeeff00112233445566778899aabbccddeeff001122334455667788",
            132_608,
            20,
        ),
        (
            r"C:\Windows\System32\wevtsvc.dll",
            "44aabbccddeeff00112233445566778899aabbccddeeff001122334455667788",
            2_104_320,
            420,
        ),
        (
            r"C:\Windows\explorer.exe",
            "55aabbccddeeff00112233445566778899aabbccddeeff001122334455667788",
            5_620_736,
            380,
        ),
        (
            r"C:\Windows\system32\userinit.exe",
            "66aabbccddeeff00112233445566778899aabbccddeeff001122334455667788",
            47_616,
            420,
        ),
        (
            r"C:\Windows\System32\cmd.exe",
            "77aabbccddeeff00112233445566778899aabbccddeeff001122334455667788",
            322_560,
            420,
        ),
    ] {
        verifier.insert(
            path,
            mk_ev(
                path,
                sha,
                size,
                age,
                now,
                SignatureStatus::CatalogSigned,
                Some("Microsoft Windows"),
                Some("Microsoft Windows Production PCA 2011"),
            ),
        );
    }
}

/// Adds realistic filesystem-backed Startup, Scheduled Tasks, and Browser Extensions
/// demo entries respecting `config.categories`.
fn add_synthetic_fs_entries(
    snap: &mut ScanSnapshot,
    config: &CollectorConfig,
    now: DateTime<Utc>,
    include_anomalies: bool,
) {
    let want = |cat: Category| config.categories.is_empty() || config.categories.contains(&cat);
    let mut extra = Vec::new();

    if want(Category::StartupFolders) {
        let mut clean_lnk = PersistenceEntry::new(
            Category::StartupFolders,
            r"C:\Users\Analyst\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup",
            "TeamsLauncher.lnk",
        );
        clean_lnk.command =
            Some(r"C:\Program Files\Microsoft\Teams\teams.exe --minimized".to_string());
        clean_lnk.target_path = Some(r"C:\Program Files\Microsoft\Teams\teams.exe".to_string());
        clean_lnk
            .metadata
            .insert("startup_scope".to_string(), "User".to_string());
        clean_lnk
            .metadata
            .insert("item_type".to_string(), "Shortcut (.lnk)".to_string());
        clean_lnk.evidence = Some(mk_ev(
            r"C:\Program Files\Microsoft\Teams\teams.exe",
            "88aabbccddeeff00112233445566778899aabbccddeeff001122334455667788",
            2_512_000,
            60,
            now,
            SignatureStatus::Valid,
            Some("Microsoft Corporation"),
            Some("Microsoft Code Signing PCA 2011"),
        ));
        extra.push(clean_lnk);

        if include_anomalies {
            let mut bad_vbs = PersistenceEntry::new(
                Category::StartupFolders,
                r"C:\Users\Analyst\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup",
                "invoice_check.vbs",
            );
            bad_vbs.command = Some(
                r"C:\Users\Analyst\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\invoice_check.vbs"
                    .to_string(),
            );
            bad_vbs.target_path.clone_from(&bad_vbs.command);
            bad_vbs
                .metadata
                .insert("startup_scope".to_string(), "User".to_string());
            bad_vbs
                .metadata
                .insert("item_type".to_string(), "Direct File".to_string());
            bad_vbs.evidence = Some(mk_ev(
                bad_vbs.target_path.as_deref().unwrap_or(""),
                "99aabbccddeeff00112233445566778899aabbccddeeff001122334455667788",
                4_096,
                1,
                now,
                SignatureStatus::Unsigned,
                None,
                None,
            ));
            extra.push(bad_vbs);
        }
    }

    if want(Category::ScheduledTasks) {
        let mut clean_task = PersistenceEntry::new(
            Category::ScheduledTasks,
            r"\Microsoft\Windows\WindowsUpdate",
            "Scheduled Start",
        );
        clean_task.command = Some(r"C:\Windows\System32\sc.exe start wuauserv".to_string());
        clean_task.target_path = Some(r"C:\Windows\System32\sc.exe".to_string());
        clean_task.metadata.insert(
            "triggers".to_string(),
            "BootTrigger, TimeTrigger".to_string(),
        );
        clean_task
            .metadata
            .insert("principal_user".to_string(), "S-1-5-18".to_string());
        clean_task
            .metadata
            .insert("task_hidden".to_string(), "false".to_string());
        clean_task.evidence = Some(mk_ev(
            r"C:\Windows\System32\sc.exe",
            "aaaabbccddeeff00112233445566778899aabbccddeeff001122334455667788",
            72_192,
            400,
            now,
            SignatureStatus::CatalogSigned,
            Some("Microsoft Windows"),
            Some("Microsoft Windows Production PCA 2011"),
        ));
        extra.push(clean_task);

        if include_anomalies {
            let mut evil_task = PersistenceEntry::new(
                Category::ScheduledTasks,
                r"\Microsoft\Windows\Maintenance",
                "CacheOptimize",
            );
            evil_task.command = Some(
                r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe -NoP -W Hidden -Enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkA"
                    .to_string(),
            );
            evil_task.target_path =
                Some(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe".to_string());
            evil_task.metadata.insert(
                "triggers".to_string(),
                "LogonTrigger, TimeTrigger".to_string(),
            );
            evil_task
                .metadata
                .insert("principal_user".to_string(), "S-1-5-18".to_string());
            evil_task
                .metadata
                .insert("run_level".to_string(), "HighestAvailable".to_string());
            evil_task
                .metadata
                .insert("task_hidden".to_string(), "true".to_string());
            evil_task.evidence = Some(mk_ev(
                r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                "bbbabbccddeeff00112233445566778899aabbccddeeff001122334455667788",
                454_656,
                400,
                now,
                SignatureStatus::CatalogSigned,
                Some("Microsoft Windows"),
                Some("Microsoft Windows Production PCA 2011"),
            ));
            extra.push(evil_task);
        }
    }

    if want(Category::BrowserExtensions) {
        let mut clean_ext = PersistenceEntry::new(
            Category::BrowserExtensions,
            "Google Chrome (Default)",
            "uBlock Origin [cjpalhdlnbpafiamejdnhcphjbkeiagm]",
        );
        clean_ext.target_path = Some(
            r"C:\Users\Analyst\AppData\Local\Google\Chrome\User Data\Default\Extensions\cjpalhdlnbpafiamejdnhcphjbkeiagm\1.61.2_0\manifest.json"
                .to_string(),
        );
        clean_ext.command.clone_from(&clean_ext.target_path);
        clean_ext
            .metadata
            .insert("browser".to_string(), "Google Chrome".to_string());
        clean_ext
            .metadata
            .insert("profile".to_string(), "Default".to_string());
        clean_ext
            .metadata
            .insert("extension_version".to_string(), "1.61.2".to_string());
        clean_ext.metadata.insert(
            "update_url".to_string(),
            "https://clients2.google.com/service/update2/crx".to_string(),
        );
        clean_ext.evidence = Some(mk_ev(
            clean_ext.target_path.as_deref().unwrap_or(""),
            "cccabbccddeeff00112233445566778899aabbccddeeff001122334455667788",
            3_120,
            35,
            now,
            SignatureStatus::NotApplicable,
            None,
            None,
        ));
        extra.push(clean_ext);

        if include_anomalies {
            let mut bad_ext = PersistenceEntry::new(
                Category::BrowserExtensions,
                "Microsoft Edge (Default)",
                "PDF Fast Sync [zzkjhfgdertyuioplkjhgfdsazxcvbnm]",
            );
            bad_ext.target_path = Some(
                r"C:\Users\Analyst\AppData\Local\Microsoft\Edge\User Data\Default\Extensions\zzkjhfgdertyuioplkjhgfdsazxcvbnm\2.0.1_0\manifest.json"
                    .to_string(),
            );
            bad_ext.command.clone_from(&bad_ext.target_path);
            bad_ext
                .metadata
                .insert("browser".to_string(), "Microsoft Edge".to_string());
            bad_ext
                .metadata
                .insert("profile".to_string(), "Default".to_string());
            bad_ext
                .metadata
                .insert("extension_version".to_string(), "2.0.1".to_string());
            bad_ext.metadata.insert(
                "update_url".to_string(),
                "https://cdn-pdfsync.example/updates.xml".to_string(),
            );
            bad_ext
                .metadata
                .insert("non_store_update_url".to_string(), "true".to_string());
            bad_ext.metadata.insert(
                "permissions".to_string(),
                "<all_urls>, cookies, nativeMessaging, proxy".to_string(),
            );
            bad_ext.evidence = Some(mk_ev(
                bad_ext.target_path.as_deref().unwrap_or(""),
                "dddabbccddeeff00112233445566778899aabbccddeeff001122334455667788",
                1_890,
                1,
                now,
                SignatureStatus::NotApplicable,
                None,
                None,
            ));
            extra.push(bad_ext);
        }
    }

    evaluate_all(&mut extra);
    let mut all_entries = std::mem::take(&mut snap.entries);
    all_entries.extend(extra);
    let warnings = std::mem::take(&mut snap.warnings);
    *snap = ScanSnapshot::new(
        snap.captured_at,
        snap.hostname.clone(),
        snap.os.clone(),
        snap.username.clone(),
        snap.mode.clone(),
        snap.collectors.clone(),
        all_entries,
        warnings,
    );
}
