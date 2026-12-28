<div align="center">

<p>
  <img src="assets/banner.svg" alt="PersistWatch — Read-Only Windows Persistence &amp; Autostart Security Auditor" width="100%" />
</p>

[![Rust](https://img.shields.io/badge/Rust-1.85%2B-DEA584?style=flat-square&logo=rust&logoColor=white)](https://www.rust-lang.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-F59E0B?style=flat-square)](Cargo.toml)
[![CI](https://img.shields.io/github/actions/workflow/status/byahmadammar/persistwatch/ci.yml?branch=main&style=flat-square&logo=githubactions&logoColor=white&label=CI)](https://github.com/byahmadammar/persistwatch/actions)
[![Target](https://img.shields.io/badge/Target-Windows%2010%2F11%20%7C%20Offline-0078D4?style=flat-square&logo=windows&logoColor=white)](#audited-persistence-vectors)
[![Safety](https://img.shields.io/badge/Safety-Strict%20Read--Only%20(v1)-10B981?style=flat-square)](#strict-read-only-safety-guarantees-v1)

**Read-only Windows Persistence & Autostart Security Auditor in Rust (`clap` CLI + `ratatui` TUI)**

**أداة مفتوحة المصدر بلغة Rust للفحص الأمني لنقاط الثبات والتشغيل التلقائي في نظام ويندوز بوضع القراءة فقط (واجهة سطر أوامر + واجهة طرفية تفاعلية)**

[**English Documentation**](#english-documentation) · [**الوثائق باللغة العربية**](#الوثائق-باللغة-العربية)

</div>

---

## English Documentation

### Overview

**PersistWatch** is a fast, strictly read-only Windows persistence and autostart security auditor built in Rust for blue teams, incident responders, SOC analysts, and system administrators. It enumerates the seven primary Windows persistence mechanisms, verifies every referenced binary's Authenticode signature, publisher identity, SHA-256 hash, and file age, flags suspicious indicators with explainable MITRE ATT&CK risk hints, and tracks host drift over time via versioned baseline snapshots and diff reports.

### Key Features

- **7 Core Persistence Collectors**
  - **Run / RunOnce Keys**: `HKLM`, `HKCU`, `WOW6432Node` (`Run`, `RunOnce`, `RunOnceEx` including subkeys, `Policies\Explorer\Run`) with `StartupApproved` disabled-state awareness and `!`/`*` prefix parsing.
  - **Startup Folders**: Per-user and All Users Startup folders with a pure-Rust read-only `.lnk` (MS-SHLLINK) and `.url` parser — zero COM execution.
  - **Scheduled Tasks**: Direct recursive UTF-16LE / UTF-16BE / UTF-8 XML parsing of `%SystemRoot%\System32\Tasks` (extracting `<Exec>` actions, `<ComHandler>` CLSIDs, triggers, `<Hidden>`, `UserId`, and `RunLevel`).
  - **Auto-Start Services**: `HKLM\SYSTEM\CurrentControlSet\Services` auto-start services (`Boot`, `System`, `Auto`, `Auto Delayed`), automatic `svchost.exe` `Parameters\ServiceDll` resolution, and `FailureCommand` detection.
  - **Winlogon**: `Shell`, `Userinit` (comma-separated chain splitting), `Notify\*`, `VmApplet`, `Taskman`, `AppSetup`, `GinaDLL`, `UIHost`, `System`, `MPNotify`, plus `HKCU` Winlogon override detection.
  - **IFEO (Image File Execution Options)**: `Debugger`, `GlobalFlag` (`0x200` `FLG_MONITOR_SILENT_PROCESS_EXIT`) + `SilentProcessExit\*\MonitorProcess`, and `VerifierDlls` across 64-bit and WOW64 hives, with critical escalation for accessibility binaries (`sethc.exe`, `utilman.exe`, `osk.exe`, `magnify.exe`, `narrator.exe`, `displayswitch.exe`, `atbroker.exe`).
  - **Browser Extensions**: Chromium-family browsers (Google Chrome, Microsoft Edge, Brave, Opera, Vivaldi) with `_locales` i18n name resolution, Mozilla Firefox `extensions.json`, plus Registry external and policy `ExtensionInstallForcelist` entries.
- **Forensic File & Signature Verification**
  - **Authenticode Status**: Native Win32 `WinVerifyTrust` verification covering both **embedded signatures** and **Windows Catalog signatures** (`CryptCATAdmin*`), classifying `Valid`, `CatalogSigned`, `Unsigned`, `Invalid`, `UntrustedRoot`, `Expired`, `Revoked`, `MissingFile`, and `NotApplicable`.
  - **Publisher & Issuer**: Extracts signing certificate Subject (Publisher) and Issuer via `WTHelper*` + `CertGetNameStringW` and identifies Microsoft-signed binaries.
  - **SHA-256 & File Age**: Streaming 64 KiB read-only SHA-256 hashing, file size, creation/modification timestamps, and age in days with per-scan deduplication caching.
- **Explainable Heuristic Risk Engine**
  - Scores entries from `0–100` (`CLEAN`, `LOW`, `MEDIUM`, `HIGH`, `CRITICAL`) with structured `RiskHint` findings and MITRE ATT&CK references (tampered/revoked/unsigned binaries, LOLBins & obfuscated PowerShell, user-writable/UNC/ADS staging paths, recently dropped untrusted binaries, hidden elevated tasks, IFEO/Winlogon hijacks, sideloaded/over-privileged extensions).
- **Baseline Snapshots & Drift Diffing**
  - Capture versioned JSON snapshots (`schema_version: 1`) and diff baseline vs. another snapshot or live host scan, flagging **Added**, **Changed**, and **Removed** entries with field-level deltas (`command`, `target_path`, `sha256`, `signature_status`, `publisher`, `enabled`, `service_dll`, `permissions`, `update_url`) and escalation alerts (e.g., `DIFF_SIGNATURE_DEGRADED`, `DIFF_HASH_CHANGED`).
- **Dual Interface + Offline Reports**
  - Full **`clap` CLI** (`scan`, `snapshot`, `diff`, `tui`, `report`) + interactive **`ratatui` TUI** dashboard with tabs, live search, risk/unsigned/diff filters, sorting, forensic inspector, and help/warnings modals.
  - Exports **Terminal Tables**, **Structured JSON**, and **Self-Contained Offline HTML Reports** (zero external CDN dependencies, strict XSS escaping, interactive client-side search & filtering).
- **Offline Image & Demo Modes**
  - Audit mounted/extracted Windows directories cross-platform via `--offline-root <DIR>`, or explore the full CLI, diff engine, HTML reports, and TUI on any OS via `--demo` / `--baseline-demo`.

---

### Strict Read-Only Safety Guarantees (v1)

PersistWatch v1 enforces a strict non-mutating posture by architecture:

| Surface | Guarantee in v1 |
|---|---|
| **Windows Registry** | Opens keys exclusively with `KEY_READ` (`RegOpenKeyExW`). The `RegistryReader` trait defines **zero** write, create, set, or delete methods. |
| **Filesystem** | Opens audited files strictly read-only (`std::fs::File::open` / `GENERIC_READ`). Never deletes, renames, quarantines, or touches audited artifacts. |
| **Services & Tasks** | Queries service registry state and Task XML files directly in read-only mode. Never calls SCM control/modify APIs or `schtasks.exe`. |
| **Target Execution** | Never executes any audited binary, script, shortcut, or external OS helper process. |
| **Output Writes** | Only writes files to paths explicitly supplied by the user (`snapshot <PATH>`, `--output`, `--json`, `--html`). |

### Privacy & Report Handling

- **100% Local & Offline:** PersistWatch makes zero outbound network calls and collects zero telemetry. Authenticode checks use `WTD_CACHE_ONLY_URL_RETRIEVAL` and `WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT` so whole-chain revocation checks run strictly against the local OS cache with zero outbound CRL/OCSP traffic.
- **Offline-Root Identity Isolation:** When auditing an extracted image via `--offline-root <DIR>`, PersistWatch stamps neutral `offline-image` / `offline` metadata instead of the analyst's own workstation hostname or username.
- **Redacted Exports (`--redact`):** Unredacted snapshots and reports contain hostnames, OS usernames, `C:\Users\<user>\...` paths, task principals/authors, browser profile identifiers, and full persistence command lines. Pass `--redact` on `scan`, `snapshot`, `diff`, or `report` to scrub host/user identities, user profile segments, Firefox profile salts, and inline URL/CLI credentials before sharing reports externally.

---

### Audited Persistence Vectors

| Category (`--collectors`) | Locations Audited | MITRE ATT&CK | Key Risk Signals |
|---|---|---|---|
| **Run / RunOnce** (`run-keys`) | `HKLM`/`HKCU`/`WOW6432Node` `Run`, `RunOnce`, `RunOnceEx`, `Policies\Explorer\Run`, `StartupApproved` | `T1547.001` | Unsigned/invalid binary, `rundll32`/`mshta`/PowerShell LOLBins, Temp/Public/AppData paths |
| **Startup Folders** (`startup`) | `%APPDATA%\...\Startup`, `%ProgramData%\...\Startup` (`.lnk`, `.url`, scripts, executables) | `T1547.001` | Pure-Rust `.lnk` target resolution, unsigned recent scripts (`.vbs`, `.bat`, `.ps1`) |
| **Scheduled Tasks** (`tasks`) | `%SystemRoot%\System32\Tasks\**` (UTF-16LE/BE & UTF-8 XML) | `T1053.005` | `<Hidden>true</Hidden>`, SYSTEM/`HighestAvailable` + untrusted binary, encoded PowerShell, non-MS `<ComHandler>` |
| **Auto-Start Services** (`services`) | `HKLM\SYSTEM\CurrentControlSet\Services\*` (`Start` 0/1/2, `DelayedAutostart`, `Parameters\ServiceDll`, `FailureCommand`) | `T1543.003` | Non-Microsoft `ServiceDll` under `svchost.exe`, recovery `FailureCommand`, unsigned/untrusted binaries |
| **Winlogon** (`winlogon`) | `HKLM`/`WOW6432Node`/`HKCU` `Winlogon` (`Shell`, `Userinit`, `Notify\*`, `GinaDLL`, `UIHost`, `System`, `MPNotify`) & `Winlogon\Notify\*` | `T1547.004` | Chained extra binaries in `Userinit`/`Shell`, any `HKCU` Winlogon override, non-default DLLs |
| **IFEO** (`ifeo`) | `HKLM`/`WOW6432Node` `Image File Execution Options\*` & `SilentProcessExit\*` | `T1546.012` | `Debugger` hijack (Critical on `sethc.exe`/`utilman.exe`/etc.), `GlobalFlag` `0x200` + `MonitorProcess`, `VerifierDlls` |
| **Browser Extensions** (`extensions`) | Chrome, Edge, Brave, Opera, Vivaldi profiles (`manifest.json`), Firefox (`extensions.json`), Registry external & `ExtensionInstallForcelist` | `T1176` | Non-official `update_url`, unsigned Firefox add-ons, sideloaded/policy-forced extensions, `nativeMessaging`/`debugger`/`proxy` + `<all_urls>`/`cookies` |

---

### Installation & Building

#### Prerequisites
- Rust **1.85+** (`rustup`, `cargo`)
- On **Windows 10/11** (native live auditing & Authenticode verification): MSVC or GNU toolchain.

#### Build on Windows (Native Release Binary)
```powershell
git clone <repo-url> persistwatch
cd persistwatch
cargo build --release
# Binary located at: target\release\persistwatch.exe
```

#### Build, Test, & Cross-Check from Linux / macOS
```bash
# Run full unit + integration test suite
cargo test

# Enforce zero Clippy warnings (host target)
cargo clippy --all-targets --all-features -- -D warnings

# Cross-check the Windows Win32 implementation with zero Clippy warnings
rustup target add x86_64-pc-windows-gnu
cargo clippy --target x86_64-pc-windows-gnu --all-targets --all-features -- -D warnings
```

---

### CLI Usage Examples

```powershell
# 1. Run a full live read-only scan and display a terminal report
persistwatch scan

# 2. Scan specific collectors, filter HIGH+ risk, and export both JSON and offline HTML reports
persistwatch scan --collectors run-keys,services,ifeo,winlogon --min-risk high --json audit.json --html audit.html

# 3. Capture a known-good baseline JSON snapshot
persistwatch snapshot baseline.json

# 4. Compare a live scan against a saved baseline (highlighting new & changed entries)
persistwatch scan --baseline baseline.json --html drift_audit.html
persistwatch scan --baseline baseline.json --only-changes

# 5. Diff two saved snapshots (or omit the second argument to diff against a live scan)
persistwatch diff baseline.json current.json --html diff_report.html --json diff_report.json
persistwatch diff baseline.json

# 6. Launch the interactive ratatui TUI (live scan, or with baseline diff overlay)
persistwatch tui
persistwatch tui --baseline baseline.json
persistwatch tui --input current.json --baseline baseline.json

# 7. Render an offline HTML report from an existing JSON snapshot or diff file
persistwatch report current.json --baseline baseline.json --html report.html
persistwatch report diff_report.json --html diff_only.html

# 8. Audit an extracted/mounted Windows image offline (works on Windows, Linux, and macOS)
persistwatch scan --offline-root /mnt/windows_image --html offline_audit.html

# 9. Try PersistWatch immediately on any OS using the built-in synthetic Windows demo dataset
persistwatch scan --demo --baseline-demo --html demo_report.html
persistwatch tui --demo --baseline-demo
```

---

### Interactive TUI Keybindings

```text
┌────────────────────────────────────────────────────────────────────────────────────────┐
│ PersistWatch v1.0.0  READ-ONLY   Host: WIN11-FINANCE-04 | Mode: live | 2026-12-25 UTC  │
│ Entries: 15   CRIT:4 HIGH:2 MED:1 LOW:0 CLEAN:8 | Unsigned/Bad:4 | Diff: +6 ~1 -0      │
├────────────────────────────────────────────────────────────────────────────────────────┤
│ 1:All (15) | 2:RunKeys | 3:Startup | 4:Tasks | 5:Services | 6:Winlogon | 7:IFEO | 8:Ext│
├────────────────────────────────────────────────────────────────────────────────────────┤
│ Search: (press /) | MinRisk:CLEAN | UnsignedOnly:off | DiffOnly:off | Sort:Risk ↓      │
├───────────────────────────────────────────┬────────────────────────────────────────────┤
│ Δ  Risk     Category  Name       Sig   Age│ CRITICAL sethc.exe [Debugger] (Score 100)  │
│ +  CRITICAL IFEO      sethc.exe  Cat   420│ Category: IFEO | Enabled: Yes              │
│ ~  CRITICAL RunKeys   CorpAgent  Inval  2d│ Command:  C:\Windows\System32\cmd.exe      │
│ +  CRITICAL Tasks     CacheOpt   Cat   400│ SHA-256:  77aabbcc...                      │
│ +  CRITICAL Winlogon  Userinit#2 Unsig  2d│ [CRITICAL][T1546.012] IFEO hijack on       │
│ +  HIGH     RunKeys   CloudSync  Unsig  1d│   Windows accessibility binary             │
└───────────────────────────────────────────┴────────────────────────────────────────────┘
 ↑↓/jk:Move | Tab/1-8:Category | /:Search | r:Risk | u:Unsigned | d:DiffOnly | s:Sort | ?
```

| Key | Action |
|---|---|
| `↑` / `↓` or `k` / `j` | Move selection up / down |
| `g` / `G` (`Home` / `End`) | Jump to first / last entry |
| `J` / `K` (`PgDn` / `PgUp`) | Scroll the Forensic Inspector pane |
| `Tab` / `Shift+Tab` / `←` `→` / `1–8` | Switch persistence category tab |
| `/` | Live search (name, path, command, SHA-256, publisher, MITRE ATT&CK) |
| `r` | Cycle minimum risk level (`CLEAN → LOW → MEDIUM → HIGH → CRITICAL`) |
| `u` | Toggle unsigned / invalid / untrusted / missing targets only |
| `d` | Toggle baseline diff changes only (when a baseline is loaded) |
| `s` | Cycle sort order (`Risk ↓`, `Category`, `Name`, `Age ↑`, `Signature`) |
| `w` | Open Collector Warnings modal (e.g., Access Denied registry subkeys) |
| `?` | Open Keyboard Shortcuts help modal |
| `Esc` | Clear active filters or close modal |
| `q` / `Ctrl+C` | Exit PersistWatch |

---

### Project Architecture

```text
src/
├── main.rs                  # Binary entrypoint
├── lib.rs                   # Library root
├── cli.rs                   # clap CLI subcommands & dispatch
├── engine.rs                # Read-only scan orchestrator
├── model.rs                 # Core domain types & versioned snapshot schema
├── safety.rs                # Read-only safety invariants & policy constants
├── path_util.rs             # Windows command parsing, env expansion, NT path normalization
├── lnk.rs                   # Pure-Rust read-only .lnk (MS-SHLLINK) & .url parser
├── risk.rs                  # Heuristic risk engine & MITRE ATT&CK hint rules
├── snapshot.rs              # Baseline JSON save/load & field-level drift diff engine
├── demo.rs                  # Synthetic Windows baseline + anomaly dataset for --demo
├── registry/
│   ├── mod.rs               # Strictly read-only RegistryReader trait + InMemoryRegistry
│   └── windows.rs           # #[cfg(windows)] KEY_READ Win32 Registry backend
├── verify/
│   ├── mod.rs               # Cached FileVerifier, streaming SHA-256, file age
│   └── authenticode.rs      # #[cfg(windows)] WinVerifyTrust (embedded + catalog) & CertGetNameStringW
├── collectors/
│   ├── mod.rs               # Collector trait & StartupApproved state reader
│   ├── run_keys.rs          # Run / RunOnce / RunOnceEx / Policies\Explorer\Run
│   ├── startup.rs           # User & Common Startup folders
│   ├── tasks.rs             # Scheduled Tasks XML parser
│   ├── services.rs          # Auto-start services & svchost ServiceDll
│   ├── winlogon.rs          # Winlogon Shell, Userinit, Notify, HKCU overrides
│   ├── ifeo.rs              # IFEO Debugger, SilentProcessExit, VerifierDlls
│   └── browser_ext.rs       # Chrome, Edge, Brave, Opera, Vivaldi, Firefox & Policy extensions
├── report/
│   ├── mod.rs               # OutputFormat selector
│   ├── table.rs             # Terminal table renderer
│   ├── json.rs              # JSON report exporter
│   └── html.rs              # Standalone XSS-safe interactive HTML report generator
└── tui/
    ├── mod.rs               # crossterm lifecycle & event loop
    ├── app.rs               # Decoupled TUI state machine (filters, sorting, modals)
    └── ui.rs                # ratatui dashboard rendering
```

### License

Released under the [MIT License](https://opensource.org/licenses/MIT).

---

## الوثائق باللغة العربية

<div dir="rtl">

### نظرة عامة

**PersistWatch** هي أداة تدقيق أمني سريعة ومبنية بلغة **Rust** لفحص نقاط الثبات والتشغيل التلقائي في نظام **ويندوز (Windows)**، تعمل **بوضع القراءة فقط الصارم (Strict Read-Only)** دون أي تعديل على النظام. صُممت الأداة لفرق الدفاع السيبراني (Blue Teams)، ومحللي مراكز العمليات الأمنية (SOC)، ومستجيبي الحوادث (DFIR)، ومديري الأنظمة.

تقوم الأداة بجمع وتحليل **سبعة محاور رئيسية** للاستمرارية في ويندوز، وتتحقق لكل ملف تنفيذي أو مكتبة من **حالة التوقيع الرقمي (Authenticode)**، **هوية الناشر (Publisher)**، **بصمة SHA-256**، و**عمر الملف**، مع إصدار **مؤشرات خطورة قابلة للتفسير (Risk Hints)** مرتبطة بإطار **MITRE ATT&CK**، بالإضافة إلى دعم **لقطات الخط الأساسي (Baseline Snapshots)** والمقارنة التفاضلية (**Diff**) لاكتشاف أي إضافات أو تعديلات مشبوهة، وتصدير تقارير **JSON** و **HTML** مستقلة تعمل دون اتصال بالإنترنت.

---

### المميزات الرئيسية

- **تغطية شاملة لـ 7 محاور أساسية للاستمرارية في ويندوز:**
  1. **مفاتيح السجل `Run` و `RunOnce`**: فحص `HKLM` و `HKCU` و `WOW6432Node` (بما في ذلك `RunOnceEx` والمفاتيح الفرعية و `Policies\Explorer\Run`) مع مراعاة حالة التعطيل في `StartupApproved` ومعالجة بادئات `!` و `*`.
  2. **مجلدات بدء التشغيل (Startup Folders)**: فحص مجلد بدء التشغيل للمستخدم الحالي ولجميع المستخدمين مع محلّل نقي بلغة Rust لملفات الاختصار `.lnk` و `.url` بوضع القراءة فقط دون تشغيل أي واجهة COM.
  3. **المهام المجدولة (Scheduled Tasks)**: قراءة مباشرة لملفات XML في `%SystemRoot%\System32\Tasks` بدعم ترميزات UTF-16LE و UTF-16BE و UTF-8 لاستخراج أوامر `<Exec>` ومعالجات `<ComHandler>` والمحفزات وحالة الإخفاء `<Hidden>` ومستوى الصلاحيات (`SYSTEM` / `HighestAvailable`).
  4. **الخدمات ذاتية التشغيل (Auto-Start Services)**: فحص خدمات `HKLM\SYSTEM\CurrentControlSet\Services` (بدايات `Boot` و `System` و `Auto` و `Auto Delayed`)، مع فك مسار `Parameters\ServiceDll` للخدمات المستضافة تحت `svchost.exe` ورصد أوامر `FailureCommand`.
  5. **إعدادات تسجيل الدخول (`Winlogon`)**: فحص `Shell` و `Userinit` (مع تفكيك القوائم المفصولة بفواصل لرصد البرامج الملحقة)، ومفاتيح `Winlogon\Notify\*`، و `GinaDLL`، ورصد تجاوزات `HKCU\...\Winlogon`.
  6. **خيارات تنفيذ ملفات الصور (`IFEO`)**: رصد `Debugger`، و `GlobalFlag` (`0x200`) المرتبط بـ `SilentProcessExit\*\MonitorProcess`، و `VerifierDlls` مع تصعيد حرج عند استهداف أدوات إمكانية الوصول (`sethc.exe` و `utilman.exe` و `osk.exe` وغيرها).
  7. **إضافات المتصفحات (Browser Extensions)**: فحص متصفحات كروميوم (Chrome و Edge و Brave و Opera و Vivaldi) مع ترجمة أسماء `__MSG_*__`، وملف `extensions.json` في Firefox، بالإضافة إلى الإضافات المثبتة قسرياً عبر سياسات السجل (`ExtensionInstallForcelist`).

- **التحقق الجنائي من الملفات والتوقيع الرقمي:**
  - التحقق الأصلي عبر **Win32 `WinVerifyTrust`** لكل من التوقيعات المدمجة (**Embedded**) وتوقيعات كتالوج ويندوز (**Catalog Signatures** عبر `CryptCATAdmin*`).
  - استخراج اسم **الناشر (Publisher)** و**الجهة المصدّرة (Issuer)** وتحديد الملفات الموقعة من Microsoft.
  - حساب بصمة **SHA-256** بقراءة متدفقة آمنة (64 كيلوبايت)، وحجم الملف، وتاريخ الإنشاء والتعديل، و**عمر الملف بالأيام** مع ذاكرة تخزين مؤقت لكل فحص.

- **محرك تقييم المخاطر (Risk Engine):**
  - تصنيف تلقائي للخطورة (`CLEAN`، `LOW`، `MEDIUM`، `HIGH`، `CRITICAL`) بدرجة من 0 إلى 100 مع تفسير واضح ورمز **MITRE ATT&CK** لكل ملاحظة (توقيع غير صالح أو ملغى أو مفقود، ملفات حديثة غير موقعة، مسارات مشبوهة مثل `Temp` و `Users\Public` و UNC و ADS، أوامر PowerShell مشفرة أو مخفية، واستخدام LOLBins مثل `mshta` و `rundll32` و `regsvr32`).

- **لقطات الخط الأساسي (Baseline) والمقارنة التفاضلية (Diff):**
  - حفظ لقطة JSON موثّقة بالإصدار (`schema_version: 1`) ومقارنتها بلقطة أخرى أو بفحص مباشر، مع إبراز العناصر **المضافة (`ADDED`)** و**المعدّلة (`CHANGED`)** و**المحذوفة (`REMOVED`)** وإظهار التغييرات على مستوى كل حقل (تغير بصمة SHA-256، تدهور حالة التوقيع من موثوق إلى غير موثوق، تغير الأمر أو المسار أو الناشر أو صلاحيات الإضافة).

- **واجهة سطر أوامر (`clap`) + واجهة طرفية تفاعلية (`ratatui`) + تقارير HTML/JSON:**
  - واجهة تفاعلية غنية في الطرفية مع تبويبات للفئات وبحث فوري وفلاتر الخطورة والتوقيع والفروقات ونافذة فحص جنائي تفصيلية.
  - تقارير **HTML** مستقلة تماماً (تعمل دون إنترنت، محمية بالكامل ضد XSS، ومزودة ببحث وفلاتر فورية داخل المتصفح).

---

### ضمانات وضع القراءة فقط الصارم (الإصدار الأول v1)

تلتزم أداة **PersistWatch v1** بسياسة عدم التعديل المطلقة لضمان سلامة الأنظمة الحساسة والأدلة الجنائية:

| المجال | الضمان التقني في الإصدار v1 |
|---|---|
| **سجل ويندوز (Registry)** | فتح المفاتيح بصلاحية `KEY_READ` فقط. لا تحتوي واجهة `RegistryReader` على أي دالة كتابة أو تعديل أو حذف. |
| **نظام الملفات** | فتح الملفات المفحوصة للقراءة فقط (`File::open` / `GENERIC_READ`). لا يتم حذف أو نقل أو عزل أي ملف في النظام. |
| **الخدمات والمهام** | قراءة مباشرة من السجل وملفات Task XML دون استدعاء أوامر تعديل الخدمات أو تشغيل `schtasks.exe`. |
| **عدم التنفيذ** | لا يتم إطلاق أو تشغيل أي ملف تنفيذي أو سكربت أو اختصار أثناء الفحص إطلاقاً. |
| **ملفات الإخراج** | لا تُكتب أي بيانات على القرص إلا في المسارات التي يحددها المستخدم صراحة لحفظ اللقطات أو التقارير (`snapshot`, `--output`, `--json`, `--html`). |

---

### جدول نقاط الثبات والاستمرارية المفحوصة

| الفئة (`--collectors`) | المواقع المفحوصة | تقنية MITRE ATT&CK | أبرز مؤشرات الخطورة |
|---|---|---|---|
| **مفاتيح Run / RunOnce** (`run-keys`) | `HKLM` / `HKCU` / `WOW6432Node` و `Policies\Explorer\Run` | `T1547.001` | ملفات غير موقعة، أوامر LOLBins، مسارات `Temp` و `Public` |
| **مجلدات بدء التشغيل** (`startup`) | مجلد Startup للمستخدم ولكل المستخدمين (`.lnk`, `.url`, سكربتات) | `T1547.001` | تحليل اختصارات `.lnk` دون COM، سكربتات حديثة غير موقعة |
| **المهام المجدولة** (`tasks`) | `%SystemRoot%\System32\Tasks` (ملفات XML) | `T1053.005` | مهام مخفية `<Hidden>true</Hidden>`، صلاحيات SYSTEM مع هدف غير موثوق، PowerShell مشفّر |
| **الخدمات ذاتية التشغيل** (`services`) | `HKLM\SYSTEM\CurrentControlSet\Services` و `ServiceDll` | `T1543.003` | مكتبات `ServiceDll` خارجية تحت `svchost.exe`، أوامر `FailureCommand` |
| **تسجيل الدخول Winlogon** (`winlogon`) | `Shell`, `Userinit`, `Notify\*`, `GinaDLL` وتجاوزات `HKCU` | `T1547.004` | إلحاق برامج إضافية بـ `Userinit` أو `Shell`، أي تعديل في `HKCU\Winlogon` |
| **خيارات تنفيذ الصور IFEO** (`ifeo`) | `Image File Execution Options` و `SilentProcessExit` | `T1546.012` | اختطاف `Debugger` لأدوات إمكانية الوصول (`sethc.exe` / `utilman.exe`)، `VerifierDlls` |
| **إضافات المتصفحات** (`extensions`) | Chrome, Edge, Brave, Opera, Vivaldi, Firefox وسياسات السجل | `T1176` | رابط تحديث خارج المتجر الرسمي، إضافات Firefox غير موقعة، صلاحيات مفرطة مثل `nativeMessaging` و `<all_urls>` |

---

### البناء والتشغيل والاختبارات

</div>

```powershell
# البناء على نظام ويندوز لإنتاج الملف التنفيذي النهائي
cargo build --release

# تشغيل جميع اختبارات الوحدة والاختبارات التكاملية
cargo test

# التحقق من خلو الشيفرة من أي تحذيرات Clippy (0 تحذيرات)
cargo clippy --all-targets --all-features -- -D warnings
cargo clippy --target x86_64-pc-windows-gnu --all-targets --all-features -- -D warnings
```

<div dir="rtl">

### أمثلة استخدام سطر الأوامر (CLI)

</div>

```powershell
# 1. فحص شامل مباشر للنظام بوضع القراءة فقط
persistwatch scan

# 2. فحص فئات محددة مع تصفية المخاطر العالية والحرجة وتصدير تقرير JSON و HTML
persistwatch scan --collectors run-keys,services,ifeo,winlogon --min-risk high --json audit.json --html audit.html

# 3. حفظ لقطة خط أساس (Baseline Snapshot) للنظام السليم
persistwatch snapshot baseline.json

# 4. فحص مباشر مع مقارنة فورية بالخط الأساسي وتوليد تقرير HTML للفروقات
persistwatch scan --baseline baseline.json --html drift_report.html

# 5. مقارنة لقطتين محفوظتين أو مقارنة لقطة أساس بالنظام الحالي
persistwatch diff baseline.json current.json --json diff.json --html diff.html
persistwatch diff baseline.json

# 6. تشغيل الواجهة الطرفية التفاعلية (TUI) مباشرة أو مع عرض الفروقات
persistwatch tui
persistwatch tui --baseline baseline.json

# 7. توليد تقرير HTML من ملف JSON محفوظ مسبقاً دون إعادة الفحص
persistwatch report current.json --baseline baseline.json --html report.html

# 8. فحص صورة نظام ويندوز غير متصلة (Offline) أو تجربة الوضع التجريبي على أي نظام تشغيل
persistwatch scan --offline-root /mnt/windows_image --html offline.html
persistwatch scan --demo --baseline-demo --html demo_report.html
persistwatch tui --demo --baseline-demo
```

<div dir="rtl">

### اختصارات لوحة المفاتيح في الواجهة التفاعلية (TUI)

| المفتاح | الوظيفة |
|---|---|
| `↑` / `↓` أو `k` / `j` | التنقل بين العناصر |
| `g` / `G` | الانتقال إلى أول أو آخر عنصر |
| `J` / `K` أو `PgDn` / `PgUp` | تمرير لوحة الفحص الجنائي التفصيلية |
| `Tab` / `←` `→` / `1–8` | التبديل بين تبويبات فئات الاستمرارية |
| `/` | بحث فوري (الاسم، المسار، الأمر، SHA-256، الناشر، MITRE ATT&CK) |
| `r` | تدوير الحد الأدنى لمستوى الخطورة (`CLEAN → CRITICAL`) |
| `u` | عرض الأهداف غير الموقعة أو المعطوبة أو المفقودة فقط |
| `d` | عرض العناصر المتغيرة مقارنة بالخط الأساسي فقط |
| `s` | تغيير ترتيب العرض (الخطورة، الفئة، الاسم، العمر، التوقيع) |
| `w` | عرض نافذة تحذيرات الجمع (مثل مفاتيح السجل المرفوضة الصلاحية) |
| `?` | عرض نافذة المساعدة والاختصارات |
| `Esc` | مسح الفلاتر النشطة أو إغلاق النافذة المنبثقة |
| `q` أو `Ctrl+C` | إغلاق الأداة بأمان |

---

### الترخيص

هذا المشروع مرخّص بموجب رخصة **MIT** مفتوحة المصدر.

</div>
