# Security Policy — PersistWatch

PersistWatch is a strictly read-only Windows persistence and autostart security auditor (`src/safety.rs`). It inspects untrusted registry entries, scheduled task XMLs, shortcut files, and browser manifests without modifying the audited system or executing audited binaries.

## Supported Versions

| Version | Security Support |
| --- | --- |
| `1.0.x` (`main`) | Supported |
| Older snapshots | Unsupported — upgrade to the latest release or build from `main` |

## Security Boundaries & Safe Defaults

- **Strict Read-Only Mode (`READ_ONLY_MODE = true`):**
  - Registry keys are opened exclusively with `KEY_READ` access rights.
  - Audited files (Startup entries, Task XMLs, `.lnk` targets, browser manifests, binaries) are opened read-only.
  - Zero audited binaries, scripts, shortcuts, or OS tools are ever executed (`Zero child process execution`).
  - Files are written to disk only when explicitly requested via `--output`, `--json`, `--html`, or `persistwatch snapshot <PATH>`.
- **Offline Operation:** Zero network clients, zero telemetry, and offline Authenticode verification via Windows WinTrust/Catalog APIs.
- **HTML Report XSS Escaping:** All untrusted registry values, paths, commands, and metadata are HTML-escaped before writing standalone HTML reports (verified by `tests/integration_tests.rs`).
- **Privacy:** Offline-root scans stamp neutral `offline-image` / `offline` host metadata. Pass `--redact` to scrub hostnames, usernames, user-profile paths, principals, and inline secrets from exported reports. Report files are written atomically with owner-only `0600` permissions on Unix.

## Reporting a Vulnerability

Please do **not** open a public GitHub issue for security vulnerabilities (such as HTML/XSS injection in reports, Win32 FFI memory-safety flaws, Authenticode verification bypasses, or accidental system mutations).

Report vulnerabilities privately via **GitHub Security Advisories**:
<https://github.com/byahmadammar/persistwatch/security/advisories/new>

Please include:
- PersistWatch version (`persistwatch --version`) and Windows/OS version
- Minimal synthetic reproduction steps (for example, an `--offline-root` fixture or synthetic snapshot JSON)
- Expected vs. observed security boundary behavior

We aim to acknowledge reports within **48 hours** and publish fixes with regression tests in `tests/integration_tests.rs`.

## Release Verification Procedure

Every tagged GitHub Release ships per-archive `.sha256` sidecars, a consolidated `SHA256SUMS.txt`, a CycloneDX 1.5 JSON SBOM (`persistwatch-v<version>-sbom.cdx.json`), and GitHub SLSA Build Provenance attestations.

### 1. Verify Archive Integrity (`SHA-256`)

Windows (PowerShell):
```powershell
$expected = (Get-Content .\persistwatch-v1.0.0-x86_64-pc-windows-msvc.zip.sha256).Split(' ')[0].Trim().ToLowerInvariant()
$actual = (Get-FileHash .\persistwatch-v1.0.0-x86_64-pc-windows-msvc.zip -Algorithm SHA256).Hash.ToLowerInvariant()
if ($actual -ne $expected) { throw "SHA-256 mismatch: $actual != $expected" }
Write-Host "SHA-256 verified: $actual"
```

Linux:
```bash
sha256sum -c SHA256SUMS.txt --ignore-missing
```

### 2. Verify SLSA Build Provenance (`gh`)

```bash
gh attestation verify persistwatch-v1.0.0-x86_64-pc-windows-msvc.zip --repo byahmadammar/persistwatch
```

### 3. Inspect Dependency Inventory (SBOM)

Inspect `persistwatch-v<version>-sbom.cdx.json` for the complete list of transitive Rust crates and licenses included in the release.
