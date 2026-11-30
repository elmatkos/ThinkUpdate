# ThinkUpdate - Implementation Plan

Goal: one Rust tool that replaces Lenovo System Update / Thin Installer and
adds the functionality of Think BIOS Config Tool (TBCT v2) and Lenovo BIOS
Certificates Tool (LBCT).

Sources:
- https://docs.lenovocdrt.com/guides/sus/ (System Update Suite guides, ch2-ch6)
- https://docs.lenovocdrt.com/guides/tbct_v2/tbc_module_reference/
- https://docs.lenovocdrt.com/guides/lbct/lbc_module_reference/
- https://docs.lenovocdrt.com/ref/bios/wmi/wmi_guide/
- Open-source reference for catalog handling: https://github.com/jantari/LSUClient

## 1. Verified facts (2026-11-30, P620-LAB, ThinkStation P620, MTM 30E0)

### Catalog and descriptors
- Catalog URL: `https://download.lenovo.com/catalog/<MTM4>_<OS>.xml`
  (`30E0_Win11.xml` returned 200, 36 packages).
- Catalog entry: `<package><location>` (descriptor URL), `<category>`,
  `<oslangs>`, `<checksum type="sha256">` (hash of the descriptor XML).
- Descriptor (`<?pcdDescriptor version="0230"?>`), root `<Package name id version hide>`:
  - `Title/Desc`, `Summary`, `Severity type`, `SeverityOverride`, `Vendor`,
    `ReleaseDate`, `DiskSpaceNeeded`, `Reboot type`, `Brand type`,
    `PackageType type`
  - `ExtractCommand` (e.g. `x.exe /VERYSILENT /DIR=%PACKAGEPATH% /EXTRACT="YES"`)
  - `Install rc="0,3010" type="cmd"` -> `Cmdline id="EN"`; `ManualInstall`; `Uninstall`
  - `DetectVersion`, `DetectInstall`, `Dependencies` - rule trees
  - `Files/Installer/File` and `Files/Readme/File`: `Name`, `CRC`, `Size`.
    **`CRC` is a SHA-256 hex digest** (64 hex chars).
  - Enveloped XMLDSig: C14N, RSA-SHA1, SHA1 digest, embedded X.509 cert
    "Lenovo" issued by "DigiCert Trusted G4 Code Signing RSA4096 SHA384 2021 CA1",
    **valid only until 2022-12-07**. Verification must not fail on expiry;
    pin the signer key/issuer instead.
- Rule nodes seen: `And`, `Or`, `Not`, `_Bios/Level` (wildcards), `_OS/OS`,
  `_PnPID`, `_Driver` (`HardwareID`, `Date`, `Version`), `_CPUAddressWidth`,
  `_ExternalDetection`. Version suffix `^` = "this version or newer".
  Further nodes known from LSUClient only (verify in phase 0): `_FileExists`,
  `_FileVersion`, `_RegistryKey`, `_RegistryKeyValue`, `_WindowsBuildVersion`,
  `_EmbeddedControllerVersion`, `_OSLang`, `_Coreq`.
- Reboot types: 0 none, 1 forced by package, 2 unused, 3 reboot required
  (tool reboots), 4 forced shutdown, 5 delayed forced reboot (BIOS/firmware).
- Package types: 1 Application, 2 Driver, 3 BIOS, 4 Firmware.
- Thin Installer exit codes: INSTALL 3010; SCAN 10000/10001;
  DOWNLOAD 20000/20001/20002/20003.

### BIOS WMI on P620 (`root\WMI`)
Present: `Lenovo_BiosSetting`, `Lenovo_SetBiosSetting`, `Lenovo_SaveBiosSettings`,
`Lenovo_DiscardBiosSettings`, `Lenovo_LoadDefaultSettings`,
`Lenovo_WmiOpcodeInterface`, `Lenovo_SetBiosPassword`,
`Lenovo_BiosPasswordSettings` (PasswordState=0), `Lenovo_PlatformSetting`,
`Lenovo_SetPlatformSetting`, `Lenovo_SetPreloadLanguage`, `Lenovo_BatteryInformation`.
**No certificate classes** -> certificate features need capability detection.

### Not documented (resolve in phase 0)
- Signed-command format for certificate auth (algorithm, nonce, field layout).
- Encryption of the password header in TBCT INI files.
- System Update exit codes.
Source for the first two: PowerShell modules `Lenovo.BIOS.Config` and
`Lenovo.Bios.Certificates` (plain script, readable).

## 2. Architecture decisions

1. **CLI first, GUI later.** Enterprise deployment (Intune/SCCM) depends on the
   CLI and exit codes; the GUI will be a thin layer over the same crates.
2. **WMI via the `windows` crate (COM `IWbemServices::ExecMethod`).** The
   `wmi` crate is fine for queries but limited for method calls.
3. **Scheduling via Task Scheduler, no resident service** - simpler, smaller
   attack surface, same model as the original.
4. **Drop-in compatibility:** read SU policies (`RepositoryLocation1`,
   `AdminCommandLine`), accept SU/TI CLI switches (`-search C|R|A`, `-action`,
   `-includerebootpackages`, `-packagetypes`, `-noreboot`), return TI exit codes,
   optional export to `root\Lenovo\Lenovo_Updates`.
5. **Trust chain before execution (runs as SYSTEM):** catalog SHA-256 of the
   descriptor -> XMLDSig of the descriptor -> SHA-256 + size + Authenticode
   (WinVerifyTrust) of the installer. HTTPS only. Passwords in
   `secrecy`/`zeroize`; remote WMI only with `pktPrivacy`.

## 3. Phases

| Phase | Scope | Done when |
|---|---|---|
| 0 spike | Collect catalogs + descriptors for 3-5 MTMs (ThinkPad, ThinkCentre, P620) as test data; enumerate all rule node names; read both PS modules for cert-command and INI formats | Formats documented in `docs/`, test corpus in `testdata/` |
| 1 MVP updater | `tu-platform`, `tu-catalog`, `tu-xmlsig`, `tu-detect`, `tu-install`, CLI `scan/list/download/install` | `scan` on P620 matches Lenovo System Update; reboot type 0/3 install works |
| 2 BIOS config | `tu-bios`: get/set/save/discard, INI export/import, opcode passwords, defaults | Set + save + verify after reboot on P620 and one ThinkPad |
| 3 BIOS certs | `tu-bioscert`: sign commands with local PEM/DER key, Set/Update/Clear cert, unlock code; Azure Key Vault optional | Works on a cert-capable ThinkPad |
| 4 repo/management | **Update Retriever replacement**: `thinkupdate repo` builds and maintains a repository for a list of MTM/OS (download from Lenovo catalog, verify, write `database.xml` compatible with Update Retriever / Thin Installer, statuses Active/Test/Archived/Hidden, severity override, scheduled refresh, prune old versions); ADMX policies, WMI export, scheduler | Our repo works with Thin Installer and ThinkUpdate; Intune deployment with own repository |
| 5 GUI | Tauri or Slint over the same crates | - |

## 3a. TODO backlog

- [x] Update Retriever functionality in ThinkUpdate (phase 4, `thinkupdate repo`, done 2026-11-30; open: scheduled refresh, pruning superseded versions): build/refresh a
      repository for selected MTM/OS from the Lenovo catalog, write
      `database.xml` (schema in `testdata/urrepo`, sample from the user's
      `E:\Repo`), manage package status and severity. Requested 2026-11-30.
- [ ] HTTP repository via `database.xml` (Thin Installer supports HTTP repos).
- [ ] Install history (needed for `_Coreq`, hidden updates, reporting).
- [ ] `Cmdline context="user"` packages (run in the logged-on user's session).

## 4. Risks

- **BIOS/firmware (reboot type 5)** can brick a machine: MVP lists them only;
  install only after testing on expendable hardware.
- **Expired descriptor signing cert:** pinning policy must be exact, otherwise
  we reject everything or accept everything.
- **Undocumented rule nodes:** unknown node => package treated as not
  applicable and logged, never silently applicable.
- **Licensing/branding:** Lenovo package EULAs still apply; if released outside
  Lenovo, the tool must not use Lenovo branding.
