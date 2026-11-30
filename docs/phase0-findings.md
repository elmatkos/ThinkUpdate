# Phase 0 findings (2026-11-30)

Corpus: `testdata/corpus/` - 47 MTMs (ThinkPad 2017-2025, ThinkCentre, ThinkStation),
Win10 + Win11 catalogs (94 catalogs), 1474 unique descriptors, ~29 MB.
Regenerate with `tools/fetch-corpus.ps1`, summarize with `tools/analyze-corpus.ps1`,
verify signatures with `tools/verify-signatures.ps1` (Windows PowerShell 5.1).

All 47 tried MTMs had both Win10 and Win11 catalogs; two are empty
(`<packages count="0" />`: 10MQ_Win11, 30C1_Win11), which is valid. Catalog availability is
therefore not a reliable "supported OS" signal; applicability comes from rules.

## 1. Catalog

`https://download.lenovo.com/catalog/<MTM4>_<Win10|Win11>.xml`

```xml
<packages count="N">
  <package>
    <location>https://download.lenovo.com/pccbbs/.../<id>_2_.xml</location>
    <category>Audio</category>
    <oslangs></oslangs>
    <checksum type="sha256">HEX</checksum>
  </package>
```

**Stale checksums exist.** 2 of 1474 descriptors (`n2yiv24w_2_.xml`,
`n48rg02w_2_.xml`) do not match the catalog sha256; both were re-signed by
Lenovo in 2025 (valid XMLDSig, `SigningTime` matches `Last-Modified`).
Decision: XMLDSig is the mandatory trust check; a catalog checksum mismatch is
logged as a warning, not a rejection.

## 2. Descriptor

Root `<Package name id version hide>`, optional `<?pcdDescriptor version="0230"?>` (785/1474).

Always present: `Title/Desc`, `Summary`, `Vendor`, `ReleaseDate`,
`DiskSpaceNeeded`, `Severity`, `Reboot`, `PackageType`, `Install`,
`DetectInstall`, `Dependencies`, `Uninstall`, `Files/Installer/File`,
`Files/Readme/File`.
Usually present: `ExtractCommand`, `Brand`, `DetectVersion` (1448),
`ManualInstall` (1313), `SigningTime` (698, format `yyyy/MM/dd HH:mm:ss`),
`SeverityOverride` (629), `Files/External/File` (251, helper EXEs for `_ExternalDetection`).

| Attribute | Values seen (count) |
|---|---|
| `PackageType@type` | 2 driver (1284), 4 firmware (122), 3 BIOS (46), 1 app (16), **0 (6)** |
| `Reboot@type` | 3 (1109), 0 (197), 5 (128), 1 (40); 4 not seen |
| `Severity@type` | 2 (1084), 1 (372), 3 (18) - mapping to Critical/Recommended/Optional to confirm |
| `Brand@type` | 2 (1426), 4 (26), 1 (21) |
| `Install@type` | `cmd` (1472), `inf` (2, with `INFCmd/INFfile`, `Mfg`, `DeviceDesc`) |
| `Install@rc` | 69 distinct comma lists, e.g. `0,3010`, `0,259,3010`, `0,1,3010,14`, large values like `1073807364` |
| `Install@rccancel` | `20`, `-1,-10`, `10`, `20,-3`, `-10` (74+29+...) |
| `Cmdline@context` | `user` (5) - must run in the logged-on user's session |
| `DetectVersion@type` | `Inf` (1274), `File` (158, child `File`), `Registry` (16, child `Registry/Key`, `ValueName`) |
| `File@id`, `Readme@default` | `EN`, `AR` |

`Files/*/File/CRC` is a **SHA-256** hex digest, plus `Size` - except 15 file
entries in 8 descriptors from 2017 that carry a 40-hex **SHA-1**. Decision:
accept SHA-1 (Lenovo-produced files, no attacker-chosen collision; Authenticode
is checked as well) and log it.

`DetectVersion` is a version source, not a rule: `Inf` = list of `_PnPID`,
`File` = `<File>path</File>`, `Registry` = `<Registry><Key/><ValueName/></Registry>`.
Command lines use `%PACKAGEPATH%`.

## 3. Rule nodes (DetectInstall / Dependencies / SeverityOverride)

| Node | Count | Children / attributes |
|---|---|---|
| `_PnPID` | 70036 | text (CDATA hardware ID) |
| `Or` / `And` / `Not` | 2869 / 2520 / 707 | - |
| `_Driver` | 2773 | `HardwareID`+, `Version`, `Date` |
| `_OS` | 2037 | `OS`+ (e.g. `WIN11`, `WIN10-PRO.*`) |
| `_Bios` | 1413 | `Level`+ (wildcards) |
| `_WindowsBuildVersion` | 1199 | `Version` |
| `_CPUAddressWidth` | 1067 | `AddressWidth` |
| `_ExternalDetection` | 263 | `@rc`, text = command |
| `_Firmware` | 129 | `HardwareIDs`, `Version` |
| `_RegistryKeyValue` | 30 | `@type`, `Key`, `KeyName`, `KeyValue`, `Version` |
| `_FileVersion` | 17 | `File`, `Version` |
| `_RegistryKey` | 16 | `Key` |
| `_FileExists` | 15 | text |
| `_EmbeddedControllerVersion` | 6 | `Version` |
| `_Coreq` | 2 | `@name`, `Version` |

This is the complete set for the corpus. The engine must support all of them;
an unknown node makes the package not applicable (logged).
Version suffix `^` = "this version or newer"; exact semantics of other
operators (ranges) to be derived from the corpus in phase 1.

## 4. Descriptor signatures

- All 1474 verify with .NET `SignedXml` (enveloped, C14N).
- Algorithms: RSA-SHA1/SHA1 (776), RSA-SHA256/SHA256 (698).
- 11 distinct Lenovo signing certificates 2015-2027, subjects
  `CN=Lenovo, [OU=G09,] O=Lenovo, L=Morrisville, S=North Carolina, C=US`
  (one older `CN=LENOVO, O=LENOVO`). Most are expired.
- Chains (ignoring time) build to 4 roots: DigiCert Trusted Root G4 (1174),
  VeriSign Universal Root (160), DigiCert Assured ID Root CA (130),
  VeriSign Class 3 Public Primary G5 (10).

Implemented in `crates/tu-xmlsig` (own C14N over roxmltree, RustCrypto RSA);
all 1474 corpus signatures verify. Pinned issuing CAs (`crates/tu-xmlsig/certs/`):
DigiCert Trusted G4 Code Signing RSA4096 SHA384 2021 CA1, DigiCert SHA2 Assured ID
Code Signing CA, Symantec Class 3 SHA256 Code Signing CA (and -G2). A future
Lenovo signing cert from a new CA will be rejected until the list is updated
(fails closed). The 2015 certificate encodes `O=LENOVO` as TeletexString.

Trust policy for the Rust verifier: valid signature + chain to one of these
roots ignoring time validity + leaf subject `O=Lenovo` (case-insensitive) +
code-signing EKU. RSA-SHA1 must stay accepted (half of the corpus).

## 5. BIOS certificate commands (`Lenovo.Bios.Certificates` 1.0.9)

Signed command string:

```
command   = "Lenovo_" <Class> [ "," <params> ]
signed    = command "," base64( RSA-PKCS1v1.5-SHA256( ASCII(command) ) )
```

| Method | Class | Params |
|---|---|---|
| SetBiosSetting | `Lenovo_SetBiosSettingEx` | `Name,Value` |
| SetFunctionRequest | `Lenovo_SetFunctionRequestEx` | `Function,Value` |
| SaveBiosSettings | `Lenovo_SaveBiosSettingsEx` | - |
| LoadDefaultSettings / LoadFactoryDefaultSettings / LoadCustomDefaultSettings / SaveCustomDefaultSettings | `Lenovo_<Method>Ex` | - |
| ClearBiosCertificate | `Lenovo_ClearBiosCertificate` | `[CertType,]MachineSerial` |
| ChangeBiosCertificateToPassword | `Lenovo_ChangeBiosCertificateToPassword` (desktop: `Lenovo_ChangeCertificateToSVP`) | `[CertType,]Password` |
| UpdateBiosCertificate | `Lenovo_UpdateBiosCertificate` | `[CertType,]base64(new cert DER)` |

CertType: `SVC` or `SMC` (omitted when unspecified).

Initial install (not signed): `Lenovo_SetBiosCertificate,[CertType,]base64(cert DER)[,SupervisorPassword]`.

Submission: WMI `root\wmi`, instance of `<Class>`, method = class name without
`Lenovo_` prefix, single argument `Parameter` = everything after the first comma.
Azure Key Vault: `POST https://<vault>.vault.azure.net/keys/<name>/<ver>/sign?api-version=7.4`,
`alg=RS256`, value = base64url(SHA-256 digest).

**Security note:** commands contain no nonce or machine binding (except
ClearBiosCertificate with the serial). A signed command is replayable on any
machine with the same certificate. Signed command files must be treated as
privileged artifacts.

Unlock code: unlock file (hex, base64 or UTF-16 base64) is RSA-OAEP (SHA-1)
encrypted to the cert key; plaintext starts with `CBBR`, layout
`CBBR {Length} {Revision} {Serial} {UnlockCode}`, the code is the last 16 bytes (ASCII).

## 6. TBCT INI password encryption (`Lenovo.BIOS.Config` 1.0.3, `ChaCha20` class)

Custom, non-standard construction (must be ported byte-exact, tested against the module):
- key = PBKDF2-HMAC-SHA256(keyphrase, salt, 50000 iterations, 32 bytes);
  salt = `FromBase64String` of a fixed letter string in the module.
- nonce = PBKDF2-HMAC-SHA256(keyphrase, salt, 1 iteration, 16 bytes) -
  **deterministic**: same keyphrase + plaintext gives same ciphertext.
- ChaCha20 block with a custom state layout (counter + first 12 nonce bytes),
  SHA-256 of the plaintext checked on decrypt (integrity, no AEAD).
- Nonce bytes are scattered into the ciphertext at positions derived from
  SHA-256(keyphrase).
- Output base64, one encrypted value per line, decrypted fields split by `|`.

Compatibility is useful for importing existing TBCT files; for our own format
prefer a standard AEAD (XChaCha20-Poly1305 + Argon2id) and keep the Lenovo
format as import/export compatibility only.

## 7. BIOS WMI on P620 (MTM 30E0)

Classes present: `Lenovo_BiosSetting`, `Lenovo_SetBiosSetting`, `Lenovo_SaveBiosSettings`,
`Lenovo_DiscardBiosSettings`, `Lenovo_LoadDefaultSettings`, `Lenovo_WmiOpcodeInterface`,
`Lenovo_SetBiosPassword`, `Lenovo_BiosPasswordSettings`, `Lenovo_PlatformSetting`,
`Lenovo_SetPlatformSetting`, `Lenovo_SetPreloadLanguage`, `Lenovo_BatteryInformation`.
No `*Ex` / certificate classes -> certificate features are capability-detected
by enumerating `Lenovo_*` classes.

## 8. Thin Installer parity (phase 1, 2026-11-30)

Baseline: Thin Installer 1.04.02.00024 `/CM -search A -action SCAN -debug` on
the X1 Carbon Gen 14 test machine (MTM 21V8, BIOS N4OET51W, Win11 26200) against
a local repository of all 42 `21V8_Win11` packages. Artifacts in
`testdata/baseline/x1c14_21V8/` (trace, TI log, `sysreco.xml` inventory,
captured registry facts, expected statuses).

- Thin Installer needs complete package folders (installer + readme); a
  descriptor-only repository is rejected with "the update is not LOCAL or PRELOAD".
- Thin Installer evaluates `DetectInstall` **first**; an installed package is
  reported as installed even when `Dependencies` is false. `tu-detect` follows this.
- `(NE)` in the trace marks leaves that are not printed individually; for
  `_WindowsBuildVersion` Thin Installer does not evaluate it at all.
- `sysreco.xml` (egather) holds devices with all hardware/compatible IDs and
  driver version/date, BIOS, EC, ESRT firmware (version as hex), OS. It has no
  registry or file data.
- Result: `tu-detect` over `SysrecoProbe` + captured registry values matches
  Thin Installer for **42/42** packages (21 applicable, 9 installed,
  12 not applicable). Validated assumptions: segment-aligned PnP matching,
  `_Driver` decided by Version, OS family matching, BIOS level prefixes.
  Still unexercised by this baseline: BIOS level without `*`, `_ExternalDetection`,
  `_FileVersion`/`_FileExists`, `_Coreq`.

## 9. Installation semantics (verified on X1C14, 2026-11-30)

- `%PACKAGEPATH%` is one folder per package: installer files are placed there,
  `ExtractCommand` (Inno Setup `/VERYSILENT /DIR=%PACKAGEPATH% /EXTRACT="YES"`)
  unpacks into the same folder, and the install command runs from it, often
  re-running the original installer (`%PACKAGEPATH%\n4ogi07w.exe /verysilent
  /DIR=%PACKAGEPATH%\TMP`). A separate extract sub-folder breaks these packages.
- `thinkupdate install --package n4otx18w,n4ogi07w` (reboot type 0) installed
  both from the offline repository in 13 s; Windows shows the TapToXService
  running and Goodix driver 3.4.57.3010; Thin Installer run afterwards agrees
  (42/42, both Installed).
- Reboot type 3: `install --include-reboot 3 --noreboot --package nzemt01w,n3yfz33w_w11`
  installed both (installers exit 0), no restart was scheduled and the exit
  code was 3010 as with Thin Installer. After a restart both are still
  Installed and the PMT driver 7.3.12.3 reports status OK.
- `thinkupdate inventory --export` writes the sysreco.xml tables the engine
  reads; a P620 scan from its export equals the live scan (1/14/21).

## 10. Update Retriever replacement (`thinkupdate repo`, verified 2026-11-30)

- `repo add C:\ThinkUpdateTest\repo2 --mtm 21V8 --os win11` on X1C14 downloaded
  and verified 42 packages (1.7 GB) in ~70 s and wrote `database.xml`.
- Thin Installer **requires `database.xsd`** next to `database.xml` and validates
  against it; without it the repository is rejected ("The database file wasn't
  found, or is not valid") and Thin Installer still exits with **0**. The
  repository now always contains the schema (`crates/tu-retriever/database.xsd`,
  the one Update Retriever writes).
- With the schema, Thin Installer accepts our repository: 42/42 packages
  evaluated, statuses identical to `thinkupdate scan`; a package set to
  `Test` is invisible to Thin Installer (ContentMode Active) and to our scan.
- Lenovo updates readme files after signing the descriptors
  (`n25by28w_w11.html`: 219916 bytes on the server, 219016 in the descriptor).
  Like Thin Installer (`IgnoreRMLicCRCSize`), readme size/hash mismatches are
  reported as warnings; installers and detection helpers stay strictly verified.
- The user's Update Retriever repository (`E:\Repo`, 185 packages) round-trips
  through our `database.xml` reader/writer without changes (test with a copy
  in `testdata/urrepo`).
- `repo prune`: a package is obsolete when its descriptor file is no longer in
  the current Lenovo catalog of any of its Windows 10/11 systems. Dry run on the
  user's Update Retriever repository: 59 catalogs in 8 s, 138 of 185 packages
  obsolete; spot check `n2vdo24us14avc_neo50q5_11` - the 13B9 catalog now
  offers `n2vdo2dus14avc_neo50q5_11` instead. Default action is status
  Archived (reversible); `--delete` removes.
- `repo schedule` creates `\ThinkUpdate\Repo refresh <path>` (SYSTEM, highest)
  running `repo refresh --prune`; on X1C14 the task ran with result 0 and
  rewrote database.xml.

## 11. BIOS settings over WMI (phase 2, 2026-12-01)

- Method signatures (X1C14): `SetBiosSetting`, `SaveBiosSettings`,
  `DiscardBiosSettings`, `*Ex` variants: in `parameter`, out `return`;
  `WmiOpcodeInterface`: `Parameter` / `Return`; `GetBiosSelections`: `Item` /
  `Selections`. Instance path `<Class>.InstanceName="ACPI\PNP0C14\1_0"`.
- `CurrentSetting` formats: `Name,Value` (X1C14, 106 settings);
  ThinkStation P620 appends `[Status:ShowOnly]` to read-only values without
  `;`, and values can contain brackets (`AlarmDate,[01/01/2019][Status:ShowOnly]`).
- ThinkStation P620 has **no `Lenovo_GetBiosSelections`** (WBEM_E_INVALID_CLASS);
  allowed values are then unknown and only the BIOS validates.
- `BootOrder` is a `:`-separated list; `GetBiosSelections` lists the devices.
- `__CLASS` is not returned by row deserialization; class detection reads it
  from the objects.
- Verified read-only on P620 and X1C14; X1C14 (supervisor password set)
  refuses changes without a password before touching the BIOS. A real
  set/save on X1C14 needs the supervisor password (not yet provided).
