# ThinkUpdate

A Rust successor to Lenovo System Update / Thin Installer and Update Retriever
for Lenovo Think devices, planned to also cover BIOS configuration and
certificate-based BIOS authentication. Not an official Lenovo tool.

**Status:** scan, install and repository management work online and offline;
results match Lenovo Thin Installer on the test machine (X1 Carbon Gen 14,
42/42 packages), and Thin Installer accepts repositories built by ThinkUpdate.
Plan: [PLAN.md](PLAN.md). Findings and verified behaviour:
[docs/phase0-findings.md](docs/phase0-findings.md).

Repository: https://github.com/elmatkos/ThinkUpdate

## Features

- Lenovo online catalog or offline repositories (local/UNC folder in Thin
  Installer / Update Retriever layout, including `database.xml`), configured
  in `thinkupdate.toml`.
- Every package descriptor's Lenovo XML signature is verified; installer files
  must match the signed size + hash and carry a valid Authenticode signature
  before anything runs.
- Custom packages (`Type=Local` in `database.xml`) can be signed with your own
  code-signing certificate (`repo sign`, key from the Windows certificate
  store, also smart card / cloud HSM) and are trusted by thumbprint
  (`trusted_signers`); unsigned ones only with `allow_unsigned_local = true`.
  Custom packages are pinned by their file hashes and need no Authenticode.
- Applicability rules evaluated like Thin Installer (devices, drivers, BIOS,
  EC, firmware/ESRT, OS, registry, files, external detection).
- Thin Installer compatible filters and exit codes; BitLocker is suspended
  before BIOS updates; install log and history.
- Update Retriever replacement: build and maintain repositories
  (`database.xml` + `database.xsd`) usable by ThinkUpdate, Thin Installer and
  System Update; existing Update Retriever repositories can be managed too.
- BIOS settings over the Lenovo WMI interface: list, validate against the
  allowed values (incl. boot order lists), set + save as one transaction
  (discarded on any error), supervisor password via the opcode interface
  (never on the command line), Think BIOS Config Tool INI export/import.
- Custom packages: wizard (GUI) generates the descriptor from files, install
  command, "already installed" rule and machine types; editable later.
- Logs of every operation in `data_dir\logs`: `updates` (scans with the reason
  and rule trace for each package, including the versions found on the machine,
  and installs), `repository` (what was downloaded, linked, changed) and `bios`
  (old and new values, every WMI call; passwords are never written).
- GUI `thinkupdate-gui.exe` (egui): scan + install with rule trace per
  package (Select all / Reverse selection, applicable / installed / not
  applicable filters), a Logs tab with search, repository list with editable status/severity, machine types per
  package and filters (text, severity, machine type),
  add machine types (all packages, or "Select and add" to pick single ones
  from the verified catalogs, filtered by severity, Select all / Reverse
  selection),
  refresh, archive superseded, custom package wizard and signing, BIOS
  settings with allowed values + INI export/import, install history, dark
  mode. Installs run in a separate worker process, so they finish (with log
  and history) even if the window dies, e.g. while a graphics driver resets
  the display.
- Single portable `thinkupdate.exe` / `thinkupdate-gui.exe` (static C runtime,
  no installation needed).

## Usage

```
thinkupdate scan                                  # repositories from thinkupdate.toml, else Lenovo online
thinkupdate scan --repository \\server\ThinkRepo  # offline: Thin Installer / Update Retriever folder
thinkupdate scan --all --trace n4ouj10w           # include not-applicable packages; rule trace of one
thinkupdate scan 21C9 [--os win10]                # what is offered for a machine type (no assessment)
thinkupdate scan --inventory pc.xml               # assess another machine from its inventory

thinkupdate install --dry-run                     # show the plan
thinkupdate install --search A                    # install (administrator); default: reboot type 0 only
thinkupdate install --include-reboot 3 --noreboot # also packages needing a restart; exit 3010, no restart
thinkupdate install --package n4otx18w,n4ogi07w   # only these packages

thinkupdate repo add D:\Repo --mtm 21V8,20KH --os win11,win10   # download + verify into a repository
thinkupdate repo refresh D:\Repo                  # new packages for all machine types in the repository
thinkupdate repo list D:\Repo [--mtm 21V8]
thinkupdate repo set D:\Repo --package n4ouj10w --status Test [--severity Critical]
thinkupdate repo remove D:\Repo --package n4ouj10w
thinkupdate repo sign D:\Repo --package mytool1 --cert <SHA-1 thumbprint>   # sign custom packages
thinkupdate repo prune D:\Repo [--dry-run] [--delete]  # archive packages Lenovo no longer offers
thinkupdate repo refresh D:\Repo --prune          # refresh + archive superseded packages
thinkupdate repo schedule D:\Repo --every weekly --day SUN --time 03:00   # scheduled task (SYSTEM)
thinkupdate repo unschedule D:\Repo

thinkupdate bios status                           # passwords set, certificate support
thinkupdate bios list | get BootOrder             # current values; get shows allowed values
thinkupdate bios set WakeOnLANDock=Disable --password-prompt   # validated, applied and saved together
thinkupdate bios export bios.ini | import bios.ini --password-file pw.txt   # Think BIOS Config Tool format

thinkupdate inventory --export pc.xml             # save this machine's inventory (sysreco.xml format)
thinkupdate history                               # install history
```

| Option | Thin Installer equivalent | Meaning |
|---|---|---|
| `--search C\|R\|A` | `-search` | critical / + recommended (default) / all |
| `--package-types 1,2,3,4` | `-packagetypes` | application, driver, BIOS, firmware |
| `--include-reboot 1,3,4,5` | `-includerebootpackages` | reboot types besides 0; 5 = BIOS/firmware |
| `--noreboot` | `-noreboot` | no restart, exit 3010 when one is needed |
| `--repository <folder\|lenovo>` | `-repository` | overrides the configured repositories |

Exit codes: `scan` 10000 (nothing applicable) / 10001 (updates found);
`install` 0 / 3010 (restart required) / 1 (a package failed); `bios set/import`
0 (nothing to change) / 3010 (saved, restart to apply) / 1; `repo add/refresh`
0 / 1 (a package could not be added); errors 1.

## Configuration

Copy [`apps/thinkupdate-cli/thinkupdate.toml.example`](apps/thinkupdate-cli/thinkupdate.toml.example)
to `thinkupdate.toml` next to `thinkupdate.exe`, or pass `--config <file>`.
It defines the repositories (in search order), `data_dir` (logs,
`history.jsonl`; default `%ProgramData%\ThinkUpdate`) and `work_dir`.

## Structure

```
crates/
  tu-xmlsig     XMLDSig verification of descriptors (pinned Lenovo signing CAs)
  tu-catalog    Lenovo catalog + package descriptor model and parser
  tu-detect     applicability rule engine
  tu-platform   live Windows probe (registry, SetupAPI, ESRT), inventory
                import/export, Authenticode, elevation
  tu-repo       update sources: Lenovo catalog, folder repositories, database.xml
  tu-install    fetch, verify, extract, install, exit codes, install history
  tu-retriever  repository builder (Update Retriever replacement)
  tu-bios       BIOS settings over WMI
  tu-app        configuration, update selection and install run (CLI + GUI)
apps/
  thinkupdate-cli   thinkupdate.exe
  thinkupdate-gui   thinkupdate-gui.exe (egui)
```

The GUI keeps its preferences (configuration file, last repository, signing
certificate thumbprint) in `%APPDATA%\ThinkUpdate\gui.txt`.

Planned: certificate-based BIOS authentication (phase 3), MSI installer (WiX).

## Build

```
cargo build --release          # target\release\thinkupdate.exe + thinkupdate-gui.exe
cargo test --release
cargo clippy --all-targets
```

## License

Licensed under either of [Apache License 2.0](LICENSE-APACHE) or
[MIT license](LICENSE-MIT), at your option. Copyright (c) 2026 Martin Balaj.

ThinkUpdate is an independent project and not an official Lenovo tool. Lenovo
and ThinkPad are trademarks of Lenovo. The Lenovo catalogs and descriptors in
`testdata/` belong to Lenovo and are not covered by this license (see
`testdata/README.md`). Installing updates and changing BIOS settings can make a
machine unbootable: use at your own risk, as the license says, without warranty.
