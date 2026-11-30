# ThinkUpdate

A Rust successor to Lenovo System Update / Thin Installer that also covers
BIOS configuration (Think BIOS Config Tool) and certificate-based BIOS
authentication (Lenovo BIOS Certificates Tool).

**Status:** Phase 1 - `scan` works online and offline; install is next
(see [PLAN.md](PLAN.md), findings in [docs/phase0-findings.md](docs/phase0-findings.md)).

Repository: https://github.com/elmatkos/ThinkUpdate (private)

## Structure

```
crates/
  tu-xmlsig     XMLDSig verification of descriptors (pinned Lenovo signing CAs)
  tu-catalog    Lenovo catalog + package descriptor model and parser
  tu-detect     applicability rule engine (And/Or/Not, _Bios, _Driver, ...)
  tu-platform   system probes: live Windows (registry, SetupAPI, ESRT) and
                offline Lenovo inventory (egather sysreco.xml)
  tu-repo       update sources: Lenovo catalog, local/UNC folders in Thin
                Installer / Update Retriever layout (database.xml)
apps/
  thinkupdate-cli   `thinkupdate.exe`
planned: tu-install, tu-bios (phase 2), tu-bioscert (phase 3), GUI (phase 5)
```

## Build

```
cargo build --release          # target\release\thinkupdate.exe (static CRT, no VC++ runtime needed)
cargo test --release
cargo clippy --all-targets
```

## Usage

```
thinkupdate scan                                  # repositories from thinkupdate.toml, else Lenovo online
thinkupdate scan --repository \\server\ThinkRepo  # offline: Thin Installer / Update Retriever folder
thinkupdate scan --repository lenovo --all        # online, include not-applicable packages
thinkupdate scan --trace n4ouj10w                 # rule evaluation trace of one package
thinkupdate scan --inventory sysreco.xml          # assess another machine from its Lenovo inventory
```

Exit codes follow Thin Installer's SCAN action: `10000` no applicable
updates, `10001` applicable updates found, `1` error.

Configuration: copy [`apps/thinkupdate-cli/thinkupdate.toml.example`](apps/thinkupdate-cli/thinkupdate.toml.example)
to `thinkupdate.toml` next to the executable, or pass `--config <file>`.
