# ThinkUpdate

A Rust successor to Lenovo System Update / Thin Installer that also covers
BIOS configuration (Think BIOS Config Tool) and certificate-based BIOS
authentication (Lenovo BIOS Certificates Tool).

**Status:** Planning (see [PLAN.md](PLAN.md)).

Repository: https://github.com/elmatkos/ThinkUpdate (private)

## Planned structure

```
crates/
  tu-platform   system inventory (MTM, OS, BIOS level, PnP/drivers)
  tu-catalog    Lenovo catalog + package descriptor fetch/parse
  tu-xmlsig     XMLDSig verification of descriptors
  tu-detect     applicability rule engine (And/Or/Not, _Bios, _Driver, ...)
  tu-install    download, verify, extract, install, reboot handling
  tu-repo       Update Retriever compatible local repository   (phase 4)
  tu-bios       BIOS settings over WMI                          (phase 2)
  tu-bioscert   certificate-based BIOS authentication           (phase 3)
  tu-core       policy, config, logging, exit codes
apps/
  thinkupdate-cli
  thinkupdate-gui                                               (phase 5)
```

## Build / run

TBD - the Cargo workspace is created in phase 1.
