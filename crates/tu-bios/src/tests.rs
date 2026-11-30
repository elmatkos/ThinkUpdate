use super::*;
use std::cell::RefCell;

/// In-memory BIOS: settings, selections, a supervisor password and a call log.
struct FakeBios {
    settings: RefCell<Vec<(String, String)>>,
    pending: RefCell<Vec<(String, String)>>,
    selections: Vec<(&'static str, &'static str)>,
    password: Option<&'static str>,
    unlocked: RefCell<bool>,
    calls: RefCell<Vec<String>>,
}

impl FakeBios {
    fn new(password: Option<&'static str>) -> Self {
        Self {
            settings: RefCell::new(vec![
                ("WakeOnLANDock".into(), "Enable".into()),
                ("TrackPoint".into(), "Enable".into()),
                ("SecureBoot".into(), "Enable;[Optional:Disable,Enable]".into()),
                ("AlarmDate".into(), "[01/01/2019][Status:ShowOnly]".into()),
                ("BootOrder".into(), "USBCD:NVMe0:PXEBOOT".into()),
            ]),
            pending: RefCell::new(Vec::new()),
            selections: vec![
                ("WakeOnLANDock", "Disable,Enable"),
                ("TrackPoint", "Disable,Enable"),
                ("BootOrder", "HDD0,PXEBOOT,USBCD,USBHDD,NVMe0"),
            ],
            password,
            unlocked: RefCell::new(false),
            calls: RefCell::new(Vec::new()),
        }
    }
}

impl Backend for FakeBios {
    fn current_settings(&self) -> Result<Vec<String>, String> {
        Ok(self.settings.borrow().iter().map(|(n, v)| format!("{n},{v}")).collect())
    }

    fn call(&self, class: &str, method: &str, _i: &str, _o: &str, input: &str) -> Result<String, String> {
        let logged = if method == "WmiOpcodeInterface" { "WmiOpcodeInterface(***)".to_string() } else { format!("{method}({input})") };
        self.calls.borrow_mut().push(logged);
        Ok(match (class, method) {
            ("Lenovo_GetBiosSelections", _) => {
                self.selections.iter().find(|(n, _)| *n == input).map(|(_, s)| s.to_string()).unwrap_or_default()
            }
            ("Lenovo_SetBiosSetting", _) => {
                let (n, v) = input.split_once(',').unwrap();
                self.pending.borrow_mut().push((n.into(), v.into()));
                "Success".into()
            }
            ("Lenovo_WmiOpcodeInterface", _) => {
                let ok = self.password.is_some_and(|p| input == format!("WmiOpcodePasswordAdmin:{p};"));
                *self.unlocked.borrow_mut() = ok;
                if ok { "Success".into() } else { "Access Denied".into() }
            }
            ("Lenovo_SaveBiosSettings", _) => {
                if self.password.is_some() && !*self.unlocked.borrow() {
                    return Ok("Access Denied".into());
                }
                for (n, v) in self.pending.borrow_mut().drain(..) {
                    if let Some(s) = self.settings.borrow_mut().iter_mut().find(|(k, _)| *k == n) {
                        s.1 = v;
                    }
                }
                "Success".into()
            }
            ("Lenovo_DiscardBiosSettings", _) => {
                self.pending.borrow_mut().clear();
                "Success".into()
            }
            _ => return Err(format!("unexpected {class}.{method}")),
        })
    }

    fn password_state(&self) -> Result<u32, String> {
        Ok(if self.password.is_some() { 2 } else { 0 })
    }

    fn classes(&self) -> Result<Vec<String>, String> {
        Ok(vec!["Lenovo_SetBiosSetting".into(), "Lenovo_SetBiosCertificate".into(), "Lenovo_GetBiosSelections".into()])
    }
}

fn set(name: &str, value: &str) -> Setting {
    Setting { name: name.into(), value: value.into() }
}

fn value(bios: &Bios<FakeBios>, name: &str) -> String {
    bios.settings().unwrap().into_iter().find(|s| s.name == name).unwrap().value
}

#[test]
fn lists_settings_without_status_suffix() {
    let bios = Bios::new(FakeBios::new(None));
    let s = bios.settings().unwrap();
    assert_eq!(
        s.iter().map(|s| s.name.as_str()).collect::<Vec<_>>(),
        ["AlarmDate", "BootOrder", "SecureBoot", "TrackPoint", "WakeOnLANDock"]
    );
    assert_eq!((s[0].value.as_str(), s[0].read_only), ("[01/01/2019]", true));
    assert_eq!((s[2].value.as_str(), s[2].read_only), ("Enable", false));
    assert_eq!(bios.apply(&[set("AlarmDate", "[02/02/2020]")], None), Err(Error::ReadOnly("AlarmDate".into())));
    assert!(bios.supports_certificates().unwrap());
}

#[test]
fn applies_and_saves_without_password() {
    let bios = Bios::new(FakeBios::new(None));
    let changed = bios.apply(&[set("wakeonlandock", "Disable"), set("TrackPoint", "Enable")], None).unwrap();
    assert_eq!(changed, [set("WakeOnLANDock", "Disable")], "unchanged values are skipped, names normalized");
    assert_eq!(value(&bios, "WakeOnLANDock"), "Disable");
}

#[test]
fn supervisor_password_flow() {
    let bios = Bios::new(FakeBios::new(Some("s3cret")));
    assert_eq!(bios.apply(&[set("TrackPoint", "Disable")], None), Err(Error::PasswordRequired));

    let wrong = Zeroizing::new("nope".to_string());
    assert!(matches!(bios.apply(&[set("TrackPoint", "Disable")], Some(&wrong)), Err(Error::Rejected { .. })));
    assert_eq!(value(&bios, "TrackPoint"), "Enable");
    assert!(bios.backend.calls.borrow().iter().any(|c| c.starts_with("DiscardBiosSettings")), "failed apply is discarded");
    assert!(bios.backend.pending.borrow().is_empty());

    let right = Zeroizing::new("s3cret".to_string());
    bios.apply(&[set("TrackPoint", "Disable")], Some(&right)).unwrap();
    assert_eq!(value(&bios, "TrackPoint"), "Disable");
    assert!(!bios.backend.calls.borrow().iter().any(|c| c.contains("s3cret")));
}

#[test]
fn rejects_unknown_settings_and_values_before_touching_the_bios() {
    let bios = Bios::new(FakeBios::new(None));
    assert_eq!(bios.apply(&[set("Nope", "1")], None), Err(Error::UnknownSetting("Nope".into())));
    assert!(matches!(bios.apply(&[set("TrackPoint", "Maybe")], None), Err(Error::InvalidValue { .. })));
    assert!(!bios.backend.calls.borrow().iter().any(|c| c.starts_with("SetBiosSetting")));
}

#[test]
fn ini_format() {
    let s = parse_ini("\u{feff}WakeOnLANDock,Disable\r\n; comment\r\n\r\nTrackPoint,Enable\r\n").unwrap();
    assert_eq!(s, [set("WakeOnLANDock", "Disable"), set("TrackPoint", "Enable")]);
    let current: Vec<CurrentSetting> =
        s.iter().map(|x| CurrentSetting { name: x.name.clone(), value: x.value.clone(), read_only: false }).collect();
    assert_eq!(parse_ini(&write_ini(&current)).unwrap(), s);
    assert!(parse_ini("abcEncrypted,ascii,us\r\n").is_err());
    assert!(parse_ini("novalue\r\n").is_err());
}

#[test]
fn password_state_bits() {
    assert_eq!(PasswordState(0).describe(), "none");
    assert_eq!(PasswordState(3).describe(), "power-on, supervisor");
    assert!(PasswordState(128).certificate());
}

#[test]
fn boot_order_is_validated_per_device() {
    let bios = Bios::new(FakeBios::new(None));
    bios.apply(&[set("BootOrder", "NVMe0:USBCD:PXEBOOT")], None).unwrap();
    assert_eq!(value(&bios, "BootOrder"), "NVMe0:USBCD:PXEBOOT");
    assert!(matches!(bios.apply(&[set("BootOrder", "NVMe0:FLOPPY")], None), Err(Error::InvalidValue { .. })));
    assert!(matches!(bios.apply(&[set("BootOrder", "NVMe0:NVMe0")], None), Err(Error::InvalidValue { .. })));
}
