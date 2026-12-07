//! BIOS changes with a log of the requested values and every WMI call made.

use crate::oplog::{Category, OpLog};
use std::cell::RefCell;
use std::path::Path;
use tu_bios::{Backend, Bios, Setting};
use zeroize::Zeroizing;

/// Passes calls through and logs the ones that change something.
struct Logged<'a, B> {
    inner: &'a B,
    log: &'a RefCell<OpLog>,
}

impl<B: Backend> Backend for Logged<'_, B> {
    fn current_settings(&self) -> Result<Vec<String>, String> {
        self.inner.current_settings()
    }

    fn call(&self, class: &str, method: &str, input_name: &str, output_name: &str, input: &str) -> Result<String, String> {
        let result = self.inner.call(class, method, input_name, output_name, input);
        if class != "Lenovo_GetBiosSelections" {
            // The opcode interface carries passwords: never log its input.
            let shown = if class == "Lenovo_WmiOpcodeInterface" {
                format!("{}:********;", input.split(':').next().unwrap_or("opcode"))
            } else {
                input.to_string()
            };
            let outcome = match &result {
                Ok(r) => r.clone(),
                Err(e) => format!("error: {e}"),
            };
            self.log.borrow_mut().line(&format!("WMI root\\WMI {class}.{method}({input_name}=\"{shown}\") -> {outcome}"));
        }
        result
    }

    fn password_state(&self) -> Result<u32, String> {
        self.inner.password_state()
    }

    fn classes(&self) -> Result<Vec<String>, String> {
        self.inner.classes()
    }
}

/// [`Bios::apply`] with a log in `data_dir\logs\bios`.
pub fn apply<B: Backend>(
    backend: &B,
    changes: &[Setting],
    password: Option<&Zeroizing<String>>,
    data_dir: &Path,
) -> Result<Vec<Setting>, String> {
    let log = RefCell::new(OpLog::create(data_dir, Category::Bios, "apply"));
    let bios = Bios::new(Logged { inner: backend, log: &log });
    let current = bios.settings().unwrap_or_default();
    for c in changes {
        let old = current.iter().find(|s| s.name.eq_ignore_ascii_case(&c.name)).map_or("(unknown)", |s| &s.value);
        log.borrow_mut().line(&format!("requested {}: {old} -> {}", c.name, c.value));
    }
    log.borrow_mut().line(if password.is_some() { "supervisor password: supplied" } else { "supervisor password: not supplied" });
    let result = bios.apply(changes, password).map_err(|e| e.to_string());
    log.borrow_mut().line(&match &result {
        Ok(c) if c.is_empty() => "result: all settings already had the requested values".to_string(),
        Ok(c) => format!("result: {} setting(s) saved, effective after a restart", c.len()),
        Err(e) => format!("result: FAILED, pending changes discarded: {e}"),
    });
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fake;

    impl Backend for Fake {
        fn current_settings(&self) -> Result<Vec<String>, String> {
            Ok(vec!["WakeOnLAN,Enable".into()])
        }
        fn call(&self, _: &str, _: &str, _: &str, _: &str, _: &str) -> Result<String, String> {
            Ok("Success".into())
        }
        fn password_state(&self) -> Result<u32, String> {
            Ok(2)
        }
        fn classes(&self) -> Result<Vec<String>, String> {
            Ok(vec![])
        }
    }

    #[test]
    fn logs_calls_without_the_password() {
        let dir = std::env::temp_dir().join(format!("tu-bioslog-{}", std::process::id()));
        let pw = Zeroizing::new("s3cretpw".to_string());
        let changes = [Setting { name: "WakeOnLAN".into(), value: "Disable".into() }];
        apply(&Fake, &changes, Some(&pw), &dir).unwrap();
        let file = crate::oplog::list(&dir, Category::Bios).remove(0);
        let text = std::fs::read_to_string(file).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        assert!(text.contains("requested WakeOnLAN: Enable -> Disable"), "{text}");
        assert!(text.contains("SetBiosSetting(parameter=\"WakeOnLAN,Disable\") -> Success"), "{text}");
        assert!(text.contains("WmiOpcodePasswordAdmin:********;"), "{text}");
        assert!(!text.contains("s3cretpw"), "{text}");
    }
}
