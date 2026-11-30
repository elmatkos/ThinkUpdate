//! [`Backend`] over the `wmi` crate (COM, `root\WMI`).

use crate::Backend;
use std::collections::HashMap;
use wmi::{Variant, WMIConnection};

pub struct WmiBackend {
    con: WMIConnection,
}

impl WmiBackend {
    pub fn connect() -> Result<Self, String> {
        let con = WMIConnection::with_namespace_path("ROOT\\WMI").map_err(|e| e.to_string())?;
        Ok(Self { con })
    }

    /// Object path of the (single) instance of a Lenovo method class.
    fn instance_path(&self, class: &str) -> Result<String, String> {
        let mut instances = self.con.exec_query(format!("SELECT * FROM {class}")).map_err(|e| format!("{class}: {e}"))?;
        let first = instances.next().ok_or_else(|| format!("{class}: no instance (not supported on this machine)"))?;
        first.map_err(|e| e.to_string())?.path().map_err(|e| e.to_string())
    }
}

impl Backend for WmiBackend {
    fn current_settings(&self) -> Result<Vec<String>, String> {
        let rows: Vec<HashMap<String, Variant>> =
            self.con.raw_query("SELECT CurrentSetting FROM Lenovo_BiosSetting").map_err(|e| e.to_string())?;
        Ok(rows
            .into_iter()
            .filter_map(|mut r| match r.remove("CurrentSetting") {
                Some(Variant::String(s)) if !s.is_empty() => Some(s),
                _ => None,
            })
            .collect())
    }

    fn call(&self, class: &str, method: &str, input_name: &str, output_name: &str, input: &str) -> Result<String, String> {
        let path = self.instance_path(class)?;
        let in_params = self
            .con
            .get_object(class)
            .and_then(|c| c.get_method(method))
            .map_err(|e| format!("{class}.{method}: {e}"))?
            .ok_or_else(|| format!("{class} has no method {method}"))?
            .spawn_instance()
            .map_err(|e| e.to_string())?;
        in_params.put_property(input_name, input.to_string()).map_err(|e| e.to_string())?;
        let out = self
            .con
            .exec_method(&path, method, Some(&in_params))
            .map_err(|e| format!("{class}.{method}: {e}"))?
            .ok_or_else(|| format!("{class}.{method}: no output"))?;
        match out.get_property(output_name).map_err(|e| e.to_string())? {
            Variant::String(s) => Ok(s),
            Variant::Null | Variant::Empty => Ok(String::new()),
            other => Ok(format!("{other:?}")),
        }
    }

    fn password_state(&self) -> Result<u32, String> {
        let rows: Vec<HashMap<String, Variant>> =
            self.con.raw_query("SELECT PasswordState FROM Lenovo_BiosPasswordSettings").map_err(|e| e.to_string())?;
        match rows.into_iter().next().and_then(|mut r| r.remove("PasswordState")) {
            Some(Variant::I4(v)) => Ok(v as u32),
            Some(Variant::UI4(v)) => Ok(v),
            Some(other) => Err(format!("unexpected PasswordState {other:?}")),
            None => Err("Lenovo_BiosPasswordSettings not available".into()),
        }
    }

    fn classes(&self) -> Result<Vec<String>, String> {
        // System properties such as __CLASS are not part of deserialized rows;
        // read the class name from each object instead.
        self.con
            .exec_query("SELECT * FROM meta_class WHERE __CLASS LIKE 'Lenovo[_]%'")
            .map_err(|e| e.to_string())?
            .map(|obj| obj.and_then(|o| o.class()).map_err(|e| e.to_string()))
            .collect()
    }
}
