//! Update Retriever repository index (`database.xml`, schema `database.xsd`, version 301).

use roxmltree::Document;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DbPackage {
    pub id: String,
    /// Descriptor path relative to the repository root (`\id\id_2_.xml`).
    pub local_path: String,
    /// `Active`, `Archived`, `Test`, `Draft`, `Hidden`, `Default`.
    pub status: String,
    /// `Critical`, `Recommended`, `Optional` or `Default` (= keep the package's own).
    pub severity: String,
    /// (MTM, OS) pairs, OS as `Windows 10` / `Windows 11`.
    pub systems: Vec<(String, String)>,
}

impl DbPackage {
    pub fn supports(&self, mtm4: &str, os_name: &str) -> bool {
        self.systems.iter().any(|(m, o)| m.eq_ignore_ascii_case(mtm4) && o.eq_ignore_ascii_case(os_name))
    }
}

pub fn parse(xml: &str) -> Result<Vec<DbPackage>, String> {
    let doc = Document::parse(xml.trim_start_matches('\u{feff}')).map_err(|e| e.to_string())?;
    let root = doc.root_element();
    if !root.has_tag_name("Database") {
        return Err(format!("expected <Database>, found <{}>", root.tag_name().name()));
    }
    let text = |n: roxmltree::Node, name: &str| -> String {
        n.children().find(|c| c.has_tag_name(name)).and_then(|c| c.text()).unwrap_or("").trim().to_string()
    };
    root.children()
        .filter(|n| n.has_tag_name("Package"))
        .map(|p| {
            let id = p.attribute("id").ok_or("database <Package> without id")?.to_string();
            let systems = p
                .children()
                .find(|c| c.has_tag_name("SystemCompatibility"))
                .map(|sc| {
                    sc.children()
                        .filter(|s| s.has_tag_name("System"))
                        .filter_map(|s| Some((s.attribute("mtm")?.to_string(), s.attribute("os")?.to_string())))
                        .collect()
                })
                .unwrap_or_default();
            Ok(DbPackage {
                local_path: text(p, "LocalPath"),
                status: text(p, "Status"),
                severity: text(p, "Severity"),
                systems,
                id,
            })
        })
        .collect()
}
