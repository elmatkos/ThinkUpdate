//! Update Retriever repository index (`database.xml`, schema `database.xsd`,
//! version 301). Read and written with every field, in schema order, so that
//! repositories created by Update Retriever survive a round trip unchanged.

use roxmltree::Document;

pub const DATABASE_VERSION: &str = "301";

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DbPackage {
    pub id: String,
    pub name: String,
    pub description: String,
    /// Descriptor file name (`n4ogi07w_2_.xml`).
    pub file_name: String,
    pub version: String,
    /// Update Retriever format `dd-Mon-yy` (e.g. `20-Apr-16`).
    pub release_date: String,
    /// Total size of the package files in bytes.
    pub size: u64,
    /// Lenovo download folder the package came from.
    pub url: String,
    pub mode: String,
    /// `Quest` (Lenovo package) or `Local`.
    pub kind: String,
    /// `Active`, `Archived`, `Test`, `Draft`, `Hidden`, `Default`.
    pub status: String,
    pub previous_status: String,
    /// Descriptor path relative to the repository root (`\id\id_2_.xml`).
    pub local_path: String,
    /// `Critical`, `Recommended`, `Optional` or `Default` (= keep the package's own).
    pub severity: String,
    pub display_license: String,
    /// (MTM, OS) pairs, OS as `Windows 10` / `Windows 11`.
    pub systems: Vec<(String, String)>,
}

impl DbPackage {
    pub fn supports(&self, mtm4: &str, os_name: &str) -> bool {
        self.systems.iter().any(|(m, o)| m.eq_ignore_ascii_case(mtm4) && o.eq_ignore_ascii_case(os_name))
    }

    /// Adds a system unless already listed; returns true when added.
    pub fn add_system(&mut self, mtm4: &str, os_name: &str) -> bool {
        if self.supports(mtm4, os_name) {
            return false;
        }
        self.systems.push((mtm4.to_ascii_uppercase(), os_name.to_string()));
        true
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
                name: p.attribute("name").unwrap_or_default().to_string(),
                description: p.attribute("description").unwrap_or_default().to_string(),
                file_name: text(p, "FileName"),
                version: text(p, "Version"),
                release_date: text(p, "ReleaseDate"),
                size: text(p, "Size").parse().unwrap_or(0),
                url: text(p, "URL"),
                mode: text(p, "Mode"),
                kind: text(p, "Type"),
                status: text(p, "Status"),
                previous_status: text(p, "PreviousStatus"),
                local_path: text(p, "LocalPath"),
                severity: text(p, "Severity"),
                display_license: text(p, "DisplayLicense"),
                systems,
                id,
            })
        })
        .collect()
}

/// Serializes in `database.xsd` element order with Update Retriever's layout.
pub fn write(packages: &[DbPackage]) -> String {
    let mut x = String::from("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
    x.push_str(&format!("<Database version=\"{DATABASE_VERSION}\">\n"));
    for p in packages {
        x.push_str(&format!(
            "  <Package id=\"{}\" name=\"{}\" description=\"{}\">\n",
            esc(&p.id),
            esc(&p.name),
            esc(&p.description)
        ));
        let field = |x: &mut String, name: &str, value: &str| {
            x.push_str(&format!("    <{name}>{}</{name}>\n", esc(value)));
        };
        field(&mut x, "FileName", &p.file_name);
        field(&mut x, "Version", &p.version);
        field(&mut x, "ReleaseDate", &p.release_date);
        field(&mut x, "Size", &p.size.to_string());
        field(&mut x, "URL", &p.url);
        field(&mut x, "Mode", &p.mode);
        field(&mut x, "Type", &p.kind);
        field(&mut x, "Status", &p.status);
        field(&mut x, "PreviousStatus", &p.previous_status);
        field(&mut x, "LocalPath", &p.local_path);
        field(&mut x, "Severity", &p.severity);
        field(&mut x, "DisplayLicense", &p.display_license);
        x.push_str("    <SystemCompatibility>\n");
        for (mtm, os) in &p.systems {
            x.push_str(&format!("      <System mtm=\"{}\" os=\"{}\" />\n", esc(mtm), esc(os)));
        }
        x.push_str("    </SystemCompatibility>\n  </Package>\n");
    }
    x.push_str("</Database>\n");
    x
}

/// `2022-03-02` -> `02-Mar-22` (Update Retriever's ReleaseDate format).
pub fn release_date(iso: &str) -> String {
    const MONTHS: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
    let parts: Vec<&str> = iso.trim().split('-').collect();
    match parts.as_slice() {
        [y, m, d] if y.len() == 4 => match m.parse::<usize>() {
            Ok(m @ 1..=12) => format!("{d}-{}-{}", MONTHS[m - 1], &y[2..]),
            _ => iso.to_string(),
        },
        _ => iso.to_string(),
    }
}

fn esc(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}
