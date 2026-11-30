//! roxmltree -> model conversion.

use crate::Error;
use crate::model::*;
use roxmltree::{Document, Node};

pub(crate) fn catalog(doc: &Document) -> Result<Vec<CatalogEntry>, Error> {
    let root = doc.root_element();
    if root.tag_name().name() != "packages" {
        return Err(Error::Format(format!("expected <packages>, found <{}>", root.tag_name().name())));
    }
    root.children()
        .filter(|n| n.has_tag_name("package"))
        .map(|p| {
            let location = child_text(p, "location")
                .ok_or_else(|| Error::Format("catalog package without <location>".into()))?;
            let sha256 = child(p, "checksum")
                .filter(|c| c.attribute("type").is_some_and(|t| t.eq_ignore_ascii_case("sha256")))
                .and_then(text)
                .map(|s| s.to_ascii_uppercase());
            Ok(CatalogEntry {
                location,
                category: child_text(p, "category").unwrap_or_default(),
                sha256,
            })
        })
        .collect()
}

pub(crate) fn package(doc: &Document) -> Result<Package, Error> {
    let root = doc.root_element();
    if root.tag_name().name() != "Package" {
        return Err(Error::Format(format!("expected <Package>, found <{}>", root.tag_name().name())));
    }
    let required = |name: &str| {
        root.attribute(name)
            .map(str::to_string)
            .ok_or_else(|| Error::Format(format!("<Package> without @{name}")))
    };

    let severity_override = match child(root, "SeverityOverride") {
        Some(node) => {
            let code = type_code(Some(node)).unwrap_or(0);
            single_rule(node)?.map(|rule| (Severity::from_code(code), rule))
        }
        None => None,
    };

    Ok(Package {
        id: required("id")?,
        name: required("name")?,
        version: required("version")?,
        title: localized(child(root, "Title")).unwrap_or_default(),
        vendor: child_text(root, "Vendor").unwrap_or_default(),
        release_date: child_text(root, "ReleaseDate"),
        signing_time: child_text(root, "SigningTime"),
        severity: Severity::from_code(type_code(child(root, "Severity")).unwrap_or(0)),
        severity_override,
        reboot: RebootType(type_code(child(root, "Reboot")).unwrap_or(0)),
        package_type: PackageType(type_code(child(root, "PackageType")).unwrap_or(0)),
        brand: type_code(child(root, "Brand")),
        disk_space_needed: child_text(root, "DiskSpaceNeeded").and_then(|s| s.parse().ok()),
        extract_command: child_text(root, "ExtractCommand"),
        install: install(child(root, "Install").ok_or_else(|| Error::Format("missing <Install>".into()))?)?,
        detect_install: child(root, "DetectInstall").map(single_rule).transpose()?.flatten(),
        dependencies: child(root, "Dependencies").map(single_rule).transpose()?.flatten(),
        detect_version: child(root, "DetectVersion").map(detect_version),
        files: files(child(root, "Files"))?,
    })
}

fn detect_version(node: Node) -> DetectVersion {
    match node.attribute("type").unwrap_or_default() {
        "Inf" => DetectVersion::Inf {
            pnp_ids: node.children().filter(|n| n.has_tag_name("_PnPID")).filter_map(text).collect(),
        },
        "File" => match child_text(node, "File") {
            Some(path) => DetectVersion::File(path),
            None => DetectVersion::Unknown("File without <File>".into()),
        },
        "Registry" => match child(node, "Registry") {
            Some(reg) => DetectVersion::Registry {
                key: child_text(reg, "Key").unwrap_or_default(),
                value_name: child_text(reg, "ValueName").unwrap_or_default(),
            },
            None => DetectVersion::Unknown("Registry without <Registry>".into()),
        },
        other => DetectVersion::Unknown(other.to_string()),
    }
}

fn install(node: Node) -> Result<Install, Error> {
    let success_codes = codes(node.attribute("rc"));
    let cancel_codes = codes(node.attribute("rccancel"));
    let default_lang = node.attribute("default");
    let kind = match node.attribute("type").unwrap_or("cmd") {
        "cmd" => {
            let cmd = pick_language(node, "Cmdline", default_lang)
                .ok_or_else(|| Error::Format("<Install type=cmd> without <Cmdline>".into()))?;
            InstallKind::Cmd {
                command_line: text(cmd).unwrap_or_default(),
                user_context: cmd.attribute("context").is_some_and(|c| c.eq_ignore_ascii_case("user")),
            }
        }
        "inf" => {
            let inf = pick_language(node, "INFCmd", default_lang)
                .ok_or_else(|| Error::Format("<Install type=inf> without <INFCmd>".into()))?;
            InstallKind::Inf {
                inf_file: child_text(inf, "INFfile").unwrap_or_default(),
                manufacturer: child_text(inf, "Mfg"),
                device_descriptions: inf.children().filter(|n| n.has_tag_name("DeviceDesc")).filter_map(text).collect(),
            }
        }
        other => return Err(Error::Format(format!("unsupported install type {other:?}"))),
    };
    Ok(Install { kind, success_codes, cancel_codes })
}

fn files(node: Option<Node>) -> Result<Files, Error> {
    let Some(node) = node else { return Ok(Files::default()) };
    let group = |name: &str| -> Result<Vec<FileEntry>, Error> {
        let Some(g) = child(node, name) else { return Ok(Vec::new()) };
        g.children().filter(|n| n.has_tag_name("File")).map(file_entry).collect()
    };
    Ok(Files { installer: group("Installer")?, readme: group("Readme")?, external: group("External")? })
}

fn file_entry(node: Node) -> Result<FileEntry, Error> {
    let bad = |what: &str| Error::Format(format!("<File> with missing or invalid {what}"));
    let name = child_text(node, "Name").ok_or_else(|| bad("Name"))?;
    let digest = child_text(node, "CRC").ok_or_else(|| bad("CRC"))?.to_ascii_uppercase();
    if !digest.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(bad("CRC"));
    }
    let hash = match digest.len() {
        64 => FileHash::Sha256(digest),
        40 => FileHash::Sha1(digest),
        _ => return Err(bad("CRC")),
    };
    let size = child_text(node, "Size").and_then(|s| s.parse().ok()).ok_or_else(|| bad("Size"))?;
    Ok(FileEntry { name, hash, size })
}

/// A rule container (`DetectInstall`, `Dependencies`, ...) holds at most one root rule.
fn single_rule(container: Node) -> Result<Option<Rule>, Error> {
    let mut children = element_children(container);
    let first = children.next().map(rule).transpose()?;
    match children.next() {
        None => Ok(first),
        Some(_) => Err(Error::Format(format!("<{}> has more than one root rule", container.tag_name().name()))),
    }
}

fn rule(node: Node) -> Result<Rule, Error> {
    let name = node.tag_name().name();
    let kids = || element_children(node).map(rule).collect::<Result<Vec<_>, _>>();
    Ok(match name {
        "And" => Rule::And(kids()?),
        "Or" => Rule::Or(kids()?),
        "Not" => {
            let mut inner = kids()?;
            if inner.len() != 1 {
                return Err(Error::Format(format!("<Not> with {} children", inner.len())));
            }
            Rule::Not(Box::new(inner.remove(0)))
        }
        _ => Rule::Condition(condition(node)),
    })
}

fn condition(node: Node) -> Condition {
    let texts = |name: &str| -> Vec<String> {
        node.children().filter(|n| n.has_tag_name(name)).filter_map(text).collect()
    };
    let version = || child(node, "Version").and_then(version_spec);
    match node.tag_name().name() {
        "_PnPID" => Condition::PnpId(text(node).unwrap_or_default()),
        "_Driver" => Condition::Driver {
            hardware_ids: texts("HardwareID"),
            version: version(),
            date: child_text(node, "Date"),
        },
        "_OS" => Condition::Os(texts("OS")),
        "_Bios" => Condition::Bios(texts("Level")),
        "_WindowsBuildVersion" => match version() {
            Some(v) => Condition::WindowsBuildVersion(v),
            None => Condition::Unknown("_WindowsBuildVersion without Version".into()),
        },
        "_CPUAddressWidth" => match child_text(node, "AddressWidth").and_then(|s| s.parse().ok()) {
            Some(width) => Condition::CpuAddressWidth(width),
            None => Condition::Unknown("_CPUAddressWidth without AddressWidth".into()),
        },
        "_ExternalDetection" => Condition::ExternalDetection {
            command: text(node).unwrap_or_default(),
            success_codes: codes(node.attribute("rc")),
        },
        "_Firmware" => Condition::Firmware { hardware_ids: texts("HardwareIDs"), version: version() },
        "_RegistryKeyValue" => Condition::RegistryKeyValue {
            value_type: node.attribute("type").map(str::to_string),
            key: child_text(node, "Key").unwrap_or_default(),
            value_name: child_text(node, "KeyName").unwrap_or_default(),
            version: version(),
            value: child_text(node, "KeyValue"),
        },
        "_RegistryKey" => Condition::RegistryKey(child_text(node, "Key").unwrap_or_default()),
        "_FileExists" => Condition::FileExists(text(node).unwrap_or_default()),
        "_FileVersion" => match (child_text(node, "File"), version()) {
            (Some(file), Some(version)) => Condition::FileVersion { file, version },
            _ => Condition::Unknown("_FileVersion without File/Version".into()),
        },
        "_EmbeddedControllerVersion" => match version() {
            Some(v) => Condition::EmbeddedControllerVersion(v),
            None => Condition::Unknown("_EmbeddedControllerVersion without Version".into()),
        },
        "_Coreq" => Condition::Coreq {
            name: node.attribute("name").unwrap_or_default().to_string(),
            version: version(),
        },
        other => Condition::Unknown(other.to_string()),
    }
}

fn version_spec(node: Node) -> Option<VersionSpec> {
    let hex2dec = node.attribute("hex2dec").is_some_and(|v| v.eq_ignore_ascii_case("true"));
    text(node).map(|t| VersionSpec::parse(&t, hex2dec))
}

/// Comma-separated integer list (`rc="0,3010"`); invalid items are skipped.
fn codes(attr: Option<&str>) -> Vec<i64> {
    attr.map(|s| s.split(',').filter_map(|c| c.trim().parse().ok()).collect()).unwrap_or_default()
}

fn type_code(node: Option<Node>) -> Option<u8> {
    node?.attribute("type")?.trim().parse().ok()
}

/// Text of the child whose `id` matches `default` (falling back to the first child).
fn pick_language<'a, 'i>(node: Node<'a, 'i>, name: &str, default: Option<&str>) -> Option<Node<'a, 'i>> {
    let all: Vec<_> = node.children().filter(|n| n.has_tag_name(name)).collect();
    all.iter()
        .find(|n| default.is_some() && n.attribute("id") == default)
        .or_else(|| all.first())
        .copied()
}

fn localized(node: Option<Node>) -> Option<String> {
    let node = node?;
    pick_language(node, "Desc", node.attribute("default")).and_then(text)
}

fn element_children<'a, 'i>(node: Node<'a, 'i>) -> impl Iterator<Item = Node<'a, 'i>> {
    node.children().filter(|n| n.is_element())
}

fn child<'a, 'i>(node: Node<'a, 'i>, name: &str) -> Option<Node<'a, 'i>> {
    node.children().find(|n| n.has_tag_name(name))
}

fn child_text(node: Node, name: &str) -> Option<String> {
    child(node, name).and_then(text)
}

/// Trimmed text content (including CDATA); `None` when empty.
fn text(node: Node) -> Option<String> {
    let s: String = node.children().filter(|n| n.is_text()).filter_map(|n| n.text()).collect();
    let s = s.trim();
    (!s.is_empty()).then(|| s.to_string())
}
