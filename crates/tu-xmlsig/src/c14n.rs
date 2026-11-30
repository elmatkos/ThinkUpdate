//! Canonical XML 1.0 (inclusive, without comments) over a `roxmltree` DOM.
//!
//! Scope: what Lenovo package descriptors need - full-document canonicalization
//! with one excluded subtree (enveloped-signature transform) and canonicalization
//! of a single subtree (`SignedInfo`). DTDs are rejected by the parser, so entity
//! and default-attribute handling is not needed.

use roxmltree::{Document, Node, NodeId, NodeType};
use std::collections::BTreeMap;

const XML_NS: &str = "http://www.w3.org/XML/1998/namespace";

/// Namespace declarations rendered by the nearest output ancestor: prefix ("" = default) -> URI.
type NsScope = BTreeMap<String, String>;

/// Canonicalizes the whole document, omitting the subtree rooted at `exclude`.
pub fn canonicalize_document(doc: &Document, exclude: Option<NodeId>) -> Vec<u8> {
    let mut out = Vec::new();
    let root = doc.root();
    let mut seen_element = false;
    for child in root.children() {
        match child.node_type() {
            NodeType::Element => {
                seen_element = true;
                write_element(&mut out, child, &NsScope::new(), exclude);
            }
            NodeType::PI => {
                // C14N: PIs before the document element are followed by #xA,
                // PIs after it are preceded by #xA.
                if seen_element {
                    out.push(b'\n');
                }
                write_pi(&mut out, child);
                if !seen_element {
                    out.push(b'\n');
                }
            }
            // Comments are dropped; whitespace outside the document element is not output.
            _ => {}
        }
    }
    out
}

/// Canonicalizes the subtree rooted at `node` as a document subset: all in-scope
/// namespaces are rendered on the subtree root.
pub fn canonicalize_subtree(node: Node) -> Vec<u8> {
    let mut out = Vec::new();
    write_element(&mut out, node, &NsScope::new(), None);
    out
}

fn write_element(out: &mut Vec<u8>, node: Node, parent_scope: &NsScope, exclude: Option<NodeId>) {
    if Some(node.id()) == exclude {
        return;
    }

    // In-scope namespaces of this element (roxmltree includes inherited ones).
    let mut scope = NsScope::new();
    for ns in node.namespaces() {
        if ns.uri() == XML_NS {
            continue;
        }
        scope.insert(ns.name().unwrap_or("").to_string(), ns.uri().to_string());
    }

    let mut ns_decls: Vec<(String, String)> = Vec::new();
    for (prefix, uri) in &scope {
        if parent_scope.get(prefix) != Some(uri) {
            // An empty default namespace is only emitted to undeclare a rendered one.
            if prefix.is_empty() && uri.is_empty() && !parent_scope.contains_key("") {
                continue;
            }
            ns_decls.push((prefix.clone(), uri.clone()));
        }
    }
    if !scope.contains_key("") && parent_scope.get("").is_some_and(|u| !u.is_empty()) {
        ns_decls.push((String::new(), String::new()));
    }
    ns_decls.sort();

    let qname = qualified_name(node, node.tag_name().namespace(), node.tag_name().name());
    out.push(b'<');
    out.extend_from_slice(qname.as_bytes());
    for (prefix, uri) in &ns_decls {
        if prefix.is_empty() {
            out.extend_from_slice(b" xmlns=\"");
        } else {
            out.extend_from_slice(b" xmlns:");
            out.extend_from_slice(prefix.as_bytes());
            out.extend_from_slice(b"=\"");
        }
        escape_attr(out, uri);
        out.push(b'"');
    }

    let mut attrs: Vec<_> = node.attributes().collect();
    attrs.sort_by(|a, b| {
        (a.namespace().unwrap_or(""), a.name()).cmp(&(b.namespace().unwrap_or(""), b.name()))
    });
    for attr in attrs {
        out.push(b' ');
        let name = match attr.namespace() {
            Some(XML_NS) => format!("xml:{}", attr.name()),
            Some(ns) => qualified_name(node, Some(ns), attr.name()),
            None => attr.name().to_string(),
        };
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(b"=\"");
        escape_attr(out, attr.value());
        out.push(b'"');
    }
    out.push(b'>');

    // Children see the full in-scope set as "rendered" by this element.
    let mut rendered = parent_scope.clone();
    for (prefix, uri) in ns_decls {
        rendered.insert(prefix, uri);
    }

    for child in node.children() {
        match child.node_type() {
            NodeType::Element => write_element(out, child, &rendered, exclude),
            NodeType::Text => escape_text(out, child.text().unwrap_or("")),
            NodeType::PI => write_pi(out, child),
            _ => {}
        }
    }

    out.extend_from_slice(b"</");
    out.extend_from_slice(qname.as_bytes());
    out.push(b'>');
}

fn qualified_name(node: Node, ns: Option<&str>, local: &str) -> String {
    match ns {
        None => local.to_string(),
        Some(uri) => match node.lookup_prefix(uri) {
            Some(prefix) if !prefix.is_empty() => format!("{prefix}:{local}"),
            _ => local.to_string(),
        },
    }
}

fn write_pi(out: &mut Vec<u8>, node: Node) {
    if let Some(pi) = node.pi() {
        out.extend_from_slice(b"<?");
        out.extend_from_slice(pi.target.as_bytes());
        if let Some(value) = pi.value.filter(|v| !v.is_empty()) {
            out.push(b' ');
            out.extend_from_slice(value.as_bytes());
        }
        out.extend_from_slice(b"?>");
    }
}

fn escape_text(out: &mut Vec<u8>, text: &str) {
    for c in text.chars() {
        match c {
            '&' => out.extend_from_slice(b"&amp;"),
            '<' => out.extend_from_slice(b"&lt;"),
            '>' => out.extend_from_slice(b"&gt;"),
            '\r' => out.extend_from_slice(b"&#xD;"),
            _ => push_char(out, c),
        }
    }
}

fn escape_attr(out: &mut Vec<u8>, text: &str) {
    for c in text.chars() {
        match c {
            '&' => out.extend_from_slice(b"&amp;"),
            '<' => out.extend_from_slice(b"&lt;"),
            '"' => out.extend_from_slice(b"&quot;"),
            '\t' => out.extend_from_slice(b"&#x9;"),
            '\n' => out.extend_from_slice(b"&#xA;"),
            '\r' => out.extend_from_slice(b"&#xD;"),
            _ => push_char(out, c),
        }
    }
}

fn push_char(out: &mut Vec<u8>, c: char) {
    let mut buf = [0u8; 4];
    out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;

    fn c14n(xml: &str) -> String {
        let doc = Document::parse(xml).unwrap();
        String::from_utf8(canonicalize_document(&doc, None)).unwrap()
    }

    #[test]
    fn sorts_attributes_and_expands_empty_elements() {
        assert_eq!(c14n(r#"<a z="1" b="2"><e/></a>"#), r#"<a b="2" z="1"><e></e></a>"#);
    }

    #[test]
    fn replaces_cdata_and_escapes() {
        assert_eq!(c14n("<a><![CDATA[x&y<z>]]></a>"), "<a>x&amp;y&lt;z&gt;</a>");
    }

    #[test]
    fn drops_xml_decl_and_comments_keeps_pi() {
        let xml = "<?xml version=\"1.0\"?>\n<?pcd v=\"1\"?>\n<!-- c --><a><!-- c -->t</a>";
        assert_eq!(c14n(xml), "<?pcd v=\"1\"?>\n<a>t</a>");
    }

    #[test]
    fn normalizes_line_endings() {
        assert_eq!(c14n("<a>x\r\ny</a>"), "<a>x\ny</a>");
    }

    #[test]
    fn subtree_renders_inherited_default_namespace() {
        let doc = Document::parse(r#"<S xmlns="urn:x"><I a="1"/></S>"#).unwrap();
        let info = doc.root_element().first_element_child().unwrap();
        assert_eq!(
            String::from_utf8(canonicalize_subtree(info)).unwrap(),
            r#"<I xmlns="urn:x" a="1"></I>"#
        );
    }

    #[test]
    fn child_does_not_repeat_parent_namespace() {
        assert_eq!(
            c14n(r#"<a xmlns="urn:x"><b xmlns="urn:x"/></a>"#),
            r#"<a xmlns="urn:x"><b></b></a>"#
        );
    }
}
