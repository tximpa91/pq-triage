//! JavaScript and TypeScript source, read through its syntax tree.

use std::collections::HashMap;

use tree_sitter::Node;

use crate::model::{Finding, Purpose, Use};
use crate::names;
use crate::syntax::{line, named_children, parse, text, walk};

/// Functions of Node's own `crypto` module.
fn node_call(name: &str) -> Option<Use> {
    Some(match name {
        "createECDH" => ("ECDH", Purpose::Kex),
        "createDiffieHellman" | "createDiffieHellmanGroup" | "getDiffieHellman" => ("DH", Purpose::Kex),
        "diffieHellman" => ("DH or ECDH", Purpose::Kex),
        "publicEncrypt" | "privateDecrypt" => ("RSA", Purpose::Encrypt),
        "createSign" | "createVerify" => ("RSA or ECDSA", Purpose::Sign),
        "sign" | "verify" => ("RSA, ECDSA or EdDSA", Purpose::Sign),
        "createCipheriv" => ("symmetric cipher", Purpose::None),
        "createHmac" => ("HMAC", Purpose::None),
        "scrypt" | "scryptSync" => ("scrypt", Purpose::None),
        "encapsulate" => ("ML-KEM", Purpose::None),
        _ => return None,
    })
}

/// Algorithm names of the Web Crypto API.
fn web_crypto(name: &str) -> Option<Use> {
    Some(match name {
        "RSASSA-PKCS1-v1_5" | "RSA-PSS" => ("RSA", Purpose::Sign),
        "ECDSA" => ("ECDSA", Purpose::Sign),
        "Ed25519" => ("EdDSA", Purpose::Sign),
        "RSA-OAEP" => ("RSA", Purpose::Encrypt),
        "ECDH" => ("ECDH", Purpose::Kex),
        "X25519" => ("X25519", Purpose::Kex),
        "AES-GCM" => ("AES", Purpose::None),
        "HMAC" => ("HMAC", Purpose::None),
        _ => return None,
    })
}

/// Curves of the @noble packages.
fn noble(curve: &str) -> Option<Use> {
    Some(match curve {
        "x25519" => ("X25519", Purpose::Kex),
        "x448" => ("X448", Purpose::Kex),
        "ed25519" | "ed448" => ("EdDSA", Purpose::Sign),
        "secp256k1" | "schnorr" | "p256" | "p384" | "p521" => ("ECDSA", Purpose::Sign),
        _ => return None,
    })
}

/// What a local name stands for.
#[derive(Clone)]
struct Import {
    module: String,
    /// The name inside the module, or None for the whole module.
    member: Option<String>,
}

struct Scan<'t> {
    file: &'t str,
    source: &'t str,
    imports: HashMap<&'t str, Import>,
    found: Vec<Finding>,
}

/// The findings, and whether every part of the file could be parsed.
pub fn scan(file: &str, source: &str) -> (Vec<Finding>, bool) {
    let extension = file.rsplit('.').next().unwrap_or_default().to_ascii_lowercase();
    let language = match extension.as_str() {
        "ts" | "mts" | "cts" => tree_sitter_typescript::LANGUAGE_TYPESCRIPT,
        "tsx" => tree_sitter_typescript::LANGUAGE_TSX,
        _ => tree_sitter_javascript::LANGUAGE,
    };
    let Some(tree) = parse(language.into(), source) else {
        return (Vec::new(), false);
    };
    let root = tree.root_node();
    let mut scan = Scan { file, source, imports: HashMap::new(), found: Vec::new() };
    walk(root, |node| scan.collect_import(node));
    walk(root, |node| scan.visit(node));
    let mut found = scan.found;
    found.extend(names::embedded_keys(file, source));
    (found, !root.has_error())
}

impl<'t> Scan<'t> {
    fn text(&self, node: Node<'t>) -> &'t str {
        text(node, self.source)
    }

    fn add(&mut self, node: Node, found: Use, detail: String) {
        self.found.push(Finding::new(self.file, line(node), found, detail));
    }

    fn string(&self, node: Node<'t>) -> Option<String> {
        (node.kind() == "string").then(|| named_children(node).iter().map(|part| self.text(*part)).collect::<String>())
    }

    fn strings(&self, node: Node<'t>) -> Vec<String> {
        match node.kind() {
            "string" => self.string(node).into_iter().collect(),
            "array" => named_children(node).iter().filter_map(|n| self.string(*n)).collect(),
            // ["a", "b"] as const, and "a" satisfies T
            "as_expression" | "satisfies_expression" | "parenthesized_expression" => {
                node.named_child(0).map(|inner| self.strings(inner)).unwrap_or_default()
            }
            _ => Vec::new(),
        }
    }

    fn bind(&mut self, local: Node<'t>, module: &str, member: Option<&str>) {
        let import = Import { module: module.to_owned(), member: member.map(str::to_owned) };
        self.imports.insert(self.text(local), import);
    }

    fn collect_import(&mut self, node: Node<'t>) {
        match node.kind() {
            "import_statement" => {
                let type_only = node.child(1).is_some_and(|n| n.kind() == "type");
                let source = node.child_by_field_name("source").and_then(|n| self.string(n));
                let clause = named_children(node).into_iter().find(|n| n.kind() == "import_clause");
                let (Some(module), Some(clause), false) = (source, clause, type_only) else { return };
                let module = module.trim_start_matches("node:");
                for item in named_children(clause) {
                    match item.kind() {
                        "identifier" => self.bind(item, module, None),
                        "namespace_import" => {
                            if let Some(name) = item.named_child(0) {
                                self.bind(name, module, None);
                            }
                        }
                        "named_imports" => {
                            for specifier in named_children(item) {
                                if let Some(name) = specifier.child_by_field_name("name") {
                                    let local = specifier.child_by_field_name("alias").unwrap_or(name);
                                    self.bind(local, module, Some(self.text(name)));
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
            "variable_declarator" => {
                let (Some(name), Some(value)) = (node.child_by_field_name("name"), node.child_by_field_name("value"))
                else {
                    return;
                };
                let Some(module) = self.loaded_module(value) else { return };
                match name.kind() {
                    "identifier" => self.bind(name, &module, None),
                    "object_pattern" => {
                        for item in named_children(name) {
                            match item.kind() {
                                "shorthand_property_identifier_pattern" => {
                                    self.bind(item, &module, Some(self.text(item)));
                                }
                                "pair_pattern" => {
                                    if let (Some(key), Some(local)) =
                                        (item.child_by_field_name("key"), item.child_by_field_name("value"))
                                    {
                                        self.bind(local, &module, Some(self.text(key)));
                                    }
                                }
                                _ => {}
                            }
                        }
                    }
                    _ => {}
                }
            }
            _ => {}
        }
    }

    /// The module behind `require("x")` or `await import("x")`.
    fn loaded_module(&self, node: Node<'t>) -> Option<String> {
        let call = if node.kind() == "await_expression" { node.named_child(0)? } else { node };
        if call.kind() != "call_expression" {
            return None;
        }
        if !matches!(self.text(call.child_by_field_name("function")?), "require" | "import") {
            return None;
        }
        let module = self.string(call.child_by_field_name("arguments")?.named_child(0)?)?;
        Some(module.trim_start_matches("node:").to_owned())
    }

    /// `a.b.c` as the module `a` came from, if known, and the names that follow it.
    fn path(&self, node: Node<'t>) -> (Option<String>, Vec<String>) {
        let mut names = Vec::new();
        let mut node = node;
        while node.kind() == "member_expression" {
            let (Some(object), Some(property)) =
                (node.child_by_field_name("object"), node.child_by_field_name("property"))
            else {
                break;
            };
            names.push(self.text(property).to_owned());
            node = object;
        }
        let mut module = self.loaded_module(node);
        if node.kind() == "identifier" {
            let name = self.text(node);
            match self.imports.get(name) {
                Some(import) => {
                    module = Some(import.module.clone());
                    names.extend(import.member.clone());
                }
                None => names.push(name.to_owned()),
            }
        }
        names.reverse();
        (module, names)
    }

    fn visit(&mut self, node: Node<'t>) {
        match node.kind() {
            "call_expression" => self.visit_call(node, "function"),
            "new_expression" => self.visit_call(node, "constructor"),
            "pair" => self.visit_setting(node, "key", "value"),
            "variable_declarator" => self.visit_setting(node, "name", "value"),
            "assignment_expression" | "assignment_pattern" | "object_assignment_pattern" => {
                self.visit_setting(node, "left", "right")
            }
            "required_parameter" => self.visit_setting(node, "pattern", "value"),
            "public_field_definition" => self.visit_setting(node, "name", "value"),
            "field_definition" => self.visit_setting(node, "property", "value"),
            "member_expression" => {
                let Some(property) = node.child_by_field_name("property").map(|n| self.text(n)) else { return };
                if let Some(found) = names::jose_constant(property) {
                    let code = self.text(node).split_whitespace().collect::<String>();
                    self.add(node, found, format!("uses {code}"));
                }
            }
            _ => {}
        }
    }

    fn visit_setting(&mut self, node: Node<'t>, key: &str, value: &str) {
        let (Some(key), Some(value)) = (node.child_by_field_name(key), node.child_by_field_name(value)) else {
            return;
        };
        let name = match key.kind() {
            "string" => self.string(key),
            "member_expression" => key.child_by_field_name("property").map(|n| self.text(n).to_owned()),
            _ => Some(self.text(key).to_owned()),
        };
        for (found, detail) in names::setting(&name.unwrap_or_default(), &self.strings(value)) {
            self.add(key, found, detail);
        }
    }

    fn visit_call(&mut self, node: Node<'t>, callee: &str) {
        let Some(function) = node.child_by_field_name(callee) else { return };
        let arguments = node.child_by_field_name("arguments");
        let (module, path) = self.path(function);
        let last = path.last().map_or("", String::as_str);

        if path.iter().rev().skip(1).any(|part| part == "subtle") {
            return self.visit_web_crypto(node, arguments);
        }
        let Some(module) = module else { return };
        let first = arguments.and_then(|a| a.named_child(0)).and_then(|n| self.string(n));
        let package = module.rsplit('/').next().unwrap_or(&module).trim_end_matches(".js");

        match module.as_str() {
            "crypto" if matches!(last, "generateKeyPair" | "generateKeyPairSync") => {
                let Some(kind) = first else { return };
                if let Some(found) = names::key_type(&kind) {
                    self.add(node, found, format!("creates a key of type {kind}"));
                } else if kind.starts_with("ml-") || kind.starts_with("slh-") {
                    let algorithm = kind.to_ascii_uppercase();
                    let detail = "creates a post-quantum key";
                    self.found.push(Finding::new(self.file, line(node), (&algorithm, Purpose::None), detail));
                }
            }
            "crypto" => {
                if let Some(found) = node_call(last) {
                    self.add(node, found, format!("calls {last}"));
                }
            }
            _ if module.starts_with("@noble/curves")
                || module.starts_with("@noble/secp256k1")
                || module.starts_with("@noble/ed25519") =>
            {
                let curve = path.first().map(String::as_str).filter(|name| noble(name).is_some()).unwrap_or(package);
                if let Some(mut found) = noble(curve) {
                    if last == "getSharedSecret" {
                        found = ("ECDH", Purpose::Kex);
                    }
                    self.add(node, found, format!("calls {curve} {last}"));
                }
            }
            "tweetnacl" => match path.first().map(String::as_str) {
                Some("box") => self.add(node, ("X25519", Purpose::Kex), format!("calls nacl.{}", path.join("."))),
                Some("sign") => self.add(node, ("EdDSA", Purpose::Sign), format!("calls nacl.{}", path.join("."))),
                _ => {}
            },
            "elliptic" => self.add(node, ("EC", Purpose::Unclear), "elliptic-curve library call".into()),
            "node-rsa" => self.add(node, ("RSA", Purpose::Unclear), "node-rsa library call".into()),
            "node-forge" if path.iter().any(|part| part == "rsa") => {
                self.add(node, ("RSA", Purpose::Unclear), format!("calls forge.{}", path.join(".")));
            }
            "jose" if last == "generateKeyPair" => {
                if let Some(name) = first
                    && let Some(found) = names::jose(&name)
                {
                    self.add(node, found, format!("creates a key for {name}"));
                }
            }
            "argon2" | "bcrypt" | "bcryptjs" => {
                let detail = "password hashing";
                self.found.push(Finding::new(self.file, line(node), (&module, Purpose::None), detail));
            }
            _ => {}
        }
    }

    /// The first algorithm named in the arguments decides.
    fn visit_web_crypto(&mut self, node: Node<'t>, arguments: Option<Node<'t>>) {
        let mut first = None;
        if let Some(arguments) = arguments {
            walk(arguments, |inner| {
                if first.is_none()
                    && let Some(name) = self.string(inner)
                    && let Some(found) = web_crypto(&name)
                {
                    first = Some((found, name));
                }
            });
        }
        if let Some((found, name)) = first {
            self.add(node, found, format!("Web Crypto {name}"));
        }
    }
}
