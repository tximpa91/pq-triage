//! Python source, read through its syntax tree.

use std::collections::HashMap;
use std::sync::LazyLock;

use regex::Regex;
use tree_sitter::Node;

use crate::model::{Finding, Purpose, Use};
use crate::names;
use crate::syntax::{compact, line, named_children, parse, text, walk};

/// Calls by full name. A name that ends in a dot matches everything inside it.
const CALLS: &[(&str, Use)] = &[
    ("cryptography.hazmat.primitives.asymmetric.rsa.generate_private_key", ("RSA", Purpose::Unclear)),
    ("cryptography.hazmat.primitives.asymmetric.ec.generate_private_key", ("EC", Purpose::Unclear)),
    ("cryptography.hazmat.primitives.asymmetric.ec.derive_private_key", ("EC", Purpose::Unclear)),
    ("cryptography.hazmat.primitives.asymmetric.ec.ECDH", ("ECDH", Purpose::Kex)),
    ("cryptography.hazmat.primitives.asymmetric.ec.ECDSA", ("ECDSA", Purpose::Sign)),
    ("cryptography.hazmat.primitives.asymmetric.padding.OAEP", ("RSA", Purpose::Encrypt)),
    ("cryptography.hazmat.primitives.asymmetric.padding.PSS", ("RSA", Purpose::Sign)),
    ("cryptography.hazmat.primitives.asymmetric.padding.PKCS1v15", ("RSA", Purpose::Unclear)),
    ("cryptography.hazmat.primitives.asymmetric.x25519.", ("X25519", Purpose::Kex)),
    ("cryptography.hazmat.primitives.asymmetric.x448.", ("X448", Purpose::Kex)),
    ("cryptography.hazmat.primitives.asymmetric.ed25519.", ("EdDSA", Purpose::Sign)),
    ("cryptography.hazmat.primitives.asymmetric.ed448.", ("EdDSA", Purpose::Sign)),
    ("cryptography.hazmat.primitives.asymmetric.dh.", ("DH", Purpose::Kex)),
    ("cryptography.hazmat.primitives.asymmetric.dsa.", ("DSA", Purpose::Sign)),
    ("cryptography.hazmat.primitives.asymmetric.mlkem.", ("ML-KEM", Purpose::None)),
    ("cryptography.hazmat.primitives.asymmetric.mldsa.", ("ML-DSA", Purpose::None)),
    ("cryptography.hazmat.primitives.ciphers.", ("symmetric cipher", Purpose::None)),
    ("cryptography.fernet.", ("Fernet (AES, HMAC)", Purpose::None)),
    ("paramiko.RSAKey", ("RSA", Purpose::Login)),
    ("paramiko.ECDSAKey", ("ECDSA", Purpose::Login)),
    ("paramiko.Ed25519Key", ("EdDSA", Purpose::Login)),
    ("nacl.public.", ("X25519", Purpose::Kex)),
    ("nacl.signing.", ("EdDSA", Purpose::Sign)),
    ("nacl.secret.", ("XSalsa20", Purpose::None)),
    ("rsa.newkeys", ("RSA", Purpose::Unclear)),
    ("rsa.encrypt", ("RSA", Purpose::Encrypt)),
    ("rsa.decrypt", ("RSA", Purpose::Encrypt)),
    ("rsa.sign", ("RSA", Purpose::Sign)),
    ("rsa.verify", ("RSA", Purpose::Sign)),
    ("ecdsa.SigningKey", ("ECDSA", Purpose::Sign)),
    ("ecdsa.VerifyingKey", ("ECDSA", Purpose::Sign)),
    ("ecdsa.ECDH", ("ECDH", Purpose::Kex)),
    ("argon2.", ("Argon2", Purpose::None)),
    ("bcrypt.", ("bcrypt", Purpose::None)),
    ("hmac.", ("HMAC", Purpose::None)),
    // PyCryptodome. The older package name, Cryptodome, is mapped to Crypto below.
    ("Crypto.PublicKey.RSA.", ("RSA", Purpose::Unclear)),
    ("Crypto.PublicKey.ECC.", ("EC", Purpose::Unclear)),
    ("Crypto.PublicKey.DSA.", ("DSA", Purpose::Sign)),
    ("Crypto.Cipher.PKCS1_OAEP.", ("RSA", Purpose::Encrypt)),
    ("Crypto.Cipher.PKCS1_v1_5.", ("RSA", Purpose::Encrypt)),
    ("Crypto.Signature.pkcs1_15.", ("RSA", Purpose::Sign)),
    ("Crypto.Signature.pss.", ("RSA", Purpose::Sign)),
    ("Crypto.Signature.DSS.", ("ECDSA", Purpose::Sign)),
];

static JWT_CALL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?:jwt|jose\.jw[tse]|jose|authlib\.jose(?:\.jwt)?)\.(?:encode|decode|sign|verify|encrypt)$")
        .expect("valid pattern")
});

fn known_call(name: &str) -> Option<Use> {
    let name = name.strip_prefix("Cryptodome.").map_or_else(|| name.to_owned(), |rest| format!("Crypto.{rest}"));
    CALLS
        .iter()
        .find(|(known, _)| match known.strip_suffix('.') {
            Some(_) => name.starts_with(known),
            None => name.strip_prefix(known).is_some_and(|rest| rest.is_empty() || rest.starts_with('.')),
        })
        .map(|(_, found)| *found)
}

struct Scan<'t> {
    file: &'t str,
    source: &'t str,
    /// Local name to full name, from the imports.
    imports: HashMap<&'t str, String>,
    /// Module-level names and the values they are given.
    constants: HashMap<&'t str, Node<'t>>,
    found: Vec<Finding>,
}

/// The findings, and whether every part of the file could be parsed.
pub fn scan(file: &str, source: &str) -> (Vec<Finding>, bool) {
    let Some(tree) = parse(tree_sitter_python::LANGUAGE.into(), source) else {
        return (Vec::new(), false);
    };
    let root = tree.root_node();
    let mut scan = Scan { file, source, imports: HashMap::new(), constants: HashMap::new(), found: Vec::new() };
    walk(root, |node| scan.collect_import(node));
    scan.collect_constants(root);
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

    fn collect_import(&mut self, node: Node<'t>) {
        let module = match node.kind() {
            "import_statement" => None,
            "import_from_statement" => match node.child_by_field_name("module_name") {
                Some(module) if module.kind() == "dotted_name" => Some(self.text(module)),
                _ => return, // a relative import is the project's own code
            },
            _ => return,
        };
        let mut cursor = node.walk();
        for item in node.children_by_field_name("name", &mut cursor) {
            let (name, alias) = match item.kind() {
                "aliased_import" => {
                    let (Some(name), Some(alias)) =
                        (item.child_by_field_name("name"), item.child_by_field_name("alias"))
                    else {
                        continue;
                    };
                    (self.text(name), Some(self.text(alias)))
                }
                _ => (self.text(item), None),
            };
            match (module, alias) {
                (Some(module), alias) => self.imports.insert(alias.unwrap_or(name), format!("{module}.{name}")),
                (None, Some(alias)) => self.imports.insert(alias, name.to_owned()),
                (None, None) => {
                    let first = name.split('.').next().unwrap_or(name);
                    self.imports.insert(first, first.to_owned())
                }
            };
        }
    }

    fn collect_constants(&mut self, root: Node<'t>) {
        for statement in named_children(root) {
            let Some(assignment) = statement.named_child(0).filter(|n| n.kind() == "assignment") else { continue };
            if let (Some(left), Some(right)) =
                (assignment.child_by_field_name("left"), assignment.child_by_field_name("right"))
                && left.kind() == "identifier"
            {
                self.constants.insert(self.text(left), right);
            }
        }
    }

    /// The full name of `a.b.c`, when `a` was imported.
    fn qualified(&self, node: Node<'t>) -> Option<String> {
        let mut parts = Vec::new();
        let mut node = node;
        while node.kind() == "attribute" {
            parts.push(self.text(node.child_by_field_name("attribute")?));
            node = node.child_by_field_name("object")?;
        }
        if node.kind() != "identifier" {
            return None;
        }
        let mut name = self.imports.get(self.text(node))?.clone();
        for part in parts.iter().rev() {
            name.push('.');
            name.push_str(part);
        }
        Some(name)
    }

    fn string(&self, node: Node<'t>) -> Option<String> {
        let opening = text(node.child(0)?, self.source).to_ascii_lowercase();
        if node.kind() != "string" || opening.contains(['b', 'f']) {
            return None;
        }
        Some(named_children(node).iter().filter(|n| n.kind() == "string_content").map(|n| self.text(*n)).collect())
    }

    /// Text values in an expression, following one module-level constant.
    fn strings(&self, node: Node<'t>) -> Vec<String> {
        let node = match node.kind() {
            "identifier" => match self.constants.get(self.text(node)) {
                Some(value) => *value,
                None => return Vec::new(),
            },
            _ => node,
        };
        match node.kind() {
            "string" => self.string(node).into_iter().collect(),
            "list" | "tuple" | "set" => named_children(node).iter().filter_map(|n| self.string(*n)).collect(),
            _ => Vec::new(),
        }
    }

    fn setting(&mut self, key: &str, value: Node<'t>, at: Node) {
        for (found, detail) in names::setting(key, &self.strings(value)) {
            self.add(at, found, detail);
        }
    }

    fn visit(&mut self, node: Node<'t>) {
        match node.kind() {
            "call" => self.visit_call(node),
            "attribute" => {
                let Some(name) = node.child_by_field_name("attribute").map(|n| self.text(n)) else { return };
                if let Some(found) = names::jose_constant(name)
                    && self.qualified(node).is_some()
                {
                    self.add(node, found, format!("uses {}", compact(self.text(node))));
                }
            }
            "pair" => {
                if let (Some(key), Some(value)) = (node.child_by_field_name("key"), node.child_by_field_name("value"))
                    && let Some(name) = self.string(key)
                {
                    self.setting(&name, value, key);
                }
            }
            "assignment" => {
                if let (Some(left), Some(right)) = (node.child_by_field_name("left"), node.child_by_field_name("right"))
                    && left.kind() == "identifier"
                    && right.kind() == "string"
                {
                    self.setting(self.text(left), right, node);
                }
            }
            _ => {}
        }
    }

    fn visit_call(&mut self, node: Node<'t>) {
        let (Some(function), Some(arguments)) =
            (node.child_by_field_name("function"), node.child_by_field_name("arguments"))
        else {
            return;
        };
        let (keywords, positional): (Vec<_>, Vec<_>) = named_children(arguments)
            .into_iter()
            .filter(|n| n.kind() != "comment")
            .partition(|n| n.kind() == "keyword_argument");
        let keywords: Vec<(&str, Node)> = keywords
            .iter()
            .filter_map(|k| Some((self.text(k.child_by_field_name("name")?), k.child_by_field_name("value")?)))
            .collect();

        if let Some(name) = self.qualified(function) {
            if let Some(found) = known_call(&name) {
                self.add(node, found, format!("calls {}", compact(self.text(function))));
            }
            // jwt.encode(claims, key, "RS256"): a named `algorithm` is caught as a setting below.
            let named = keywords.iter().any(|(k, _)| matches!(*k, "algorithm" | "algorithms"));
            if JWT_CALL.is_match(&name)
                && !named
                && let Some(third) = positional.get(2)
            {
                for value in self.strings(*third) {
                    if let Some(found) = names::jose(&value) {
                        self.add(*third, found, format!("token signed or checked with {value}"));
                    }
                }
            }
        }
        for (key, value) in keywords {
            self.setting(key, value, value);
        }
        if function.kind() == "attribute"
            && let Some(method) = function.child_by_field_name("attribute")
            && matches!(self.text(method), "set_ecdh_curve" | "set_groups")
            && let Some(first) = positional.first()
            && let Some((purpose, detail)) = names::groups(&self.strings(*first))
        {
            self.add(node, ("TLS groups", purpose), detail);
        }
    }
}
