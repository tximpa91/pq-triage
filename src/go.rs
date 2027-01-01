//! Go source, read through its syntax tree.

use std::collections::HashMap;
use std::sync::LazyLock;

use regex::Regex;
use tree_sitter::Node;

use crate::model::{Finding, Purpose, Use};
use crate::names;
use crate::syntax::{compact, line, named_children, parse, text, walk};

/// Functions of the standard library, by import path and name.
fn known_call(package: &str, name: &str) -> Option<Use> {
    Some(match package {
        "crypto/rsa" if name.starts_with("Encrypt") || name.starts_with("Decrypt") => ("RSA", Purpose::Encrypt),
        "crypto/rsa" if name.starts_with("Sign") || name.starts_with("Verify") => ("RSA", Purpose::Sign),
        "crypto/rsa" if name.starts_with("Generate") => ("RSA", Purpose::Unclear),
        "crypto/ecdsa" => ("ECDSA", Purpose::Sign),
        "crypto/ecdh" if name == "X25519" => ("X25519", Purpose::Kex),
        "crypto/ecdh" => ("ECDH", Purpose::Kex),
        "crypto/ed25519" | "golang.org/x/crypto/ed25519" => ("EdDSA", Purpose::Sign),
        "crypto/mlkem" => ("ML-KEM", Purpose::None),
        _ => return None,
    })
}

/// Packages that sign, check or encrypt tokens: golang-jwt and the packages it replaced, go-jose and jwx.
static JOSE_PACKAGE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"^(?:github\.com/(?:golang-jwt/jwt|dgrijalva/jwt-go|form3tech-oss/jwt-go|go-jose/go-jose|square/go-jose|lestrrat-go/jwx)|gopkg\.in/(?:go-jose/go-jose|square/go-jose|dgrijalva/jwt-go))(?:[/.]v\d+)?(?:/\w+)?$",
    )
    .expect("valid pattern")
});

/// Names inside those packages, such as `jwt.SigningMethodRS256`, `jose.RSA_OAEP` and `jwa.ES256`.
fn jose_name(name: &str) -> Option<Use> {
    match name.strip_prefix("SigningMethod") {
        // The types behind golang-jwt's methods, as in `token.Method.(*jwt.SigningMethodRSA)`.
        Some("RSA" | "RSAPSS") => Some(("RSA", Purpose::Sign)),
        Some("ECDSA") => Some(("ECDSA", Purpose::Sign)),
        Some("HMAC") => Some(("HMAC", Purpose::None)),
        Some(algorithm) => names::jose(algorithm),
        None if name.starts_with("ECDH_ES") => Some(("ECDH", Purpose::Kex)),
        None => names::jose(name).or_else(|| names::jose(&name.replace('_', "-"))),
    }
}

/// The name a package has when the import does not give it one: the last part of its path,
/// without a version, and without the `go-` or `-go` that repository names add.
fn package_name(path: &str) -> &str {
    let is_number = |text: &str| !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit());
    let mut parts = path.rsplit('/');
    let mut name = parts.next().unwrap_or(path);
    if name.strip_prefix('v').is_some_and(is_number) {
        name = parts.next().unwrap_or(name); // github.com/golang-jwt/jwt/v5
    }
    if let Some((bare, version)) = name.rsplit_once(".v")
        && is_number(version)
    {
        name = bare; // gopkg.in/square/go-jose.v2
    }
    let name = name.strip_prefix("go-").unwrap_or(name);
    name.strip_suffix("-go").unwrap_or(name)
}

struct Scan<'t> {
    file: &'t str,
    source: &'t str,
    /// Local name to import path.
    imports: HashMap<&'t str, &'t str>,
    /// Package-level names and the values they are given.
    constants: HashMap<&'t str, Node<'t>>,
    found: Vec<Finding>,
}

/// The findings, and whether every part of the file could be parsed.
pub fn scan(file: &str, source: &str) -> (Vec<Finding>, bool) {
    let Some(tree) = parse(tree_sitter_go::LANGUAGE.into(), source) else {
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

/// The names and values of `a, b = 1, 2`, in pairs. Nothing for `a, b = f()`.
fn pairs<'t>(names: Vec<Node<'t>>, values: Option<Node<'t>>) -> Vec<(Node<'t>, Node<'t>)> {
    let values = values.map(named_children).unwrap_or_default();
    if names.len() == values.len() { names.into_iter().zip(values).collect() } else { Vec::new() }
}

/// The pairs of a `const` or `var` line.
fn spec_pairs<'t>(spec: Node<'t>) -> Vec<(Node<'t>, Node<'t>)> {
    let mut cursor = spec.walk();
    let names = spec.children_by_field_name("name", &mut cursor).collect();
    pairs(names, spec.child_by_field_name("value"))
}

impl<'t> Scan<'t> {
    fn text(&self, node: Node<'t>) -> &'t str {
        text(node, self.source)
    }

    fn add(&mut self, node: Node, found: Use, detail: String) {
        self.found.push(Finding::new(self.file, line(node), found, detail));
    }

    fn collect_import(&mut self, node: Node<'t>) {
        if node.kind() != "import_spec" {
            return;
        }
        let Some(path) = node.child_by_field_name("path").and_then(|n| n.named_child(0)) else { return };
        let path = self.text(path);
        let local = match node.child_by_field_name("name") {
            Some(name) if name.kind() == "package_identifier" => self.text(name),
            Some(_) => return, // `.` and `_` leave no name to follow
            None => package_name(path),
        };
        self.imports.insert(local, path);
    }

    fn collect_constants(&mut self, root: Node<'t>) {
        for declaration in named_children(root) {
            if !matches!(declaration.kind(), "const_declaration" | "var_declaration") {
                continue;
            }
            for spec in named_children(declaration) {
                let specs = if spec.kind() == "var_spec_list" { named_children(spec) } else { vec![spec] };
                for (name, value) in specs.into_iter().flat_map(spec_pairs) {
                    self.constants.insert(self.text(name), value);
                }
            }
        }
    }

    /// The import path and the name in `pkg.Name`, when `pkg` was imported.
    fn qualified(&self, node: Node<'t>) -> Option<(&'t str, &'t str)> {
        let (package, name) = match node.kind() {
            "selector_expression" => (node.child_by_field_name("operand")?, node.child_by_field_name("field")?),
            "qualified_type" => (node.child_by_field_name("package")?, node.child_by_field_name("name")?),
            _ => return None,
        };
        if !matches!(package.kind(), "identifier" | "package_identifier") {
            return None;
        }
        Some((self.imports.get(self.text(package))?, self.text(name)))
    }

    /// The value behind a package-level name. Any other expression stands for itself.
    fn resolve(&self, node: Node<'t>) -> Node<'t> {
        match node.kind() {
            "identifier" => self.constants.get(self.text(node)).copied().unwrap_or(node),
            _ => node,
        }
    }

    fn string(&self, node: Node<'t>) -> Option<String> {
        matches!(node.kind(), "interpreted_string_literal" | "raw_string_literal")
            .then(|| named_children(node).iter().map(|part| self.text(*part)).collect())
    }

    /// The values in `[]T{a, b}`. A map or a struct has keys, and gives none.
    fn elements(&self, node: Node<'t>) -> Vec<Node<'t>> {
        let Some(body) = node.child_by_field_name("body").filter(|_| node.kind() == "composite_literal") else {
            return Vec::new();
        };
        named_children(body).iter().filter(|n| n.kind() == "literal_element").filter_map(|n| n.named_child(0)).collect()
    }

    /// Text values in an expression, following one package-level name.
    fn strings(&self, node: Node<'t>) -> Vec<String> {
        let node = self.resolve(node);
        match self.string(node) {
            Some(value) => vec![value],
            None => self.elements(node).into_iter().filter_map(|n| self.string(n)).collect(),
        }
    }

    /// The groups in a list such as `[]tls.CurveID{tls.X25519, tls.CurveP256}`.
    /// Nothing when one of them is not a name from crypto/tls, because the list cannot be judged then.
    fn curves(&self, node: Node<'t>) -> Vec<String> {
        let curve = |n: Node<'t>| match self.qualified(n)? {
            ("crypto/tls", name) => Some(name.strip_prefix("Curve").unwrap_or(name).to_owned()),
            _ => None,
        };
        self.elements(self.resolve(node)).into_iter().map(curve).collect::<Option<_>>().unwrap_or_default()
    }

    fn setting(&mut self, key: &str, value: Node<'t>, at: Node) {
        let mut values = self.strings(value);
        values.extend(self.curves(value));
        for (found, detail) in names::setting(key, &values) {
            self.add(at, found, detail);
        }
    }

    /// `name = value`, `c.Name = value` and `Name: value`.
    fn settings(&mut self, pairs: Vec<(Node<'t>, Node<'t>)>) {
        for (key, value) in pairs {
            let name = match key.kind() {
                "identifier" => Some(self.text(key).to_owned()),
                "selector_expression" => key.child_by_field_name("field").map(|n| self.text(n).to_owned()),
                _ => self.string(key),
            };
            if let Some(name) = name {
                self.setting(&name, value, key);
            }
        }
    }

    fn visit(&mut self, node: Node<'t>) {
        match node.kind() {
            "call_expression" => self.visit_call(node),
            "selector_expression" | "qualified_type" => {
                if let Some((package, name)) = self.qualified(node)
                    && JOSE_PACKAGE.is_match(package)
                    && let Some(found) = jose_name(name)
                {
                    self.add(node, found, format!("uses {}", compact(self.text(node))));
                }
            }
            "keyed_element" => {
                let inner = |field| node.child_by_field_name(field).and_then(|n: Node<'t>| n.named_child(0));
                if let (Some(key), Some(value)) = (inner("key"), inner("value")) {
                    self.settings(vec![(key, value)]);
                }
            }
            "const_spec" | "var_spec" => self.settings(spec_pairs(node)),
            "short_var_declaration" | "assignment_statement" => {
                let names = node.child_by_field_name("left").map(named_children).unwrap_or_default();
                self.settings(pairs(names, node.child_by_field_name("right")));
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
        let Some((package, name)) = self.qualified(function) else {
            // A key's own method, as in `mine.ECDH(theirs)`. The key can come from anywhere,
            // so the import is the only sign that this is key exchange.
            if function.child_by_field_name("field").is_some_and(|field| self.text(field) == "ECDH")
                && self.imports.values().any(|path| *path == "crypto/ecdh")
            {
                self.add(node, ("ECDH", Purpose::Kex), format!("calls {}", compact(self.text(function))));
            }
            return;
        };
        if let Some(found) = known_call(package, name) {
            self.add(node, found, format!("calls {}", compact(self.text(function))));
        }
        // jwt.GetSigningMethod("RS256") and jwt.WithValidMethods([]string{"RS256"})
        if JOSE_PACKAGE.is_match(package) {
            for argument in named_children(arguments) {
                for value in self.strings(argument) {
                    if let Some(found) = names::jose(&value) {
                        self.add(argument, found, format!("token signed or checked with {value}"));
                    }
                }
            }
        }
    }
}
