use std::collections::BTreeSet;
use std::fs;
use std::process::{Command, Output};

use pq_triage::model::Action::{self, ChangeNow as Now, LeaveAlone as Leave, Plan};
use pq_triage::repo::{scan, scan_text};

fn check(file: &str, text: &str, want: &[(&str, Action)]) {
    let (found, _) = scan_text(file, text);
    let found: BTreeSet<_> = found.iter().map(|f| (f.algorithm.as_str(), f.action)).collect();
    assert_eq!(found, want.iter().copied().collect(), "{file}: {text}");
}

#[test]
fn python() {
    let cases: &[(&str, &[(&str, Action)])] = &[
        (
            "from cryptography.hazmat.primitives.asymmetric.ec import generate_private_key, SECP256R1\ngenerate_private_key(SECP256R1())",
            &[("EC", Plan)],
        ),
        (
            "from Crypto.PublicKey import RSA\nfrom Crypto.Cipher import PKCS1_OAEP\nk = RSA.generate(2048)\nPKCS1_OAEP.new(k)",
            &[("RSA", Now)],
        ),
        ("from Cryptodome.PublicKey import ECC\nECC.generate(curve='p256')", &[("EC", Plan)]),
        ("import jwt\nALG = 'ES384'\njwt.encode({}, k, ALG)", &[("ECDSA", Plan)]),
        ("import jwt\njwt.encode({}, k, algorithm=\"RS256\")", &[("RSA", Plan)]),
        ("import jwt\njwt.decode(t, k, algorithms=['RS256', 'HS256'])", &[("RSA", Plan), ("HMAC", Leave)]),
        ("import josepy as jose\ndef f(alg=jose.RS256): pass", &[("RSA", Plan)]),
        ("d = dict(key_type='ecdsa')", &[("ECDSA", Plan)]),
        ("S = {'ALGORITHM': 'ES256'}", &[("ECDSA", Plan)]),
        ("ctx.set_ecdh_curve('prime256v1')", &[("TLS groups", Now)]),
        ("ctx.set_groups('X25519MLKEM768:X25519')", &[("TLS groups", Leave)]),
        ("K = '-----BEGIN RSA PRIVATE KEY-----\\nMIICXAIBAAKBgQDNwqLEe9wgTXCb'", &[("RSA", Plan)]),
        ("HEADER = '-----BEGIN RSA PRIVATE KEY-----'", &[]),
        ("def generate_private_key(): pass\ngenerate_private_key()", &[]),
        ("from .rsa import newkeys\nnewkeys(512)", &[]),
        ("import paramikoextra\nparamikoextra.RSAKey()", &[]),
        ("print('RS256 is not allowed')  # rsa.encrypt(x)", &[]),
        ("BLOCKED = {'RS256', 'ES256'}", &[]),
    ];
    for (text, want) in cases {
        check("x.py", text, want);
    }
}

#[test]
fn go() {
    let cases: &[(&str, &[(&str, Action)])] = &[
        ("import \"crypto/rsa\"\nfunc f() { rsa.GenerateKey(rand.Reader, 2048) }", &[("RSA", Plan)]),
        (
            "import (\n\t\"crypto/rand\"\n\t\"crypto/rsa\"\n)\nfunc f() {\n\tk, _ := rsa.GenerateKey(rand.Reader, 2048)\n\trsa.EncryptOAEP(h, rand.Reader, &k.PublicKey, m, nil)\n}",
            &[("RSA", Now)],
        ),
        ("import \"crypto/rsa\"\nfunc f() { rsa.SignPSS(r, k, crypto.SHA256, d, nil) }", &[("RSA", Plan)]),
        ("import \"crypto/ecdsa\"\nfunc f() { ecdsa.GenerateKey(elliptic.P256(), rand.Reader) }", &[("ECDSA", Plan)]),
        ("import \"crypto/ecdh\"\nfunc f() { ecdh.P256().GenerateKey(rand.Reader) }", &[("ECDH", Now)]),
        ("import \"crypto/ecdh\"\nfunc f() { ecdh.X25519().GenerateKey(rand.Reader) }", &[("X25519", Now)]),
        ("import \"crypto/ecdh\"\nfunc f(k *ecdh.PrivateKey, p *ecdh.PublicKey) { k.ECDH(p) }", &[("ECDH", Now)]),
        ("import ed \"crypto/ed25519\"\nfunc f() { ed.Sign(k, m) }", &[("EdDSA", Plan)]),
        ("import \"golang.org/x/crypto/ed25519\"\nfunc f() { ed25519.GenerateKey(nil) }", &[("EdDSA", Plan)]),
        ("import \"crypto/mlkem\"\nfunc f() { mlkem.GenerateKey768() }", &[("ML-KEM", Leave)]),
        (
            "import \"github.com/golang-jwt/jwt/v5\"\nfunc f() { jwt.NewWithClaims(jwt.SigningMethodRS256, c) }",
            &[("RSA", Plan)],
        ),
        ("import \"github.com/golang-jwt/jwt/v5\"\nvar m = jwt.SigningMethodHS256", &[("HMAC", Leave)]),
        (
            "import \"github.com/golang-jwt/jwt/v5\"\nfunc f(t *jwt.Token) { _, ok := t.Method.(*jwt.SigningMethodECDSA) }",
            &[("ECDSA", Plan)],
        ),
        (
            "import \"github.com/golang-jwt/jwt/v5\"\nvar o = jwt.WithValidMethods([]string{\"RS256\", \"HS256\"})",
            &[("RSA", Plan), ("HMAC", Leave)],
        ),
        (
            "import \"github.com/dgrijalva/jwt-go\"\nconst signing = \"ES384\"\nvar m = jwt.GetSigningMethod(signing)",
            &[("ECDSA", Plan)],
        ),
        (
            "import \"github.com/go-jose/go-jose/v4\"\nvar k = jose.SigningKey{Algorithm: jose.PS256, Key: key}",
            &[("RSA", Plan)],
        ),
        (
            "import jose \"gopkg.in/square/go-jose.v2\"\nvar r = jose.Recipient{Algorithm: jose.RSA_OAEP, Key: key}",
            &[("RSA", Now)],
        ),
        ("import \"github.com/go-jose/go-jose/v4\"\nvar a = jose.ECDH_ES_A256KW", &[("ECDH", Now)]),
        ("import \"github.com/lestrrat-go/jwx/v3/jwa\"\nvar a = jwa.ES256()", &[("ECDSA", Plan)]),
        ("var header = map[string]any{\"alg\": \"RS256\"}", &[("RSA", Plan)]),
        ("var c = Config{Algorithm: \"ES256\"}", &[("ECDSA", Plan)]),
        ("func f() { algorithm := \"EdDSA\" }", &[("EdDSA", Plan)]),
        (
            "import \"crypto/tls\"\nvar c = &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256}}",
            &[("TLS groups", Now)],
        ),
        (
            "import \"crypto/tls\"\nvar c = &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519}}",
            &[("TLS groups", Leave)],
        ),
        (
            "import \"crypto/tls\"\nfunc f(c *tls.Config) { c.CurvePreferences = []tls.CurveID{tls.CurveP384} }",
            &[("TLS groups", Now)],
        ),
        (
            "import \"crypto/tls\"\nvar preferred = []tls.CurveID{tls.X25519}\nvar c = tls.Config{CurvePreferences: preferred}",
            &[("TLS groups", Now)],
        ),
        // Without CurvePreferences, Go picks its own groups, and those include X25519MLKEM768.
        ("import \"crypto/tls\"\nvar c = &tls.Config{MinVersion: tls.VersionTLS13}", &[]),
        ("const key = `-----BEGIN RSA PRIVATE KEY-----\nMIICXAIBAAKBgQDNwqLEe9wgTXCb`", &[("RSA", Plan)]),
        ("func GenerateKey() {}\nfunc f() { GenerateKey() }", &[]),
        ("import \"example.com/me/rsa\"\nfunc f() { rsa.GenerateKey(r, 2048) }", &[]),
        ("import \"example.com/me/jwt\"\nvar m = jwt.SigningMethodRS256", &[]),
        ("import \"crypto/ecdh\"\n// ecdh.P256()\nvar s = \"ecdh.X25519() signs with RS256\"", &[]),
        ("var blocked = []string{\"RS256\", \"ES256\"}", &[]),
    ];
    for (text, want) in cases {
        check("x.go", &format!("package a\n{text}"), want);
    }
}

#[test]
fn javascript_and_typescript() {
    let cases: &[(&str, &[(&str, Action)])] = &[
        ("const { createECDH: make } = require(\"crypto\");\nmake(\"secp384r1\");", &[("ECDH", Now)]),
        ("require('node:crypto').createECDH('secp384r1');", &[("ECDH", Now)]),
        ("async () => { const c = await import('crypto'); c.publicEncrypt(k, d); }", &[("RSA", Now)]),
        ("import crypto from \"node:crypto\";\ncrypto.generateKeyPairSync(\"ed25519\");", &[("EdDSA", Plan)]),
        ("import crypto from \"node:crypto\";\ncrypto.generateKeyPairSync(\"ml-dsa-65\");", &[("ML-DSA-65", Leave)]),
        ("import * as c from \"crypto\";\nc.createHmac(\"sha256\", k);", &[("HMAC", Leave)]),
        ("window.crypto.subtle.deriveKey({ name: \"ECDH\", public: p }, k, a, false, u);", &[("ECDH", Now)]),
        ("jwt.sign(user, key, { algorithm: \"RS256\" });", &[("RSA", Plan)]),
        ("const ids = [COSEALG.ES256];", &[("ECDSA", Plan)]),
        ("header.alg = 'ES256';", &[("ECDSA", Plan)]),
        ("function f({ alg = 'ES256', algorithms = ['RS256'] }) {}", &[("ECDSA", Plan), ("RSA", Plan)]),
        ("const k = [{ alg: 'RS256', kid: '1' }, { alg: 'ES256' }];", &[("RSA", Plan), ("ECDSA", Plan)]),
        ("import { ec as EC } from 'elliptic';\nnew EC('secp256k1');", &[("EC", Plan)]),
        ("const a = b / c; const o = { alg: \"ES256\" }; const d = e / f;", &[("ECDSA", Plan)]),
        ("const help = \"use alg: 'RS256' here\"; // alg: \"ES256\"", &[]),
        ("const r = /alg: \"RS256\"/; const s = `createECDH(\"x\")`;", &[]),
        ("function createECDH(x) {}\ncreateECDH(\"x\");", &[]),
    ];
    for (text, want) in cases {
        for file in ["x.js", "x.ts", "x.tsx"] {
            check(file, text, want);
        }
    }
    // Types describe code. They do not run.
    check("x.ts", "import type { createECDH } from 'crypto';\ntype T = { alg: 'ES256' };", &[]);
    check("x.ts", "const algorithms = ['RS256'] as const;", &[("RSA", Plan)]);
    check("x.jsx", "const a = <b alg=\"x\">RSA</b>;", &[]);
}

#[test]
fn settings() {
    let cases: &[(&str, &[(&str, Action)])] = &[
        ("ssl_ecdh_curve X25519:prime256v1;", &[("TLS groups", Now)]),
        ("ssl_ecdh_curve X25519MLKEM768:X25519;", &[("TLS groups", Leave)]),
        ("# ssl_ecdh_curve X25519;", &[]),
        ("KexAlgorithms curve25519-sha256", &[("SSH key exchange", Now)]),
        ("KexAlgorithms mlkem768x25519-sha256,curve25519-sha256", &[("SSH key exchange", Leave)]),
    ];
    for (text, want) in cases {
        check("nginx.conf", text, want);
    }
    check("main.tf", "  customer_master_key_spec = \"RSA_2048\"", &[("RSA_2048", Plan)]);
}

#[test]
fn lines_are_right_after_comments_and_templates() {
    let text = "/* a\nb */\nconst t = `x\ny`;\nimport { createECDH } from \"crypto\";\ncreateECDH(\"x\");";
    assert_eq!(scan_text("x.ts", text).0.iter().map(|f| f.line).collect::<Vec<_>>(), [6]);
    let text = "package a\nimport \"crypto/ecdh\"\n/* a\nb */\nconst t = `x\ny`\nfunc f() { ecdh.P256() }";
    assert_eq!(scan_text("x.go", text).0.iter().map(|f| f.line).collect::<Vec<_>>(), [7]);
}

#[test]
fn deep_nesting_does_not_overflow_the_stack() {
    let deep = 20_000;
    scan_text("x.py", &format!("x = {}1{}", "(".repeat(deep), ")".repeat(deep)));
    scan_text("x.js", &format!("x = {}1{}", "[".repeat(deep), "]".repeat(deep)));
    scan_text("x.go", &format!("package a\nvar x = {}1{}", "(".repeat(deep), ")".repeat(deep)));
}

#[test]
fn says_what_it_did_not_read() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("a.java"), "class A {}").unwrap();
    fs::write(dir.path().join("b.py"), "def broken(:\n\nimport jwt\njwt.encode({}, k, 'RS256')\n").unwrap();
    fs::write(dir.path().join("c.py"), [0xff, 0xfe, 0x00]).unwrap();
    fs::write(dir.path().join("e.go"), "package e\nfunc broken( {\n").unwrap();
    fs::create_dir(dir.path().join("node_modules")).unwrap();
    fs::write(dir.path().join("node_modules/d.js"), "x = {alg: 'RS256'}").unwrap();
    let report = scan(dir.path());
    assert_eq!(report.languages_not_read.get("Java"), Some(&1));
    assert_eq!(report.files_partly_read, ["b.py", "e.go"]);
    assert_eq!(report.files_failed, ["c.py: not UTF-8 text"]);
    assert_eq!(report.findings.len(), 1, "the readable part of b.py still counts");
}

fn run(arguments: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_pq-triage")).args(arguments).output().unwrap()
}

#[test]
fn exit_codes() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("a.py"), "import jwt\njwt.encode({}, k, 'RS256')").unwrap();
    let path = dir.path().to_str().unwrap();
    assert_eq!(run(&["scan", path]).status.code(), Some(0));
    assert_eq!(run(&["scan", path, "--fail-on", "change_now"]).status.code(), Some(0));
    assert_eq!(run(&["scan", path, "--fail-on", "plan"]).status.code(), Some(1));
    assert_eq!(run(&["scan", "/no/such/path"]).status.code(), Some(2));
}

#[test]
fn a_private_key_is_never_printed() {
    let secret = "MIICXAIBAAKBgQDNwqLEe9wgTXCb";
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("a.py"), format!("K = '-----BEGIN RSA PRIVATE KEY-----\\n{secret}'")).unwrap();
    fs::write(dir.path().join("k.pem"), format!("-----BEGIN RSA PRIVATE KEY-----\n{secret}\n")).unwrap();
    for format in ["text", "json"] {
        let out = run(&["scan", dir.path().to_str().unwrap(), "--format", format]);
        let out = String::from_utf8(out.stdout).unwrap();
        assert!(out.contains("private key stored in"));
        assert!(!out.contains(secret));
    }
}
