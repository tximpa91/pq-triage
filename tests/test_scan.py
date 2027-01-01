import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import pq_triage as pq  # noqa: E402


def actions(scanner, text, name="x"):
    return {(f.algorithm, f.action) for f in pq.settle_purpose(scanner(name, text))}


PY = [
    ("from cryptography.hazmat.primitives.asymmetric.ec import generate_private_key, SECP256R1\ngenerate_private_key(SECP256R1())",
     {("EC", pq.PLAN)}),
    ("from Crypto.PublicKey import RSA\nfrom Crypto.Cipher import PKCS1_OAEP\nk = RSA.generate(2048)\nPKCS1_OAEP.new(k)",
     {("RSA", pq.NOW)}),
    ("import jwt\nALG = 'ES384'\njwt.encode({}, k, ALG)", {("ECDSA", pq.PLAN)}),
    ("import jwt\njwt.decode(t, k, algorithms=['RS256', 'HS256'])", {("RSA", pq.PLAN), ("HMAC", pq.LEAVE)}),
    ("import josepy as jose\ndef f(alg=jose.RS256): pass", {("RSA", pq.PLAN)}),
    ("d = dict(key_type='ecdsa')", {("ECDSA", pq.PLAN)}),
    ("K = '-----BEGIN RSA PRIVATE KEY-----\\nMIICXAIBAAKBgQDNwqLEe9wgTXCb'", {("RSA", pq.PLAN)}),
    ("HEADER = '-----BEGIN RSA PRIVATE KEY-----'", set()),
    ("def generate_private_key(): pass\ngenerate_private_key()", set()),
    ("print('RS256 is not allowed')  # rsa.encrypt(x)", set()),
]
JS = [
    ('const { createECDH: make } = require("crypto");\nmake("secp384r1");', {("ECDH", pq.NOW)}),
    ('import crypto from "node:crypto";\ncrypto.generateKeyPairSync("ed25519");', {("EdDSA", pq.PLAN)}),
    ('import * as c from "crypto";\nc.createHmac("sha256", k);', {("HMAC", pq.LEAVE)}),
    ('await window.crypto.subtle.deriveKey({ name: "ECDH", public: p }, k, a, false, u);', {("ECDH", pq.NOW)}),
    ('jwt.sign(user, key, { algorithm: "RS256" });', {("RSA", pq.PLAN)}),
    ('const ids = [COSEALG.ES256];', {("ECDSA", pq.PLAN)}),
    ('const help = "use alg: \'RS256\' here"; // alg: "ES256"', set()),
    ('const r = /alg: "RS256"/; const s = `createECDH("x")`;', set()),
    ('const a = b / c; const o = { alg: "ES256" }; const d = e / f;', {("ECDSA", pq.PLAN)}),
    ('function createECDH(x) {}\ncreateECDH("x");', set()),
]
CONF = [
    ("ssl_ecdh_curve X25519:prime256v1;", {("TLS groups", pq.NOW)}),
    ("ssl_ecdh_curve X25519MLKEM768:X25519;", {("TLS groups", pq.LEAVE)}),
    ("# ssl_ecdh_curve X25519;", set()),
    ("KexAlgorithms curve25519-sha256", {("SSH key exchange", pq.NOW)}),
    ("KexAlgorithms mlkem768x25519-sha256,curve25519-sha256", {("SSH key exchange", pq.LEAVE)}),
]


@pytest.mark.parametrize("text,want", PY)
def test_python(text, want):
    assert actions(pq.scan_python, text) == want


@pytest.mark.parametrize("text,want", JS)
def test_script(text, want):
    assert actions(pq.scan_script, text) == want


@pytest.mark.parametrize("text,want", CONF)
def test_config(text, want):
    assert actions(pq.scan_config, text, "nginx.conf") == want


def test_line_numbers_survive_comments_and_templates():
    text = '/* a\nb */\nconst t = `x\ny`;\nimport { createECDH } from "crypto";\ncreateECDH("x");'
    assert [f.line for f in pq.scan_script("x.ts", text)] == [6]


def test_repo_says_what_it_did_not_read(tmp_path):
    (tmp_path / "a.go").write_text("package a")
    (tmp_path / "b.py").write_text("def broken(:")
    report = pq.scan_repo(tmp_path)
    assert report["languages_not_read"] == {"Go": 1}
    assert report["files_failed"] == ["b.py: SyntaxError"]


def test_exit_codes(tmp_path, capsys):
    (tmp_path / "a.py").write_text("import jwt\njwt.encode({}, k, 'RS256')")
    assert pq.main(["scan", str(tmp_path), "--fail-on", "change_now"]) == 0
    assert pq.main(["scan", str(tmp_path), "--fail-on", "plan"]) == 1


def test_private_key_is_never_printed(tmp_path, capsys):
    secret = "MIICXAIBAAKBgQDNwqLEe9wgTXCb"
    (tmp_path / "a.py").write_text(f"K = '-----BEGIN RSA PRIVATE KEY-----\\n{secret}'")
    (tmp_path / "k.pem").write_text(f"-----BEGIN RSA PRIVATE KEY-----\n{secret}\n")
    for form in ("text", "json"):
        pq.main(["scan", str(tmp_path), "--format", form])
        assert secret not in capsys.readouterr().out
