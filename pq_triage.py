#!/usr/bin/env python3
"""pq-triage: what to change for post-quantum cryptography, and what to leave alone.

    python3 pq_triage.py scan path/to/repo
    python3 pq_triage.py live example.com api.example.com:8443

Every result lands in one of three groups:
    change_now   key exchange and encryption: data recorded today can be opened later
    plan         signatures and logins: safe until a quantum computer exists
    leave_alone  symmetric encryption, hashes, passwords and post-quantum algorithms

`scan` reads files and never runs them. `live` does TLS handshakes only. Nothing is
sent anywhere else. Standard library only, Python 3.9+.
"""
from __future__ import annotations

import argparse
import ast
import json
import os
import re
import secrets
import socket
import ssl
import struct
import sys
from dataclasses import asdict, dataclass
from pathlib import Path

__version__ = "0.1.0"
NOW, PLAN, LEAVE = "change_now", "plan", "leave_alone"
ORDER = {NOW: 0, PLAN: 1, LEAVE: 2}

FIX = {
    "kex": "Use hybrid key exchange (X25519MLKEM768 in TLS, ML-KEM elsewhere).",
    "encrypt": "Wrap keys with ML-KEM, or with a symmetric key held in a key service. Then re-encrypt what must stay secret.",
    "sign": "List it with its owner and lifetime. Move to ML-DSA when your libraries and partners support it.",
    "login": "List it. Follow your SSH and identity vendors for post-quantum login keys.",
    "unclear": "Check what this key does. If it encrypts or agrees keys, treat it as change now.",
    "none": "No post-quantum change needed.",
}


@dataclass(frozen=True)
class Finding:
    file: str
    line: int
    algorithm: str
    action: str
    purpose: str
    detail: str

    @property
    def fix(self) -> str:
        return FIX[self.purpose]


def purpose_action(purpose: str) -> str:
    return {"kex": NOW, "encrypt": NOW, "none": LEAVE}.get(purpose, PLAN)


# --- shared algorithm names ---------------------------------------------------

JOSE = {**{f"{p}{n}": ("RSA", "sign") for p in ("RS", "PS") for n in (256, 384, 512)},
        "ES256": ("ECDSA", "sign"), "ES384": ("ECDSA", "sign"), "ES512": ("ECDSA", "sign"),
        "ES256K": ("ECDSA", "sign"), "EdDSA": ("EdDSA", "sign"), "Ed25519": ("EdDSA", "sign"),
        "RSA1_5": ("RSA", "encrypt"), "RSA-OAEP": ("RSA", "encrypt"), "RSA-OAEP-256": ("RSA", "encrypt"),
        "ECDH-ES": ("ECDH", "kex"), "ECDH-ES+A128KW": ("ECDH", "kex"), "ECDH-ES+A256KW": ("ECDH", "kex"),
        "HS256": ("HMAC", "none"), "HS384": ("HMAC", "none"), "HS512": ("HMAC", "none"),
        "ML-DSA-44": ("ML-DSA", "none"), "ML-DSA-65": ("ML-DSA", "none"), "ML-DSA-87": ("ML-DSA", "none")}
WEBCRYPTO = {"RSASSA-PKCS1-v1_5": ("RSA", "sign"), "RSA-PSS": ("RSA", "sign"), "ECDSA": ("ECDSA", "sign"),
             "Ed25519": ("EdDSA", "sign"), "RSA-OAEP": ("RSA", "encrypt"), "ECDH": ("ECDH", "kex"),
             "X25519": ("X25519", "kex"), "AES-GCM": ("AES", "none"), "HMAC": ("HMAC", "none")}
KEYTYPE = {"rsa": ("RSA", "unclear"), "rsa-pss": ("RSA", "sign"), "ec": ("EC", "unclear"), "dsa": ("DSA", "sign"),
           "dh": ("DH", "kex"), "x25519": ("X25519", "kex"), "x448": ("X448", "kex"),
           "ecdsa": ("ECDSA", "sign"), "ed25519": ("EdDSA", "sign"), "ed448": ("EdDSA", "sign")}
ALG_KEY = re.compile(r"(?:^|_)(?:alg|algorithms?)$", re.I)
KEYTYPE_KEY = re.compile(r"(?:^|_)key_?type$", re.I)
EMBEDDED_KEY = re.compile(r"-----BEGIN (RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----(?:\\[rn]|\s)*[A-Za-z0-9+/]{20}")
CURVE_KEY = re.compile(r"^(?:tls_?)?(?:groups|curves|ecdh_?curve|curve_?preferences)$", re.I)
CLASSIC_GROUP = re.compile(r"^(?:x25519|x448|p-?(?:256|384|521)|prime256v1|secp(?:256|384|521)r1|ffdhe\d+)$", re.I)


def group_verdict(names: list[str]) -> tuple[str, str] | None:
    """Judge a TLS group list: (purpose, detail), or None when it is not one."""
    names = [n.strip().lstrip("?*") for raw in names for n in re.split(r"[:,/\s]+", raw) if n.strip()]
    if any("mlkem" in n.lower() for n in names):
        return "none", "offers post-quantum key exchange"
    if names and all(CLASSIC_GROUP.match(n) for n in names):
        return "kex", "allows only classical groups: " + ", ".join(names)
    return None


def embedded_keys(file: str, text: str) -> list[Finding]:
    """Private keys pasted into source code. Only the line is reported, never the key."""
    return [Finding(file, text.count("\n", 0, m.start()) + 1, (m.group(1) or "asymmetric").strip(), PLAN, "unclear",
                    "private key stored in the source code") for m in EMBEDDED_KEY.finditer(text)]


# --- Python -------------------------------------------------------------------

_ASYM = "cryptography.hazmat.primitives.asymmetric."
PY_CALLS: list[tuple[str, str, str]] = [  # (qualified name prefix, algorithm, purpose)
    (_ASYM + "rsa.generate_private_key", "RSA", "unclear"),
    (_ASYM + "ec.generate_private_key", "EC", "unclear"),
    (_ASYM + "ec.derive_private_key", "EC", "unclear"),
    (_ASYM + "ec.ECDH", "ECDH", "kex"),
    (_ASYM + "ec.ECDSA", "ECDSA", "sign"),
    (_ASYM + "padding.OAEP", "RSA", "encrypt"),
    (_ASYM + "padding.PSS", "RSA", "sign"),
    (_ASYM + "padding.PKCS1v15", "RSA", "unclear"),
    (_ASYM + "x25519.", "X25519", "kex"), (_ASYM + "x448.", "X448", "kex"),
    (_ASYM + "ed25519.", "EdDSA", "sign"), (_ASYM + "ed448.", "EdDSA", "sign"),
    (_ASYM + "dh.", "DH", "kex"), (_ASYM + "dsa.", "DSA", "sign"),
    (_ASYM + "mlkem.", "ML-KEM", "none"), (_ASYM + "mldsa.", "ML-DSA", "none"),
    ("cryptography.hazmat.primitives.ciphers.", "symmetric cipher", "none"),
    ("cryptography.fernet.", "Fernet (AES, HMAC)", "none"),
    ("paramiko.RSAKey", "RSA", "login"), ("paramiko.ECDSAKey", "ECDSA", "login"),
    ("paramiko.Ed25519Key", "EdDSA", "login"),
    ("nacl.public.", "X25519", "kex"), ("nacl.signing.", "EdDSA", "sign"), ("nacl.secret.", "XSalsa20", "none"),
    ("rsa.newkeys", "RSA", "unclear"), ("rsa.encrypt", "RSA", "encrypt"), ("rsa.decrypt", "RSA", "encrypt"),
    ("rsa.sign", "RSA", "sign"), ("rsa.verify", "RSA", "sign"),
    ("ecdsa.SigningKey", "ECDSA", "sign"), ("ecdsa.VerifyingKey", "ECDSA", "sign"), ("ecdsa.ECDH", "ECDH", "kex"),
    ("argon2.", "Argon2", "none"), ("bcrypt.", "bcrypt", "none"), ("hmac.", "HMAC", "none"),
    *[(f"{pkg}.PublicKey.RSA.", "RSA", "unclear") for pkg in ("Crypto", "Cryptodome")],
    *[(f"{pkg}.PublicKey.ECC.", "EC", "unclear") for pkg in ("Crypto", "Cryptodome")],
    *[(f"{pkg}.PublicKey.DSA.", "DSA", "sign") for pkg in ("Crypto", "Cryptodome")],
    *[(f"{pkg}.Cipher.PKCS1_OAEP.", "RSA", "encrypt") for pkg in ("Crypto", "Cryptodome")],
    *[(f"{pkg}.Cipher.PKCS1_v1_5.", "RSA", "encrypt") for pkg in ("Crypto", "Cryptodome")],
    *[(f"{pkg}.Signature.pkcs1_15.", "RSA", "sign") for pkg in ("Crypto", "Cryptodome")],
    *[(f"{pkg}.Signature.pss.", "RSA", "sign") for pkg in ("Crypto", "Cryptodome")],
    *[(f"{pkg}.Signature.DSS.", "ECDSA", "sign") for pkg in ("Crypto", "Cryptodome")],
]
PY_JWT = re.compile(r"^(?:jwt|jose\.jw[tse]|jose|authlib\.jose(?:\.jwt)?)\.(?:encode|decode|sign|verify|encrypt)$")


class PythonScan(ast.NodeVisitor):
    def __init__(self, file: str, tree: ast.Module):
        self.file, self.found = file, []
        self.names: dict[str, str] = {}
        self.consts: dict[str, ast.expr] = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for a in node.names:
                    self.names[a.asname or a.name.split(".")[0]] = a.name if a.asname else a.name.split(".")[0]
            elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
                for a in node.names:
                    self.names[a.asname or a.name] = f"{node.module}.{a.name}"
        for node in tree.body:
            if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
                self.consts[node.targets[0].id] = node.value
        self.visit(tree)

    def add(self, node, algorithm, purpose, detail):
        self.found.append(Finding(self.file, node.lineno, algorithm, purpose_action(purpose), purpose, detail))

    def qualified(self, node) -> str | None:
        parts = []
        while isinstance(node, ast.Attribute):
            parts.append(node.attr)
            node = node.value
        if isinstance(node, ast.Name) and node.id in self.names:
            return ".".join([self.names[node.id], *reversed(parts)])
        return None

    def strings(self, node) -> list[tuple[str, ast.expr]]:
        """String values in an expression, following one module-level constant."""
        if isinstance(node, ast.Name):
            node = self.consts.get(node.id)
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return [(node.value, node)]
        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            return [(e.value, e) for e in node.elts if isinstance(e, ast.Constant) and isinstance(e.value, str)]
        return []

    def jose(self, value, where, detail):
        for text, _ in self.strings(value):
            if text in JOSE:
                self.add(where, *JOSE[text], f"{detail} {text}")

    def setting(self, key: str, value, where):
        if ALG_KEY.search(key):
            self.jose(value, where, "setting selects")
        elif KEYTYPE_KEY.search(key):
            for text, _ in self.strings(value):
                if text.lower() in KEYTYPE:
                    self.add(where, *KEYTYPE[text.lower()], f"setting selects key type {text}")
        elif CURVE_KEY.match(key):
            verdict = group_verdict([t for t, _ in self.strings(value)])
            if verdict:
                self.add(where, "TLS groups", *verdict)

    def visit_Call(self, node):
        name = self.qualified(node.func)
        if name:
            for prefix, algorithm, purpose in PY_CALLS:
                if name == prefix or name.startswith(prefix if prefix.endswith(".") else prefix + "."):
                    self.add(node, algorithm, purpose, f"calls {ast.unparse(node.func)}")
                    break
            if PY_JWT.match(name):
                args = [k.value for k in node.keywords if k.arg in ("algorithm", "algorithms", "header")]
                for value in args or node.args[2:3]:
                    self.jose(value, value, "token signed or checked with")
        for k in node.keywords:
            if k.arg:
                self.setting(k.arg, k.value, k.value)
        if isinstance(node.func, ast.Attribute) and node.func.attr in ("set_ecdh_curve", "set_groups") and node.args:
            verdict = group_verdict([t for t, _ in self.strings(node.args[0])])
            if verdict:
                self.add(node, "TLS groups", *verdict)
        self.generic_visit(node)

    def visit_Attribute(self, node):
        if node.attr in JOSE and JOSE[node.attr][1] != "none" and self.qualified(node):
            self.add(node, *JOSE[node.attr], f"uses {ast.unparse(node)}")
        self.generic_visit(node)

    def visit_Dict(self, node):
        for key, value in zip(node.keys, node.values):
            if isinstance(key, ast.Constant) and isinstance(key.value, str):
                self.setting(key.value, value, key)
        self.generic_visit(node)

    def visit_Assign(self, node):
        for target in node.targets:
            if isinstance(target, ast.Name) and isinstance(node.value, ast.Constant):
                self.setting(target.id, node.value, node)
        self.generic_visit(node)


def scan_python(file: str, text: str) -> list[Finding]:
    return PythonScan(file, ast.parse(text)).found + embedded_keys(file, text)


# --- JavaScript and TypeScript ------------------------------------------------

_JS_TOKEN = re.compile(
    r"//[^\n]*|/\*.*?\*/"                                   # comments
    r"|\"(?:\\.|[^\"\\\n])*\"|'(?:\\.|[^'\\\n])*'"          # strings
    r"|`(?:\\.|[^`\\])*`"                                   # template strings
    r"|(?:(?<=[=(,:\[!&|?{};\n])|(?<=return))\s*/(?![*/])(?:\\.|\[(?:\\.|[^\]\\\n])*\]|[^/\\\n\[])+/[a-z]*",  # regex
    re.S)
NODE_CALLS = {
    "createECDH": ("ECDH", "kex"), "createDiffieHellman": ("DH", "kex"), "createDiffieHellmanGroup": ("DH", "kex"),
    "getDiffieHellman": ("DH", "kex"), "diffieHellman": ("DH or ECDH", "kex"),
    "publicEncrypt": ("RSA", "encrypt"), "privateDecrypt": ("RSA", "encrypt"),
    "createSign": ("RSA or ECDSA", "sign"), "createVerify": ("RSA or ECDSA", "sign"),
    "createCipheriv": ("symmetric cipher", "none"), "createHmac": ("HMAC", "none"),
    "scrypt": ("scrypt", "none"), "scryptSync": ("scrypt", "none"),
    "encapsulate": ("ML-KEM", "none"),
}
NOBLE = {"x25519": ("X25519", "kex"), "x448": ("X448", "kex"), "ed25519": ("EdDSA", "sign"), "ed448": ("EdDSA", "sign"),
         **{c: ("ECDSA", "sign") for c in ("secp256k1", "schnorr", "p256", "p384", "p521")}}


class ScriptScan:
    def __init__(self, file: str, text: str):
        self.file, self.found = file, []

        def blank(m, keep_strings):
            t = m.group()
            if t[0] in "\"'`":
                return t if keep_strings else t[0] + re.sub(r"[^\n]", " ", t[1:-1]) + t[-1]
            return re.sub(r"[^\n]", " ", t)
        # Same length as the source, so positions match in all three.
        self.code = _JS_TOKEN.sub(lambda m: blank(m, False), text)   # no comments, no string contents
        self.text = _JS_TOKEN.sub(lambda m: blank(m, True), text)    # no comments
        self.starts = [0] + [m.end() for m in re.finditer("\n", text)]
        self.named, self.whole = {}, {}
        self.imports()
        self.run()

    def line(self, pos: int) -> int:
        import bisect
        return bisect.bisect_right(self.starts, pos)

    def add(self, pos, algorithm, purpose, detail):
        self.found.append(Finding(self.file, self.line(pos), algorithm, purpose_action(purpose), purpose, detail))

    def imports(self):
        spec = r"[\"']([^\"']+)[\"']"
        for m in re.finditer(r"import\s+(?!type\b)([^;\"']+?)\s+from\s+" + spec, self.text):
            clause, module = m.groups()
            self.bind(clause, module, r"\s+as\s+")
        for m in re.finditer(r"(?:const|let|var)\s+(\{[^}]+\}|[\w$]+)\s*=\s*require\(\s*" + spec + r"\s*\)", self.text):
            self.bind(m.group(1), m.group(2), r"\s*:\s*")

    def bind(self, clause, module, rename):
        braces = re.search(r"\{([^}]*)\}", clause)
        if braces:
            for item in braces.group(1).split(","):
                pair = re.split(rename, item.strip())
                if pair[0] and not pair[0].startswith("type "):
                    self.named[pair[-1].strip()] = (module, pair[0].strip())
        rest = re.sub(r"\{[^}]*\}", "", clause)
        for name in re.findall(r"(?:\*\s+as\s+)?([\w$]+)", rest):
            if name not in ("as", "type"):
                self.whole[name] = module

    def args(self, open_paren: int) -> str:
        depth = 0
        for i in range(open_paren, min(len(self.code), open_paren + 4000)):
            depth += (self.code[i] in "([{") - (self.code[i] in ")]}")
            if depth == 0:
                return self.text[open_paren + 1:i]
        return ""

    def calls(self):
        for m in re.finditer(r"(?<![\w$.])([\w$]+(?:\s*\??\.\s*[\w$]+)*)\s*(?:<[^<>()]*>)?\(", self.code):
            yield re.sub(r"[\s?]", "", m.group(1)), m.start(1), self.args(m.end() - 1)

    def run(self):
        for name, pos, args in self.calls():
            head, *tail = name.split(".")
            module, member = self.named.get(head, (self.whole.get(head), None))
            if module:
                module = module.removeprefix("node:")
            path = ([member] if member else []) + tail
            if module == "crypto" and path:
                self.node_crypto(path[-1], pos, args, "subtle" in path)
            elif "subtle" in tail or (head == "subtle" and tail):
                self.web_crypto(pos, args)
            elif module:
                self.package(module, path, pos, args)
        self.settings()

    def node_crypto(self, call, pos, args, subtle):
        if subtle:
            return self.web_crypto(pos, args)
        if call in ("generateKeyPair", "generateKeyPairSync"):
            kind = re.match(r"\s*[\"']([\w-]+)[\"']", args)
            if kind and kind.group(1) in KEYTYPE:
                self.add(pos, *KEYTYPE[kind.group(1)], f"creates a key of type {kind.group(1)}")
            elif kind and kind.group(1).startswith(("ml-", "slh-")):
                self.add(pos, kind.group(1).upper(), "none", "creates a post-quantum key")
        elif call in NODE_CALLS:
            self.add(pos, *NODE_CALLS[call], f"calls {call}")
        elif call in ("sign", "verify"):
            self.add(pos, "RSA, ECDSA or EdDSA", "sign", f"calls crypto.{call}")

    def web_crypto(self, pos, args):
        for m in re.finditer(r"[\"']([\w-]+)[\"']", args):
            if m.group(1) in WEBCRYPTO:
                return self.add(pos, *WEBCRYPTO[m.group(1)], f"Web Crypto {m.group(1)}")

    def package(self, module, path, pos, args):
        call = ".".join(path)
        leaf = module.rsplit("/", 1)[-1].removesuffix(".js")
        if module.startswith(("@noble/curves", "@noble/secp256k1", "@noble/ed25519")):
            curve = path[0] if path and path[0] in NOBLE else leaf
            if curve in NOBLE:
                algorithm, purpose = NOBLE[curve]
                if path and path[-1] == "getSharedSecret":
                    algorithm, purpose = "ECDH", "kex"
                self.add(pos, algorithm, purpose, f"calls {curve} {path[-1] if path else ''}".strip())
        elif module == "tweetnacl":
            if call.startswith("box") and call != "box":
                self.add(pos, "X25519", "kex", f"calls nacl.{call}")
            elif call == "box":
                self.add(pos, "X25519", "kex", "calls nacl.box")
            elif call.startswith("sign"):
                self.add(pos, "EdDSA", "sign", f"calls nacl.{call}")
        elif module == "elliptic":
            self.add(pos, "EC", "unclear", "elliptic-curve library call")
        elif module == "node-rsa":
            self.add(pos, "RSA", "unclear", "node-rsa library call")
        elif module == "node-forge" and "rsa" in path:
            self.add(pos, "RSA", "unclear", f"calls forge.{call}")
        elif module == "jose" and path and path[-1] == "generateKeyPair":
            m = re.match(r"\s*[\"']([\w+-]+)[\"']", args)
            if m and m.group(1) in JOSE:
                self.add(pos, *JOSE[m.group(1)], f"creates a key for {m.group(1)}")
        elif module in ("argon2", "bcrypt", "bcryptjs"):
            self.add(pos, module, "none", "password hashing")

    def settings(self):
        for m in re.finditer(r"[\w$]+\.((?:RS|PS|ES)(?:256|384|512)|ES256K|EdDSA)(?![\w$])", self.code):
            self.add(m.start(), *JOSE[m.group(1)], f"uses {m.group()}")
        value = r"\s*[:=]\s*(\[[^\]]*\]|[\"'][^\"'\n]*[\"'])"
        for m in re.finditer(r"(?<![\w$])[\"']?([\w$]+)[\"']?" + value, self.text):
            key, raw = m.groups()
            if self.code[m.start(1)] == " " and not re.match(r"[\"']", self.text[m.start()]):
                continue  # the key is words inside a longer string
            values = re.findall(r"[\"']([^\"']+)[\"']", raw)
            if ALG_KEY.search(key):
                for v in values:
                    if v in JOSE:
                        self.add(m.start(1), *JOSE[v], f"setting selects {v}")
            elif CURVE_KEY.match(key):
                verdict = group_verdict(values)
                if verdict:
                    self.add(m.start(1), "TLS groups", *verdict)


def scan_script(file: str, text: str) -> list[Finding]:
    return ScriptScan(file, text).found + embedded_keys(file, text)


# --- configuration files ------------------------------------------------------

PEM = re.compile(r"-----BEGIN (RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----")


def scan_config(file: str, text: str) -> list[Finding]:
    found = []
    for number, line in enumerate(text.splitlines(), 1):
        def add(algorithm, purpose, detail):
            found.append(Finding(file, number, algorithm, purpose_action(purpose), purpose, detail))
        if PEM.search(line):
            add((PEM.search(line).group(1) or "asymmetric").strip(), "unclear", "private key stored in the repository")
        bare = re.split(r"(?:^|\s)#", line, maxsplit=1)[0]
        m = re.search(r"\b(?:ssl_ecdh_curve|SSLOpenSSLConfCmd\s+(?:Groups|Curves)|ssl_conf_command\s+(?:Groups|Curves))\s+([^;\s]+)", bare)
        if m and (verdict := group_verdict([m.group(1)])):
            add("TLS groups", *verdict)
        m = re.match(r"\s*KexAlgorithms\s+(\S+)", bare, re.I)
        if m:
            if re.search(r"mlkem|sntrup", m.group(1)):
                add("SSH key exchange", "none", "offers post-quantum key exchange")
            else:
                add("SSH key exchange", "kex", "allows only classical key exchange")
        m = re.search(r"\b(?:customer_master_key_spec|key_spec|key_algorithm|algorithm)\s*=\s*\"((?:RSA|ECC|EC|ECDSA)[\w-]*)\"", bare)
        if m and file.endswith(".tf"):
            add(m.group(1), "unclear", "Terraform creates an asymmetric key")
    return found


# --- repository walk ----------------------------------------------------------

SKIP_DIRS = {".git", "node_modules", "dist", "build", ".venv", "venv", "__pycache__", "vendor", ".next", "coverage", ".tox"}
SCRIPT = {".js", ".mjs", ".cjs", ".jsx", ".ts", ".mts", ".cts", ".tsx"}
CONFIG = {".conf", ".cnf", ".tf", ".pem", ".key", ".env"}
CONFIG_NAMES = {"sshd_config", "ssh_config"}
UNREAD = {".go": "Go", ".java": "Java", ".kt": "Kotlin", ".rs": "Rust", ".rb": "Ruby", ".php": "PHP", ".cs": "C#",
          ".c": "C", ".cc": "C++", ".cpp": "C++", ".swift": "Swift", ".scala": "Scala"}
MAX_BYTES = 2_000_000


def settle_purpose(found: list[Finding]) -> list[Finding]:
    """A bare RSA or EC key says nothing about its use. Borrow it from the same file."""
    family = {"RSA": "RSA", "EC": "EC", "ECDSA": "EC", "ECDH": "EC"}
    uses: dict[str, set] = {}
    for f in found:
        if f.purpose not in ("unclear", "none"):
            uses.setdefault(family.get(f.algorithm, f.algorithm), set()).add(f.purpose)
    out = []
    for f in found:
        seen = uses.get(family.get(f.algorithm, ""), set())
        if f.purpose == "unclear" and seen:
            best = next(p for p in ("encrypt", "kex", "sign", "login") if p in seen)
            f = Finding(f.file, f.line, f.algorithm, purpose_action(best), best, f.detail)
        out.append(f)
    return out


def scan_repo(root: Path) -> dict:
    findings, unread, failed, read = [], {}, [], 0
    if root.is_file():
        files, base = [root], root.parent
    else:
        base, files = root, []
        for folder, dirs, names in os.walk(root):
            dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
            files += [Path(folder) / n for n in sorted(names)]
    for path in files:
        suffix = path.suffix.lower()
        if suffix in UNREAD:
            unread[UNREAD[suffix]] = unread.get(UNREAD[suffix], 0) + 1
            continue
        scanner = (scan_python if suffix == ".py" else scan_script if suffix in SCRIPT
                   else scan_config if suffix in CONFIG or path.name in CONFIG_NAMES or path.name.startswith(".env") else None)
        if not scanner or path.is_symlink():
            continue
        name = path.relative_to(base).as_posix()
        try:
            if path.stat().st_size > MAX_BYTES:
                failed.append(f"{name}: larger than 2 MB")
                continue
            found = scanner(name, path.read_text(encoding="utf-8"))
        except (SyntaxError, ValueError, RecursionError, OSError) as error:
            failed.append(f"{name}: {type(error).__name__}")
            continue
        read += 1
        findings += settle_purpose(found)
    unique = {(f.file, f.line, f.algorithm, f.action): f for f in findings}
    ordered = sorted(unique.values(), key=lambda f: (ORDER[f.action], f.purpose != "unclear", f.file, f.line))
    return dict(tool="pq-triage", version=__version__, files_read=read, languages_not_read=unread,
                files_failed=failed, findings=[{**asdict(f), "fix": f.fix} for f in ordered])


# --- live TLS check -----------------------------------------------------------

GROUPS = {0x11EC: "X25519MLKEM768", 0x11EB: "SecP256r1MLKEM768", 0x11ED: "SecP384r1MLKEM1024",
          0x001D: "X25519", 0x0017: "P-256", 0x0018: "P-384"}
HYBRID, CLASSIC = [0x11EC, 0x11EB, 0x11ED], [0x001D, 0x0017, 0x0018]
RETRY = bytes.fromhex("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c")


def client_hello(host: str, groups: list[int]) -> bytes:
    """A TLS 1.3 ClientHello with no key share. The server must answer with the group it wants."""
    def ext(kind, body):
        return struct.pack("!HH", kind, len(body)) + body

    def vec(body, size="!H"):
        return struct.pack(size, len(body)) + body
    sni = b""
    if not re.fullmatch(r"[\d.]+|.*:.*", host):
        sni = ext(0, vec(b"\x00" + vec(host.encode("idna"))))
    extensions = sni + b"".join([
        ext(10, vec(b"".join(struct.pack("!H", g) for g in groups))),
        ext(13, vec(bytes.fromhex("0403050306030807080808040805080604010501060109040905"))),
        ext(43, vec(b"\x03\x04", "!B")),
        ext(51, vec(b"")),
        ext(45, vec(b"\x01", "!B")),
        ext(16, vec(vec(b"h2", "!B") + vec(b"http/1.1", "!B"))),
    ])
    body = (b"\x03\x03" + secrets.token_bytes(32) + vec(secrets.token_bytes(32), "!B")
            + vec(bytes.fromhex("130113021303")) + b"\x01\x00" + vec(extensions))
    hello = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + vec(hello)


def read_exact(sock, size: int) -> bytes:
    data = b""
    while len(data) < size:
        part = sock.recv(size - len(data))
        if not part:
            raise ConnectionError("connection closed")
        data += part
    return data


def chosen_group(host: str, port: int, groups: list[int], timeout: float) -> str | None:
    """The group the server picks from `groups`, or None when it refuses them all."""
    with socket.create_connection((host, port), timeout=timeout) as sock:
        sock.settimeout(timeout)
        sock.sendall(client_hello(host, groups))
        kind, _, size = struct.unpack("!BHH", read_exact(sock, 5))
        body = read_exact(sock, size)
    if kind == 21:
        return None
    if kind != 22 or body[0] != 2:
        raise ConnectionError("the answer is not TLS")
    if body[6:38] != RETRY:
        return None  # an older TLS version: it cannot do post-quantum key exchange
    pos = 38 + 1 + body[38] + 3
    end = pos + 2 + struct.unpack_from("!H", body, pos)[0]
    pos += 2
    while pos < end:
        kind, size = struct.unpack_from("!HH", body, pos)
        if kind == 51:
            group = struct.unpack_from("!H", body, pos + 4)[0]
            return GROUPS.get(group, hex(group))
        pos += 4 + size
    return None


def certificate_key(host: str, port: int, timeout: float) -> str:
    """Key type in the server certificate. The certificate is read, not trusted."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    with socket.create_connection((host, port), timeout=timeout) as raw:
        with context.wrap_socket(raw, server_hostname=host) as tls:
            der = tls.getpeercert(binary_form=True) or b""
    return spki_algorithm(der)


def der_item(data: bytes, pos: int) -> tuple[int, int, int]:
    """(tag, content start, content end) of the DER item at pos."""
    size, start = data[pos + 1], pos + 2
    if size & 0x80:
        count = size & 0x7F
        size, start = int.from_bytes(data[start:start + count], "big"), start + count
    return data[pos], start, start + size


def spki_algorithm(der: bytes) -> str:
    _, pos, _ = der_item(der, 0)          # Certificate
    _, pos, _ = der_item(der, pos)        # TBSCertificate
    if der[pos] == 0xA0:
        pos = der_item(der, pos)[2]       # version
    for _ in range(5):                    # serial, signature, issuer, validity, subject
        pos = der_item(der, pos)[2]
    _, pos, _ = der_item(der, pos)        # SubjectPublicKeyInfo
    _, pos, _ = der_item(der, pos)        # AlgorithmIdentifier
    _, start, end = der_item(der, pos)
    names = {"2a864886f70d010101": "RSA", "2a8648ce3d0201": "ECDSA", "2b6570": "Ed25519",
             "608648016503040311": "ML-DSA-44", "608648016503040312": "ML-DSA-65", "608648016503040313": "ML-DSA-87"}
    return names.get(der[start:end].hex(), "unknown")


def check_live(target: str, timeout: float = 8) -> dict:
    target = re.sub(r"^https?://", "", target).split("/")[0]
    host, _, port = target.partition(":")
    result = dict(target=target, findings=[], error=None)

    def add(algorithm, purpose, detail):
        result["findings"].append(dict(algorithm=algorithm, action=purpose_action(purpose), purpose=purpose,
                                       detail=detail, fix=FIX[purpose]))
    try:
        number = int(port or 443)
        strong = chosen_group(host, number, HYBRID, timeout)
        usual = chosen_group(host, number, HYBRID[:1] + CLASSIC, timeout)
        if not strong:
            add("TLS key exchange", "kex", f"no post-quantum group accepted, server chose {usual or 'no TLS 1.3 group'}")
        elif usual and "MLKEM" in usual:
            add("TLS key exchange", "none", f"uses {usual} when the client offers it")
        else:
            add("TLS key exchange", "kex", f"supports {strong} but prefers {usual}")
        key = certificate_key(host, number, timeout)
        add(f"{key} certificate", "none" if key.startswith("ML-DSA") else "sign", "server certificate key")
    except (OSError, ValueError, struct.error, IndexError, UnicodeError) as error:
        result["error"] = f"{type(error).__name__}: {error}"
    return result


# --- output -------------------------------------------------------------------

TITLES = {NOW: "CHANGE NOW", PLAN: "PLAN FOR LATER", LEAVE: "LEAVE ALONE"}


def show_scan(report: dict) -> str:
    out = [f"Read {report['files_read']} files."]
    for action, title in TITLES.items():
        group = [f for f in report["findings"] if f["action"] == action]
        out += ["", f"{title} ({len(group)})"]
        if action == LEAVE:
            counts: dict[str, int] = {}
            for f in group:
                counts[f["algorithm"]] = counts.get(f["algorithm"], 0) + 1
            out += [f"  {name}: {n}" for name, n in sorted(counts.items())]
            continue
        for purpose in FIX:
            same = [f for f in group if f["purpose"] == purpose]
            if same:
                out.append(f"  {FIX[purpose]}")
                out += [f"    {f['file']}:{f['line']}  {f['algorithm']}, {f['detail']}" for f in same]
    if report["languages_not_read"]:
        out += ["", "NOT READ: " + ", ".join(f"{n} {lang} files" for lang, n in sorted(report["languages_not_read"].items()))]
    if report["files_failed"]:
        out += ["", "COULD NOT READ:"] + [f"  {f}" for f in report["files_failed"]]
    return "\n".join(out)


def show_live(results: list[dict]) -> str:
    out = []
    for r in results:
        out.append(r["target"])
        if r["error"]:
            out.append(f"  could not check: {r['error']}")
        for f in r["findings"]:
            out.append(f"  {TITLES[f['action']]}: {f['algorithm']}, {f['detail']}")
            if f["action"] != LEAVE:
                out.append(f"    {f['fix']}")
    return "\n".join(out)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="pq-triage", description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--version", action="version", version=__version__)
    commands = parser.add_subparsers(dest="command", required=True)
    scan = commands.add_parser("scan", help="read a repository")
    scan.add_argument("path", type=Path)
    live = commands.add_parser("live", help="check TLS on hosts you own or may test")
    live.add_argument("host", nargs="+")
    live.add_argument("--timeout", type=float, default=8)
    for sub in (scan, live):
        sub.add_argument("--format", choices=["text", "json"], default="text")
        sub.add_argument("--fail-on", choices=["never", NOW, PLAN], default="never", help="exit 1 at this group or a more urgent one")
    args = parser.parse_args(argv)
    if args.command == "scan":
        if not args.path.exists():
            parser.error(f"no such path: {args.path}")
        report = scan_repo(args.path)
        findings, text, failed = report["findings"], show_scan(report), False
    else:
        results = [check_live(h, args.timeout) for h in args.host]
        report = dict(tool="pq-triage", version=__version__, hosts=results)
        findings, text = [f for r in results for f in r["findings"]], show_live(results)
        failed = any(r["error"] for r in results)
    print(json.dumps(report, indent=2) if args.format == "json" else text)
    if args.fail_on != "never" and any(ORDER[f["action"]] <= ORDER[args.fail_on] for f in findings):
        return 1
    return 2 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
