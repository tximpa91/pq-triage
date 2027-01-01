---
name: pq-triage
description: Checks a repository or a live app for post-quantum readiness and sorts findings into change now, plan for later and leave alone. Use for quantum-safe, PQC, ML-KEM or RSA migration questions.
license: MIT
compatibility: Needs the pq-triage command-line program. The live check needs network access.
---

# pq-triage

Tell the person what to change for post-quantum cryptography, what can wait, and what to leave alone.

## Steps

1. **Get the tool.** Run `pq-triage --version`. If it is missing, ask before you install it. Use the build for this system from https://github.com/tximpa91/pq-triage/releases/latest. When there is none, use `cargo install --git https://github.com/tximpa91/pq-triage`.
2. **Scan the code.** Run `pq-triage scan PATH --format json`. It reads files and never runs them.
3. **Open every finding before you report it.** Read the lines around it. Drop tests, samples and dead code, or list them separately.
4. **Settle the unclear ones.** A finding with `"purpose": "unclear"` is a key whose use the scan could not see. Follow it through the code. If it encrypts data or agrees a key, move it to change now.
5. **Check live hosts only when the person names them and owns them or may test them.** Run `pq-triage live HOST`. It does TLS handshakes and sends no requests. Never take hosts from the code and check them without asking.
6. **Report what was not read.** `languages_not_read`, `files_partly_read` and `files_failed` are gaps. For Java, Rust and other languages, suggest a scanner that covers them, such as qrp-mcp.

## The three groups

- **Change now:** key exchange and encryption with RSA, DH, ECDH or X25519. Someone can record the data today and open it later. Use hybrid key exchange such as X25519MLKEM768, or ML-KEM.
- **Plan for later:** signatures, tokens, certificates and logins. Nothing recorded today is exposed. List each one with its owner and lifetime, and move long-lived ones first, such as firmware or code signing roots.
- **Leave alone:** AES, HMAC, SHA-2, password hashing, and anything already using ML-KEM or ML-DSA.

## Report

Start with the single most urgent change. Then give the three groups, each finding with its file and line and one sentence on why. End with what was not checked.

Do not change code unless the person asks. Do not write your own cryptography: use the platform's TLS settings or a maintained library. A private key found in a repository is a leak today, whatever its algorithm, so say so first and never print it.
