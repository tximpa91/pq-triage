---
name: pq-triage
description: Checks a repository or a live app for post-quantum readiness and sorts findings into change now, plan for later and leave alone. Use for quantum-safe, PQC, ML-KEM or RSA migration questions.
---

# pq-triage

Tell the person what to change for post-quantum cryptography, what can wait, and what to leave alone.

## Steps

1. **Scan the code.** Run `python3 pq_triage.py scan PATH --format json` from this skill's folder. It reads files and never runs them.
2. **Open every finding before you report it.** Read the lines around it. Drop tests, samples and dead code, or list them separately.
3. **Settle the unclear ones.** A finding with `"purpose": "unclear"` is a key whose use the scan could not see. Follow it through the code. If it encrypts data or agrees a key, move it to change now.
4. **Check live hosts only when the person names them and owns them or may test them.** Run `python3 pq_triage.py live HOST`. It does TLS handshakes and sends no requests. Never take hosts from the code and check them without asking.
5. **Report what was not read.** `languages_not_read` and `files_failed` are gaps. For Go, Java, Rust and other languages, suggest a scanner that covers them, such as qrp-mcp.

## The three groups

- **Change now:** key exchange and encryption with RSA, DH, ECDH or X25519. Someone can record the data today and open it later. Use hybrid key exchange such as X25519MLKEM768, or ML-KEM.
- **Plan for later:** signatures, tokens, certificates and logins. Nothing recorded today is exposed. List each one with its owner and lifetime, and move long-lived ones first, such as firmware or code signing roots.
- **Leave alone:** AES, HMAC, SHA-2, password hashing, and anything already using ML-KEM or ML-DSA.

## Report

Start with the single most urgent change. Then give the three groups, each finding with its file and line and one sentence on why. End with what was not checked.

Do not change code unless the person asks. Do not write your own cryptography: use the platform's TLS settings or a maintained library. A private key found in a repository is a leak today, whatever its algorithm, so say so first and never print it.
