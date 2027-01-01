# pq-triage

Post-quantum scanners give you a long list. pq-triage tells you which items matter now, which can wait, and which to leave alone.

```
$ pq-triage scan path/to/repo
Read 3 files.

CHANGE NOW (2)
  Use hybrid key exchange (X25519MLKEM768 in TLS, ML-KEM elsewhere).
    deploy/nginx.conf:12  TLS groups, allows only classical groups: X25519
    src/pairing.ts:5  ECDH, calls createECDH

PLAN FOR LATER (1)
  List it with its owner and lifetime. Move to ML-DSA when your libraries and partners support it.
    src/tokens.py:10  RSA, token signed or checked with RS256

LEAVE ALONE (4)
  HMAC: 3
  symmetric cipher: 1
```

## Install

Download the build for your system from the [latest release](https://github.com/tximpa91/pq-triage/releases/latest). There are builds for Mac, Linux and Windows. Unpack it and put `pq-triage` somewhere on your `PATH`.

A Mac may block the first run, because the build is not signed by Apple. Allow it once with `xattr -d com.apple.quarantine pq-triage`.

Or build it yourself. You need [Rust](https://rustup.rs) 1.90 or later and a C compiler.

```bash
cargo install --git https://github.com/tximpa91/pq-triage
```

## Use

```bash
pq-triage scan path/to/repo
pq-triage live example.com              # only hosts you own or may test
pq-triage scan . --format json
pq-triage scan . --fail-on change_now   # exit 1 in CI
```

On a Mac you can also clone this repo and double-click `check.command`. It asks for a website or a folder and saves the answer in `last-result.txt`.

[SKILL.md](SKILL.md) turns it into an agent skill. Copy that file to `.claude/skills/pq-triage/`. It tells the agent to read each finding before reporting it.

## Why three groups

Data encrypted with RSA or ECDH today can be recorded and opened once a large quantum computer exists. That makes key exchange and encryption urgent. A signature only has to hold while someone still checks it, so tokens, certificates and logins can be planned. AES, HMAC and password hashes do not need replacing for this.

## What it reads

- **Python, JavaScript, TypeScript and Go**, through their syntax trees, so comments, names and text do not trigger it
- **nginx, Apache, SSH and Terraform** settings, and private keys left in files
- **Live TLS**: which key exchange the server picks, and the certificate key type

In Go it knows `crypto/rsa`, `ecdsa`, `ecdh`, `ed25519` and `mlkem`, the golang-jwt, go-jose and jwx token packages, and `CurvePreferences` in a `tls.Config`.

The live check opens three connections. Two send a ClientHello with an empty key share, so a TLS 1.3 server has to answer with the group it wants. The third completes a handshake to read the certificate. It never sends a request.

## What it does not do

- It does not read Java, Rust or other languages yet. It counts those files and says so. [qrp-mcp](https://github.com/StanimirTenev/qrp-mcp) covers more and scored very well in [pqc-bench](https://github.com/tximpa91/pqc-bench).
- It does not read dependencies or public keys, or follow a value from one file to another.
- It does not show what a load balancer or CDN does for traffic it forwards to your servers. Check the origin as a separate host.
- A clean result means these checks found nothing. It is not proof of safety.

## Tests

```bash
cargo test
```

The live tests start real TLS servers on your machine, including one that accepts only post-quantum key exchange.

MIT licence.
