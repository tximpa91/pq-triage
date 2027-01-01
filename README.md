# pq-triage

Post-quantum scanners give you a long list. pq-triage tells you which items matter now, which can wait, and which to leave alone.

```
$ pq-triage scan shop
Read 4 files.

CHANGE NOW (4)
  Use hybrid key exchange (X25519MLKEM768 in TLS, ML-KEM elsewhere).
    cmd/server.go:22  TLS groups, allows only classical groups: X25519, P256
    deploy/nginx.conf:4  TLS groups, allows only classical groups: X25519, prime256v1
    web/pairing.ts:4  ECDH, calls createECDH
  Wrap keys with ML-KEM, or with a symmetric key held in a key service. Then re-encrypt what must stay secret.
    cmd/server.go:14  RSA, calls rsa.EncryptOAEP

PLAN FOR LATER (1)
  List it with its owner and lifetime. Move to ML-DSA when your libraries and partners support it.
    api/tokens.py:5  RSA, setting selects RS256

LEAVE ALONE (2)
  HMAC: 2

NOT READ: 1 Java files
```

A scan reads your code and never runs it. Nothing is sent anywhere.

It is a command-line program. It also comes as a [skill for coding agents](#use-it-as-an-agent-skill), which tells the agent how to run it and how to check what it finds.

## Install

### Download

Get the file for your system from the [latest release](https://github.com/tximpa91/pq-triage/releases/latest).

| System | File |
| --- | --- |
| Mac with Apple silicon | `pq-triage-<version>-macos-arm64.tar.gz` |
| Mac with Intel | `pq-triage-<version>-macos-x64.tar.gz` |
| Linux, x86-64 | `pq-triage-<version>-linux-x64.tar.gz` |
| Linux, ARM | `pq-triage-<version>-linux-arm64.tar.gz` |
| Windows | `pq-triage-<version>-windows-x64.zip` |

On a Mac or Linux, unpack it and move the program to a folder on your `PATH`:

```bash
tar -xzf pq-triage-*-macos-arm64.tar.gz
sudo mv pq-triage-*-macos-arm64/pq-triage /usr/local/bin/
pq-triage --version
```

A Mac may block the first run, because the build is not signed by Apple. Allow it once:

```bash
xattr -d com.apple.quarantine /usr/local/bin/pq-triage
```

On Windows, unpack the zip and run `pq-triage.exe` from that folder in a terminal.

The Linux builds need glibc 2.35 or later, which Ubuntu 22.04 and Debian 12 have. On an older system, build from source. Each release also has a `SHA256SUMS` file, so you can check a download with `sha256sum -c SHA256SUMS --ignore-missing`.

### Build from source

You need [Rust](https://rustup.rs) 1.90 or later and a C compiler.

```bash
cargo install --git https://github.com/tximpa91/pq-triage
```

## Use

```bash
pq-triage scan path/to/repo             # a folder, or one file
pq-triage live example.com              # only hosts you own or may test
pq-triage scan . --format json
pq-triage scan . --fail-on change_now   # exit 1 in CI
```

## Use it as an agent skill

This repo also holds one skill for coding agents, in [skills/pq-triage](skills/pq-triage/SKILL.md). It is written in the [Agent Skills](https://agentskills.io) format, which Claude Code, Cursor, Codex, Antigravity, Gemini CLI, GitHub Copilot and many other agents read.

The skill tells the agent to run the scan, open each finding and read the code around it before reporting, settle the unclear ones, and say what was not read.

The skill runs the `pq-triage` program, so [install](#install) that too. When it is missing, the agent asks before it installs anything.

### Any agent

With Node.js, run this in your project. It asks which agents to install for:

```
npx skills add tximpa91/pq-triage
```

Or name the agents, and add `-g` to install for all your projects:

```
npx skills add tximpa91/pq-triage -a cursor -a codex -a antigravity
```

With the GitHub CLI:

```
gh skill install tximpa91/pq-triage pq-triage --agent cursor
```

Use `--agent codex`, `--agent antigravity` or another name from `gh skill install --help`, and `--scope user` to install for all your projects.

### By hand

A skill is a folder with a `SKILL.md` file. Copy `skills/pq-triage` to the place your agent reads:

| Agent | In one project | For all your projects |
| --- | --- | --- |
| Cursor | `.agents/skills/pq-triage/` | `~/.cursor/skills/pq-triage/` |
| Codex | `.agents/skills/pq-triage/` | `~/.agents/skills/pq-triage/` |
| Antigravity | `.agents/skills/pq-triage/` | `~/.gemini/config/skills/pq-triage/` |
| Claude Code | `.claude/skills/pq-triage/` | `~/.claude/skills/pq-triage/` |

Most other agents read `.agents/skills/` as well.

### As a plugin

The repo is also a plugin for the agents that install plugins from GitHub.

Claude Code:

```
/plugin install pq-triage --marketplace tximpa91/pq-triage
```

Before Claude Code 2.1.275, use two steps:

```
/plugin marketplace add tximpa91/pq-triage
/plugin install pq-triage@tximpa91
```

Codex:

```
codex plugin marketplace add tximpa91/pq-triage
codex plugin add pq-triage@tximpa91
```

Antigravity:

```
agy plugin install https://github.com/tximpa91/pq-triage
```

Cursor: open Customize, choose From GitHub Repository and give `https://github.com/tximpa91/pq-triage`.

### Use it

Ask in your own words, for example "Is this repo ready for post-quantum cryptography?" You can also call the skill by name: type `/` and pick `pq-triage` in Claude Code, Cursor and Antigravity, or type `$pq-triage` in Codex.

## Examples

### Scan a project

The output at the top of this page is a scan of a small project with four source files. Each line gives the file, the line number, the algorithm and what the code does with it. The sentence above each set of lines says what to do about them.

Findings in the third group are only counted, because there is nothing to do about them.

### Check a live site

```
$ pq-triage live example.com
example.com
  LEAVE ALONE: TLS key exchange, uses X25519MLKEM768 when the client offers it
  PLAN FOR LATER: ECDSA certificate, server certificate key
    List it with its owner and lifetime. Move to ML-DSA when your libraries and partners support it.
```

This site already agrees keys in a post-quantum way. Its certificate is still classical, and that can wait.

The check opens three connections. Two send a ClientHello with an empty key share, so a TLS 1.3 server has to answer with the group it wants. The third completes a handshake to read the certificate. It never sends a request. You can name several hosts, and `--timeout` sets the seconds to wait for each connection.

### Stop a build

`--fail-on` makes the exit code 1 when something is in that group or a more urgent one. In GitHub Actions:

```yaml
jobs:
  post-quantum:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v5
      - run: cargo install --git https://github.com/tximpa91/pq-triage
      - run: pq-triage scan . --fail-on change_now
```

| Exit code | Meaning |
| --- | --- |
| 0 | The check ran, and `--fail-on` did not match. |
| 1 | Something was in that group, or in a more urgent one. |
| 2 | The path does not exist, or a live check could not finish. |

### Read the result in a program

```
$ pq-triage scan api --format json
{
  "files_failed": [],
  "files_partly_read": [],
  "files_read": 1,
  "findings": [
    {
      "action": "plan",
      "algorithm": "RSA",
      "detail": "setting selects RS256",
      "file": "tokens.py",
      "fix": "List it with its owner and lifetime. Move to ML-DSA when your libraries and partners support it.",
      "line": 5,
      "purpose": "sign"
    }
  ],
  "languages_not_read": {},
  "tool": "pq-triage",
  "version": "0.2.0"
}
```

`action` is `change_now`, `plan` or `leave_alone`. `purpose` is `kex`, `encrypt`, `sign`, `login`, `unclear` or `none`.

### Double-click on a Mac

Clone this repo and double-click `check.command`. It asks for a website or a folder and saves the answer in `last-result.txt`. It uses the installed `pq-triage`, or builds one with Rust the first time.

## How it works

1. **Walk the folder.** Folders such as `.git`, `node_modules`, `vendor` and `target` are skipped. Links are not followed.
2. **Pick a reader for each file.** Source code is parsed into a syntax tree with [tree-sitter](https://tree-sitter.github.io). Settings files are read line by line. No file is run.
3. **Follow the imports.** `rsa.EncryptOAEP` counts only when `rsa` was imported from `crypto/rsa`. A function of your own with the same name does not count, and neither does a name in a comment or in text.
4. **Work out the purpose.** Each finding gets an algorithm and a purpose. A key that is made but never visibly used is `unclear`. When the same file encrypts or signs with that algorithm, the key takes that purpose.
5. **Sort by purpose.** The purpose alone decides the group.
6. **Say what was missed.** Languages it cannot read, files it could only partly parse, and files it could not read are listed at the end.

| Purpose | Group | Examples |
| --- | --- | --- |
| Key exchange | Change now | ECDH, X25519, DH, TLS and SSH settings that allow only classical groups |
| Encryption | Change now | RSA-OAEP, RSA key wrapping |
| Signature | Plan for later | RSA, ECDSA and EdDSA signatures, tokens signed with RS256 or ES256 |
| Login | Plan for later | SSH keys |
| Unclear | Plan for later | A key whose use the scan could not see. Check it by hand. |
| None | Leave alone | AES, HMAC, password hashing, ML-KEM, ML-DSA |

Here is the Go file from the example at the top:

```go
package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"

	"github.com/golang-jwt/jwt/v5"
)

// A comment that names rsa.EncryptOAEP is not reported.
func wrap(to *rsa.PublicKey, secret []byte) ([]byte, error) {
	return rsa.EncryptOAEP(sha256.New(), rand.Reader, to, secret, nil)
}

func session(key []byte) (string, error) {
	return jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{"sub": "a"}).SignedString(key)
}

func config() *tls.Config {
	return &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256}}
}
```

- **Line 12** is a comment, so nothing is reported.
- **Line 14** encrypts with RSA. Someone who records that data today can open it later, so it is change now.
- **Line 18** signs a token with HS256. That is HMAC, so it is left alone.
- **Line 22** limits TLS to two classical groups, so it is change now. Without `CurvePreferences`, Go picks its own groups, and those include X25519MLKEM768. That case is not reported.

## Why three groups

Data encrypted with RSA or ECDH today can be recorded and opened once a large quantum computer exists. That makes key exchange and encryption urgent. A signature only has to hold while someone still checks it, so tokens, certificates and logins can be planned. AES, HMAC and password hashes do not need replacing for this.

## What it reads

| Files | What it knows |
| --- | --- |
| Python | `cryptography`, PyCryptodome, PyNaCl, `rsa`, `ecdsa`, paramiko, PyJWT, python-jose and Authlib |
| JavaScript and TypeScript | Node's `crypto`, Web Crypto, `@noble` curves, tweetnacl, elliptic, node-rsa, node-forge and jose |
| Go | `crypto/rsa`, `ecdsa`, `ecdh`, `ed25519` and `mlkem`, the golang-jwt, go-jose and jwx token packages, and `CurvePreferences` in a `tls.Config` |
| nginx and Apache settings | The TLS groups the server allows |
| SSH settings | `KexAlgorithms` |
| Terraform | Asymmetric key types |
| `.pem`, `.key` and `.env` files, and source code | Private keys left in files. Only the line is reported, never the key. |
| A live host | Which key exchange the server picks, and the certificate key type |

In all three kinds of source code it also reads algorithm settings, such as `algorithm="RS256"` or `{ alg: "ES256" }`.

## What it does not do

- It does not read Java, Rust or other languages yet. It counts those files and says so. [qrp-mcp](https://github.com/StanimirTenev/qrp-mcp) covers more and scored very well in [pqc-bench](https://github.com/tximpa91/pqc-bench).
- It does not read dependencies or public keys, or follow a value from one file to another.
- In Go it does not know the type of a variable. A method on a key, such as `key.Sign(...)`, is not seen.
- It does not show what a load balancer or CDN does for traffic it forwards to your servers. Check the origin as a separate host.
- A clean result means these checks found nothing. It is not proof of safety.

## Tests

```bash
cargo test
```

The live tests start real TLS servers on your machine, including one that accepts only post-quantum key exchange.

MIT licence.
