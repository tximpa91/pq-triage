//! Checks a live server with TLS handshakes only. No request is ever sent.
//!
//! The group check writes its own ClientHello with an empty key share. A TLS 1.3 server
//! must then answer with the one group it wants, which is exactly the question, and no
//! key exchange takes place.

use std::io::{self, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::Duration;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, ClientConnection, DigitallySignedStruct, SignatureScheme};
use serde::Serialize;

use crate::model::{Action, Purpose};

/// The random value that marks a ServerHello as a HelloRetryRequest (RFC 8446, 4.1.3).
const RETRY: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91, 0xc2, 0xa2, 0x11,
    0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];
const HYBRID: [u16; 3] = [0x11ec, 0x11eb, 0x11ed];
const USUAL: [u16; 4] = [0x11ec, 0x001d, 0x0017, 0x0018];

fn group_name(group: u16) -> String {
    match group {
        0x11ec => "X25519MLKEM768".into(),
        0x11eb => "SecP256r1MLKEM768".into(),
        0x11ed => "SecP384r1MLKEM1024".into(),
        0x001d => "X25519".into(),
        0x0017 => "P-256".into(),
        0x0018 => "P-384".into(),
        other => format!("{other:#06x}"),
    }
}

#[derive(Debug, Serialize)]
pub struct LiveFinding {
    pub algorithm: String,
    pub action: Action,
    pub purpose: Purpose,
    pub detail: String,
    pub fix: &'static str,
}

#[derive(Debug, Serialize)]
pub struct HostReport {
    pub target: String,
    pub findings: Vec<LiveFinding>,
    pub error: Option<String>,
}

impl HostReport {
    fn add(&mut self, algorithm: impl Into<String>, purpose: Purpose, detail: impl Into<String>) {
        self.findings.push(LiveFinding {
            algorithm: algorithm.into(),
            action: purpose.action(),
            purpose,
            detail: detail.into(),
            fix: purpose.fix(),
        });
    }
}

fn bad(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

/// Split `https://host:port/path`, `host`, or `[ipv6]:port`.
fn host_and_port(target: &str) -> io::Result<(String, u16)> {
    let (host, port) = match target.strip_prefix('[') {
        Some(rest) => {
            let (host, after) = rest.split_once(']').ok_or_else(|| bad("missing ] in the address"))?;
            (host, after.strip_prefix(':'))
        }
        None => match target.split_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (target, None),
        },
    };
    if host.is_empty() || !host.is_ascii() {
        return Err(bad("not a host name; write non-English letters in the xn-- form"));
    }
    let port = port.map_or(Ok(443), str::parse).map_err(|_| bad("not a port number"))?;
    Ok((host.to_owned(), port))
}

fn connect(host: &str, port: u16, timeout: Duration) -> io::Result<TcpStream> {
    let mut last = bad("the host name has no address");
    for address in (host, port).to_socket_addrs()? {
        match TcpStream::connect_timeout(&address, timeout) {
            Ok(stream) => {
                stream.set_read_timeout(Some(timeout))?;
                stream.set_write_timeout(Some(timeout))?;
                return Ok(stream);
            }
            Err(error) => last = error,
        }
    }
    Err(last)
}

fn with_length_u8(body: &[u8]) -> Vec<u8> {
    [&[body.len() as u8], body].concat()
}

fn with_length_u16(body: &[u8]) -> Vec<u8> {
    [&(body.len() as u16).to_be_bytes(), body].concat()
}

fn client_hello(host: &str, groups: &[u16]) -> io::Result<Vec<u8>> {
    let mut random = [0u8; 64]; // the client random, then a session id
    getrandom::fill(&mut random).map_err(|e| io::Error::other(e.to_string()))?;

    let mut extensions = Vec::new();
    let mut extension = |kind: u16, body: Vec<u8>| {
        extensions.extend(kind.to_be_bytes());
        extensions.extend(with_length_u16(&body));
    };
    if let Ok(ServerName::DnsName(_)) = ServerName::try_from(host) {
        let name = [&[0u8][..], &with_length_u16(host.as_bytes())].concat();
        extension(0, with_length_u16(&name));
    }
    let groups: Vec<u8> = groups.iter().flat_map(|g| g.to_be_bytes()).collect();
    extension(10, with_length_u16(&groups));
    let signatures: [u16; 12] =
        [0x0403, 0x0503, 0x0603, 0x0807, 0x0808, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0904];
    let signatures: Vec<u8> = signatures.iter().flat_map(|s| s.to_be_bytes()).collect();
    extension(13, with_length_u16(&signatures));
    extension(43, with_length_u8(&[0x03, 0x04])); // TLS 1.3 only
    extension(51, with_length_u16(&[])); // no key share, so the server must ask for its group
    extension(45, with_length_u8(&[1]));
    extension(16, with_length_u16(&[with_length_u8(b"h2"), with_length_u8(b"http/1.1")].concat()));

    let body = [
        &[0x03, 0x03][..],
        &random[..32],
        &with_length_u8(&random[32..]),
        &with_length_u16(&[0x13, 0x01, 0x13, 0x02, 0x13, 0x03]),
        &[1, 0],
        &with_length_u16(&extensions),
    ]
    .concat();
    let length = (body.len() as u32).to_be_bytes();
    let hello = [&[1][..], &length[1..], &body].concat();
    Ok([&[0x16, 0x03, 0x01][..], &with_length_u16(&hello)].concat())
}

/// Reads fields from a byte slice and refuses to run past its end.
struct Bytes<'a>(&'a [u8]);

impl<'a> Bytes<'a> {
    fn take(&mut self, count: usize) -> io::Result<&'a [u8]> {
        let (head, tail) = self.0.split_at_checked(count).ok_or_else(|| bad("the server's answer is cut short"))?;
        self.0 = tail;
        Ok(head)
    }

    fn u8(&mut self) -> io::Result<u8> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> io::Result<u16> {
        let pair = self.take(2)?;
        Ok(u16::from_be_bytes([pair[0], pair[1]]))
    }

    /// One DER item: its tag and its content.
    fn der(&mut self) -> io::Result<(u8, Bytes<'a>)> {
        let tag = self.u8()?;
        let first = self.u8()?;
        let length = if first & 0x80 == 0 {
            first as usize
        } else {
            let size = self.take((first & 0x7f) as usize)?;
            if size.len() > 4 {
                return Err(bad("the certificate is not valid"));
            }
            size.iter().fold(0, |total, byte| total << 8 | *byte as usize)
        };
        Ok((tag, Bytes(self.take(length)?)))
    }
}

/// The group the server picks, or None when it accepts none of them in TLS 1.3.
fn chosen_group(host: &str, port: u16, groups: &[u16], timeout: Duration) -> io::Result<Option<String>> {
    let mut stream = connect(host, port, timeout)?;
    stream.write_all(&client_hello(host, groups)?)?;
    let mut header = [0u8; 5];
    stream.read_exact(&mut header)?;
    if header[0] == 21 {
        return Ok(None); // an alert: no group in common
    }
    if header[0] != 22 {
        return Err(bad("the answer is not TLS"));
    }
    let mut body = vec![0u8; u16::from_be_bytes([header[3], header[4]]) as usize];
    stream.read_exact(&mut body)?;
    read_server_hello(&body)
}

fn read_server_hello(body: &[u8]) -> io::Result<Option<String>> {
    let mut hello = Bytes(body);
    if hello.u8()? != 2 {
        return Err(bad("the answer is not a ServerHello"));
    }
    hello.take(5)?; // length and version
    if hello.take(32)? != RETRY {
        return Ok(None); // an older TLS version, which has no post-quantum key exchange
    }
    let session = hello.u8()? as usize;
    hello.take(session + 3)?; // session id, cipher suite, compression
    let length = hello.u16()? as usize;
    let mut extensions = Bytes(hello.take(length)?);
    while !extensions.0.is_empty() {
        let kind = extensions.u16()?;
        let length = extensions.u16()? as usize;
        let mut content = Bytes(extensions.take(length)?);
        if kind == 51 {
            return Ok(Some(group_name(content.u16()?)));
        }
    }
    Ok(None)
}

/// Accepts any certificate. It is only read for its key type, and nothing is sent afterwards.
#[derive(Debug)]
struct ReadOnly(Vec<SignatureScheme>);

impl ServerCertVerifier for ReadOnly {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.clone()
    }
}

fn certificate_key(host: &str, port: u16, timeout: Duration) -> io::Result<&'static str> {
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    let schemes = provider.signature_verification_algorithms.supported_schemes();
    let config = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .map_err(io::Error::other)?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(ReadOnly(schemes)))
        .with_no_client_auth();
    let name = ServerName::try_from(host.to_owned()).map_err(io::Error::other)?;
    let mut tls = ClientConnection::new(Arc::new(config), name).map_err(io::Error::other)?;
    let mut stream = connect(host, port, timeout)?;
    while tls.is_handshaking() {
        tls.complete_io(&mut stream)?;
    }
    let certificate = tls.peer_certificates().and_then(|c| c.first()).ok_or_else(|| bad("no certificate"))?;
    key_algorithm(certificate)
}

/// The key algorithm named in a certificate (RFC 5280, SubjectPublicKeyInfo).
fn key_algorithm(der: &[u8]) -> io::Result<&'static str> {
    let (_, mut certificate) = Bytes(der).der()?;
    let (_, mut body) = certificate.der()?;
    let (tag, _) = Bytes(body.0).der()?;
    let before_key = if tag == 0xa0 { 6 } else { 5 }; // version, serial, signature, issuer, validity, subject
    for _ in 0..before_key {
        body.der()?;
    }
    let (_, mut key) = body.der()?;
    let (_, mut algorithm) = key.der()?;
    let (_, oid) = algorithm.der()?;
    Ok(match oid.0 {
        [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01] => "RSA",
        [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01] => "ECDSA",
        [0x2b, 0x65, 0x70] => "Ed25519",
        [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x11] => "ML-DSA-44",
        [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12] => "ML-DSA-65",
        [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13] => "ML-DSA-87",
        _ => "unknown",
    })
}

pub fn check(target: &str, timeout: Duration) -> HostReport {
    let target = target.trim_start_matches("https://").trim_start_matches("http://");
    let target = target.split('/').next().unwrap_or(target);
    let mut report = HostReport { target: target.to_owned(), findings: Vec::new(), error: None };
    if let Err(error) = fill(&mut report, timeout) {
        report.error = Some(error.to_string());
    }
    report
}

fn fill(report: &mut HostReport, timeout: Duration) -> io::Result<()> {
    let (host, port) = host_and_port(&report.target)?;
    let strong = chosen_group(&host, port, &HYBRID, timeout)?;
    let usual = chosen_group(&host, port, &USUAL, timeout)?;
    let (purpose, detail) = match (strong, usual) {
        (None, usual) => {
            let chosen = usual.unwrap_or_else(|| "no TLS 1.3 group".into());
            (Purpose::Kex, format!("no post-quantum group accepted, server chose {chosen}"))
        }
        (Some(_), Some(usual)) if usual.contains("MLKEM") => {
            (Purpose::None, format!("uses {usual} when the client offers it"))
        }
        (Some(strong), usual) => {
            let chosen = usual.unwrap_or_else(|| "another group".into());
            (Purpose::Kex, format!("supports {strong} but prefers {chosen}"))
        }
    };
    report.add("TLS key exchange", purpose, detail);
    let key = certificate_key(&host, port, timeout)?;
    let purpose = if key.starts_with("ML-DSA") { Purpose::None } else { Purpose::Sign };
    report.add(format!("{key} certificate"), purpose, "server certificate key");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_hosts() {
        let read = |t| host_and_port(t).ok();
        assert_eq!(read("example.com"), Some(("example.com".into(), 443)));
        assert_eq!(read("example.com:8443"), Some(("example.com".into(), 8443)));
        assert_eq!(read("[::1]:8443"), Some(("::1".into(), 8443)));
        assert_eq!(read("example.com:http"), None);
        assert_eq!(read(""), None);
    }

    #[test]
    fn broken_answers_are_errors_not_panics() {
        let mut answer = vec![2, 0, 0, 90, 3, 3];
        answer.extend(RETRY);
        answer.extend([0, 0x13, 0x01, 0, 0, 6, 0, 51, 0, 2, 0x11, 0xec]);
        assert_eq!(read_server_hello(&answer).unwrap(), Some("X25519MLKEM768".into()));
        for end in 0..answer.len() {
            assert!(read_server_hello(&answer[..end]).is_err(), "cut at {end}");
        }
        for end in 0..8 {
            assert!(key_algorithm(&[0x30, 0x84, 0xff, 0xff, 0xff, 0xff, 0x30, 0x01][..end]).is_err());
        }
    }
}
