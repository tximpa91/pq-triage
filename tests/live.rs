//! Live checks against real TLS servers on this machine.

use std::io::Write;
use std::net::TcpListener;
use std::sync::Arc;
use std::time::Duration;

use pq_triage::live::{HostReport, check};
use pq_triage::model::Action;
use rcgen::{CertifiedKey, KeyPair, PKCS_ED25519, generate_simple_self_signed};
use rustls::crypto::aws_lc_rs::{default_provider, kx_group};
use rustls::crypto::{CryptoProvider, SupportedKxGroup};
use rustls::pki_types::PrivatePkcs8KeyDer;
use rustls::version::{TLS12, TLS13};
use rustls::{ServerConfig, ServerConnection, SupportedProtocolVersion};

fn serve(
    groups: Vec<&'static dyn SupportedKxGroup>,
    version: &'static SupportedProtocolVersion,
    certificate: (Vec<u8>, KeyPair),
) -> String {
    let provider = CryptoProvider { kx_groups: groups, ..default_provider() };
    let (der, key) = certificate;
    let config = ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[version])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![der.into()], PrivatePkcs8KeyDer::from(key.serialize_der()).into())
        .unwrap();
    let config = Arc::new(config);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap().to_string();
    std::thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            let mut tls = ServerConnection::new(config.clone()).unwrap();
            while tls.is_handshaking() && tls.complete_io(&mut stream).is_ok() {}
            let _ = tls.write_tls(&mut stream);
            let _ = stream.flush();
        }
    });
    address
}

fn ecdsa() -> (Vec<u8>, KeyPair) {
    let CertifiedKey { cert, signing_key } = generate_simple_self_signed(["localhost".to_owned()]).unwrap();
    (cert.der().to_vec(), signing_key)
}

fn ed25519() -> (Vec<u8>, KeyPair) {
    let key = KeyPair::generate_for(&PKCS_ED25519).unwrap();
    let parameters = rcgen::CertificateParams::new(["localhost".to_owned()]).unwrap();
    (parameters.self_signed(&key).unwrap().der().to_vec(), key)
}

fn read(target: &str) -> HostReport {
    let report = check(target, Duration::from_secs(5));
    assert_eq!(report.error, None);
    report
}

#[test]
fn a_hybrid_server_is_left_alone() {
    let report = read(&serve(vec![kx_group::X25519MLKEM768, kx_group::X25519], &TLS13, ecdsa()));
    assert_eq!(report.findings[0].action, Action::LeaveAlone);
    assert!(report.findings[0].detail.contains("X25519MLKEM768"));
    assert_eq!((report.findings[1].algorithm.as_str(), report.findings[1].action), ("ECDSA certificate", Action::Plan));
}

#[test]
fn a_server_that_accepts_only_hybrid_can_be_read_too() {
    let report = read(&serve(vec![kx_group::X25519MLKEM768], &TLS13, ecdsa()));
    assert_eq!(report.findings[0].action, Action::LeaveAlone);
    assert_eq!(report.findings[1].algorithm, "ECDSA certificate");
}

#[test]
fn a_classical_server_must_change_now() {
    let report = read(&serve(vec![kx_group::X25519, kx_group::SECP256R1], &TLS13, ed25519()));
    assert_eq!(report.findings[0].action, Action::ChangeNow);
    assert!(report.findings[0].detail.contains("server chose X25519"));
    assert_eq!(report.findings[1].algorithm, "Ed25519 certificate");
}

#[test]
fn old_tls_must_change_now() {
    let report = read(&serve(vec![kx_group::X25519], &TLS12, ecdsa()));
    assert_eq!(report.findings[0].action, Action::ChangeNow);
    assert!(report.findings[0].detail.contains("no TLS 1.3"));
}

#[test]
fn a_closed_port_is_an_error_not_a_pass() {
    let report = check("127.0.0.1:1", Duration::from_secs(2));
    assert!(report.error.is_some() && report.findings.is_empty());
}

#[test]
fn a_server_that_is_not_tls_is_an_error() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap().to_string();
    std::thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            let _ = stream.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n");
        }
    });
    assert!(check(&address, Duration::from_secs(2)).error.is_some());
}
