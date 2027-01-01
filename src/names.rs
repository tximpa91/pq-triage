//! Algorithm names that appear in settings and calls, whatever the language.

use std::sync::LazyLock;

use regex::Regex;

use crate::model::{Finding, Purpose, Use};

/// JOSE and JWT algorithm names.
pub fn jose(name: &str) -> Option<Use> {
    Some(match name {
        "RS256" | "RS384" | "RS512" | "PS256" | "PS384" | "PS512" => ("RSA", Purpose::Sign),
        "ES256" | "ES384" | "ES512" | "ES256K" => ("ECDSA", Purpose::Sign),
        "EdDSA" | "Ed25519" => ("EdDSA", Purpose::Sign),
        "RSA1_5" | "RSA-OAEP" | "RSA-OAEP-256" => ("RSA", Purpose::Encrypt),
        "ECDH-ES" | "ECDH-ES+A128KW" | "ECDH-ES+A192KW" | "ECDH-ES+A256KW" => ("ECDH", Purpose::Kex),
        "HS256" | "HS384" | "HS512" => ("HMAC", Purpose::None),
        "ML-DSA-44" | "ML-DSA-65" | "ML-DSA-87" => ("ML-DSA", Purpose::None),
        _ => return None,
    })
}

/// Signature algorithms used as constants, such as `jose.RS256` or `COSEALG.ES256`.
pub fn jose_constant(name: &str) -> Option<Use> {
    // `KEYS.Ed25519` is more often a key or a curve than a choice of algorithm.
    jose(name).filter(|(_, purpose)| *purpose == Purpose::Sign && name != "Ed25519")
}

/// Key types, as in `generateKeyPair("rsa")` or `key_type="ecdsa"`.
pub fn key_type(name: &str) -> Option<Use> {
    Some(match name.to_ascii_lowercase().as_str() {
        "rsa" => ("RSA", Purpose::Unclear),
        "rsa-pss" => ("RSA", Purpose::Sign),
        "ec" => ("EC", Purpose::Unclear),
        "ecdsa" => ("ECDSA", Purpose::Sign),
        "dsa" => ("DSA", Purpose::Sign),
        "dh" => ("DH", Purpose::Kex),
        "x25519" => ("X25519", Purpose::Kex),
        "x448" => ("X448", Purpose::Kex),
        "ed25519" | "ed448" => ("EdDSA", Purpose::Sign),
        _ => return None,
    })
}

macro_rules! pattern {
    ($name:ident, $text:expr) => {
        static $name: LazyLock<Regex> = LazyLock::new(|| Regex::new($text).expect("valid pattern"));
    };
}

pattern!(ALGORITHM_KEY, r"(?i)(?:^|_)(?:alg|algorithms?)$");
pattern!(KEY_TYPE_KEY, r"(?i)(?:^|_)key_?type$");
pattern!(GROUP_KEY, r"(?i)^(?:tls_?)?(?:groups|curves|ecdh_?curve|curve_?preferences)$");
pattern!(CLASSIC_GROUP, r"(?i)^(?:x25519|x448|p-?(?:256|384|521)|prime256v1|secp(?:256|384|521)r1|ffdhe\d+)$");
pattern!(GROUP_SPLIT, r"[:,/\s]+");
pattern!(EMBEDDED_KEY, r"-----BEGIN (RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----(?:\\[rn]|\s)*[A-Za-z0-9+/]{20}");

/// Judge a list of TLS groups. None when it is not one.
pub fn groups<S: AsRef<str>>(values: &[S]) -> Option<(Purpose, String)> {
    let names: Vec<&str> = values
        .iter()
        .flat_map(|v| GROUP_SPLIT.split(v.as_ref()))
        .map(|n| n.trim_start_matches(['?', '*']))
        .filter(|n| !n.is_empty())
        .collect();
    if names.iter().any(|n| n.to_ascii_lowercase().contains("mlkem")) {
        return Some((Purpose::None, "offers post-quantum key exchange".into()));
    }
    if !names.is_empty() && names.iter().all(|n| CLASSIC_GROUP.is_match(n)) {
        return Some((Purpose::Kex, format!("allows only classical groups: {}", names.join(", "))));
    }
    None
}

/// Judge a setting by its key and the text values it is given.
pub fn setting(key: &str, values: &[String]) -> Vec<(Use, String)> {
    if ALGORITHM_KEY.is_match(key) {
        values.iter().filter_map(|v| Some((jose(v)?, format!("setting selects {v}")))).collect()
    } else if KEY_TYPE_KEY.is_match(key) {
        values.iter().filter_map(|v| Some((key_type(v)?, format!("setting selects key type {v}")))).collect()
    } else if GROUP_KEY.is_match(key) {
        groups(values).map(|(purpose, detail)| (("TLS groups", purpose), detail)).into_iter().collect()
    } else {
        Vec::new()
    }
}

/// Private keys pasted into source code. Only the line is reported, never the key.
pub fn embedded_keys(file: &str, text: &str) -> Vec<Finding> {
    EMBEDDED_KEY
        .captures_iter(text)
        .map(|found| {
            let start = found.get(0).expect("whole match").start();
            let line = text[..start].matches('\n').count() + 1;
            let kind = found.get(1).map_or("asymmetric", |m| m.as_str().trim());
            Finding::new(file, line, (kind, Purpose::Unclear), "private key stored in the source code")
        })
        .collect()
}
