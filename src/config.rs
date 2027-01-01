//! Server settings, Terraform and key files, read line by line.

use std::sync::LazyLock;

use regex::Regex;

use crate::model::{Finding, Purpose};
use crate::names;

static PEM: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"-----BEGIN (RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----").expect("valid pattern")
});
static COMMENT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?:^|\s)#").expect("valid pattern"));
static TLS_GROUPS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"\b(?:ssl_ecdh_curve|SSLOpenSSLConfCmd\s+(?:Groups|Curves)|ssl_conf_command\s+(?:Groups|Curves))\s+([^;\s]+)",
    )
    .expect("valid pattern")
});
static SSH_KEX: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)^\s*KexAlgorithms\s+(\S+)").expect("valid pattern"));
static TERRAFORM_KEY: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"\b(?:customer_master_key_spec|key_spec|key_algorithm|algorithm)\s*=\s*"((?:RSA|ECC|EC|ECDSA)[\w-]*)""#,
    )
    .expect("valid pattern")
});

pub fn scan(file: &str, text: &str) -> Vec<Finding> {
    let mut found = Vec::new();
    for (index, line) in text.lines().enumerate() {
        let mut add = |algorithm: &str, purpose, detail: String| {
            found.push(Finding::new(file, index + 1, (algorithm, purpose), detail));
        };
        if let Some(key) = PEM.captures(line) {
            let kind = key.get(1).map_or("asymmetric", |m| m.as_str().trim());
            add(kind, Purpose::Unclear, "private key stored in the repository".into());
        }
        let bare = COMMENT.find(line).map_or(line, |m| &line[..m.start()]);
        if let Some(m) = TLS_GROUPS.captures(bare)
            && let Some((purpose, detail)) = names::groups(&[&m[1]])
        {
            add("TLS groups", purpose, detail);
        }
        if let Some(m) = SSH_KEX.captures(bare) {
            if m[1].contains("mlkem") || m[1].contains("sntrup") {
                add("SSH key exchange", Purpose::None, "offers post-quantum key exchange".into());
            } else {
                add("SSH key exchange", Purpose::Kex, "allows only classical key exchange".into());
            }
        }
        if file.ends_with(".tf")
            && let Some(m) = TERRAFORM_KEY.captures(bare)
        {
            add(&m[1], Purpose::Unclear, "Terraform creates an asymmetric key".into());
        }
    }
    found
}
