//! Walks a folder, picks a scanner for each file, and keeps track of what was not read.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path;

use serde::Serialize;
use walkdir::WalkDir;

use crate::model::{Finding, Purpose};
use crate::{config, go, python, script};

const SKIPPED_FOLDERS: &[&str] = &[
    ".git",
    "node_modules",
    "dist",
    "build",
    "target",
    ".venv",
    "venv",
    "__pycache__",
    "vendor",
    ".next",
    "coverage",
    ".tox",
];
const MAX_BYTES: u64 = 2_000_000;

#[derive(Debug, Serialize)]
pub struct Report {
    pub tool: &'static str,
    pub version: &'static str,
    pub files_read: usize,
    /// Source files in languages this tool does not read yet, counted by language.
    pub languages_not_read: BTreeMap<&'static str, usize>,
    /// Files with parts that could not be parsed. The rest of each file was read.
    pub files_partly_read: Vec<String>,
    pub files_failed: Vec<String>,
    pub findings: Vec<Finding>,
}

enum Kind {
    Go,
    Python,
    Script,
    Config,
    NotRead(&'static str),
    Ignored,
}

fn kind(path: &Path) -> Kind {
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    let extension = path.extension().unwrap_or_default().to_string_lossy().to_ascii_lowercase();
    match extension.as_str() {
        "go" => Kind::Go,
        "py" => Kind::Python,
        "js" | "mjs" | "cjs" | "jsx" | "ts" | "mts" | "cts" | "tsx" => Kind::Script,
        "conf" | "cnf" | "tf" | "pem" | "key" | "env" => Kind::Config,
        "java" => Kind::NotRead("Java"),
        "kt" => Kind::NotRead("Kotlin"),
        "rs" => Kind::NotRead("Rust"),
        "rb" => Kind::NotRead("Ruby"),
        "php" => Kind::NotRead("PHP"),
        "cs" => Kind::NotRead("C#"),
        "c" => Kind::NotRead("C"),
        "cc" | "cpp" => Kind::NotRead("C++"),
        "swift" => Kind::NotRead("Swift"),
        "scala" => Kind::NotRead("Scala"),
        _ if matches!(&*name, "sshd_config" | "ssh_config") || name.starts_with(".env") => Kind::Config,
        _ => Kind::Ignored,
    }
}

/// A bare RSA or EC key says nothing about its use. Borrow it from the same file.
fn settle_purpose(found: Vec<Finding>) -> Vec<Finding> {
    fn family(algorithm: &str) -> &str {
        match algorithm {
            "EC" | "ECDSA" | "ECDH" => "EC",
            other => other,
        }
    }
    let mut uses: HashMap<String, HashSet<Purpose>> = HashMap::new();
    for f in found.iter().filter(|f| !matches!(f.purpose, Purpose::Unclear | Purpose::None)) {
        uses.entry(family(&f.algorithm).to_owned()).or_default().insert(f.purpose);
    }
    found
        .into_iter()
        .map(|f| {
            let seen = uses.get(family(&f.algorithm));
            let best = [Purpose::Encrypt, Purpose::Kex, Purpose::Sign, Purpose::Login]
                .into_iter()
                .find(|p| seen.is_some_and(|s| s.contains(p)));
            match best {
                Some(purpose) if f.purpose == Purpose::Unclear => f.with_purpose(purpose),
                _ => f,
            }
        })
        .collect()
}

/// Scan one file by name. The second value is false when parts of it could not be parsed.
pub fn scan_text(name: &str, text: &str) -> (Vec<Finding>, bool) {
    let (found, complete) = match kind(Path::new(name)) {
        Kind::Go => go::scan(name, text),
        Kind::Python => python::scan(name, text),
        Kind::Script => script::scan(name, text),
        Kind::Config => (config::scan(name, text), true),
        Kind::NotRead(_) | Kind::Ignored => (Vec::new(), true),
    };
    (settle_purpose(found), complete)
}

fn read(path: &Path) -> Result<String, String> {
    let size = path.metadata().map_err(|e| e.to_string())?.len();
    if size > MAX_BYTES {
        return Err("larger than 2 MB".into());
    }
    let bytes = std::fs::read(path).map_err(|e| e.to_string())?;
    String::from_utf8(bytes).map_err(|_| "not UTF-8 text".into())
}

pub fn scan(root: &Path) -> Report {
    let base = if root.is_file() { root.parent().unwrap_or(root) } else { root };
    let mut report = Report {
        tool: env!("CARGO_PKG_NAME"),
        version: env!("CARGO_PKG_VERSION"),
        files_read: 0,
        languages_not_read: BTreeMap::new(),
        files_partly_read: Vec::new(),
        files_failed: Vec::new(),
        findings: Vec::new(),
    };
    let entries = WalkDir::new(root).sort_by_file_name().into_iter().filter_entry(|entry| {
        entry.depth() == 0
            || !entry.file_type().is_dir()
            || !SKIPPED_FOLDERS.contains(&&*entry.file_name().to_string_lossy())
    });
    for entry in entries {
        let entry = match entry {
            Ok(entry) => entry,
            Err(error) => {
                report.files_failed.push(error.to_string());
                continue;
            }
        };
        if !entry.file_type().is_file() {
            continue; // folders, and links, which may point outside
        }
        let path = entry.path();
        match kind(path) {
            Kind::Ignored => continue,
            Kind::NotRead(language) => {
                *report.languages_not_read.entry(language).or_default() += 1;
                continue;
            }
            _ => {}
        }
        let name = path.strip_prefix(base).unwrap_or(path).to_string_lossy().replace('\\', "/");
        match read(path) {
            Ok(text) => {
                let (found, complete) = scan_text(&name, &text);
                report.files_read += 1;
                report.findings.extend(found);
                if !complete {
                    report.files_partly_read.push(name);
                }
            }
            Err(reason) => report.files_failed.push(format!("{name}: {reason}")),
        }
    }
    let mut seen = HashSet::new();
    report.findings.retain(|f| seen.insert((f.file.clone(), f.line, f.algorithm.clone(), f.action)));
    report.findings.sort_by(|a, b| {
        let order = |f: &Finding| (f.action, f.purpose != Purpose::Unclear);
        order(a).cmp(&order(b)).then_with(|| a.file.cmp(&b.file)).then(a.line.cmp(&b.line))
    });
    report
}
