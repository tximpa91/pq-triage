//! Plain-text output.

use std::collections::BTreeMap;
use std::fmt::Write;

use crate::live::HostReport;
use crate::model::{Action, Finding, Purpose};
use crate::repo::Report;

pub fn scan(report: &Report) -> String {
    let mut out = format!("Read {} files.\n", report.files_read);
    for action in Action::ALL {
        let group: Vec<&Finding> = report.findings.iter().filter(|f| f.action == action).collect();
        let _ = writeln!(out, "\n{} ({})", action.title(), group.len());
        if action == Action::LeaveAlone {
            let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
            for finding in &group {
                *counts.entry(&finding.algorithm).or_default() += 1;
            }
            for (algorithm, count) in counts {
                let _ = writeln!(out, "  {algorithm}: {count}");
            }
            continue;
        }
        for purpose in Purpose::ALL {
            let mut same = group.iter().filter(|f| f.purpose == purpose).peekable();
            if same.peek().is_some() {
                let _ = writeln!(out, "  {}", purpose.fix());
            }
            for f in same {
                let _ = writeln!(out, "    {}:{}  {}, {}", f.file, f.line, f.algorithm, f.detail);
            }
        }
    }
    if !report.languages_not_read.is_empty() {
        let list: Vec<String> = report.languages_not_read.iter().map(|(l, n)| format!("{n} {l} files")).collect();
        let _ = writeln!(out, "\nNOT READ: {}", list.join(", "));
    }
    for (title, files) in [("PARTLY READ", &report.files_partly_read), ("COULD NOT READ", &report.files_failed)] {
        if !files.is_empty() {
            let _ = writeln!(out, "\n{title}:");
            for file in files {
                let _ = writeln!(out, "  {file}");
            }
        }
    }
    out
}

pub fn live(hosts: &[HostReport]) -> String {
    let mut out = String::new();
    for host in hosts {
        let _ = writeln!(out, "{}", host.target);
        for f in &host.findings {
            let _ = writeln!(out, "  {}: {}, {}", f.action.title(), f.algorithm, f.detail);
            if f.action != Action::LeaveAlone {
                let _ = writeln!(out, "    {}", f.fix);
            }
        }
        if let Some(error) = &host.error {
            let _ = writeln!(out, "  could not finish the check: {error}");
        }
    }
    out
}
