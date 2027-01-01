//! What a finding is, and how the use of an algorithm decides what to do about it.

use serde::Serialize;

/// The three groups, most urgent first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, clap::ValueEnum)]
#[serde(rename_all = "snake_case")]
#[value(rename_all = "snake_case")]
pub enum Action {
    ChangeNow,
    Plan,
    LeaveAlone,
}

impl Action {
    pub const ALL: [Action; 3] = [Action::ChangeNow, Action::Plan, Action::LeaveAlone];

    pub fn title(self) -> &'static str {
        match self {
            Action::ChangeNow => "CHANGE NOW",
            Action::Plan => "PLAN FOR LATER",
            Action::LeaveAlone => "LEAVE ALONE",
        }
    }
}

/// What the algorithm is used for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Purpose {
    Kex,
    Encrypt,
    Sign,
    Login,
    /// A key whose use the scan could not see.
    Unclear,
    None,
}

impl Purpose {
    pub const ALL: [Purpose; 6] =
        [Purpose::Kex, Purpose::Encrypt, Purpose::Sign, Purpose::Login, Purpose::Unclear, Purpose::None];

    /// Recorded traffic and stored data can be opened later, so key exchange and
    /// encryption are urgent. A signature only has to hold while it is being checked.
    pub fn action(self) -> Action {
        match self {
            Purpose::Kex | Purpose::Encrypt => Action::ChangeNow,
            Purpose::Sign | Purpose::Login | Purpose::Unclear => Action::Plan,
            Purpose::None => Action::LeaveAlone,
        }
    }

    pub fn fix(self) -> &'static str {
        match self {
            Purpose::Kex => "Use hybrid key exchange (X25519MLKEM768 in TLS, ML-KEM elsewhere).",
            Purpose::Encrypt => {
                "Wrap keys with ML-KEM, or with a symmetric key held in a key service. Then re-encrypt what must stay secret."
            }
            Purpose::Sign => {
                "List it with its owner and lifetime. Move to ML-DSA when your libraries and partners support it."
            }
            Purpose::Login => "List it. Follow your SSH and identity vendors for post-quantum login keys.",
            Purpose::Unclear => "Check what this key does. If it encrypts or agrees keys, treat it as change now.",
            Purpose::None => "No post-quantum change needed.",
        }
    }
}

/// An algorithm name and what it is used for.
pub type Use = (&'static str, Purpose);

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Finding {
    pub file: String,
    pub line: usize,
    pub algorithm: String,
    pub action: Action,
    pub purpose: Purpose,
    pub detail: String,
    pub fix: &'static str,
}

impl Finding {
    pub fn new(file: &str, line: usize, (algorithm, purpose): (&str, Purpose), detail: impl Into<String>) -> Self {
        Finding {
            file: file.to_owned(),
            line,
            algorithm: algorithm.to_owned(),
            action: purpose.action(),
            purpose,
            detail: detail.into(),
            fix: purpose.fix(),
        }
    }

    pub fn with_purpose(mut self, purpose: Purpose) -> Self {
        self.purpose = purpose;
        self.action = purpose.action();
        self.fix = purpose.fix();
        self
    }
}
