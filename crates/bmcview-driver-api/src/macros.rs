//! Key macros: named sequences of key positions with waits in between.
//!
//! A macro holds positions (HID usages), never text and never a secret. A
//! driver may supply some for its family through [`crate::Driver::macros`];
//! the user's own live in the config.

use std::time::Duration;

/// One step of a macro.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MacroStep {
    /// The keys go down in this order and up in the reverse one, at once.
    Keys(Vec<u8>),
    /// Nothing happens for this long.
    Wait(Duration),
    /// The keys are tapped every `every`, for `total` (the first tap at
    /// once).
    Repeat {
        keys: Vec<u8>,
        every: Duration,
        total: Duration,
    },
}

/// A named key sequence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Macro {
    pub name: String,
    pub steps: Vec<MacroStep>,
}

impl Macro {
    pub fn new(name: &str, steps: Vec<MacroStep>) -> Self {
        Self {
            name: name.to_owned(),
            steps,
        }
    }
}
