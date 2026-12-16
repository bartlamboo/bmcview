//! User-defined external commands for a BMC ("ssh to its host", "open the
//! ticket", ...).
//!
//! Rails:
//!
//! * A launcher is an argument list. The program is started directly, never
//!   through a shell, and a placeholder is filled inside its argument without
//!   ever splitting it.
//! * The placeholders are `{host}`, `{port}`, `{name}` and `{user}`. There is
//!   no placeholder for a password and never will be: any other `{word}` in a
//!   launcher fails the validation of the config file.
//! * The program itself (the first argument) contains no placeholder: a BMC
//!   entry never chooses what is run.
//! * A value that would turn an argument into an option (`{host}` filled
//!   with `-oSomething`) is refused when the command is built. Host and name
//!   may come from a shared catalog, which the user did not write.
//! * Launchers live only in the personal config. A shared catalog that
//!   defines one is rejected (see `catalog`).

use std::process::{Child, Command, Stdio};

use serde::{Deserialize, Serialize};

use crate::config::{Bmc, Config, ConfigError};

/// The placeholders a launcher may use, without the braces.
pub const PLACEHOLDERS: [&str; 4] = ["host", "port", "name", "user"];

/// One `[[launcher]]` of the personal config.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Launcher {
    /// What the menu shows.
    pub name: String,
    /// `argv[0]` is the program (looked up in `PATH` unless it is a path),
    /// the rest its arguments.
    pub argv: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum LaunchError {
    #[error("the launcher {0:?} has no command")]
    Empty(String),
    #[error(
        "the launcher {launcher:?} was not started: {{{placeholder}}} would become an option ({value:?})"
    )]
    OptionInjection {
        launcher: String,
        placeholder: &'static str,
        value: String,
    },
    #[error("the launcher {launcher:?} could not be started: {reason}")]
    Spawn { launcher: String, reason: String },
}

/// The values for one BMC.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Vars {
    pub host: String,
    pub port: u16,
    pub name: String,
    pub user: String,
}

impl Vars {
    /// `port` is the port the application would connect to (the entry's own
    /// or the default of its driver). The user name is the profile's when
    /// the entry uses one.
    pub fn of(config: &Config, bmc: &Bmc, port: u16) -> Self {
        let user = bmc
            .profile
            .as_deref()
            .and_then(|name| config.profile(name))
            .map(|p| p.username.clone())
            .unwrap_or_else(|| bmc.username.clone());
        Self {
            host: bmc.host.clone(),
            port,
            name: bmc.title().to_owned(),
            user,
        }
    }

    fn get(&self, placeholder: &str) -> Option<String> {
        match placeholder {
            "host" => Some(self.host.clone()),
            "port" => Some(self.port.to_string()),
            "name" => Some(self.name.clone()),
            "user" => Some(self.user.clone()),
            _ => None,
        }
    }
}

/// One piece of an argument template.
enum Piece<'a> {
    Text(&'a str),
    /// A `{word}`, without the braces.
    Placeholder(&'a str),
}

/// Splits an argument into text and `{word}` pieces. A `{` that does not
/// start a `{word}` (letters, digits, `_`, `-`) is plain text.
fn pieces(arg: &str) -> Vec<Piece<'_>> {
    let mut out = Vec::new();
    let mut rest = arg;
    let mut text_from = 0;
    let mut at = 0;
    while let Some(found) = rest[at..].find('{') {
        let start = at + found;
        let tail = &rest[start + 1..];
        let word_len = tail
            .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '-'))
            .unwrap_or(tail.len());
        if word_len > 0 && tail[word_len..].starts_with('}') {
            if start > text_from {
                out.push(Piece::Text(&rest[text_from..start]));
            }
            out.push(Piece::Placeholder(&tail[..word_len]));
            rest = &tail[word_len + 1..];
            text_from = 0;
            at = 0;
        } else {
            at = start + 1;
        }
    }
    if rest.len() > text_from {
        out.push(Piece::Text(&rest[text_from..]));
    }
    out
}

impl Launcher {
    /// What the config file must satisfy.
    pub fn validate(&self) -> Result<(), ConfigError> {
        let invalid = |text: String| Err(ConfigError::Invalid(text));
        if self.name.trim().is_empty() {
            return invalid("A launcher needs a name.".into());
        }
        let Some(program) = self.argv.first() else {
            return invalid(format!("Launcher {:?}: the command is empty.", self.name));
        };
        if program.trim().is_empty() {
            return invalid(format!("Launcher {:?}: the program is empty.", self.name));
        }
        if pieces(program)
            .iter()
            .any(|p| matches!(p, Piece::Placeholder(_)))
        {
            return invalid(format!(
                "Launcher {:?}: the program must not contain a placeholder.",
                self.name
            ));
        }
        for arg in &self.argv[1..] {
            for piece in pieces(arg) {
                let Piece::Placeholder(word) = piece else {
                    continue;
                };
                if PLACEHOLDERS.contains(&word) {
                    continue;
                }
                return invalid(format!(
                    "Launcher {:?}: {{{word}}} is not a placeholder. A launcher gets {{host}}, \
                     {{port}}, {{name}} and {{user}}; it never gets a password or any other secret.",
                    self.name
                ));
            }
        }
        Ok(())
    }

    /// The exact argument list that would be started for these values. One
    /// pass: a value that itself contains `{host}` is not expanded again.
    pub fn argv_for(&self, vars: &Vars) -> Result<Vec<String>, LaunchError> {
        let Some((program, args)) = self.argv.split_first() else {
            return Err(LaunchError::Empty(self.name.clone()));
        };
        let mut out = vec![program.clone()];
        for arg in args {
            let mut filled = String::with_capacity(arg.len());
            let mut first: Option<&'static str> = None;
            for (i, piece) in pieces(arg).into_iter().enumerate() {
                match piece {
                    Piece::Text(text) => filled.push_str(text),
                    Piece::Placeholder(word) => {
                        let known = PLACEHOLDERS.iter().find(|p| **p == word);
                        match known.and_then(|p| vars.get(p).map(|v| (*p, v))) {
                            Some((name, value)) => {
                                if i == 0 {
                                    first = Some(name);
                                }
                                filled.push_str(&value);
                            }
                            // Not reachable for a validated launcher; left
                            // as written rather than guessed at.
                            None => {
                                filled.push('{');
                                filled.push_str(word);
                                filled.push('}');
                            }
                        }
                    }
                }
            }
            // The argument starts with a value from the entry, and that
            // value starts like an option: the program would read it as one.
            if let Some(placeholder) = first
                && filled.starts_with('-')
            {
                return Err(LaunchError::OptionInjection {
                    launcher: self.name.clone(),
                    placeholder,
                    value: filled,
                });
            }
            out.push(filled);
        }
        Ok(out)
    }

    /// Starts the program and returns at once; it runs on its own. Its
    /// standard input is closed; output goes where the application's goes.
    pub fn spawn(&self, vars: &Vars) -> Result<Child, LaunchError> {
        let argv = self.argv_for(vars)?;
        Command::new(&argv[0])
            .args(&argv[1..])
            .stdin(Stdio::null())
            .spawn()
            .map_err(|e| LaunchError::Spawn {
                launcher: self.name.clone(),
                reason: e.to_string(),
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vars() -> Vars {
        Vars {
            host: "10.0.0.5".into(),
            port: 8443,
            name: "rack 4; rm -rf $HOME `id` {host}".into(),
            user: "operator".into(),
        }
    }

    fn launcher(argv: &[&str]) -> Launcher {
        Launcher {
            name: "test".into(),
            argv: argv.iter().map(|a| (*a).to_owned()).collect(),
        }
    }

    #[test]
    fn placeholders_fill_in_place_once_and_never_split_an_argument() {
        let l = launcher(&[
            "ssh",
            "{user}@{host}",
            "-p",
            "{port}",
            "--title={name}",
            "{ not one }",
            "{}",
        ]);
        l.validate().unwrap();
        assert_eq!(
            l.argv_for(&vars()).unwrap(),
            [
                "ssh",
                "operator@10.0.0.5",
                "-p",
                "8443",
                // Spaces, quotes and "{host}" inside a value stay one
                // argument and are not expanded again.
                "--title=rack 4; rm -rf $HOME `id` {host}",
                "{ not one }",
                "{}",
            ]
        );
    }

    #[test]
    fn a_password_placeholder_or_any_unknown_one_fails_validation() {
        for word in [
            "password", "Password", "pass", "secret", "token", "profile", "HOST", "id",
        ] {
            let l = launcher(&["ssh", &format!("--x={{{word}}}")]);
            let err = l.validate().unwrap_err().to_string();
            assert!(err.contains(&format!("{{{word}}}")), "{err}");
            assert!(err.contains("never gets a password"), "{err}");
        }
        // Each of the four that exist passes.
        for word in PLACEHOLDERS {
            launcher(&["ssh", &format!("{{{word}}}")])
                .validate()
                .unwrap();
        }
    }

    #[test]
    fn the_program_is_fixed_and_must_exist_in_the_definition() {
        assert!(launcher(&[]).validate().is_err());
        assert!(launcher(&[" "]).validate().is_err());
        assert!(launcher(&["{host}"]).validate().is_err());
        assert!(launcher(&["/opt/{name}/run"]).validate().is_err());
        let mut l = launcher(&["ssh"]);
        l.name = " ".into();
        assert!(l.validate().is_err());
    }

    #[test]
    fn a_value_that_would_become_an_option_is_refused() {
        let l = launcher(&["ssh", "{host}"]);
        let mut v = vars();
        v.host = "-oProxyCommand=touch_x".into();
        assert_eq!(
            l.argv_for(&v),
            Err(LaunchError::OptionInjection {
                launcher: "test".into(),
                placeholder: "host",
                value: "-oProxyCommand=touch_x".into(),
            })
        );
        // Behind fixed text the same value is data, not an option.
        let l = launcher(&["ssh", "--host={host}", "x{name}"]);
        v.name = "-rf".into();
        assert_eq!(
            l.argv_for(&v).unwrap(),
            ["ssh", "--host=-oProxyCommand=touch_x", "x-rf"]
        );
        // An empty user leaves "@host": fine. An empty value alone is fine.
        let l = launcher(&["ssh", "{user}"]);
        v.user = String::new();
        assert_eq!(l.argv_for(&v).unwrap(), ["ssh", ""]);
    }

    #[test]
    fn the_user_of_a_profile_wins_over_the_entry() {
        let mut config = Config::default();
        config
            .upsert_profile(crate::config::Profile {
                name: "lab".into(),
                username: "shared-user".into(),
                source: crate::config::Source::Keychain,
            })
            .unwrap();
        let mut bmc = Bmc::new("", "bmc.example", "d", "own-user");
        assert_eq!(
            Vars::of(&config, &bmc, 443),
            Vars {
                host: "bmc.example".into(),
                port: 443,
                name: "bmc.example".into(),
                user: "own-user".into(),
            }
        );
        bmc.profile = Some("lab".into());
        assert_eq!(Vars::of(&config, &bmc, 443).user, "shared-user");
    }
}
