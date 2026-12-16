//! Which proxy a BMC is reached through, and which certificate authorities
//! apply to it.
//!
//! The rules, most specific first:
//!
//! 1. the BMC's own `proxy` (a proxy name, or `"direct"` for none);
//! 2. a proxy that lists one of the BMC's tags;
//! 3. a proxy that lists the BMC's site;
//! 4. the proxy marked `default`;
//! 5. no proxy.
//!
//! Two proxies claiming a BMC on the same level is an error, not a guess:
//! picking either one, or going direct, would send the connection somewhere
//! the user did not ask for. For the same reason a proxy that cannot be used
//! (no stored password) is an error and never a reason to connect directly.

use std::sync::Arc;

use bmcview_driver_api::{Error, ErrorKind, Proxy};

use crate::config::{Bmc, Config, DIRECT, ProxyDef, ProxyKind};
use crate::credentials::proxy_entry;
use crate::secrets::{Secret, SecretError, SecretStore};
use crate::tofu::{CaBundle, TofuError};

/// The rule that assigned a proxy to a BMC.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Why {
    /// The BMC names the proxy itself.
    Bmc,
    /// The proxy lists this tag of the BMC.
    Tag(String),
    /// The proxy lists the BMC's site.
    Site(String),
    /// The proxy is the default.
    Default,
}

/// A proxy definition and the rule that selected it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Choice<'a> {
    pub proxy: &'a ProxyDef,
    pub why: Why,
}

#[derive(Debug, thiserror::Error)]
pub enum ProxyError {
    #[error("BMC {bmc:?} names the proxy {proxy:?}, which does not exist")]
    Unknown { bmc: String, proxy: String },
    #[error(
        "BMC {bmc:?} is claimed by more than one proxy ({}) {level}; \
         set the proxy on the BMC itself",
        proxies.join(", ")
    )]
    Ambiguous {
        bmc: String,
        /// "by tag", "by site" or "as the default".
        level: &'static str,
        proxies: Vec<String>,
    },
    #[error("proxy {proxy:?} has the user name {username:?} but no stored password")]
    NoPassword { proxy: String, username: String },
    #[error("proxy {proxy:?}: {source}")]
    Secret {
        proxy: String,
        #[source]
        source: SecretError,
    },
    #[error(transparent)]
    CaBundle(#[from] TofuError),
}

impl ProxyError {
    /// For the layers that speak the driver API's error type. Never a
    /// reachability kind: nothing was contacted.
    pub fn to_error(&self) -> Error {
        Error::new(ErrorKind::Local, self.to_string())
    }
}

/// Which proxy definition applies to `bmc`, and why. `None` = direct.
pub fn choose<'a>(config: &'a Config, bmc: &Bmc) -> Result<Option<Choice<'a>>, ProxyError> {
    let title = || bmc.title().to_owned();
    if let Some(name) = &bmc.proxy {
        if name == DIRECT {
            return Ok(None);
        }
        return match config.proxy(name) {
            Some(proxy) => Ok(Some(Choice {
                proxy,
                why: Why::Bmc,
            })),
            None => Err(ProxyError::Unknown {
                bmc: title(),
                proxy: name.clone(),
            }),
        };
    }
    let one = |level: &'static str, found: Vec<Choice<'a>>| -> Result<_, ProxyError> {
        let mut names: Vec<&str> = found.iter().map(|c| c.proxy.name.as_str()).collect();
        names.dedup();
        if names.len() > 1 {
            return Err(ProxyError::Ambiguous {
                bmc: title(),
                level,
                proxies: names.into_iter().map(str::to_owned).collect(),
            });
        }
        Ok(found.into_iter().next())
    };
    let by_tag = config
        .proxies
        .iter()
        .filter_map(|p| {
            let tag = p.tags.iter().find(|t| bmc.tags.contains(t))?;
            Some(Choice {
                proxy: p,
                why: Why::Tag(tag.clone()),
            })
        })
        .collect();
    if let Some(choice) = one("by tag", by_tag)? {
        return Ok(Some(choice));
    }
    let by_site = config
        .proxies
        .iter()
        .filter(|p| !bmc.site.is_empty() && p.sites.contains(&bmc.site))
        .map(|p| Choice {
            proxy: p,
            why: Why::Site(bmc.site.clone()),
        })
        .collect();
    if let Some(choice) = one("by site", by_site)? {
        return Ok(Some(choice));
    }
    let default = config
        .proxies
        .iter()
        .filter(|p| p.default)
        .map(|p| Choice {
            proxy: p,
            why: Why::Default,
        })
        .collect();
    one("as the default", default)
}

/// How to reach a BMC.
#[derive(Debug, Clone)]
pub enum Route<'a> {
    Direct,
    /// Through a SOCKS5 or HTTP CONNECT proxy; goes into
    /// `Target::with_proxy`.
    Proxy {
        name: &'a str,
        proxy: Proxy,
    },
    /// Through an SSH jump host, which the SSH layer sets up.
    Jump(&'a ProxyDef),
}

impl Route<'_> {
    /// The value for `Target::with_proxy`. `Err` for a jump host: that
    /// needs a tunnel first, and treating it as "no proxy" would connect
    /// directly.
    pub fn proxy(&self) -> Result<Option<Proxy>, Error> {
        match self {
            Route::Direct => Ok(None),
            Route::Proxy { proxy, .. } => Ok(Some(proxy.clone())),
            Route::Jump(def) => Err(Error::new(
                ErrorKind::Local,
                format!(
                    "proxy {:?} is an SSH jump host and needs a tunnel",
                    def.name
                ),
            )),
        }
    }
}

/// Resolves the route to `bmc`, reading the proxy password from `secrets`
/// when the proxy has a user name. Contacts nothing.
pub fn route<'a>(
    config: &'a Config,
    bmc: &Bmc,
    secrets: &dyn SecretStore,
) -> Result<Route<'a>, ProxyError> {
    let Some(Choice { proxy: def, .. }) = choose(config, bmc)? else {
        return Ok(Route::Direct);
    };
    let proxy = match def.kind {
        ProxyKind::SshJump => return Ok(Route::Jump(def)),
        ProxyKind::Socks5 => Proxy::socks5(&def.host, def.port),
        ProxyKind::HttpConnect => Proxy::http_connect(&def.host, def.port),
    };
    let proxy = if def.username.is_empty() {
        proxy
    } else {
        let password = password(secrets, &def.name)?.ok_or_else(|| ProxyError::NoPassword {
            proxy: def.name.clone(),
            username: def.username.clone(),
        })?;
        proxy.with_auth(&def.username, password.expose())
    };
    Ok(Route::Proxy {
        name: &def.name,
        proxy,
    })
}

/// The stored password of a proxy, if any.
pub fn password(secrets: &dyn SecretStore, proxy: &str) -> Result<Option<Secret>, ProxyError> {
    secrets
        .get(&proxy_entry(proxy))
        .map_err(|source| ProxyError::Secret {
            proxy: proxy.to_owned(),
            source,
        })
}

/// Stores a proxy's password in the secret store (never in the config).
pub fn set_password(
    secrets: &dyn SecretStore,
    proxy: &str,
    password: &Secret,
) -> Result<(), ProxyError> {
    secrets
        .set(&proxy_entry(proxy), password)
        .map_err(|source| ProxyError::Secret {
            proxy: proxy.to_owned(),
            source,
        })
}

/// Removes a proxy's stored password; call it when the proxy is deleted.
pub fn forget_password(secrets: &dyn SecretStore, proxy: &str) -> Result<(), ProxyError> {
    secrets
        .delete(&proxy_entry(proxy))
        .map_err(|source| ProxyError::Secret {
            proxy: proxy.to_owned(),
            source,
        })
}

/// Paths of the CA bundles that apply to `bmc`: the global one and the one
/// of the proxy it is reached through.
pub fn ca_files_for(config: &Config, bmc: &Bmc) -> Result<Vec<String>, ProxyError> {
    let mut files: Vec<String> = config.settings.ca_bundle.iter().cloned().collect();
    if let Some(choice) = choose(config, bmc)?
        && let Some(path) = &choice.proxy.ca_bundle
        && !files.contains(path)
    {
        files.push(path.clone());
    }
    Ok(files)
}

/// Loads the authorities that apply to `bmc`. `None` = none configured. A
/// configured file that cannot be read is an error: carrying on without it
/// would turn "trusted by our CA" into a pin prompt without saying why.
pub fn anchors_for(config: &Config, bmc: &Bmc) -> Result<Option<Arc<CaBundle>>, ProxyError> {
    let bundles = ca_files_for(config, bmc)?
        .iter()
        .map(|path| CaBundle::load(std::path::Path::new(path)))
        .collect::<Result<Vec<_>, _>>()?;
    match bundles.len() {
        0 => Ok(None),
        _ => Ok(Some(Arc::new(CaBundle::merged(&bundles)?))),
    }
}
