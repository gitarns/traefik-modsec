//! Where policies come from, and reloading them when their files change.
//!
//! The service polls a hash of every file the policies are built from (the
//! configuration file and the rule files it names, globs expanded) and
//! rebuilds all policies when it changes, or on SIGHUP. A set that fails to
//! load is not used: the previous one keeps serving, the failure is logged
//! and `waf_ruleset_reload_failing` is 1 until a later attempt succeeds.

use std::path::{Path, PathBuf};
use std::time::Instant;

use waf_core::PolicySet;
use waf_core::config::{self, Config};

use crate::App;

/// The policies' definition: a `waf.yaml`, or the single policy built from
/// the environment.
#[derive(Debug, Clone)]
pub struct PolicySource {
    pub config_file: Option<PathBuf>,
    /// Used when `config_file` is `None`.
    pub fallback: Config,
    pub rules_dir: PathBuf,
    /// The service's body limit: default and maximum of `body_limit`.
    pub body_ceiling: u64,
}

impl PolicySource {
    fn config(&self) -> Result<Config, String> {
        match &self.config_file {
            Some(f) => Config::from_file(f).map_err(|e| e.to_string()),
            None => Ok(self.fallback.clone()),
        }
    }

    /// Files the policies are built from, as far as they can be told: if the
    /// configuration does not parse, only the configuration file.
    pub fn watched_files(&self) -> Vec<PathBuf> {
        let configs = self
            .config()
            .and_then(|c| {
                c.policy_configs(&self.rules_dir, self.body_ceiling)
                    .map_err(|e| e.to_string())
            })
            .unwrap_or_default();
        config::watched_files(self.config_file.as_deref(), &configs)
    }

    pub fn fingerprint(&self) -> u64 {
        config::fingerprint(&self.watched_files())
    }

    /// Build every policy. Slow (one CRS compile per policy, in parallel):
    /// call from a blocking context.
    pub fn load(&self) -> Result<PolicySet, String> {
        let cfg = self.config()?;
        let configs = cfg
            .policy_configs(&self.rules_dir, self.body_ceiling)
            .map_err(|e| e.to_string())?;
        PolicySet::load(&configs, &cfg.default_policy).map_err(|e| e.to_string())
    }

    pub fn describe(&self) -> String {
        match &self.config_file {
            Some(f) => f.display().to_string(),
            None => "environment".into(),
        }
    }
}

/// Reload state: the fingerprint of what is loaded.
pub struct Reloader {
    source: PolicySource,
    loaded: u64,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Reload {
    /// Nothing changed since the last attempt.
    Unchanged,
    Reloaded,
    /// The new files do not load; the previous policies stay.
    Failed(String),
}

impl Reloader {
    /// Load the policies for the first time; an error here stops the service.
    pub fn start(source: PolicySource) -> Result<(Self, PolicySet), String> {
        let fp = source.fingerprint();
        let set = source.load()?;
        Ok((Self { source, loaded: fp }, set))
    }

    pub fn source(&self) -> &PolicySource {
        &self.source
    }

    /// Reload if the files changed (or always, with `force`). Blocking.
    ///
    /// The fingerprint is taken before loading, and remembered even when
    /// the load fails: a broken file is tried once, not on every poll; a
    /// file changed during the load is picked up by the next poll.
    pub fn poll(&mut self, app: &App, force: bool) -> Reload {
        let fp = self.source.fingerprint();
        if fp == self.loaded && !force {
            return Reload::Unchanged;
        }
        self.loaded = fp;
        let start = Instant::now();
        match self.source.load() {
            Ok(set) => {
                let names: Vec<String> = set.iter().map(|p| p.name().to_string()).collect();
                app.swap(set);
                app.record_reload(true);
                tracing::info!(
                    source = %self.source.describe(),
                    policies = ?names,
                    ms = start.elapsed().as_millis() as u64,
                    "policies reloaded"
                );
                Reload::Reloaded
            }
            Err(e) => {
                app.record_reload(false);
                tracing::error!(
                    source = %self.source.describe(),
                    error = %e,
                    "reload failed; the previous policies stay in force"
                );
                Reload::Failed(e)
            }
        }
    }
}

/// Env-only setup: one policy over `rules/custom/{before,after}-crs/*.conf`.
pub fn fallback_config(name: &str, mode: config::ModeName, rules_dir: &Path) -> Config {
    Config::single(
        name,
        config::Settings {
            mode: Some(mode),
            rules_before_crs: Some(vec!["custom/before-crs/*.conf".into()]),
            rules_after_crs: Some(vec!["custom/after-crs/*.conf".into()]),
            ..Default::default()
        },
        rules_dir.to_path_buf(),
    )
}
