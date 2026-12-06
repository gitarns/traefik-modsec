//! Policies (a compiled CRS ruleset plus our own rules) and request inspection.
//!
//! A policy is compiled once and shared across threads (`ModSecurity` is
//! `Send + Sync`); each check runs one engine transaction, synchronously.
//! Callers on an async runtime should run [`Policy::check`] on a blocking pool.

pub mod config;
mod lint;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

use waf_protocol::{Action, CheckMeta, CheckResponse, RuleHit, Score};
use zentinel_modsec::ModSecurity;
use zentinel_modsec::variables::MutableCollection;

/// TX variable set when the plugin sent only a prefix of the body; the base
/// rules 200002/200003 skip body-parse errors when it is present.
pub const TX_BODY_TRUNCATED: &str = "waf_body_truncated";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// Deny what the rules deny.
    Enforce,
    /// Evaluate exactly as `Enforce`, but answer `detect` instead of `deny`.
    ///
    /// The engine itself always runs with `SecRuleEngine On`: ModSecurity's
    /// own DetectionOnly does not report what would have been blocked, so
    /// the verdict is turned into `detect` here instead. Rollout logs then
    /// show precisely what enforcement would do, status included.
    DetectOnly,
}

#[derive(Debug, Clone)]
pub struct PolicyConfig {
    pub name: String,
    pub mode: Mode,
    /// Base directives, loaded first (`rules/base/modsecurity.conf`).
    pub base: PathBuf,
    /// Unpacked CRS release (`rules/crs`, see scripts/fetch-crs.sh).
    pub crs_dir: PathBuf,
    /// Files or globs loaded after `crs-setup.conf`, before the CRS rules:
    /// CRS settings (paranoia level, thresholds) and runtime exclusions (`ctl:`).
    pub before_crs: Vec<PathBuf>,
    /// Files or globs loaded after the CRS rules: startup exclusions
    /// (`SecRuleRemoveById`, `SecRuleUpdateTargetById`).
    pub after_crs: Vec<PathBuf>,
    /// Largest body the engine inspects; must be at least the plugin's maxBodyBytes.
    pub body_limit: u64,
    /// Status for a deny whose rule names none.
    pub deny_status: u16,
    /// Generated SecLang (CRS settings and exclusions, see [`config`]),
    /// placed after `crs-setup.conf` and before `before_crs`.
    pub setup: String,
    /// Generated SecLang placed last, after `after_crs` (startup target
    /// updates, which must follow the rules they update).
    pub setup_after: String,
}

impl PolicyConfig {
    /// A policy over `rules_root` laid out as in this repository.
    pub fn new(name: impl Into<String>, rules_root: &Path) -> Self {
        Self {
            name: name.into(),
            mode: Mode::Enforce,
            base: rules_root.join("base/modsecurity.conf"),
            crs_dir: rules_root.join("crs"),
            before_crs: Vec::new(),
            after_crs: Vec::new(),
            body_limit: 1 << 20,
            deny_status: 403,
            setup: String::new(),
            setup_after: String::new(),
        }
    }

    /// The SecLang document the policy compiles from.
    pub fn source(&self) -> Result<String, LoadError> {
        let mut s = String::new();
        s.push_str("SecRuleEngine On\n");
        s.push_str("SecRequestBodyAccess On\n");
        s.push_str(&format!("SecRequestBodyLimit {}\n", self.body_limit));
        s.push_str("SecRequestBodyLimitAction ProcessPartial\n");
        include(&mut s, &self.base, true)?;
        include(&mut s, &self.crs_dir.join("crs-setup.conf"), true)?;
        s.push_str(&self.setup);
        for p in &self.before_crs {
            include(&mut s, p, false)?;
        }
        include(&mut s, &self.crs_dir.join("rules/*.conf"), false)?;
        for p in &self.after_crs {
            include(&mut s, p, false)?;
        }
        s.push_str(&self.setup_after);
        Ok(s)
    }

    /// Only what is ours (generated rules and the custom files), for the
    /// strict check in [`lint`].
    fn own_source(&self) -> Result<String, LoadError> {
        let mut s = self.setup.clone();
        for p in self.before_crs.iter().chain(&self.after_crs) {
            include(&mut s, p, false)?;
        }
        s.push_str(&self.setup_after);
        Ok(s)
    }
}

/// Append an `Include` with an absolute path (the engine resolves relative
/// paths against the working directory, which is not where the rules are).
fn include(s: &mut String, path: &Path, must_exist: bool) -> Result<(), LoadError> {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir().map_err(LoadError::Io)?.join(path)
    };
    if must_exist && !abs.is_file() {
        return Err(LoadError::Missing(abs));
    }
    let text = abs
        .to_str()
        .ok_or_else(|| LoadError::BadPath(abs.clone()))?;
    if text.contains(['"', '\n', '\r']) {
        return Err(LoadError::BadPath(abs));
    }
    s.push_str(&format!("Include \"{text}\"\n"));
    Ok(())
}

#[derive(Debug, thiserror::Error)]
pub enum LoadError {
    #[error("required rules file not found: {0} (run scripts/fetch-crs.sh?)")]
    Missing(PathBuf),
    #[error("unusable rules path: {0}")]
    BadPath(PathBuf),
    #[error("{0}")]
    Io(std::io::Error),
    #[error("rules failed to compile: {0}")]
    Compile(#[from] zentinel_modsec::Error),
    #[error("policy self-test failed: {0}")]
    SelfTest(String),
    #[error("custom rules rejected: {0}")]
    Lint(String),
}

#[derive(Debug, thiserror::Error)]
#[error("engine error: {0}")]
pub struct CheckError(#[from] zentinel_modsec::Error);

pub struct Policy {
    name: String,
    mode: Mode,
    deny_status: u16,
    body_limit: u64,
    engine: ModSecurity,
}

impl Policy {
    pub fn load(cfg: &PolicyConfig) -> Result<Self, LoadError> {
        let own_ids = lint::own_rules(&cfg.own_source()?)?;
        let src = cfg.source()?;
        let mut engine = ModSecurity::from_string(&src)?;
        lint::no_shared_ids(engine.ruleset(), &own_ids)?;
        engine.set_default_status(cfg.deny_status);
        let policy = Self {
            name: cfg.name.clone(),
            mode: cfg.mode,
            deny_status: cfg.deny_status,
            body_limit: cfg.body_limit,
            engine,
        };
        policy.self_test()?;
        tracing::info!(policy = %cfg.name, rules = policy.rule_count(), mode = ?cfg.mode, "policy loaded");
        Ok(policy)
    }

    /// Warm the engine up and make sure the policy detects something: a policy
    /// that compiles but matches nothing (empty or wrong rules directory) must
    /// not start. Detection is judged by rule tags, so it holds in every mode.
    fn self_test(&self) -> Result<(), LoadError> {
        let probe = |uri: &str| CheckMeta {
            v: waf_protocol::VERSION,
            id: "waf-self-test".into(),
            policy: None,
            client: waf_protocol::Peer {
                ip: "127.0.0.1".into(),
                port: 0,
            },
            server: waf_protocol::Server {
                host: "localhost".into(),
                port: 80,
                tls: false,
            },
            method: "GET".into(),
            uri: uri.into(),
            proto: "HTTP/1.1".into(),
            headers: vec![
                ("Host".into(), "localhost".into()),
                ("User-Agent".into(), "waf-self-test".into()),
                ("Accept".into(), "*/*".into()),
            ],
            body: waf_protocol::BodyInfo {
                length: None,
                inspected: 0,
                truncated: false,
            },
        };
        let run = |uri: &str| {
            self.check(&probe(uri), b"")
                .map_err(|e| LoadError::SelfTest(e.to_string()))
        };
        run("/")?;
        let attack = run("/waf-self-test?id=1%27%20UNION%20SELECT%20password%20FROM%20users--")?;
        let detected = attack
            .response
            .rules
            .iter()
            .any(|r| r.tags.iter().any(|t| t.starts_with("attack-")));
        if !detected {
            return Err(LoadError::SelfTest(
                "a SQL injection probe matched no attack rule".into(),
            ));
        }
        Ok(())
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn mode(&self) -> Mode {
        self.mode
    }

    /// Largest body this policy inspects.
    pub fn body_limit(&self) -> u64 {
        self.body_limit
    }

    pub fn rule_count(&self) -> usize {
        self.engine.rule_count()
    }

    /// Inspect one request: headers (phase 1), then the body (phase 2). The
    /// details (`matched_rules`, `matched_vars`, `logdata`) are filled in
    /// only when the verdict is not `allow`: see [`Details`].
    pub fn check(&self, meta: &CheckMeta, body: &[u8]) -> Result<Outcome, CheckError> {
        self.check_with(meta, body, Details::OnVerdict)
    }

    /// [`Policy::check`], choosing when the details are filled in.
    pub fn check_with(
        &self,
        meta: &CheckMeta,
        body: &[u8],
        details: Details,
    ) -> Result<Outcome, CheckError> {
        let start = Instant::now();
        let mut tx = self.engine.new_transaction();
        tx.set_unique_id(&meta.id);
        tx.set_client_addr(&meta.client.ip, meta.client.port);
        tx.set_server_name(&meta.server.host);
        if meta.body.truncated {
            tx.tx_mut()
                .set(TX_BODY_TRUNCATED.to_string(), "1".to_string());
        }

        tx.process_uri(&meta.uri, &meta.method, &meta.proto)?;
        for (name, value) in &meta.headers {
            tx.add_request_header(name, value)?;
        }
        tx.process_request_headers()?;
        if tx.intervention().is_none() {
            if !body.is_empty() {
                tx.append_request_body(body)?;
            }
            tx.process_request_body()?;
        }

        let (action, status) = match tx.intervention() {
            None => (Action::Allow, 0),
            Some(i) => {
                let status = if i.status == 0 {
                    self.deny_status
                } else {
                    i.status
                };
                match self.mode {
                    Mode::Enforce => (Action::Deny, status),
                    Mode::DetectOnly => (Action::Detect, status),
                }
            }
        };

        let rules = tx
            .messages()
            .iter()
            .filter_map(|m| {
                Some(RuleHit {
                    id: m.rule_id.clone()?,
                    msg: m.msg.clone().unwrap_or_default(),
                    tags: m.tags.clone(),
                })
            })
            .collect();

        let score = Score {
            inbound: tx_int(tx.tx().values("blocking_inbound_anomaly_score")),
            threshold: tx_int(tx.tx().values("inbound_anomaly_score_threshold")),
        };

        // Copying every match out of the transaction costs several percent of
        // a benign check, and only audit events (deny, detect) read it.
        let full = details == Details::Always || action != Action::Allow;
        let (matched_rules, matched_vars, logdata) = if full {
            (
                tx.matched_rules().to_vec(),
                tx.matched_data()
                    .iter()
                    .filter_map(|m| {
                        Some(MatchedVar {
                            rule_id: m.rule_id.clone()?,
                            variable: m.variable.clone(),
                            value: m.value.clone(),
                        })
                    })
                    .collect(),
                tx.messages()
                    .iter()
                    .filter_map(|m| Some((m.rule_id.clone()?, m.data.clone()?)))
                    .collect(),
            )
        } else {
            Default::default()
        };

        Ok(Outcome {
            response: CheckResponse {
                action,
                status,
                tx: meta.id.clone(),
                score,
                rules,
                us: start.elapsed().as_micros() as u64,
            },
            matched_rules,
            matched_vars,
            logdata,
        })
    }
}

/// The policies a service answers with, by name.
pub struct PolicySet {
    policies: BTreeMap<String, Arc<Policy>>,
    default: String,
}

impl PolicySet {
    /// Compile every policy (in parallel: each is a full CRS compile), or
    /// fail with the first error.
    pub fn load(configs: &[PolicyConfig], default: &str) -> Result<Self, SetError> {
        let loaded: Vec<Result<Policy, LoadError>> = std::thread::scope(|s| {
            let handles: Vec<_> = configs
                .iter()
                .map(|c| s.spawn(move || Policy::load(c)))
                .collect();
            handles
                .into_iter()
                .map(|h| h.join().expect("policy load panicked"))
                .collect()
        });
        let mut policies = BTreeMap::new();
        for (cfg, res) in configs.iter().zip(loaded) {
            let policy = res.map_err(|e| SetError::Policy(cfg.name.clone(), e))?;
            policies.insert(cfg.name.clone(), Arc::new(policy));
        }
        if !policies.contains_key(default) {
            return Err(SetError::NoDefault(default.to_string()));
        }
        Ok(Self {
            policies,
            default: default.to_string(),
        })
    }

    /// A set of exactly one policy, which is the default.
    pub fn single(policy: Arc<Policy>) -> Self {
        let name = policy.name().to_string();
        Self {
            policies: BTreeMap::from([(name.clone(), policy)]),
            default: name,
        }
    }

    /// This set plus `policy`, replacing one of the same name.
    pub fn with(mut self, policy: Arc<Policy>) -> Self {
        self.policies.insert(policy.name().to_string(), policy);
        self
    }

    /// The named policy, or the default one for `None`.
    pub fn get(&self, name: Option<&str>) -> Option<&Arc<Policy>> {
        self.policies.get(name.unwrap_or(&self.default))
    }

    pub fn default_name(&self) -> &str {
        &self.default
    }

    pub fn iter(&self) -> impl Iterator<Item = &Arc<Policy>> {
        self.policies.values()
    }
}

#[derive(Debug, thiserror::Error)]
pub enum SetError {
    #[error("policy {0}: {1}")]
    Policy(String, LoadError),
    #[error("default policy {0:?} is not defined")]
    NoDefault(String),
}

/// When [`Policy::check_with`] fills in an [`Outcome`]'s details.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Details {
    /// Only for a `deny` or `detect` verdict; empty for `allow`.
    #[default]
    OnVerdict,
    /// For every verdict (tests, the go-ftw log).
    Always,
}

/// Result of a check: the wire response plus what only the service sees.
#[derive(Debug, Clone)]
pub struct Outcome {
    pub response: CheckResponse,
    /// Every rule that matched, `nolog` ones included (the response lists logged rules only).
    /// This and the next two are empty for `allow` unless [`Details::Always`].
    pub matched_rules: Vec<String>,
    /// Which variable each rule matched, and its value after transformations.
    /// The value is request data: audit only when explicitly enabled, redacted.
    pub matched_vars: Vec<MatchedVar>,
    /// `(rule id, expanded logdata)` of logged rules. Request data, like `matched_vars`.
    pub logdata: Vec<(String, String)>,
}

#[derive(Debug, Clone)]
pub struct MatchedVar {
    pub rule_id: String,
    pub variable: String,
    pub value: String,
}

fn tx_int(values: &[String]) -> i32 {
    values
        .first()
        .and_then(|v| v.trim().parse().ok())
        .unwrap_or(0)
}
