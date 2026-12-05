//! `waf.yaml`: named policies, their CRS settings and their exclusions.
//!
//! Exclusions are compiled to SecLang rules evaluated in phase 1 before the
//! CRS rules, each removing rules, tags or targets for the rest of the
//! transaction with `ctl:`; targets with a `*` key segment, which `ctl:`
//! cannot express, to startup `SecRuleUpdateTarget*` with a key regex. Every value that ends up in SecLang is checked
//! against a strict character set first, so the file cannot inject directives.
//!
//! ```yaml
//! version: 1
//! default_policy: default
//! defaults:
//!   mode: detect-only
//!   paranoia_level: 1
//! policies:
//!   default: {}
//!   api:
//!     mode: enforce
//!     allowed_content_types: [application/json]
//!     exclusions:
//!       - name: uploads take any file name
//!         path_prefix: /v1/files
//!         methods: [POST]
//!         remove_rules: [920420]
//!       - name: chat messages are free text   # `*`: no path or method condition
//!         remove_targets:
//!           - {tag: attack-sqli, target: "ARGS:json.messages.*.content"}
//! ```

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use serde::Deserialize;

use crate::{Mode, PolicyConfig};

/// First id of the rules generated for exclusions; ids 1-89999 are left to
/// hand-written rules (see rules/custom/README.md).
pub const EXCLUSION_ID_BASE: u32 = 90_000;
/// Most exclusions one policy may have (ids 90000-98999).
pub const MAX_EXCLUSIONS: usize = 9_000;
/// Id of the generated rule that sets a policy's CRS variables.
pub const SETTINGS_RULE_ID: u32 = 99_000;

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("cannot read {0}: {1}")]
    Read(PathBuf, std::io::Error),
    #[error("{0}: {1}")]
    Parse(PathBuf, serde_yaml::Error),
    #[error("{0}")]
    Invalid(String),
}

fn invalid(msg: impl Into<String>) -> ConfigError {
    ConfigError::Invalid(msg.into())
}

/// The parsed file, before validation. Build [`PolicyConfig`]s with
/// [`Config::policy_configs`], which validates everything.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub version: u32,
    /// Policy used when a request names none.
    #[serde(default = "default_policy_name")]
    pub default_policy: String,
    /// Settings every policy starts from.
    #[serde(default)]
    pub defaults: Settings,
    pub policies: BTreeMap<String, Settings>,
    /// Directory relative rule paths are resolved against: the file's own.
    #[serde(skip)]
    pub base_dir: PathBuf,
}

fn default_policy_name() -> String {
    "default".into()
}

/// Settings of a policy. Unset fields come from `defaults`, then from the
/// built-in defaults; `exclusions` add up (those of `defaults` come first).
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    pub mode: Option<ModeName>,
    /// CRS blocking paranoia level, 1-4 (CRS default 1).
    pub paranoia_level: Option<u8>,
    /// Rules up to this level run and are logged without adding to the
    /// blocking score; at least `paranoia_level` (CRS default: equal).
    pub detection_paranoia_level: Option<u8>,
    /// Inbound anomaly score at which a request is denied (CRS default 5).
    pub inbound_anomaly_threshold: Option<u32>,
    /// Largest body inspected, in bytes. At most the service's WAF_BODY_LIMIT.
    pub body_limit: Option<u64>,
    /// Status for a deny whose rule names none (default 403).
    pub deny_status: Option<u16>,
    /// Replaces the CRS list of request content types (rule 920420).
    pub allowed_content_types: Option<Vec<String>>,
    /// Replaces the CRS list of request methods (rule 911100).
    pub allowed_methods: Option<Vec<String>>,
    /// Rule files or globs loaded before the CRS rules.
    pub rules_before_crs: Option<Vec<String>>,
    /// Rule files or globs loaded after the CRS rules.
    pub rules_after_crs: Option<Vec<String>>,
    #[serde(default)]
    pub exclusions: Vec<Exclusion>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ModeName {
    Enforce,
    DetectOnly,
}

impl From<ModeName> for Mode {
    fn from(m: ModeName) -> Self {
        match m {
            ModeName::Enforce => Mode::Enforce,
            ModeName::DetectOnly => Mode::DetectOnly,
        }
    }
}

/// Rules, tags or targets to stop evaluating, for requests matching
/// `path_prefix` and `methods` (both optional: absent means every request).
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Exclusion {
    /// Free text, for the reader and in errors.
    pub name: Option<String>,
    /// Path the request must start with, as sent by the client and once
    /// decoded (a prefix reached only through %-encoding or `..` does not count).
    pub path_prefix: Option<String>,
    pub methods: Option<Vec<String>>,
    /// Rule ids or ranges (`942100` or `"942100-942199"`).
    #[serde(default)]
    pub remove_rules: Vec<RuleRef>,
    /// CRS tags, e.g. `attack-sqli` or `paranoia-level/2`.
    #[serde(default)]
    pub remove_tags: Vec<String>,
    /// One variable of some rules: `{rule: 942100, target: ARGS:q}` or
    /// `{tag: attack-xss, target: REQUEST_COOKIES:session}`.
    #[serde(default)]
    pub remove_targets: Vec<TargetRemoval>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub enum RuleRef {
    Id(u32),
    Text(String),
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TargetRemoval {
    pub rule: Option<RuleRef>,
    pub tag: Option<String>,
    pub target: String,
}

impl Config {
    pub fn from_file(path: &Path) -> Result<Self, ConfigError> {
        let text =
            std::fs::read_to_string(path).map_err(|e| ConfigError::Read(path.to_path_buf(), e))?;
        let mut cfg: Config =
            serde_yaml::from_str(&text).map_err(|e| ConfigError::Parse(path.to_path_buf(), e))?;
        cfg.base_dir = path
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."));
        Ok(cfg)
    }

    /// One policy, `name`, with `defaults`: what the service runs without a
    /// configuration file.
    pub fn single(name: &str, defaults: Settings, base_dir: PathBuf) -> Self {
        Self {
            version: 1,
            default_policy: name.to_string(),
            defaults,
            policies: BTreeMap::from([(name.to_string(), Settings::default())]),
            base_dir,
        }
    }

    /// Validate and resolve every policy. `body_ceiling` is the largest body
    /// the service accepts, and the default `body_limit`.
    pub fn policy_configs(
        &self,
        rules_root: &Path,
        body_ceiling: u64,
    ) -> Result<Vec<PolicyConfig>, ConfigError> {
        if self.version != 1 {
            return Err(invalid(format!(
                "unsupported version {} (expected 1)",
                self.version
            )));
        }
        if self.policies.is_empty() {
            return Err(invalid("no policies defined"));
        }
        if !self.policies.contains_key(&self.default_policy) {
            return Err(invalid(format!(
                "default_policy {:?} is not defined",
                self.default_policy
            )));
        }
        self.policies
            .iter()
            .map(|(name, own)| {
                check_policy_name(name)?;
                self.resolve(name, own, rules_root, body_ceiling)
                    .map_err(|e| invalid(format!("policy {name}: {e}")))
            })
            .collect()
    }

    fn resolve(
        &self,
        name: &str,
        own: &Settings,
        rules_root: &Path,
        body_ceiling: u64,
    ) -> Result<PolicyConfig, String> {
        let d = &self.defaults;
        macro_rules! pick {
            ($f:ident) => {
                own.$f.clone().or_else(|| d.$f.clone())
            };
        }
        let mut cfg = PolicyConfig::new(name, rules_root);
        cfg.mode = pick!(mode).map_or(Mode::DetectOnly, Mode::from);

        let body_limit = pick!(body_limit).unwrap_or(body_ceiling);
        if body_limit == 0 || body_limit > body_ceiling {
            return Err(format!(
                "body_limit {body_limit} must be between 1 and the service limit {body_ceiling}"
            ));
        }
        cfg.body_limit = body_limit;

        let deny_status = pick!(deny_status).unwrap_or(403);
        if !(400..=599).contains(&deny_status) {
            return Err(format!("deny_status {deny_status} is not a 4xx/5xx status"));
        }
        cfg.deny_status = deny_status;

        let resolve_paths = |list: Option<Vec<String>>| -> Result<Vec<PathBuf>, String> {
            list.unwrap_or_default()
                .into_iter()
                .map(|p| {
                    if p.is_empty() || p.contains(['"', '\n', '\r']) {
                        return Err(format!("unusable rules path {p:?}"));
                    }
                    Ok(self.base_dir.join(p))
                })
                .collect()
        };
        cfg.before_crs = resolve_paths(pick!(rules_before_crs))?;
        cfg.after_crs = resolve_paths(pick!(rules_after_crs))?;

        let mut setup = String::new();
        let mut after = String::new();
        settings_rule(
            &mut setup,
            pick!(paranoia_level),
            pick!(detection_paranoia_level),
            pick!(inbound_anomaly_threshold),
            pick!(allowed_content_types),
            pick!(allowed_methods),
        )?;
        let exclusions: Vec<&Exclusion> = d.exclusions.iter().chain(&own.exclusions).collect();
        if exclusions.len() > MAX_EXCLUSIONS {
            return Err(format!("more than {MAX_EXCLUSIONS} exclusions"));
        }
        for (i, ex) in exclusions.iter().enumerate() {
            let label = ex.name.as_deref().map_or_else(
                || format!("exclusion {}", i + 1),
                |n| format!("exclusion {} ({n})", i + 1),
            );
            exclusion_rule(&mut setup, &mut after, EXCLUSION_ID_BASE + i as u32, ex)
                .map_err(|e| format!("{label}: {e}"))?;
        }
        cfg.setup = setup;
        cfg.setup_after = after;
        Ok(cfg)
    }
}

fn check_policy_name(name: &str) -> Result<(), ConfigError> {
    let ok = !name.is_empty()
        && name.len() <= 63
        && name.starts_with(|c: char| c.is_ascii_lowercase() || c.is_ascii_digit())
        && name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_');
    if ok {
        Ok(())
    } else {
        Err(invalid(format!(
            "policy name {name:?}: use 1-63 of a-z, 0-9, '-' and '_', starting with a letter or digit"
        )))
    }
}

/// One `SecAction` setting the CRS variables REQUEST-901 would otherwise
/// default (it only sets those still unset).
fn settings_rule(
    out: &mut String,
    paranoia: Option<u8>,
    detection_paranoia: Option<u8>,
    threshold: Option<u32>,
    content_types: Option<Vec<String>>,
    methods: Option<Vec<String>>,
) -> Result<(), String> {
    let mut actions = Vec::new();
    if let Some(pl) = paranoia {
        if !(1..=4).contains(&pl) {
            return Err(format!("paranoia_level {pl} is not 1-4"));
        }
        actions.push(format!("setvar:tx.blocking_paranoia_level={pl}"));
    }
    if let Some(dpl) = detection_paranoia {
        let pl = paranoia.unwrap_or(1);
        if !(pl..=4).contains(&dpl) {
            return Err(format!(
                "detection_paranoia_level {dpl} must be between paranoia_level ({pl}) and 4"
            ));
        }
        actions.push(format!("setvar:tx.detection_paranoia_level={dpl}"));
    }
    if let Some(t) = threshold {
        if !(1..=10_000).contains(&t) {
            return Err(format!("inbound_anomaly_threshold {t} is not 1-10000"));
        }
        actions.push(format!("setvar:tx.inbound_anomaly_score_threshold={t}"));
    }
    if let Some(types) = content_types {
        if types.is_empty() {
            return Err("allowed_content_types is empty".into());
        }
        for t in &types {
            if !is_mime_type(t) {
                return Err(format!(
                    "allowed_content_types: {t:?} is not a lowercase type/subtype"
                ));
            }
        }
        let list: Vec<String> = types.iter().map(|t| format!("|{t}|")).collect();
        actions.push(format!(
            "setvar:'tx.allowed_request_content_type={}'",
            list.join(" ")
        ));
    }
    if let Some(methods) = methods {
        if methods.is_empty() {
            return Err("allowed_methods is empty".into());
        }
        for m in &methods {
            if !is_method(m) {
                return Err(format!("allowed_methods: {m:?} is not an uppercase method"));
            }
        }
        actions.push(format!("setvar:'tx.allowed_methods={}'", methods.join(" ")));
    }
    if !actions.is_empty() {
        writeln!(
            out,
            "SecAction \"id:{SETTINGS_RULE_ID},phase:1,pass,nolog,t:none,{}\"",
            actions.join(",")
        )
        .unwrap();
    }
    Ok(())
}

fn exclusion_rule(
    out: &mut String,
    after: &mut String,
    id: u32,
    ex: &Exclusion,
) -> Result<(), String> {
    let mut ctls = Vec::new();
    // Targets with a `*` key segment: `ctl:` only takes exact keys, so these
    // become startup target updates with a key regex, after the CRS rules.
    let mut updates = Vec::new();
    for r in &ex.remove_rules {
        ctls.push(format!("ctl:ruleRemoveById={}", rule_ref(r)?));
    }
    for t in &ex.remove_tags {
        check_tag(t)?;
        ctls.push(format!("ctl:ruleRemoveByTag={t}"));
    }
    for t in &ex.remove_targets {
        check_target(&t.target)?;
        let wildcard = target_regex(&t.target);
        if wildcard.is_some() && (ex.path_prefix.is_some() || ex.methods.is_some()) {
            return Err(format!(
                "target {:?}: a '*' key cannot be combined with path_prefix or methods \
                 (the engine removes targets per request by exact key only); use it in an \
                 exclusion without conditions, in a policy for those routes",
                t.target
            ));
        }
        match (&t.rule, &t.tag) {
            (Some(r), None) => {
                let id = rule_ref(r)?;
                if id.contains('-') {
                    return Err(format!(
                        "remove_targets takes a single rule id, not the range {id}"
                    ));
                }
                match &wildcard {
                    Some(target) => {
                        updates.push(format!("SecRuleUpdateTargetById {id} \"!{target}\""))
                    }
                    None => ctls.push(format!("ctl:ruleRemoveTargetById={id};{}", t.target)),
                }
            }
            (None, Some(tag)) => {
                check_tag(tag)?;
                match &wildcard {
                    Some(target) => {
                        updates.push(format!("SecRuleUpdateTargetByTag {tag} \"!{target}\""))
                    }
                    None => ctls.push(format!("ctl:ruleRemoveTargetByTag={tag};{}", t.target)),
                }
            }
            _ => return Err("each remove_targets entry needs exactly one of rule or tag".into()),
        }
    }
    for u in &updates {
        writeln!(after, "{u}").unwrap();
    }
    if ctls.is_empty() && !updates.is_empty() {
        return Ok(());
    }
    if ctls.is_empty() {
        return Err("removes nothing (set remove_rules, remove_tags or remove_targets)".into());
    }

    // Conditions, chained: every one must match for the ctl actions to run.
    let mut conds: Vec<String> = Vec::new();
    if let Some(prefix) = &ex.path_prefix {
        check_path_prefix(prefix)?;
        conds.push(format!("REQUEST_URI_RAW \"@beginsWith {prefix}\""));
        conds.push(format!("REQUEST_FILENAME \"@beginsWith {prefix}\""));
        // No dot segment, so the prefix cannot be left again with /../
        // (backslash as \x5c: the SecLang parser unescapes a doubled one).
        conds.push(r#"REQUEST_FILENAME "!@rx (?:^|[/\x5c])\.\.?(?:[/\x5c]|$)""#.to_string());
    }
    if let Some(methods) = &ex.methods {
        if methods.is_empty() {
            return Err("methods is empty (omit it to match every method)".into());
        }
        for m in methods {
            if !is_method(m) {
                return Err(format!("methods: {m:?} is not an uppercase method"));
            }
        }
        conds.push(format!(
            "REQUEST_METHOD \"@rx ^(?:{})$\"",
            methods.join("|")
        ));
    }

    let head = format!("id:{id},phase:1,pass,nolog,t:none");
    if conds.is_empty() {
        writeln!(out, "SecAction \"{head},{}\"", ctls.join(",")).unwrap();
        return Ok(());
    }
    let last = conds.len() - 1;
    for (i, cond) in conds.iter().enumerate() {
        let mut actions = Vec::new();
        if i == 0 {
            actions.push(head.clone());
            actions.extend(ctls.iter().cloned());
        } else {
            actions.push("t:none".into());
        }
        if i != last {
            actions.push("chain".into());
        }
        writeln!(out, "SecRule {cond} \"{}\"", actions.join(",")).unwrap();
    }
    Ok(())
}

fn rule_ref(r: &RuleRef) -> Result<String, String> {
    let parse = |s: &str| -> Result<u32, String> {
        s.trim()
            .parse::<u32>()
            .ok()
            .filter(|&n| n > 0)
            .ok_or_else(|| format!("{s:?} is not a rule id"))
    };
    match r {
        RuleRef::Id(0) => Err("0 is not a rule id".into()),
        RuleRef::Id(n) => Ok(n.to_string()),
        RuleRef::Text(s) => match s.split_once('-') {
            None => Ok(parse(s)?.to_string()),
            Some((a, b)) => {
                let (a, b) = (parse(a)?, parse(b)?);
                if a > b {
                    return Err(format!("range {s:?} is reversed"));
                }
                Ok(format!("{a}-{b}"))
            }
        },
    }
}

fn check_tag(t: &str) -> Result<(), String> {
    let ok = !t.is_empty()
        && t.len() <= 128
        && t.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '/' | '.'));
    if ok {
        Ok(())
    } else {
        Err(format!(
            "tag {t:?}: use letters, digits, '-', '_', '/' and '.'"
        ))
    }
}

/// `COLLECTION` or `COLLECTION:key`, e.g. `ARGS:json.messages.content` or
/// `REQUEST_COOKIES:session`. No regex keys, commas, quotes or spaces.
fn check_target(t: &str) -> Result<(), String> {
    let (coll, key) = match t.split_once(':') {
        Some((c, k)) => (c, Some(k)),
        None => (t, None),
    };
    let coll_ok = !coll.is_empty()
        && coll
            .chars()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_');
    let key_ok = key.is_none_or(|k| {
        !k.is_empty()
            && k.len() <= 256
            && !k.starts_with('/')
            && k.split('.').all(|seg| {
                seg == "*"
                    || (!seg.is_empty()
                        && seg.chars().all(|c| {
                            c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '[' | ']')
                        }))
            })
    });
    if coll_ok && key_ok {
        Ok(())
    } else {
        Err(format!(
            "target {t:?}: expected COLLECTION or COLLECTION:key, the key made of \
             '.'-separated segments of letters, digits, '-', '_', '[', ']', or '*' for any one segment"
        ))
    }
}

/// `COLL:/^key regex$/` for a checked target whose key has a `*` segment
/// (any one segment: `json.messages.*.content` covers every message).
fn target_regex(t: &str) -> Option<String> {
    let (coll, key) = t.split_once(':')?;
    if !key.split('.').any(|seg| seg == "*") {
        return None;
    }
    let segs: Vec<String> = key
        .split('.')
        .map(|seg| {
            if seg == "*" {
                "[^.]+".to_string()
            } else {
                seg.replace('[', r"\[").replace(']', r"\]")
            }
        })
        .collect();
    Some(format!("{coll}:/^{}$/", segs.join(r"\.")))
}

fn check_path_prefix(p: &str) -> Result<(), String> {
    let ok = p.starts_with('/')
        && p.len() <= 1024
        && p.chars().all(|c| {
            c.is_ascii_alphanumeric()
                || matches!(
                    c,
                    '/' | '.'
                        | '_'
                        | '~'
                        | '-'
                        | ':'
                        | '@'
                        | '!'
                        | '$'
                        | '&'
                        | '('
                        | ')'
                        | '*'
                        | '+'
                        | ','
                        | ';'
                        | '='
                )
        })
        && !p.split('/').any(|seg| seg == "." || seg == "..");
    if ok {
        Ok(())
    } else {
        Err(format!(
            "path_prefix {p:?}: must start with '/', without dot segments, %-escapes, quotes, spaces or braces"
        ))
    }
}

fn is_method(m: &str) -> bool {
    !m.is_empty() && m.len() <= 32 && m.chars().all(|c| c.is_ascii_uppercase())
}

fn is_mime_type(t: &str) -> bool {
    let part = |s: &str| {
        !s.is_empty()
            && s.chars().all(|c| {
                c.is_ascii_lowercase()
                    || c.is_ascii_digit()
                    || matches!(c, '!' | '#' | '$' | '&' | '^' | '_' | '.' | '+' | '-')
            })
    };
    matches!(t.split_once('/'), Some((a, b)) if part(a) && part(b))
}

/// Every file a set of policies is built from, globs expanded, sorted: what
/// a reload watches.
pub fn watched_files(config_file: Option<&Path>, policies: &[PolicyConfig]) -> Vec<PathBuf> {
    let mut files: Vec<PathBuf> = config_file.map(Path::to_path_buf).into_iter().collect();
    for p in policies {
        for pattern in p.before_crs.iter().chain(&p.after_crs) {
            match pattern.to_str().and_then(|s| glob::glob(s).ok()) {
                Some(paths) => files.extend(paths.flatten()),
                None => files.push(pattern.clone()),
            }
        }
    }
    files.sort();
    files.dedup();
    files
}

/// Hash of the contents of `files` (a missing file hashes differently from
/// an empty one). Only compared within one process.
pub fn fingerprint(files: &[PathBuf]) -> u64 {
    use std::hash::{DefaultHasher, Hash, Hasher};
    let mut h = DefaultHasher::new();
    for f in files {
        f.hash(&mut h);
        match std::fs::read(f) {
            Ok(bytes) => {
                1u8.hash(&mut h);
                bytes.hash(&mut h);
            }
            Err(_) => 0u8.hash(&mut h),
        }
    }
    h.finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn resolve(yaml: &str) -> Result<Vec<PolicyConfig>, String> {
        let mut c: Config = serde_yaml::from_str(yaml).map_err(|e| e.to_string())?;
        c.base_dir = PathBuf::from("/etc/waf");
        c.policy_configs(Path::new("/rules"), 1 << 20)
            .map_err(|e| e.to_string())
    }

    fn err(yaml: &str) -> String {
        resolve(yaml).unwrap_err()
    }

    #[test]
    fn defaults_and_overrides() {
        let p = resolve(
            "version: 1
defaults: {mode: enforce, paranoia_level: 2, body_limit: 4096, rules_before_crs: [a/*.conf]}
policies:
  default: {}
  api: {mode: detect-only, deny_status: 418, body_limit: 1024, rules_before_crs: []}
",
        )
        .unwrap();
        let (api, def) = (&p[0], &p[1]);
        assert_eq!(
            (def.name.as_str(), def.mode, def.body_limit),
            ("default", Mode::Enforce, 4096)
        );
        assert_eq!(def.before_crs, vec![PathBuf::from("/etc/waf/a/*.conf")]);
        assert_eq!(def.deny_status, 403);
        assert_eq!(
            (api.mode, api.body_limit, api.deny_status),
            (Mode::DetectOnly, 1024, 418)
        );
        assert!(api.before_crs.is_empty());
        assert!(api.setup.contains("setvar:tx.blocking_paranoia_level=2"));
    }

    #[test]
    fn built_in_defaults() {
        let p = resolve("version: 1\npolicies: {default: {}}").unwrap();
        assert_eq!(p[0].mode, Mode::DetectOnly);
        assert_eq!(p[0].body_limit, 1 << 20);
        assert_eq!(p[0].setup, "");
    }

    #[test]
    fn settings_rule_text() {
        let p = resolve(
            "version: 1
policies:
  default:
    paranoia_level: 2
    detection_paranoia_level: 3
    inbound_anomaly_threshold: 10
    allowed_content_types: [application/json, text/plain]
    allowed_methods: [GET, POST]
",
        )
        .unwrap();
        assert_eq!(
            p[0].setup,
            "SecAction \"id:99000,phase:1,pass,nolog,t:none,\
             setvar:tx.blocking_paranoia_level=2,\
             setvar:tx.detection_paranoia_level=3,\
             setvar:tx.inbound_anomaly_score_threshold=10,\
             setvar:'tx.allowed_request_content_type=|application/json| |text/plain|',\
             setvar:'tx.allowed_methods=GET POST'\"\n"
        );
    }

    #[test]
    fn exclusion_rule_text() {
        let p = resolve(
            r#"version: 1
defaults:
  exclusions:
    - remove_rules: [920350]
policies:
  default:
    exclusions:
      - name: chat
        path_prefix: /v1/chat/completions
        methods: [POST, PUT]
        remove_rules: [942100, "932100-932199"]
        remove_tags: [attack-xss]
        remove_targets:
          - {rule: 941100, target: "ARGS:json.messages.content"}
          - {tag: attack-sqli, target: "REQUEST_COOKIES:session"}
"#,
        )
        .unwrap();
        let expected = concat!(
            "SecAction \"id:90000,phase:1,pass,nolog,t:none,ctl:ruleRemoveById=920350\"\n",
            "SecRule REQUEST_URI_RAW \"@beginsWith /v1/chat/completions\" ",
            "\"id:90001,phase:1,pass,nolog,t:none,",
            "ctl:ruleRemoveById=942100,ctl:ruleRemoveById=932100-932199,",
            "ctl:ruleRemoveByTag=attack-xss,",
            "ctl:ruleRemoveTargetById=941100;ARGS:json.messages.content,",
            "ctl:ruleRemoveTargetByTag=attack-sqli;REQUEST_COOKIES:session,chain\"\n",
            "SecRule REQUEST_FILENAME \"@beginsWith /v1/chat/completions\" \"t:none,chain\"\n",
            "SecRule REQUEST_FILENAME \"!@rx (?:^|[/\\x5c])\\.\\.?(?:[/\\x5c]|$)\" \"t:none,chain\"\n",
            "SecRule REQUEST_METHOD \"@rx ^(?:POST|PUT)$\" \"t:none\"\n",
        );
        assert_eq!(p[0].setup, expected);
    }

    #[test]
    fn wildcard_targets_become_startup_updates() {
        let p = resolve(
            r#"version: 1
policies:
  default:
    exclusions:
      - remove_rules: [920350]
        remove_targets:
          - {tag: attack-sqli, target: "ARGS:json.messages.*.content"}
          - {rule: 942100, target: "ARGS:json.a[0].*"}
      - remove_targets:
          - {tag: attack-rce, target: "ARGS:json.messages.*.content"}
"#,
        )
        .unwrap();
        assert_eq!(
            p[0].setup,
            "SecAction \"id:90000,phase:1,pass,nolog,t:none,ctl:ruleRemoveById=920350\"\n"
        );
        assert_eq!(
            p[0].setup_after,
            concat!(
                "SecRuleUpdateTargetByTag attack-sqli \"!ARGS:/^json\\.messages\\.[^.]+\\.content$/\"\n",
                "SecRuleUpdateTargetById 942100 \"!ARGS:/^json\\.a\\[0\\]\\.[^.]+$/\"\n",
                "SecRuleUpdateTargetByTag attack-rce \"!ARGS:/^json\\.messages\\.[^.]+\\.content$/\"\n",
            )
        );
        let e = resolve(
            "version: 1\npolicies: {default: {exclusions: [{path_prefix: /x, remove_targets: [{tag: t, target: \"ARGS:a.*\"}]}]}}",
        )
        .unwrap_err();
        assert!(e.contains("cannot be combined with path_prefix"), "{e}");
    }

    #[test]
    fn rejects_what_could_inject_or_mislead() {
        for (yaml, needle) in [
            ("version: 2\npolicies: {default: {}}", "unsupported version"),
            ("version: 1\npolicies: {}", "no policies"),
            (
                "version: 1\npolicies: {api: {}}",
                "default_policy \"default\"",
            ),
            (
                "version: 1\npolicies: {default: {}, API: {}}",
                "policy name \"API\"",
            ),
            (
                "version: 1\npolicies: {default: {colour: red}}",
                "unknown field",
            ),
            (
                "version: 1\npolicies: {default: {mode: block}}",
                "unknown variant",
            ),
            (
                "version: 1\npolicies: {default: {paranoia_level: 5}}",
                "paranoia_level 5",
            ),
            (
                "version: 1\npolicies: {default: {paranoia_level: 2, detection_paranoia_level: 1}}",
                "detection_paranoia_level 1",
            ),
            (
                "version: 1\npolicies: {default: {body_limit: 2000000}}",
                "body_limit 2000000",
            ),
            (
                "version: 1\npolicies: {default: {deny_status: 200}}",
                "deny_status 200",
            ),
            (
                "version: 1\npolicies: {default: {allowed_content_types: [\"text/plain|x\"]}}",
                "allowed_content_types",
            ),
            (
                "version: 1\npolicies: {default: {allowed_methods: [\"GET'\"]}}",
                "allowed_methods",
            ),
            (
                "version: 1\npolicies: {default: {rules_before_crs: [\"a\\\"b\"]}}",
                "unusable rules path",
            ),
            (
                "version: 1\npolicies: {default: {exclusions: [{path_prefix: /x}]}}",
                "exclusion 1: removes nothing",
            ),
            (
                "version: 1\npolicies: {default: {exclusions: [{name: n, remove_rules: [\"1,ctl:ruleEngine=Off\"]}]}}",
                "exclusion 1 (n): \"1,ctl:ruleEngine=Off\" is not a rule id",
            ),
            (
                "version: 1\npolicies: {default: {exclusions: [{remove_rules: [\"9-1\"]}]}}",
                "reversed",
            ),
            (
                "version: 1\npolicies: {default: {exclusions: [{remove_rules: [0]}]}}",
                "0 is not a rule id",
            ),
            (
                "version: 1\npolicies: {default: {exclusions: [{remove_tags: [\"a,b\"]}]}}",
                "tag \"a,b\"",
            ),
            (
                "version: 1\npolicies: {default: {exclusions: [{remove_targets: [{rule: 1, target: \"ARGS:/re/\"}]}]}}",
                "target \"ARGS:/re/\"",
            ),
            (
                "version: 1\npolicies: {default: {exclusions: [{remove_targets: [{rule: 1, target: \"ARGS:a*b\"}]}]}}",
                "target \"ARGS:a*b\"",
            ),
            (
                "version: 1\npolicies: {default: {exclusions: [{remove_targets: [{rule: 1, tag: t, target: ARGS}]}]}}",
                "exactly one of rule or tag",
            ),
            (
                "version: 1\npolicies: {default: {exclusions: [{remove_targets: [{rule: \"1-2\", target: ARGS}]}]}}",
                "single rule id",
            ),
            (
                "version: 1\npolicies: {default: {exclusions: [{path_prefix: \"/a\\\" \\\"x\", remove_rules: [1]}]}}",
                "path_prefix",
            ),
            (
                "version: 1\npolicies: {default: {exclusions: [{path_prefix: /a/../b, remove_rules: [1]}]}}",
                "path_prefix",
            ),
            (
                "version: 1\npolicies: {default: {exclusions: [{path_prefix: \"/%{tx.x}\", remove_rules: [1]}]}}",
                "path_prefix",
            ),
            (
                "version: 1\npolicies: {default: {exclusions: [{path_prefix: /a, methods: [], remove_rules: [1]}]}}",
                "methods is empty",
            ),
        ] {
            let e = err(yaml);
            assert!(
                e.contains(needle),
                "{yaml}\n  -> {e}\n  expected {needle:?}"
            );
        }
    }

    #[test]
    fn fingerprint_follows_contents() {
        let dir = std::env::temp_dir().join(format!("waf-fp-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let a = dir.join("a.conf");
        std::fs::write(&a, "x").unwrap();
        let mut cfg = PolicyConfig::new("p", Path::new("/rules"));
        cfg.before_crs = vec![dir.join("*.conf")];
        let files = watched_files(None, std::slice::from_ref(&cfg));
        assert_eq!(files, vec![a.clone()]);
        let f1 = fingerprint(&files);
        assert_eq!(f1, fingerprint(&files));
        std::fs::write(&a, "y").unwrap();
        assert_ne!(f1, fingerprint(&files));
        std::fs::write(dir.join("b.conf"), "").unwrap();
        assert_eq!(watched_files(None, std::slice::from_ref(&cfg)).len(), 2);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
