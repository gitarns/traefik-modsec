//! Strict checks for our own rules (the generated ones and the custom files).
//!
//! The engine is lenient on purpose, for CRS compatibility: it skips unknown
//! directives and keeps a rule whose regex does not compile as a rule that
//! never matches, with a warning in both cases. For a third-party ruleset
//! that keeps the WAF up; for a hand-written rule it means a typo silently
//! removes protection. So our rules are compiled on their own first, and any
//! engine warning, missing id or reused id fails the load (or the reload,
//! which then keeps the previous policies).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use tracing::field::{Field, Visit};
use tracing::{Event, Level, Subscriber};
use tracing_subscriber::layer::{Context, Layer, SubscriberExt};
use zentinel_modsec::CompiledRuleset;
use zentinel_modsec::engine::phase::Phase;

use crate::LoadError;

const PHASES: [Phase; 5] = [
    Phase::RequestHeaders,
    Phase::RequestBody,
    Phase::ResponseHeaders,
    Phase::ResponseBody,
    Phase::Logging,
];

/// Compile `own` alone; return the ids of its rules.
pub(crate) fn own_rules(own: &str) -> Result<BTreeSet<String>, LoadError> {
    if own.trim().is_empty() {
        return Ok(BTreeSet::new());
    }
    let (compiled, warnings) = capture_warnings(|| CompiledRuleset::from_string(own));
    let ruleset = compiled?;
    if !warnings.is_empty() {
        return Err(LoadError::Lint(warnings.join("; ")));
    }
    let mut ids = BTreeSet::new();
    for (id, phase) in rule_heads(&ruleset) {
        let Some(id) = id else {
            return Err(LoadError::Lint(format!(
                "a rule in phase {} has no id",
                phase as u8
            )));
        };
        if !ids.insert(id.clone()) {
            return Err(LoadError::Lint(format!("rule id {id} is used twice")));
        }
    }
    Ok(ids)
}

/// None of `own` is also the id of another rule of the full policy (a CRS
/// rule, typically).
pub(crate) fn no_shared_ids(
    full: &CompiledRuleset,
    own: &BTreeSet<String>,
) -> Result<(), LoadError> {
    if own.is_empty() {
        return Ok(());
    }
    let mut count: BTreeMap<String, usize> = BTreeMap::new();
    for (id, _) in rule_heads(full) {
        if let Some(id) = id
            && own.contains(&id)
        {
            *count.entry(id).or_default() += 1;
        }
    }
    match count.into_iter().find(|(_, n)| *n > 1) {
        Some((id, _)) => Err(LoadError::Lint(format!(
            "rule id {id} is also used by another rule (CRS?)"
        ))),
        None => Ok(()),
    }
}

/// `(id, phase)` of every rule that is not the continuation of a chain.
fn rule_heads(ruleset: &CompiledRuleset) -> Vec<(Option<String>, Phase)> {
    let mut out = Vec::new();
    for phase in PHASES {
        let rules = ruleset.rules_for_phase(phase);
        let continuations: BTreeSet<usize> = rules.iter().filter_map(|r| r.chain_next).collect();
        for (i, r) in rules.iter().enumerate() {
            if !continuations.contains(&i) {
                out.push((r.id.clone(), phase));
            }
        }
    }
    out
}

/// Run `f` and collect the WARN and ERROR events it emits on this thread
/// (instead of logging them).
fn capture_warnings<T>(f: impl FnOnce() -> T) -> (T, Vec<String>) {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let subscriber = tracing_subscriber::registry().with(Capture(seen.clone()));
    let out = tracing::subscriber::with_default(subscriber, f);
    let warnings = std::mem::take(&mut *seen.lock().unwrap_or_else(|e| e.into_inner()));
    (out, warnings)
}

struct Capture(Arc<Mutex<Vec<String>>>);

impl<S: Subscriber> Layer<S> for Capture {
    fn on_event(&self, event: &Event<'_>, _ctx: Context<'_, S>) {
        if *event.metadata().level() > Level::WARN {
            return;
        }
        let mut text = Text::default();
        event.record(&mut text);
        if let Ok(mut seen) = self.0.lock() {
            seen.push(text.0);
        }
    }
}

#[derive(Default)]
struct Text(String);

impl Visit for Text {
    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        if !self.0.is_empty() {
            self.0.push(' ');
        }
        if field.name() == "message" {
            self.0.push_str(&format!("{value:?}"));
        } else {
            self.0.push_str(&format!("{}={value:?}", field.name()));
        }
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        self.record_debug(field, &format_args!("{value}"));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lint(src: &str) -> Result<BTreeSet<String>, String> {
        own_rules(src).map_err(|e| e.to_string())
    }

    #[test]
    fn accepts_ordinary_rules_and_exclusions() {
        let ids = lint(concat!(
            "SecRule ARGS \"@rx a\" \"id:2,phase:2,deny,chain\"\n",
            "SecRule ARGS \"@rx b\" \"t:none\"\n",
            "SecAction \"id:3,phase:1,pass,nolog,ctl:ruleRemoveById=942100\"\n",
            "SecRuleRemoveById 942100\n",
            "SecRuleUpdateTargetById 942100 \"!ARGS:foo\"\n",
            "SecMarker END\n",
        ))
        .unwrap();
        assert_eq!(ids.into_iter().collect::<Vec<_>>(), ["2", "3"]);
        assert!(lint("").unwrap().is_empty());
    }

    #[test]
    fn rejects_what_the_engine_would_skip() {
        for (src, needle) in [
            ("SecRuleEngin On\n", "unknown directive"),
            (
                "SecRule ARGS \"@rx a(b\" \"id:1,phase:2,deny\"\n",
                "invalid @rx pattern",
            ),
            ("SecRule ARGS \"@rx a\" \"phase:2,deny\"\n", "has no id"),
            (
                "SecRule ARGS \"@rx a\" \"id:5,phase:2,deny\"\nSecAction \"id:5,phase:1,pass\"\n",
                "id 5 is used twice",
            ),
            (
                "SecRule ARGS \"@nope a\" \"id:1,phase:2,deny\"\n",
                "unknown operator",
            ),
        ] {
            let e = lint(src).unwrap_err();
            assert!(e.contains(needle), "{src}\n  -> {e}");
        }
    }
}
