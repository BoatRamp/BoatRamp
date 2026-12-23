//! **Handler-declared triggers, deploy-granted** (owner decision 2026-12-21).
//!
//! A component built on the handler SDK DECLARES the event triggers it expects —
//! `#[handler(route = "POST /", authorize = "trigger", triggers = [cron("*/5 * * * *"),
//! queue("jobs")])]` / `handler({ …, triggers: [cron(…)] })` — in its
//! `boatramp:function-manifest` (a handler line's `triggers` array, entries
//! `{"on":"cron"|"queue"|"blob"|"webhook", …}`). The component never registers anything
//! itself: a top-level function deploy registers ONLY the declared triggers the deploy
//! config GRANTS — per kind and per target ([`TriggerGrants`]; a webhook is granted by
//! the function's `webhook` config) — and refuses the deploy otherwise. The stored
//! triggers it manages carry the [`DECLARED_ID_PREFIX`] id prefix and are reconciled to
//! exactly the active version's declarations (a dropped declaration is unregistered;
//! a rollback re-applies the target version's set), leaving operator-created triggers
//! alone.
//!
//! This module is the wasm-clean, host-independent half: the declared-trigger model,
//! its manifest parser, the grant set and the grant check.

use serde::{Deserialize, Serialize};

use crate::function::{TriggerKind, WebhookConfig};

/// The cron grant that admits ANY schedule (`--grant-trigger cron`). Every other cron grant is an
/// exact schedule.
pub const ANY_SCHEDULE: &str = "any";

/// The id prefix of a stored trigger a deploy registered from the component's declarations.
/// Operator-created triggers (`PUT /api/functions/:name/triggers/:id`) must not use it.
pub const DECLARED_ID_PREFIX: &str = "decl-";

/// A trigger a component declares in its manifest.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "on", rename_all = "snake_case", deny_unknown_fields)]
pub enum DeclaredTrigger {
    /// A cron schedule (5-field, UTC): fires a scheduled async invocation.
    Cron {
        /// The schedule.
        schedule: String,
    },
    /// A message topic the function drains: a function-private topic, or `bus:<topic>` on the
    /// shared project bus. An empty `group` is the default work queue; a non-empty one a durable
    /// fan-out subscriber.
    Queue {
        /// The topic.
        channel: String,
        /// The consumer group.
        #[serde(default, skip_serializing_if = "String::is_empty")]
        group: String,
    },
    /// An object-storage change under a prefix of the function's blob namespace.
    Blob {
        /// The prefix (relative to the function's blob namespace).
        source: String,
    },
    /// A signed inbound webhook (`POST /_webhooks/<function>`), verified with the secret its
    /// reference names (`boatramp:<name>`, or a host env var on a single-tenant node).
    Webhook {
        /// The verifying secret's reference (never the secret) — the function's
        /// `webhook.secret_env` must be exactly this.
        secret_env: String,
        /// Replay protection the handler REQUIRES: when set, the function's
        /// `webhook.timestamp_tolerance_secs` must be set to at most this many seconds (the deploy
        /// may be stricter, never looser or off), so a captured request cannot be replayed outside
        /// the window. The timestamp header name is the deploy's (`x-boatramp-timestamp` by
        /// default).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        timestamp_tolerance_secs: Option<u64>,
    },
}

impl DeclaredTrigger {
    /// The kind word (`cron` / `queue` / `blob` / `webhook`).
    #[must_use]
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Cron { .. } => "cron",
            Self::Queue { .. } => "queue",
            Self::Blob { .. } => "blob",
            Self::Webhook { .. } => "webhook",
        }
    }

    /// The grant target (the schedule, topic, prefix or secret env var).
    #[must_use]
    pub fn target(&self) -> &str {
        match self {
            Self::Cron { schedule } => schedule,
            Self::Queue { channel, .. } => channel,
            Self::Blob { source } => source,
            Self::Webhook { secret_env, .. } => secret_env,
        }
    }

    /// The stored [`TriggerKind`] a deploy registers for it (`None` for a webhook, which is the
    /// function's `webhook` config, not a stored trigger).
    #[must_use]
    pub fn to_kind(&self) -> Option<TriggerKind> {
        match self {
            Self::Cron { schedule } => Some(TriggerKind::Cron {
                schedule: schedule.clone(),
                overlap: crate::config::Overlap::default(),
            }),
            Self::Queue { channel, group } => Some(TriggerKind::Queue {
                topic: channel.clone(),
                group: group.clone(),
                start: crate::config::StartPosition::default(),
            }),
            Self::Blob { source } => Some(TriggerKind::Blob {
                prefix: source.clone(),
            }),
            Self::Webhook { .. } => None,
        }
    }

    /// The deterministic stored-trigger id (`decl-<kind>-<16 hex>`): the same declaration always
    /// maps to the same id, so a redeploy of an unchanged set touches nothing (a cron keeps its
    /// last-fired stamp) and a changed one is a distinct trigger.
    #[must_use]
    pub fn stored_id(&self) -> String {
        use sha2::{Digest, Sha256};
        let canonical = serde_json::to_vec(self).unwrap_or_default();
        let digest = Sha256::digest(&canonical);
        format!(
            "{DECLARED_ID_PREFIX}{}-{}",
            self.kind(),
            hex::encode(&digest[..8])
        )
    }

    /// The `function deploy` argument that grants exactly this declaration (shell-quoted when
    /// the target needs it: a cron schedule has spaces and `*`).
    #[must_use]
    pub fn grant_hint(&self) -> String {
        let quote = |s: String| {
            if s.chars()
                .all(|c| c.is_ascii_alphanumeric() || "._:/-".contains(c))
            {
                s
            } else {
                format!("'{}'", s.replace('\'', r"'\''"))
            }
        };
        match self {
            Self::Webhook {
                secret_env,
                timestamp_tolerance_secs,
            } => match timestamp_tolerance_secs {
                Some(t) => format!(
                    "--webhook-secret-env {secret_env} --webhook-timestamp-tolerance-secs {t}"
                ),
                None => format!("--webhook-secret-env {secret_env}"),
            },
            other => format!(
                "--grant-trigger {}",
                quote(format!("{}:{}", other.kind(), other.target()))
            ),
        }
    }

    /// A short label (`cron */5 * * * *`, `queue bus:orders (group billing)`, …).
    #[must_use]
    pub fn label(&self) -> String {
        match self {
            Self::Queue { channel, group } if !group.is_empty() => {
                format!("queue {channel} (group {group})")
            }
            other => format!("{} {}", other.kind(), other.target()),
        }
    }

    /// Why the declaration itself is malformed (checked before any grant): an empty target, a
    /// path-traversing topic/prefix, an env var name that is not `[A-Za-z_][A-Za-z0-9_]*`. (A cron
    /// schedule's grammar is checked by the host's cron parser.)
    #[must_use]
    pub fn malformed(&self) -> Option<String> {
        let bad_path = |s: &str| {
            s.is_empty()
                || s.starts_with('/')
                || s.split('/').any(|seg| seg == ".." || seg == ".")
                || s.chars().any(|c| c.is_control() || c == '\\' || c == '*')
        };
        match self {
            Self::Cron { schedule } if schedule.trim().is_empty() => {
                Some("a cron trigger needs a schedule".into())
            }
            Self::Queue { channel, group } => {
                let topic = channel.strip_prefix("bus:").unwrap_or(channel);
                if bad_path(topic) {
                    Some(format!(
                        "queue topic {channel:?} is not a plain relative topic"
                    ))
                } else if group.chars().any(|c| c.is_control() || c == '/') {
                    Some(format!("queue group {group:?} is not a plain name"))
                } else {
                    None
                }
            }
            Self::Blob { source } if source.is_empty() => None, // the whole namespace
            Self::Blob { source } if bad_path(source) => Some(format!(
                "blob prefix {source:?} is not a plain relative prefix"
            )),
            Self::Webhook {
                timestamp_tolerance_secs: Some(0),
                ..
            } => Some("a webhook's replay tolerance must be at least 1 second".into()),
            Self::Webhook { secret_env, .. } => webhook_secret_ref_error(secret_env),
            _ => None,
        }
    }
}

/// Why a webhook's verifying-secret reference is malformed (`None`: well-formed) — the shared
/// grammar of [`crate::secret_ref::malformed`]: `boatramp:<name>` (the project secret store, the
/// form a multi-tenant node admits) or a host env var (`env:<VAR>` / bare `<VAR>`, which the host's
/// secret-ref posture admits only on a single-tenant node).
#[must_use]
pub fn webhook_secret_ref_error(r: &str) -> Option<String> {
    crate::secret_ref::malformed(r).map(|why| format!("webhook {why}"))
}

/// The whitespace-normalised form of a cron schedule (fields joined by one space) — what a cron
/// grant is compared on. Cron grants are EXACT schedules, never patterns: `*` is cron syntax.
#[must_use]
pub fn normalize_schedule(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Which declared triggers a deploy may register — per kind, a list of allowed TARGETS. Queue and
/// blob targets are matched with [`wildcard_match`] (`*` = any run of characters; `"*"` alone =
/// any target of the kind). Cron targets are EXACT schedules compared whitespace-normalised (`*`
/// is cron syntax, so a pattern would over-admit: `*/5 * * * *` must not admit `*/1,*/5 * * * *`);
/// only the literal [`ANY_SCHEDULE`] grants any schedule. Empty (the default) grants nothing: a
/// component that declares a trigger is refused until the deploy grants it. (A webhook is granted
/// by the function's `webhook` config.)
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TriggerGrants {
    /// Allowed cron schedules: exact (whitespace-normalised) schedules, or [`ANY_SCHEDULE`].
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub cron: Vec<String>,
    /// Allowed queue topics (`bus:<topic>` for the shared project bus).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub queue: Vec<String>,
    /// Allowed blob prefixes.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub blob: Vec<String>,
}

impl TriggerGrants {
    /// Nothing granted.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.cron.is_empty() && self.queue.is_empty() && self.blob.is_empty()
    }

    /// Add one `--grant-trigger` value: `<kind>` (any target) or `<kind>:<target>`
    /// (`cron`, `cron:*/5 * * * *` — an exact schedule —, `queue:orders`, `queue:bus:*`,
    /// `blob:uploads/*`).
    pub fn add(&mut self, spec: &str) -> Result<(), String> {
        let (kind, target) = match spec.split_once(':') {
            Some((k, t)) => (k.trim(), t.trim()),
            None => (
                spec.trim(),
                if spec.trim() == "cron" {
                    ANY_SCHEDULE
                } else {
                    "*"
                },
            ),
        };
        let normalized;
        let target = if kind == "cron" && target != ANY_SCHEDULE {
            normalized = normalize_schedule(target);
            normalized.as_str()
        } else {
            target
        };
        if target.is_empty() {
            return Err(format!(
                "--grant-trigger {spec:?}: an empty target (omit `:` for any)"
            ));
        }
        let list = match kind {
            "cron" => &mut self.cron,
            "queue" => &mut self.queue,
            "blob" => &mut self.blob,
            "webhook" => {
                return Err(
                    "a webhook is granted with --webhook-secret-env <ENV>, not --grant-trigger"
                        .into(),
                );
            }
            other => {
                return Err(format!(
                    "--grant-trigger {spec:?}: unknown trigger kind {other:?} (cron, queue, blob)"
                ));
            }
        };
        if !list.iter().any(|t| t == target) {
            list.push(target.to_string());
        }
        Ok(())
    }

    /// Whether `trigger` is granted (a webhook: `webhook` is configured with its env var).
    #[must_use]
    pub fn grants(&self, trigger: &DeclaredTrigger, webhook: Option<&WebhookConfig>) -> bool {
        let any = |list: &[String], target: &str| list.iter().any(|p| wildcard_match(p, target));
        match trigger {
            DeclaredTrigger::Cron { schedule } => {
                let want = normalize_schedule(schedule);
                self.cron
                    .iter()
                    .any(|g| g == ANY_SCHEDULE || normalize_schedule(g) == want)
            }
            DeclaredTrigger::Queue { channel, .. } => any(&self.queue, channel),
            DeclaredTrigger::Blob { source } => any(&self.blob, source),
            DeclaredTrigger::Webhook {
                secret_env,
                timestamp_tolerance_secs,
            } => webhook.is_some_and(|w| {
                &w.secret_env == secret_env
                    && timestamp_tolerance_secs.is_none_or(|want| {
                        w.timestamp_tolerance_secs.is_some_and(|got| got <= want)
                    })
            }),
        }
    }
}

/// The deploy-time decision for a component's declared triggers against a function's config:
/// `Ok(())` when every declaration is well-formed and granted, else every problem (one line each,
/// with the exact grant to add). For an SDK component (`declares_handlers`), a configured webhook
/// the component does not declare is refused too — declared and granted match exactly.
pub fn check_declared(
    declared: &[DeclaredTrigger],
    grants: &TriggerGrants,
    webhook: Option<&WebhookConfig>,
    declares_handlers: bool,
) -> Result<(), Vec<String>> {
    let mut problems = Vec::new();
    for t in declared {
        if let Some(why) = t.malformed() {
            problems.push(format!("{}: {why}", t.label()));
        } else if !grants.grants(t, webhook) {
            problems.push(format!(
                "{} is declared but not granted (deploy with {})",
                t.label(),
                t.grant_hint()
            ));
        }
    }
    if declares_handlers
        && let Some(w) = webhook
        && !declared
            .iter()
            .any(|t| matches!(t, DeclaredTrigger::Webhook { .. }))
    {
        problems.push(format!(
            "a webhook (secret env {}) is configured but the component declares none: declare \
             `webhook(\"{}\")` on the receiving handler, or deploy without --webhook-secret-env",
            w.secret_env, w.secret_env
        ));
    }
    if problems.is_empty() {
        Ok(())
    } else {
        Err(problems)
    }
}

/// Every declared (non-HTTP) trigger in a component's `boatramp:function-manifest` sections
/// (NDJSON lines; each line's `triggers` array), sorted and deduplicated, and whether any line
/// is an SDK handler line (`"handler"`). HTTP / invoke entries are not declarations a deploy
/// grants. A malformed `cron`/`queue`/`blob`/`webhook` entry is an error (fail closed: never
/// silently drop a declaration); an unknown `on` is an error too.
pub fn parse_declared(sections: &[Vec<u8>]) -> Result<(Vec<DeclaredTrigger>, bool), String> {
    let mut out = Vec::new();
    let mut handlers = false;
    for data in sections {
        for line in data.split(|&b| b == b'\n') {
            let Ok(v) = serde_json::from_slice::<serde_json::Value>(line) else {
                continue;
            };
            if v.get("handler").is_some_and(serde_json::Value::is_object) {
                handlers = true;
            }
            let Some(triggers) = v.get("triggers").and_then(serde_json::Value::as_array) else {
                continue;
            };
            for t in triggers {
                match t.get("on").and_then(serde_json::Value::as_str) {
                    Some("http" | "invoke") => {}
                    Some("cron" | "queue" | "blob" | "webhook") => {
                        let d: DeclaredTrigger = serde_json::from_value(t.clone())
                            .map_err(|e| format!("malformed declared trigger {t}: {e}"))?;
                        out.push(d);
                    }
                    other => {
                        return Err(format!(
                            "unknown declared trigger kind {} in {t}",
                            other.map_or_else(|| "(none)".to_string(), |s| format!("{s:?}"))
                        ));
                    }
                }
            }
        }
    }
    out.sort();
    out.dedup();
    Ok((out, handlers))
}

/// Match `name` against `pattern`, where `*` matches any (possibly empty) run of characters; a
/// pattern without `*` matches only that exact name. Anchored at both ends, with backtracking, so
/// several `*`s work (`img-*-v*`). One definition for every allowlist of names/targets (the
/// `invoke` target allowlist, trigger grants).
#[must_use]
pub fn wildcard_match(pattern: &str, name: &str) -> bool {
    let mut parts = pattern.split('*');
    let first = parts.next().unwrap_or("");
    let Some(mut rest) = name.strip_prefix(first) else {
        return false;
    };
    let mut middles: Vec<&str> = parts.collect();
    let last = middles.pop();
    for mid in middles {
        match rest.find(mid) {
            Some(idx) => rest = &rest[idx + mid.len()..],
            None => return false,
        }
    }
    match last {
        None => rest.is_empty(),
        Some(tail) => rest.ends_with(tail),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn line(v: serde_json::Value) -> Vec<u8> {
        let mut s = v.to_string().into_bytes();
        s.push(b'\n');
        s
    }

    #[test]
    fn parses_declarations_and_ignores_http() {
        let sec = [line(serde_json::json!({
            "name": "m::f",
            "triggers": [
                {"on": "http", "route": "POST /"},
                {"on": "cron", "schedule": "*/5 * * * *"},
                {"on": "queue", "channel": "bus:orders", "group": "billing"},
                {"on": "blob", "source": "uploads/"},
                {"on": "webhook", "secret_env": "STRIPE_SECRET"},
                {"on": "cron", "schedule": "*/5 * * * *"}
            ],
            "handler": {"fn": "m::f"}
        }))]
        .concat();
        let (d, handlers) = parse_declared(&[sec]).unwrap();
        assert!(handlers);
        assert_eq!(d.len(), 4, "deduplicated: {d:?}");
        assert_eq!(
            d.iter().map(DeclaredTrigger::kind).collect::<Vec<_>>(),
            ["cron", "queue", "blob", "webhook"]
        );
        // No declarations, no handler line.
        let (none, h) = parse_declared(&[line(serde_json::json!({"requires": ["sql"]}))]).unwrap();
        assert!(none.is_empty() && !h);
    }

    #[test]
    fn malformed_or_unknown_declarations_fail_closed() {
        for bad in [
            serde_json::json!({"triggers": [{"on": "cron"}]}),
            serde_json::json!({"triggers": [{"on": "queue", "channel": "a", "extra": 1}]}),
            serde_json::json!({"triggers": [{"on": "ftp", "x": 1}]}),
            serde_json::json!({"triggers": [{"route": "/"}]}),
        ] {
            assert!(parse_declared(&[line(bad.clone())]).is_err(), "{bad}");
        }
    }

    #[test]
    fn grants_per_kind_and_target() {
        let mut g = TriggerGrants::default();
        let cron = DeclaredTrigger::Cron {
            schedule: "*/5 * * * *".into(),
        };
        let q = DeclaredTrigger::Queue {
            channel: "bus:orders".into(),
            group: String::new(),
        };
        let blob = DeclaredTrigger::Blob {
            source: "uploads/".into(),
        };
        let hook = DeclaredTrigger::Webhook {
            secret_env: "S".into(),
            timestamp_tolerance_secs: None,
        };
        assert!(!g.grants(&cron, None) && !g.grants(&q, None) && !g.grants(&blob, None));
        g.add("cron").unwrap();
        assert_eq!(g.cron, [ANY_SCHEDULE]);
        g.add("queue:bus:*").unwrap();
        g.add("blob:images/*").unwrap();
        assert!(g.grants(&cron, None));
        assert!(g.grants(&q, None));
        assert!(!g.grants(
            &DeclaredTrigger::Queue {
                channel: "orders".into(),
                group: String::new()
            },
            None
        ));
        assert!(!g.grants(&blob, None), "the prefix grant is per target");
        g.add("blob:uploads/").unwrap();
        assert!(g.grants(&blob, None));
        let w = WebhookConfig {
            secret_env: "S".into(),
            algorithm: Default::default(),
            signature_header: None,
            max_body_bytes: None,
            publish: None,
            timestamp_tolerance_secs: None,
            timestamp_header: None,
        };
        assert!(g.grants(&hook, Some(&w)));
        let other = WebhookConfig {
            secret_env: "T".into(),
            ..w.clone()
        };
        assert!(!g.grants(&hook, Some(&other)) && !g.grants(&hook, None));
        assert!(g.add("webhook:S").is_err() && g.add("ftp").is_err() && g.add("queue:").is_err());
    }

    #[test]
    fn check_reports_each_ungranted_declaration_with_its_grant() {
        let declared = vec![
            DeclaredTrigger::Cron {
                schedule: "* * * * *".into(),
            },
            DeclaredTrigger::Queue {
                channel: "jobs".into(),
                group: String::new(),
            },
        ];
        let mut g = TriggerGrants::default();
        let err = check_declared(&declared, &g, None, true).unwrap_err();
        assert_eq!(err.len(), 2);
        assert!(
            err[0].contains("--grant-trigger 'cron:* * * * *'"),
            "{err:?}"
        );
        assert!(err[1].contains("--grant-trigger queue:jobs"), "{err:?}");
        g.add("cron").unwrap();
        g.add("queue:jobs").unwrap();
        assert!(check_declared(&declared, &g, None, true).is_ok());
        // An SDK component with a configured webhook it does not declare is refused; a raw
        // component (no handler lines) keeps the legacy config-only webhook.
        let w = WebhookConfig {
            secret_env: "S".into(),
            algorithm: Default::default(),
            signature_header: None,
            max_body_bytes: None,
            publish: None,
            timestamp_tolerance_secs: None,
            timestamp_header: None,
        };
        assert!(check_declared(&declared, &g, Some(&w), true).is_err());
        assert!(check_declared(&declared, &g, Some(&w), false).is_ok());
        // A malformed declaration is refused whatever the grants.
        let bad = [DeclaredTrigger::Blob {
            source: "../x".into(),
        }];
        let mut all = TriggerGrants::default();
        all.add("blob").unwrap();
        assert!(check_declared(&bad, &all, None, true).is_err());
    }

    /// The review's L1: a cron grant is an exact (whitespace-normalised) schedule — `*` is cron
    /// syntax, so it is never a pattern; only the bare `cron` grant admits any schedule.
    #[test]
    fn cron_grants_are_exact_schedules() {
        let mut g = TriggerGrants::default();
        g.add("cron:*/5 * * * *").unwrap();
        let c = |s: &str| DeclaredTrigger::Cron { schedule: s.into() };
        assert!(g.grants(&c("*/5 * * * *"), None));
        assert!(g.grants(&c("*/5  *\t* * *"), None), "whitespace-normalised");
        for over in [
            "*/1,*/5 * * * *",
            "* * * * *",
            "*/5 * * * 1",
            "*/50 * * * *",
        ] {
            assert!(!g.grants(&c(over), None), "{over} must not be admitted");
        }
        // A literal `*` grant is the every-minute schedule, not a wildcard.
        let mut star = TriggerGrants::default();
        star.add("cron:*").unwrap();
        assert!(!star.grants(&c("*/5 * * * *"), None));
        let mut any = TriggerGrants::default();
        any.add("cron").unwrap();
        assert!(any.grants(&c("*/1,*/5 * * * *"), None));
    }

    /// Webhook secret refs share the host's grammar (`boatramp:<name>` or a host env var).
    #[test]
    fn webhook_secret_refs() {
        for ok in ["boatramp:stripe-secret", "STRIPE_SECRET", "env:STRIPE"] {
            assert!(webhook_secret_ref_error(ok).is_none(), "{ok}");
        }
        for bad in ["boatramp:", "boatramp:a/b", "9X", "vault:x"] {
            assert!(webhook_secret_ref_error(bad).is_some(), "{bad}");
        }
    }

    /// A declared replay window is a floor the deploy must meet: the function's webhook must have
    /// `timestamp_tolerance_secs` set to at most the declared window (stricter is fine, looser or
    /// off is not); a declaration without one accepts any.
    #[test]
    fn a_declared_replay_window_must_be_granted() {
        let declared = |t: Option<u64>| DeclaredTrigger::Webhook {
            secret_env: "boatramp:s".into(),
            timestamp_tolerance_secs: t,
        };
        let config = |t: Option<u64>| WebhookConfig {
            secret_env: "boatramp:s".into(),
            algorithm: Default::default(),
            signature_header: None,
            max_body_bytes: None,
            publish: None,
            timestamp_tolerance_secs: t,
            timestamp_header: None,
        };
        let g = TriggerGrants::default();
        assert!(g.grants(&declared(Some(300)), Some(&config(Some(300)))));
        assert!(
            g.grants(&declared(Some(300)), Some(&config(Some(60)))),
            "stricter"
        );
        assert!(
            !g.grants(&declared(Some(300)), Some(&config(Some(600)))),
            "looser"
        );
        assert!(!g.grants(&declared(Some(300)), Some(&config(None))), "off");
        assert!(g.grants(&declared(None), Some(&config(None))));
        assert!(g.grants(&declared(None), Some(&config(Some(30)))));
        assert_eq!(
            declared(Some(300)).grant_hint(),
            "--webhook-secret-env boatramp:s --webhook-timestamp-tolerance-secs 300"
        );
        assert!(declared(Some(0)).malformed().is_some());
        // The wire form round-trips (and stays the old shape without a window).
        let line = serde_json::json!({"triggers": [
            {"on": "webhook", "secret_env": "boatramp:s", "timestamp_tolerance_secs": 300},
            {"on": "webhook", "secret_env": "boatramp:t"}
        ]});
        let mut b = line.to_string().into_bytes();
        b.push(b'\n');
        let (d, _) = parse_declared(&[b]).unwrap();
        assert_eq!(
            d,
            [
                declared(Some(300)),
                DeclaredTrigger::Webhook {
                    secret_env: "boatramp:t".into(),
                    timestamp_tolerance_secs: None,
                }
            ]
        );
    }

    #[test]
    fn stored_ids_are_stable_and_distinct() {
        let a = DeclaredTrigger::Cron {
            schedule: "* * * * *".into(),
        };
        let b = DeclaredTrigger::Cron {
            schedule: "*/2 * * * *".into(),
        };
        assert_eq!(a.stored_id(), a.clone().stored_id());
        assert_ne!(a.stored_id(), b.stored_id());
        assert!(a.stored_id().starts_with("decl-cron-"));
        assert_eq!(
            a.to_kind().map(|k| matches!(k, TriggerKind::Cron { .. })),
            Some(true)
        );
        assert!(
            DeclaredTrigger::Webhook {
                secret_env: "S".into(),
                timestamp_tolerance_secs: None
            }
            .to_kind()
            .is_none()
        );
    }

    #[test]
    fn malformed_targets() {
        for (t, bad) in [
            (
                DeclaredTrigger::Queue {
                    channel: "../x".into(),
                    group: String::new(),
                },
                true,
            ),
            (
                DeclaredTrigger::Queue {
                    channel: "bus:a/b".into(),
                    group: String::new(),
                },
                false,
            ),
            (
                DeclaredTrigger::Queue {
                    channel: String::new(),
                    group: String::new(),
                },
                true,
            ),
            (
                DeclaredTrigger::Blob {
                    source: "/abs".into(),
                },
                true,
            ),
            (
                DeclaredTrigger::Blob {
                    source: String::new(),
                },
                false,
            ),
            (
                DeclaredTrigger::Webhook {
                    secret_env: "9X".into(),
                    timestamp_tolerance_secs: None,
                },
                true,
            ),
            (
                DeclaredTrigger::Webhook {
                    secret_env: "STRIPE_SECRET".into(),
                    timestamp_tolerance_secs: None,
                },
                false,
            ),
            (
                DeclaredTrigger::Cron {
                    schedule: " ".into(),
                },
                true,
            ),
        ] {
            assert_eq!(t.malformed().is_some(), bad, "{t:?}");
        }
    }

    #[test]
    fn wildcards_match_as_expected() {
        assert!(wildcard_match("*", "anything"));
        assert!(wildcard_match("img-*", "img-resize"));
        assert!(!wildcard_match("img-*", "thumb"));
        assert!(wildcard_match("a*b*c", "a-x-b-y-c"));
        assert!(!wildcard_match("a*b*c", "a-x-c"));
        assert!(wildcard_match("exact", "exact") && !wildcard_match("exact", "exactly"));
    }
}
