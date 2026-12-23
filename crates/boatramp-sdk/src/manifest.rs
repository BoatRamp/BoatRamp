//! The `boatramp:function-manifest` custom section, as a first-party, documented type.
//!
//! A guest component carries zero or more custom sections named [`SECTION`]. Each holds NDJSON:
//! one JSON object per line. The host scans every such section (at the component level and inside
//! embedded core modules) and reads the lines **tolerantly, as a union**:
//!
//! - `requires` — capability-feature tokens the component needs; any line's list counts
//!   (`boatramp_server::component_requires`, checked at deploy against the host's features).
//! - `streaming` + `triggers[on = "http"].route` — a route the component serves as a stream
//!   (`component_declares_streaming_route`, matched on the path part of `"METHOD /path"`).
//! - `subgraph` — the component self-declares a GraphQL federation subgraph
//!   (`component_declares_subgraph`).
//!
//! Unknown fields are ignored by the host, so a line may carry descriptive fields (`name`,
//! `authorize`) alongside. Lines are **appended**, never rewritten: the build tool stamps derived
//! `requires` by appending one more section (see [`custom_section`]).

use serde::{Deserialize, Serialize};

/// The custom-section name the host scans.
pub const SECTION: &str = "boatramp:function-manifest";

/// One NDJSON line of the function manifest.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ManifestLine {
    /// A descriptive name for the entry (typically the handler function). Informational.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// What reaches this entry.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub triggers: Vec<Trigger>,
    /// The entry's HTTP route(s) stream their response.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub streaming: bool,
    /// The component is a GraphQL federation subgraph.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub subgraph: bool,
    /// Capability-feature tokens the component needs (`boatramp capabilities` lists the host's).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub requires: Vec<String>,
    /// The authorization criterion the entry declares. Informational to the host.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authorize: Option<String>,
    /// The SDK's record of the handler this line declares (`#[handler]` / `#[http]`): what
    /// `boatramp function build` checks against the registration markers and `boatramp function
    /// routes` prints. Ignored by the host.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handler: Option<HandlerInfo>,
    /// A `register_policy!` registration (`module::NAME`). Ignored by the host.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy: Option<String>,
    /// This line was appended by the build tool (`boatramp function build` / `deploy`) from the
    /// derivation — re-stamping replaces it instead of adding another.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub derived: bool,
}

/// A handler as `#[handler]` / `#[http]` declared it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct HandlerInfo {
    /// `module::fn`.
    #[serde(rename = "fn")]
    pub function: String,
    /// The source file.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub file: String,
    /// The source line.
    #[serde(default)]
    pub line: u32,
    /// The route path pattern (absent for `#[http]`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub route: Option<String>,
    /// The allowed methods (empty = any).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub methods: Vec<String>,
    /// `required` / `optional`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub caller: String,
    /// An `#[http]` single-function handler (receives every request).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub http: bool,
    /// A `#[consumer]` (messaging-handler entry point): its topic pattern, or `""` for the
    /// topic-less consumer that receives every delivery no pattern claims. `None` for an HTTP
    /// handler.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub consumer: Option<String>,
    /// A `#[session]` handler (the session-handler entry point).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub session: bool,
    /// A `#[tcp_connection]` handler (the tcp-connection-handler entry point).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub tcp: bool,
}

/// What fires a manifest entry. Serialized as `{"on": "<kind>", ...}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "on", rename_all = "kebab-case")]
#[non_exhaustive]
pub enum Trigger {
    /// An HTTP route: `"METHOD /path"` or `"/path"`.
    Http { route: String },
    /// A cron schedule (a declared trigger: a function deploy registers it when granted).
    Cron { schedule: String },
    /// A message topic, `bus:<topic>` for the shared project bus; a non-empty `group` is a durable
    /// fan-out subscriber (a declared trigger).
    Queue {
        channel: String,
        #[serde(default, skip_serializing_if = "String::is_empty")]
        group: String,
    },
    /// A stable invoke name.
    Invoke { name: String },
    /// An object-storage change under a prefix (a declared trigger).
    Blob { source: String },
    /// A signed inbound webhook verified with the secret in the named host env var (a declared
    /// trigger: granted by the function's `--webhook-secret-env`).
    Webhook {
        secret_env: String,
        /// The replay window (seconds) the handler requires; the deploy's
        /// `--webhook-timestamp-tolerance-secs` must be at most this.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        timestamp_tolerance_secs: Option<u64>,
    },
}

impl Trigger {
    /// An HTTP route trigger.
    #[must_use]
    pub fn http(route: impl Into<String>) -> Self {
        Self::Http {
            route: route.into(),
        }
    }
}

impl ManifestLine {
    /// An empty line; use the `with_*` builders.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// A line that carries only derived `requires` tokens (what the build tool appends).
    #[must_use]
    pub fn requires<I, S>(tokens: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self::new().with_requires(tokens)
    }

    #[must_use]
    pub fn with_name(mut self, name: impl Into<String>) -> Self {
        self.name = Some(name.into());
        self
    }

    #[must_use]
    pub fn with_trigger(mut self, trigger: Trigger) -> Self {
        self.triggers.push(trigger);
        self
    }

    #[must_use]
    pub fn with_streaming(mut self, streaming: bool) -> Self {
        self.streaming = streaming;
        self
    }

    #[must_use]
    pub fn with_subgraph(mut self, subgraph: bool) -> Self {
        self.subgraph = subgraph;
        self
    }

    /// Add tokens; the list is kept sorted and deduplicated.
    #[must_use]
    pub fn with_requires<I, S>(mut self, tokens: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.requires.extend(tokens.into_iter().map(Into::into));
        self.requires.sort();
        self.requires.dedup();
        self
    }

    #[must_use]
    pub fn with_authorize(mut self, criterion: impl Into<String>) -> Self {
        self.authorize = Some(criterion.into());
        self
    }

    #[must_use]
    pub fn with_handler(mut self, handler: HandlerInfo) -> Self {
        self.handler = Some(handler);
        self
    }

    /// Mark the line as build-tool-derived (see [`ManifestLine::derived`]).
    #[must_use]
    pub fn with_derived(mut self, derived: bool) -> Self {
        self.derived = derived;
        self
    }

    /// The compact JSON line, newline-terminated (one NDJSON record).
    #[must_use]
    pub fn to_line(&self) -> String {
        let mut s = serde_json::to_string(self).expect("a ManifestLine always serializes");
        s.push('\n');
        s
    }
}

/// Parse every line of a section payload, skipping blank lines. Strict (unlike the host): a line
/// that is not a valid [`ManifestLine`] is an error, so tooling notices a malformed manifest.
pub fn parse_lines(payload: &[u8]) -> Result<Vec<ManifestLine>, serde_json::Error> {
    payload
        .split(|&b| b == b'\n')
        .filter(|l| !l.iter().all(u8::is_ascii_whitespace))
        .map(serde_json::from_slice)
        .collect()
}

/// The NDJSON payload for `lines`.
#[must_use]
pub fn payload(lines: &[ManifestLine]) -> Vec<u8> {
    lines
        .iter()
        .map(ManifestLine::to_line)
        .collect::<String>()
        .into_bytes()
}

/// A complete, encoded wasm **custom section** named [`SECTION`] carrying `lines`: the section id
/// (`0`), the LEB128 size, the LEB128-prefixed name, then the NDJSON payload. Valid to append at the
/// end of a component or core module — that is how the build tool stamps derived `requires`
/// without rewriting anything already there.
#[must_use]
pub fn custom_section(lines: &[ManifestLine]) -> Vec<u8> {
    let data = payload(lines);
    let mut body = Vec::with_capacity(SECTION.len() + data.len() + 5);
    leb128(SECTION.len(), &mut body);
    body.extend_from_slice(SECTION.as_bytes());
    body.extend_from_slice(&data);
    let mut out = Vec::with_capacity(body.len() + 6);
    out.push(0x00);
    leb128(body.len(), &mut out);
    out.extend_from_slice(&body);
    out
}

fn leb128(mut n: usize, out: &mut Vec<u8>) {
    loop {
        let mut byte = (n & 0x7f) as u8;
        n >>= 7;
        if n != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if n == 0 {
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_line_serializes_compactly_and_round_trips() {
        let line = ManifestLine::new()
            .with_name("watch")
            .with_trigger(Trigger::http("GET /orders/*"))
            .with_streaming(true)
            .with_requires(["streaming", "orm-subquery", "streaming"]);
        let s = line.to_line();
        assert_eq!(
            s,
            "{\"name\":\"watch\",\"triggers\":[{\"on\":\"http\",\"route\":\"GET /orders/*\"}],\
             \"streaming\":true,\"requires\":[\"orm-subquery\",\"streaming\"]}\n"
        );
        assert_eq!(parse_lines(s.as_bytes()).unwrap(), vec![line]);
    }

    #[test]
    fn defaults_are_omitted() {
        assert_eq!(ManifestLine::new().to_line(), "{}\n");
        assert_eq!(
            ManifestLine::requires(["run"]).to_line(),
            "{\"requires\":[\"run\"]}\n"
        );
    }

    #[test]
    fn every_trigger_kind_has_its_wire_shape() {
        let line = ManifestLine::new()
            .with_trigger(Trigger::Cron {
                schedule: "0 * * * *".into(),
            })
            .with_trigger(Trigger::Queue {
                channel: "orders".into(),
                group: String::new(),
            })
            .with_trigger(Trigger::Queue {
                channel: "bus:events".into(),
                group: "billing".into(),
            })
            .with_trigger(Trigger::Invoke {
                name: "resize".into(),
            })
            .with_trigger(Trigger::Blob {
                source: "uploads/".into(),
            })
            .with_trigger(Trigger::Webhook {
                secret_env: "boatramp:stripe".into(),
                timestamp_tolerance_secs: Some(300),
            });
        let v: serde_json::Value = serde_json::from_str(&line.to_line()).unwrap();
        assert_eq!(
            v["triggers"],
            serde_json::json!([
                {"on": "cron", "schedule": "0 * * * *"},
                {"on": "queue", "channel": "orders"},
                {"on": "queue", "channel": "bus:events", "group": "billing"},
                {"on": "invoke", "name": "resize"},
                {"on": "blob", "source": "uploads/"},
                {"on": "webhook", "secret_env": "boatramp:stripe", "timestamp_tolerance_secs": 300},
            ])
        );
    }

    #[test]
    fn the_section_encoding_is_a_wasm_custom_section() {
        let sec = custom_section(&[ManifestLine::requires(["run"])]);
        assert_eq!(sec[0], 0x00, "custom section id");
        // size LEB (single byte here) then name length + name.
        let size = sec[1] as usize;
        assert_eq!(size, sec.len() - 2);
        assert_eq!(sec[2] as usize, SECTION.len());
        assert_eq!(&sec[3..3 + SECTION.len()], SECTION.as_bytes());
        assert_eq!(&sec[3 + SECTION.len()..], b"{\"requires\":[\"run\"]}\n");
    }

    #[test]
    fn a_large_payload_uses_multibyte_leb128() {
        let many: Vec<String> = (0..64).map(|i| format!("token-{i:03}")).collect();
        let sec = custom_section(&[ManifestLine::requires(many)]);
        assert!(sec[1] & 0x80 != 0, "size needs more than one LEB byte");
    }
}
