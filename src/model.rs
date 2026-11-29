//! Shared domain types and their serde wire format.
//!
//! Timestamps are stored as plain strings at this layer; RFC 3339 validation
//! happens later (see the design spec §11).
//!
//! Produced interface for the later tasks (categories, LLM client, state,
//! policy, actions): not read by the binary yet.
#![allow(dead_code)]

use std::borrow::Cow;

use serde::de::{Error as DeError, MapAccess, Visitor};
use serde::ser::{SerializeStruct, Serializer};
use serde::{Deserialize, Deserializer, Serialize};

/// A stable reference to one message in one account.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct MessageRef {
    pub account: String,
    pub folder: String,
    pub uid: u32,
    pub uidvalidity: u32,
    pub message_id: String,
}

/// When a planned action is executed.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    Auto,
    Queue,
    Never,
}

/// Urgency of a desktop notification (`notify-send --urgency=...`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Urgency {
    Low,
    Normal,
    Critical,
}

/// The richest response format the LLM provider currently accepts.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResponseFormat {
    JsonSchema,
    JsonObject,
    Plain,
}

/// An action the pipeline can take on one classified message.
///
/// Wire format: `{"action": "<name>", "params": { ... }}` where the name is
/// dotted: `imap.move`, `calendar.tentative_hold`, `command.<name>`, ...
///
/// Serde is implemented by hand (not derived) because `Command`'s tag is
/// dynamic (`command.<name>`), which a derived internally-tagged enum cannot
/// express. Deserialization is strict: unknown action names, unknown or
/// missing params, and wrong param types are errors, and actions without
/// params require an empty `params` object.
#[derive(Clone, Debug, PartialEq)]
pub enum Action {
    ImapMove { folder: String },
    ImapCopy { folder: String },
    ImapFlag { flag: String },
    ImapUnflag { flag: String },
    ImapSeen { value: bool },
    ImapTrash,
    CalendarTentativeHold { duration_minutes: u32 },
    CalendarCreateEvent,
    Notify { urgency: Urgency },
    Command { name: String },
}

impl Action {
    /// The dotted wire name of this action.
    ///
    /// For every variant except [`Action::Command`] this is the full tag
    /// (`"imap.move"`, ...). `Command`'s tag is dynamic — `command.<name>` —
    /// so this returns its static family identifier `"command"`; the `name`
    /// field completes it.
    pub fn name(&self) -> &'static str {
        match self {
            Action::ImapMove { .. } => "imap.move",
            Action::ImapCopy { .. } => "imap.copy",
            Action::ImapFlag { .. } => "imap.flag",
            Action::ImapUnflag { .. } => "imap.unflag",
            Action::ImapSeen { .. } => "imap.seen",
            Action::ImapTrash => "imap.trash",
            Action::CalendarTentativeHold { .. } => "calendar.tentative_hold",
            Action::CalendarCreateEvent => "calendar.create_event",
            Action::Notify { .. } => "notify",
            Action::Command { .. } => "command",
        }
    }

    /// Hard floor: actions that must never run unattended.
    pub fn is_dangerous(&self) -> bool {
        matches!(
            self,
            Action::ImapTrash | Action::ImapSeen { .. } | Action::CalendarCreateEvent
        )
    }
}

/// The full dotted wire tag of `action`, e.g. `"imap.move"` or
/// `"command.cleanup"`.
fn wire_tag(action: &Action) -> Cow<'_, str> {
    match action {
        Action::Command { name } => Cow::Owned(format!("command.{name}")),
        other => Cow::Borrowed(other.name()),
    }
}

/// Rebuild an action from its wire `tag` and `params` object. Strict:
/// unknown tags and unknown, missing, or mistyped params are errors.
fn from_wire(tag: &str, params: &serde_json::Value) -> Result<Action, String> {
    match tag {
        "imap.move" => Ok(Action::ImapMove {
            folder: string_param(tag, params, "folder")?,
        }),
        "imap.copy" => Ok(Action::ImapCopy {
            folder: string_param(tag, params, "folder")?,
        }),
        "imap.flag" => Ok(Action::ImapFlag {
            flag: string_param(tag, params, "flag")?,
        }),
        "imap.unflag" => Ok(Action::ImapUnflag {
            flag: string_param(tag, params, "flag")?,
        }),
        "imap.seen" => Ok(Action::ImapSeen {
            value: bool_param(tag, params, "value")?,
        }),
        "imap.trash" => {
            empty_params(tag, params)?;
            Ok(Action::ImapTrash)
        }
        "calendar.tentative_hold" => Ok(Action::CalendarTentativeHold {
            duration_minutes: u32_param(tag, params, "duration_minutes")?,
        }),
        "calendar.create_event" => {
            empty_params(tag, params)?;
            Ok(Action::CalendarCreateEvent)
        }
        "notify" => Ok(Action::Notify {
            urgency: urgency_param(params)?,
        }),
        _ if tag.starts_with("command.") => {
            let name = tag["command.".len()..].to_string();
            if name.is_empty() {
                return Err(format!("empty name in command action {tag:?}"));
            }
            empty_params(tag, params)?;
            Ok(Action::Command { name })
        }
        _ => Err(format!("unknown action {tag:?}")),
    }
}

impl Serialize for Action {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let tag = wire_tag(self);
        let mut state = serializer.serialize_struct("Action", 2)?;
        state.serialize_field("action", tag.as_ref())?;
        state.serialize_field("params", &ActionParams::from(self))?;
        state.end()
    }
}

impl<'de> Deserialize<'de> for Action {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ActionVisitor;

        impl<'de> Visitor<'de> for ActionVisitor {
            type Value = Action;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(r#"a map like {"action":"imap.move","params":{"folder":"Inbox"}}"#)
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Action, A::Error> {
                let mut tag: Option<String> = None;
                let mut params: Option<serde_json::Value> = None;
                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "action" if tag.is_none() => {
                            tag = Some(map.next_value::<String>()?);
                        }
                        "params" if params.is_none() => {
                            params = Some(map.next_value::<serde_json::Value>()?);
                        }
                        "action" => {
                            return Err(A::Error::duplicate_field("action"));
                        }
                        "params" => {
                            return Err(A::Error::duplicate_field("params"));
                        }
                        other => {
                            return Err(A::Error::unknown_field(other, &["action", "params"]));
                        }
                    }
                }
                let tag = tag.ok_or_else(|| A::Error::missing_field("action"))?;
                let params = params.ok_or_else(|| A::Error::missing_field("params"))?;
                from_wire(&tag, &params).map_err(A::Error::custom)
            }
        }

        deserializer.deserialize_map(ActionVisitor)
    }
}

/// The `params` object of an [`Action`] on the wire.
enum ActionParams<'a> {
    Empty,
    Folder(&'a str),
    Flag(&'a str),
    Seen(bool),
    Duration(u32),
    Urgency(&'a Urgency),
}

impl<'a> From<&'a Action> for ActionParams<'a> {
    fn from(action: &'a Action) -> Self {
        match action {
            Action::ImapMove { folder } | Action::ImapCopy { folder } => {
                ActionParams::Folder(folder)
            }
            Action::ImapFlag { flag } | Action::ImapUnflag { flag } => ActionParams::Flag(flag),
            Action::ImapSeen { value } => ActionParams::Seen(*value),
            Action::CalendarTentativeHold { duration_minutes } => {
                ActionParams::Duration(*duration_minutes)
            }
            Action::Notify { urgency } => ActionParams::Urgency(urgency),
            Action::ImapTrash | Action::CalendarCreateEvent | Action::Command { .. } => {
                ActionParams::Empty
            }
        }
    }
}

impl Serialize for ActionParams<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            ActionParams::Empty => {
                let map = serializer.serialize_struct("ActionParams", 0)?;
                map.end()
            }
            ActionParams::Folder(value) => {
                let mut map = serializer.serialize_struct("ActionParams", 1)?;
                map.serialize_field("folder", value)?;
                map.end()
            }
            ActionParams::Flag(value) => {
                let mut map = serializer.serialize_struct("ActionParams", 1)?;
                map.serialize_field("flag", value)?;
                map.end()
            }
            ActionParams::Seen(value) => {
                let mut map = serializer.serialize_struct("ActionParams", 1)?;
                map.serialize_field("value", value)?;
                map.end()
            }
            ActionParams::Duration(value) => {
                let mut map = serializer.serialize_struct("ActionParams", 1)?;
                map.serialize_field("duration_minutes", value)?;
                map.end()
            }
            ActionParams::Urgency(value) => {
                let mut map = serializer.serialize_struct("ActionParams", 1)?;
                map.serialize_field("urgency", value)?;
                map.end()
            }
        }
    }
}

/// The `params` of `tag` must be an object containing exactly the keys in
/// `allowed`; anything else is a wire-format error.
fn checked_params<'v>(
    tag: &str,
    params: &'v serde_json::Value,
    allowed: &[&str],
) -> Result<&'v serde_json::Map<String, serde_json::Value>, String> {
    let map = match params {
        serde_json::Value::Object(map) => map,
        _ => {
            return Err(format!(
                "params for action {tag} must be an object, got {params}"
            ));
        }
    };
    for key in map.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(format!("unknown param {key:?} for action {tag}"));
        }
    }
    Ok(map)
}

fn string_param(tag: &str, params: &serde_json::Value, key: &str) -> Result<String, String> {
    let map = checked_params(tag, params, &[key])?;
    map.get(key)
        .and_then(serde_json::Value::as_str)
        .map(str::to_string)
        .ok_or_else(|| format!("missing or non-string param {key:?} for action {tag}"))
}

fn bool_param(tag: &str, params: &serde_json::Value, key: &str) -> Result<bool, String> {
    let map = checked_params(tag, params, &[key])?;
    map.get(key)
        .and_then(serde_json::Value::as_bool)
        .ok_or_else(|| format!("missing or non-boolean param {key:?} for action {tag}"))
}

fn u32_param(tag: &str, params: &serde_json::Value, key: &str) -> Result<u32, String> {
    let map = checked_params(tag, params, &[key])?;
    map.get(key)
        .and_then(serde_json::Value::as_u64)
        .and_then(|v| u32::try_from(v).ok())
        .ok_or_else(|| format!("missing or non-unsigned-integer param {key:?} for action {tag}"))
}

fn urgency_param(params: &serde_json::Value) -> Result<Urgency, String> {
    let tag = "notify";
    let map = checked_params(tag, params, &["urgency"])?;
    let urgency = map
        .get("urgency")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| format!("missing or non-string param urgency for action {tag}"))?;
    match urgency {
        "low" => Ok(Urgency::Low),
        "normal" => Ok(Urgency::Normal),
        "critical" => Ok(Urgency::Critical),
        other => Err(format!(
            "invalid urgency {other:?} for action {tag}; expected low, normal or critical"
        )),
    }
}

fn empty_params(tag: &str, params: &serde_json::Value) -> Result<(), String> {
    let map = checked_params(tag, params, &[])?;
    if !map.is_empty() {
        return Err(format!("action {tag} takes no params, got {map:?}"));
    }
    Ok(())
}

/// One entry of an ordered action plan.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PlanItem {
    pub action: Action,
    pub mode: Mode,
}

/// An amount with its currency, e.g. `"1.234,56"` + `"EUR"`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Amount {
    pub value: String,
    pub currency: String,
}

/// The time-and-place facts of a meeting invitation.
///
/// Times are RFC 3339 strings at this layer; they are validated later.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EventFacts {
    pub summary: String,
    pub start: String,
    pub end: Option<String>,
    pub location: Option<String>,
    pub organizer: Option<String>,
}

/// The structured facts the model may extract from a message.
///
/// Every field is optional, so `{}` parses as "no facts".
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Facts {
    #[serde(default)]
    pub deadline: Option<String>,
    #[serde(default)]
    pub amount: Option<Amount>,
    #[serde(default)]
    pub event: Option<EventFacts>,
    #[serde(default)]
    pub needs_reply: Option<bool>,
    #[serde(default)]
    pub language: Option<String>,
}

/// The model's classification of one message.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Classification {
    pub category: String,
    pub confidence: f64,
    pub reason: String,
    /// Spec §8: `facts` is optional; `{}` and omission both mean "no facts".
    #[serde(default)]
    pub facts: Facts,
    /// Design §3: the project slug the message belongs to, or `None`.
    ///
    /// Optional so a classification produced before the journal feature (and
    /// every pre-journal cache entry) still parses. The client drops an
    /// unknown slug back to `None`.
    #[serde(default)]
    pub project: Option<String>,
    /// The model's confidence in its `project` label, in `[0, 1]`.
    #[serde(default)]
    pub project_confidence: f64,
}

/// A metadata entry for one attachment.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttachmentMeta {
    pub name: String,
    pub size: usize,
}

/// Whether an encrypted message was decrypted (spec §5).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SmimeDecryption {
    #[default]
    NotApplicable,
    Ok,
    Failed,
}

/// The verified state of a message signature (spec §5).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SmimeSignature {
    #[default]
    None,
    Valid,
    Invalid,
    Unknown,
}

/// Whether the signer chains to a trusted CA (spec §5).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SmimeTrust {
    #[default]
    NotApplicable,
    Trusted,
    Untrusted,
    Unknown,
}

/// The S/MIME facts of one message (spec §5).
///
/// Set only by the extractor, never by the classifier. The default is "not
/// S/MIME": no encryption, no signature, nothing to trust. `{}` parses to
/// exactly that.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SmimeFacts {
    #[serde(default)]
    pub encrypted: bool,
    #[serde(default)]
    pub decryption: SmimeDecryption,
    #[serde(default)]
    pub signed: bool,
    /// `"Alice <alice@example.org>"` or a bare CN.
    #[serde(default)]
    pub signer: Option<String>,
    #[serde(default)]
    pub signature: SmimeSignature,
    #[serde(default)]
    pub trust: SmimeTrust,
    /// `"no_identity"`, `"bad_password"`, `"nested"`, ... (spec §5).
    #[serde(default)]
    pub error: Option<String>,
}

/// One S/MIME operation, for the audit trail (spec §7).
///
/// Carries no content and no key material.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SmimeEvent {
    pub kind: String,
    pub result: String,
    pub signer: Option<String>,
    pub trust: Option<SmimeTrust>,
    pub error: Option<String>,
    pub duration_ms: u64,
}

/// Everything extracted from the raw message before classification.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Extracted {
    pub message_id: String,
    pub from: String,
    /// Comma-separated recipients; empty when the message has no `To`.
    pub to: String,
    /// Comma-separated carbon-copy recipients, if any (groups flattened).
    pub cc: Option<String>,
    /// Comma-separated reply-to addresses, if any (groups flattened).
    pub reply_to: Option<String>,
    pub subject: String,
    pub date: String,
    pub list_id: Option<String>,
    pub text: String,
    pub ics: Option<String>,
    pub attachments: Vec<AttachmentMeta>,
    /// S/MIME facts (spec §5). `default` keeps pre-S/MIME extractions and
    /// fixtures parseable; the default means "not S/MIME".
    #[serde(default)]
    pub smime: SmimeFacts,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn action_json_contract() {
        let a = Action::ImapMove {
            folder: "Receipts".into(),
        };
        assert_eq!(
            serde_json::to_string(&a).unwrap(),
            r#"{"action":"imap.move","params":{"folder":"Receipts"}}"#
        );
        assert_eq!(
            serde_json::from_str::<Action>(&serde_json::to_string(&a).unwrap()).unwrap(),
            a
        );
    }
    #[test]
    fn danger_floor_set() {
        assert!(Action::ImapTrash.is_dangerous());
        assert!(Action::ImapSeen { value: true }.is_dangerous());
        assert!(Action::CalendarCreateEvent.is_dangerous());
        assert!(
            !Action::CalendarTentativeHold {
                duration_minutes: 30
            }
            .is_dangerous()
        );
        assert!(
            !Action::Notify {
                urgency: Urgency::Normal
            }
            .is_dangerous()
        );
    }
    #[test]
    fn classification_rejects_unknown_fields() {
        let j = r#"{"category":"x","confidence":0.5,"reason":"r","bogus":1}"#;
        assert!(serde_json::from_str::<Classification>(j).is_err());
    }

    #[test]
    fn old_classification_without_project_parses() {
        // Spec §3: `project` and `project_confidence` are additive. A response
        // from before the journal feature means "no project".
        let c: Classification = serde_json::from_str(
            r#"{"category":"invoice","confidence":0.9,"reason":"r","facts":{}}"#,
        )
        .unwrap();
        assert_eq!(c.project, None);
        assert_eq!(c.project_confidence, 0.0);
    }

    #[test]
    fn classification_project_fields_round_trip() {
        let c = Classification {
            category: "invoice".into(),
            confidence: 0.9,
            reason: "r".into(),
            facts: Facts::default(),
            project: Some("krantz".into()),
            project_confidence: 0.81,
        };
        let json = serde_json::to_string(&c).unwrap();
        assert!(
            json.contains(r#""project":"krantz""#),
            "project must serialize: {json}"
        );
        assert!(json.contains(r#""project_confidence":0.81"#), "{json}");
        assert_eq!(serde_json::from_str::<Classification>(&json).unwrap(), c);
    }

    #[test]
    fn null_project_parses_as_none() {
        // The model is told to use null for "no project".
        let c: Classification = serde_json::from_str(
            r#"{"category":"invoice","confidence":0.9,"reason":"r","project":null,"project_confidence":0.0}"#,
        )
        .unwrap();
        assert_eq!(c.project, None);
        assert_eq!(c.project_confidence, 0.0);
    }

    #[test]
    fn classification_facts_is_optional() {
        // Spec §8: `facts` is optional — omitting it means "no facts".
        let c: Classification =
            serde_json::from_str(r#"{"category":"x","confidence":0.5,"reason":"r"}"#).unwrap();
        assert!(c.facts.deadline.is_none());
        assert!(c.facts.needs_reply.is_none());
    }

    // --- supplementary coverage for the dynamic command.<name> tag and the
    // strict params contract (not covered by the brief's three tests) ---

    #[test]
    fn command_action_uses_dotted_name() {
        let a = Action::Command {
            name: "cleanup".into(),
        };
        assert_eq!(
            serde_json::to_string(&a).unwrap(),
            r#"{"action":"command.cleanup","params":{}}"#
        );
        let back: Action =
            serde_json::from_str(r#"{"action":"command.cleanup","params":{}}"#).unwrap();
        assert_eq!(back, a);
        assert_eq!(a.name(), "command");
        assert!(!a.is_dangerous());
    }

    #[test]
    fn every_action_round_trips() {
        let actions = [
            Action::ImapMove {
                folder: "Inbox".into(),
            },
            Action::ImapCopy {
                folder: "Archive".into(),
            },
            Action::ImapFlag {
                flag: r"\Flagged".into(),
            },
            Action::ImapUnflag {
                flag: r"\Flagged".into(),
            },
            Action::ImapSeen { value: false },
            Action::ImapTrash,
            Action::CalendarTentativeHold {
                duration_minutes: 30,
            },
            Action::CalendarCreateEvent,
            Action::Notify {
                urgency: Urgency::Critical,
            },
            Action::Command {
                name: "tidy".into(),
            },
        ];
        for action in &actions {
            let json = serde_json::to_string(action).unwrap();
            let back: Action = serde_json::from_str(&json).unwrap();
            assert_eq!(&back, action);
        }
    }

    #[test]
    fn action_rejects_unknown_names_and_params() {
        assert!(serde_json::from_str::<Action>(r#"{"action":"imap.delete","params":{}}"#).is_err());
        assert!(
            serde_json::from_str::<Action>(
                r#"{"action":"imap.move","params":{"folder":"Inbox","bogus":1}}"#
            )
            .is_err()
        );
        assert!(serde_json::from_str::<Action>(r#"{"action":"imap.move","params":{}}"#).is_err());
        assert!(serde_json::from_str::<Action>(r#"{"action":"command.","params":{}}"#).is_err());
        assert!(
            serde_json::from_str::<Action>(
                r#"{"action":"imap.trash","params":{"folder":"Inbox"}}"#
            )
            .is_err()
        );
        assert!(
            serde_json::from_str::<Action>(r#"{"action":"notify","params":{"urgency":"high"}}"#)
                .is_err()
        );
        assert!(
            serde_json::from_str::<Action>(r#"{"action":"imap.seen","params":{"value":"yes"}}"#)
                .is_err()
        );
    }

    #[test]
    fn facts_parses_empty_object_and_rejects_unknown_fields() {
        let facts: Facts = serde_json::from_str("{}").unwrap();
        assert_eq!(facts.deadline, None);
        assert_eq!(facts.amount, None);
        assert_eq!(facts.event, None);
        assert_eq!(facts.needs_reply, None);
        assert_eq!(facts.language, None);
        assert!(serde_json::from_str::<Facts>(r#"{"deadline":"2026-12-01","bogus":1}"#).is_err());
    }

    #[test]
    fn facts_round_trip_and_defaults() {
        // `{}` means "not S/MIME": every fact is off and unknown.
        let facts: SmimeFacts = serde_json::from_str("{}").unwrap();
        assert_eq!(facts, SmimeFacts::default());
        assert!(!facts.encrypted);
        assert_eq!(facts.decryption, SmimeDecryption::NotApplicable);
        assert!(!facts.signed);
        assert_eq!(facts.signer, None);
        assert_eq!(facts.signature, SmimeSignature::None);
        assert_eq!(facts.trust, SmimeTrust::NotApplicable);
        assert_eq!(facts.error, None);

        let facts = SmimeFacts {
            encrypted: true,
            decryption: SmimeDecryption::Ok,
            signed: true,
            signer: Some("Alice <alice@example.org>".into()),
            signature: SmimeSignature::Valid,
            trust: SmimeTrust::Trusted,
            error: None,
        };
        let json = serde_json::to_string(&facts).unwrap();
        assert!(
            json.contains(r#""decryption":"ok""#) && json.contains(r#""signature":"valid""#),
            "enums serialize snake_case: {json}"
        );
        assert_eq!(serde_json::from_str::<SmimeFacts>(&json).unwrap(), facts);

        // Strict like the rest of the wire format.
        assert!(serde_json::from_str::<SmimeFacts>(r#"{"bogus":1}"#).is_err());
    }

    #[test]
    fn plan_item_serializes_mode_snake_case() {
        let item = PlanItem {
            action: Action::ImapMove {
                folder: "Receipts".into(),
            },
            mode: Mode::Queue,
        };
        assert_eq!(
            serde_json::to_string(&item).unwrap(),
            r#"{"action":{"action":"imap.move","params":{"folder":"Receipts"}},"mode":"queue"}"#
        );
        let back: PlanItem = serde_json::from_str(&serde_json::to_string(&item).unwrap()).unwrap();
        assert_eq!(back, item);
    }
}
