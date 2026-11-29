//! Deterministic policy engine (spec §9, brief task 11).
//!
//! `resolve` maps a validated classification plus the category's
//! `auto`/`queue`/`never` arrays to an ordered plan of `PlanItem`s. Every
//! gating input (pause, hourly budget, burst breaker) comes in via
//! [`PolicyCtx`], so the function is pure with respect to its arguments:
//!
//! 1. unknown category (the literal `"unknown"` or a slug not in the set) or
//!    confidence below threshold → the `default_category`, with everything
//!    except `notify` forced to `Queue`;
//! 2. `never` actions are skipped (the caller audits them);
//! 3. dangerous actions in `auto` are queued unless the category opts in
//!    with `allow_dangerous_auto` (spec §7 hard floor, re-checked per §9),
//!    and a bad or untrusted S/MIME signature queues them even when the
//!    category opted in (spec §6);
//! 4. paused / hourly budget exhausted / burst tripped → every non-notify
//!    `auto` action is queued;
//! 5. otherwise `auto`.
//!
//! Declaration order is preserved: the `auto` list, then the `queue` list.
//!
//! Produced interface for the later tasks (daemon): not read by the binary
//! yet.
#![allow(dead_code)]

use crate::categories::CategorySet;
use crate::model::{
    Action, Classification, Mode, PlanItem, SmimeFacts, SmimeSignature, SmimeTrust,
};

/// S/MIME gating for one message (spec §6).
///
/// `bad_signature` records that the signature failed to verify;
/// `queue_dangerous` records that this, or an untrusted signer, must queue
/// dangerous actions. The default is "no S/MIME flag": the normal gate.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SmimeGate {
    pub bad_signature: bool,
    pub queue_dangerous: bool,
}

impl SmimeGate {
    /// Derive the per-message gate from the extracted facts and the account's
    /// `queue_dangerous_on_bad_signature` setting (spec §6).
    ///
    /// A signature counts as bad when verification failed, or when the
    /// message is signed but the signer does not chain to a trusted CA.
    /// Unsigned and plain mail never set `bad_signature`.
    pub fn for_message(facts: &SmimeFacts, queue_dangerous: bool) -> Self {
        let bad_signature = facts.signature == SmimeSignature::Invalid
            || (facts.signed && facts.trust != SmimeTrust::Trusted);
        Self {
            bad_signature,
            queue_dangerous,
        }
    }
}

/// Gating state evaluated per poll cycle (spec §9 steps 5/6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PolicyCtx {
    /// `krantz pause` is in effect: queue everything except `notify`.
    pub paused: bool,
    /// Actions already executed within the current hour window.
    pub actions_this_hour: u32,
    /// `[limits] max_actions_per_hour`; `actions_this_hour >= max` is
    /// exhausted (so a zero budget is exhausted from the start).
    pub max_actions_per_hour: u32,
    /// The burst breaker is tripped: queue everything except `notify`.
    pub burst_tripped: bool,
    /// S/MIME gating for this message (spec §6).
    pub smime_gate: SmimeGate,
}

/// The ordered action plan for one classified message (spec §9).
///
/// Input is a *validated* classification (Task 7's `validate`): the
/// confidence is finite and in `[0, 1]`. `never` actions never appear in the
/// result — the caller audits them. Declaration order is preserved: the
/// `auto` list, then the `queue` list.
pub fn resolve(cats: &CategorySet, cls: &Classification, ctx: &PolicyCtx) -> Vec<PlanItem> {
    let unknown = cls.category == "unknown" || cats.get(&cls.category).is_none();
    let (category, force_queue) = if unknown || cls.confidence < cats.confidence_threshold {
        (cats.default(), true)
    } else {
        (cats.get(&cls.category).expect("checked above"), false)
    };
    let gated = force_queue
        || ctx.paused
        || ctx.burst_tripped
        || ctx.actions_this_hour >= ctx.max_actions_per_hour;

    let mut plan = Vec::with_capacity(category.auto.len() + category.queue.len());
    for action in &category.auto {
        // Dangerous actions in `auto` are queued unless the category opts
        // in with `allow_dangerous_auto` (spec §7 hard floor, re-checked per
        // spec §9 step 4). A bad S/MIME signature overrides that opt-in
        // (spec §6). Gating (forced queue, paused, budget, burst) queues
        // every non-notify action.
        let bad_signature_gate =
            action.is_dangerous() && ctx.smime_gate.queue_dangerous && ctx.smime_gate.bad_signature;
        let mode = if bad_signature_gate
            || (action.is_dangerous() && !category.allow_dangerous_auto)
            || (gated && !matches!(action, Action::Notify { .. }))
        {
            Mode::Queue
        } else {
            Mode::Auto
        };
        plan.push(PlanItem {
            action: action.clone(),
            mode,
        });
    }
    for action in &category.queue {
        plan.push(PlanItem {
            action: action.clone(),
            mode: Mode::Queue,
        });
    }
    plan
}

#[cfg(test)]
mod tests {
    use crate::categories::{Category, CategorySet};
    use crate::model::{
        Action, Classification, Facts, Mode, PlanItem, SmimeFacts, SmimeSignature, SmimeTrust,
        Urgency,
    };

    use super::{PolicyCtx, SmimeGate, resolve};

    /// A confident, open context: nothing paused, empty budget window.
    fn ctx() -> PolicyCtx {
        PolicyCtx {
            paused: false,
            actions_this_hour: 0,
            max_actions_per_hour: 60,
            burst_tripped: false,
            smime_gate: SmimeGate::default(),
        }
    }

    fn cls(category: &str, confidence: f64) -> Classification {
        Classification {
            category: category.into(),
            confidence,
            reason: String::new(),
            facts: Facts::default(),
            project: None,
            project_confidence: 0.0,
        }
    }

    const SRC: &str = r#"+++
version = 1
default_category = "needs-review"
confidence_threshold = 0.75
+++
## Invoice
A bill.
```krantz-actions
[[auto]]
action = "imap.move"
params = { folder = "Receipts" }
[[auto]]
action = "notify"
params = { urgency = "normal" }
[[queue]]
action = "imap.copy"
params = { folder = "Archive" }
[[never]]
action = "imap.flag"
params = {}
```
## Needs review
Fallback.
"#;

    fn category(slug: &str, auto: Vec<Action>, allow_dangerous_auto: bool) -> Category {
        Category {
            name: slug.to_string(),
            slug: slug.to_string(),
            prose: String::new(),
            auto,
            queue: Vec::new(),
            never: Vec::new(),
            allow_dangerous_auto,
        }
    }

    /// A hand-built set (bypassing `parse`, whose default-category rule would
    /// reject non-notify entries in the default): `needs-review` carries the
    /// given `auto` list.
    fn manual_set(default_auto: &[Action], extra: &[Category]) -> CategorySet {
        let mut categories = vec![category("needs-review", default_auto.to_vec(), false)];
        categories.extend_from_slice(extra);
        CategorySet {
            version: 1,
            default_category: "needs-review".into(),
            confidence_threshold: 0.75,
            model: None,
            categories,
            prompt_version: "test".into(),
        }
    }

    // --- brief tests ---

    #[test]
    fn auto_stays_auto() {
        let cats = CategorySet::parse(SRC).unwrap();
        let plan = resolve(&cats, &cls("invoice", 0.9), &ctx());
        assert_eq!(
            plan,
            vec![
                PlanItem {
                    action: Action::ImapMove {
                        folder: "Receipts".into()
                    },
                    mode: Mode::Auto,
                },
                PlanItem {
                    action: Action::Notify {
                        urgency: Urgency::Normal
                    },
                    mode: Mode::Auto,
                },
                PlanItem {
                    action: Action::ImapCopy {
                        folder: "Archive".into()
                    },
                    mode: Mode::Queue,
                },
            ]
        );
    }

    #[test]
    fn never_is_dropped() {
        let cats = CategorySet::parse(SRC).unwrap();
        let plan = resolve(&cats, &cls("invoice", 0.9), &ctx());
        assert!(
            plan.iter()
                .all(|p| !matches!(p.action, Action::ImapFlag { .. })),
            "never action must be absent from the plan: {plan:?}"
        );
    }

    #[test]
    fn low_confidence_uses_default_and_queues_non_notify() {
        let cats = manual_set(
            &[
                Action::Notify {
                    urgency: Urgency::Normal,
                },
                Action::ImapMove {
                    folder: "Receipts".into(),
                },
            ],
            &[category(
                "invoice",
                vec![Action::ImapMove {
                    folder: "Receipts".into(),
                }],
                false,
            )],
        );
        let plan = resolve(&cats, &cls("invoice", 0.5), &ctx());
        assert_eq!(
            plan,
            vec![
                PlanItem {
                    action: Action::Notify {
                        urgency: Urgency::Normal
                    },
                    mode: Mode::Auto,
                },
                PlanItem {
                    action: Action::ImapMove {
                        folder: "Receipts".into()
                    },
                    mode: Mode::Queue,
                },
            ]
        );
    }

    #[test]
    fn unknown_category_uses_default() {
        let cats = CategorySet::parse(SRC).unwrap();
        let expected = vec![PlanItem {
            action: Action::Notify {
                urgency: Urgency::Normal,
            },
            mode: Mode::Auto,
        }];
        // The literal "unknown", even when confident ...
        assert_eq!(resolve(&cats, &cls("unknown", 0.99), &ctx()), expected);
        // ... and a slug the file does not define.
        assert_eq!(resolve(&cats, &cls("nope", 0.99), &ctx()), expected);
    }

    #[test]
    fn paused_queues_everything_but_notify() {
        let cats = CategorySet::parse(SRC).unwrap();
        let c = PolicyCtx {
            paused: true,
            ..ctx()
        };
        let plan = resolve(&cats, &cls("invoice", 0.9), &c);
        assert_eq!(
            plan,
            vec![
                PlanItem {
                    action: Action::ImapMove {
                        folder: "Receipts".into()
                    },
                    mode: Mode::Queue,
                },
                PlanItem {
                    action: Action::Notify {
                        urgency: Urgency::Normal
                    },
                    mode: Mode::Auto,
                },
                PlanItem {
                    action: Action::ImapCopy {
                        folder: "Archive".into()
                    },
                    mode: Mode::Queue,
                },
            ]
        );
    }

    #[test]
    fn budget_exhausted_queues_actions() {
        let cats = CategorySet::parse(SRC).unwrap();
        let c = PolicyCtx {
            actions_this_hour: 60,
            max_actions_per_hour: 60,
            ..ctx()
        };
        let plan = resolve(&cats, &cls("invoice", 0.9), &c);
        assert_eq!(plan[0].mode, Mode::Queue);
        assert_eq!(plan[1].mode, Mode::Auto, "notify stays auto");
        assert_eq!(plan[2].mode, Mode::Queue);
    }

    #[test]
    fn burst_tripped_queues_actions() {
        let cats = CategorySet::parse(SRC).unwrap();
        let c = PolicyCtx {
            burst_tripped: true,
            ..ctx()
        };
        let plan = resolve(&cats, &cls("invoice", 0.9), &c);
        assert_eq!(plan[0].mode, Mode::Queue);
        assert_eq!(plan[1].mode, Mode::Auto, "notify stays auto");
        assert_eq!(plan[2].mode, Mode::Queue);
    }

    #[test]
    fn dangerous_auto_stays_auto_when_opted_in() {
        let cats = manual_set(
            &[Action::Notify {
                urgency: Urgency::Normal,
            }],
            &[category(
                "trash-bin",
                vec![
                    Action::ImapTrash,
                    Action::Notify {
                        urgency: Urgency::Normal,
                    },
                ],
                true,
            )],
        );
        let plan = resolve(&cats, &cls("trash-bin", 0.9), &ctx());
        assert_eq!(
            plan,
            vec![
                PlanItem {
                    action: Action::ImapTrash,
                    mode: Mode::Auto,
                },
                PlanItem {
                    action: Action::Notify {
                        urgency: Urgency::Normal
                    },
                    mode: Mode::Auto,
                },
            ]
        );
    }

    #[test]
    fn dangerous_auto_is_queued_by_default() {
        let cats = manual_set(
            &[Action::Notify {
                urgency: Urgency::Normal,
            }],
            &[category(
                "trash-bin",
                vec![
                    Action::ImapTrash,
                    Action::Notify {
                        urgency: Urgency::Normal,
                    },
                ],
                false,
            )],
        );
        let plan = resolve(&cats, &cls("trash-bin", 0.9), &ctx());
        assert_eq!(
            plan,
            vec![
                PlanItem {
                    action: Action::ImapTrash,
                    mode: Mode::Queue,
                },
                PlanItem {
                    action: Action::Notify {
                        urgency: Urgency::Normal
                    },
                    mode: Mode::Auto,
                },
            ]
        );
    }

    // --- S/MIME gate (spec §6) ---

    #[test]
    fn policy_ctx_defaults_smime_gate_off() {
        let gate = SmimeGate::default();
        assert!(!gate.bad_signature);
        assert!(!gate.queue_dangerous);
        assert_eq!(ctx().smime_gate, SmimeGate::default());
    }

    /// [`ctx`] with an explicit S/MIME gate.
    fn smime_ctx(bad_signature: bool, queue_dangerous: bool) -> PolicyCtx {
        PolicyCtx {
            smime_gate: SmimeGate {
                bad_signature,
                queue_dangerous,
            },
            ..ctx()
        }
    }

    /// A category that opts dangerous actions into `auto`.
    fn opted_in_trash_set() -> CategorySet {
        manual_set(
            &[Action::Notify {
                urgency: Urgency::Normal,
            }],
            &[category(
                "trash-bin",
                vec![
                    Action::ImapTrash,
                    Action::Notify {
                        urgency: Urgency::Normal,
                    },
                ],
                true,
            )],
        )
    }

    #[test]
    fn gate_derives_bad_signature_from_facts() {
        let facts = |signed: bool, signature: SmimeSignature, trust: SmimeTrust| SmimeFacts {
            signed,
            signature,
            trust,
            ..SmimeFacts::default()
        };
        // A failed verification is bad whatever the trust says.
        assert!(
            SmimeGate::for_message(
                &facts(true, SmimeSignature::Invalid, SmimeTrust::Trusted),
                true
            )
            .bad_signature
        );
        // Signed but not chained to a trusted CA is bad.
        for trust in [SmimeTrust::Untrusted, SmimeTrust::Unknown] {
            assert!(
                SmimeGate::for_message(&facts(true, SmimeSignature::Valid, trust.clone()), true)
                    .bad_signature,
                "{trust:?} must be bad"
            );
        }
        // A trusted signature and unsigned mail are not bad.
        assert!(
            !SmimeGate::for_message(
                &facts(true, SmimeSignature::Valid, SmimeTrust::Trusted),
                true
            )
            .bad_signature
        );
        assert!(!SmimeGate::for_message(&SmimeFacts::default(), true).bad_signature);
        // The account setting is carried through unchanged.
        assert!(
            !SmimeGate::for_message(
                &facts(true, SmimeSignature::Invalid, SmimeTrust::Unknown),
                false
            )
            .queue_dangerous
        );
    }

    #[test]
    fn invalid_signature_queues_trash_even_when_opted_in() {
        let cats = opted_in_trash_set();
        let plan = resolve(&cats, &cls("trash-bin", 0.9), &smime_ctx(true, true));
        assert_eq!(
            plan,
            vec![
                PlanItem {
                    action: Action::ImapTrash,
                    mode: Mode::Queue,
                },
                PlanItem {
                    action: Action::Notify {
                        urgency: Urgency::Normal
                    },
                    mode: Mode::Auto,
                },
            ],
            "a bad signature must override allow_dangerous_auto for dangerous actions"
        );
    }

    #[test]
    fn invalid_signature_leaves_safe_actions_alone() {
        let cats = manual_set(
            &[],
            &[category(
                "invoice",
                vec![
                    Action::ImapMove {
                        folder: "Receipts".into(),
                    },
                    Action::Notify {
                        urgency: Urgency::Normal,
                    },
                ],
                false,
            )],
        );
        let plan = resolve(&cats, &cls("invoice", 0.9), &smime_ctx(true, true));
        assert_eq!(
            plan,
            vec![
                PlanItem {
                    action: Action::ImapMove {
                        folder: "Receipts".into()
                    },
                    mode: Mode::Auto,
                },
                PlanItem {
                    action: Action::Notify {
                        urgency: Urgency::Normal
                    },
                    mode: Mode::Auto,
                },
            ],
            "the gate must not touch non-dangerous actions"
        );
    }

    #[test]
    fn good_signature_respects_opt_in() {
        let cats = opted_in_trash_set();
        // A valid signature from a trusted signer: the normal hard floor.
        let plan = resolve(&cats, &cls("trash-bin", 0.9), &smime_ctx(false, true));
        assert_eq!(
            plan,
            vec![
                PlanItem {
                    action: Action::ImapTrash,
                    mode: Mode::Auto,
                },
                PlanItem {
                    action: Action::Notify {
                        urgency: Urgency::Normal
                    },
                    mode: Mode::Auto,
                },
            ],
            "a trusted signature with allow_dangerous_auto behaves as before"
        );
    }

    #[test]
    fn gate_false_keeps_normal_policy() {
        let cats = opted_in_trash_set();
        // The account disabled queue_dangerous_on_bad_signature.
        let plan = resolve(&cats, &cls("trash-bin", 0.9), &smime_ctx(true, false));
        assert_eq!(
            plan,
            vec![
                PlanItem {
                    action: Action::ImapTrash,
                    mode: Mode::Auto,
                },
                PlanItem {
                    action: Action::Notify {
                        urgency: Urgency::Normal
                    },
                    mode: Mode::Auto,
                },
            ],
            "queue_dangerous = false restores the normal opt-in gate"
        );
    }

    // --- supplementary coverage for the spec §9 rules the brief tests do
    // not pin down (budget boundary, zero budget, queue-list notify) ---

    #[test]
    fn budget_below_cap_keeps_auto() {
        let cats = CategorySet::parse(SRC).unwrap();
        let c = PolicyCtx {
            actions_this_hour: 59,
            max_actions_per_hour: 60,
            ..ctx()
        };
        let plan = resolve(&cats, &cls("invoice", 0.9), &c);
        assert_eq!(plan[0].mode, Mode::Auto);
    }

    #[test]
    fn zero_budget_is_exhausted_from_the_start() {
        let cats = CategorySet::parse(SRC).unwrap();
        let c = PolicyCtx {
            max_actions_per_hour: 0,
            ..ctx()
        };
        let plan = resolve(&cats, &cls("invoice", 0.9), &c);
        assert_eq!(plan[0].mode, Mode::Queue);
    }

    #[test]
    fn notify_in_queue_list_stays_queue() {
        let mut cats = CategorySet::parse(SRC).unwrap();
        // The parsed set's queue list has `imap.copy`; add a notify to it.
        let invoice = cats
            .categories
            .iter_mut()
            .find(|c| c.slug == "invoice")
            .unwrap();
        invoice.queue.push(Action::Notify {
            urgency: Urgency::Critical,
        });
        let plan = resolve(&cats, &cls("invoice", 0.9), &ctx());
        let queued_notify = plan.iter().find(
            |p| matches!(&p.action, Action::Notify { urgency } if *urgency == Urgency::Critical),
        );
        assert!(
            queued_notify.is_some_and(|p| p.mode == Mode::Queue),
            "notify declared in the queue list must stay queued: {plan:?}"
        );
    }
}
