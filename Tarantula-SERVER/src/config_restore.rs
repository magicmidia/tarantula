//! Restore of a configuration version (A2, DEC-019): the steps of a MANUAL change derived from the difference between the
//! current version and the target one. Pure: no database, no clock.
//!
//! The model of the asset says what may be written. Today that is the action `set_vlan(id, name)`: a VLAN that the target
//! has and the current one lacks, or names differently, becomes one step. EVERYTHING ELSE in the difference is reported
//! as not restorable and is never sent: a VLAN the target lacks (no action removes one), a VLAN without a name, a VLAN
//! the action does not accept (reserved id, a name the type refuses, a model without the action) and any other line.
//! Nothing here invents a command: the commands are the ones the published model renders for the steps (`changes::compute`).
//!
//! shortcut: the VLANs are read from the `vlan <id>` blocks with ` name <text>` of a running configuration in the IOS
//! style, and only for a model whose `set_vlan` takes `id` and `name`; another vendor's syntax reads as "other lines"
//! (reported, not restored). Upgrade when the model declares how to read what its actions write.

use std::collections::BTreeMap;

use serde_json::{Value, json};
use tarantula_contracts::change::{Step, render_commands};
use tarantula_device_model::model::Model;

use tarantula_device_model::pattern;

use crate::diff::{self, DiffError, Options};

const VLAN_ACTION: &str = "set_vlan";

#[derive(Debug, Default)]
pub struct Plan {
    /// The steps the model can write, ordered by VLAN id.
    pub steps: Vec<Step>,
    /// What each step changes, for the person to read: `{vlan, from, to}`.
    pub predicted: Vec<Value>,
    /// What the difference holds and no step expresses: `{kind, vlan?}` or `{kind: other_lines, added, removed, changed}`.
    pub not_restorable: Vec<Value>,
}

type Vlans = BTreeMap<u32, Option<String>>;

/// The VLANs of a text (`vlan <id>` then ` name <text>`) and the rest of the text. Only the header and the name line of
/// a VLAN leave the text; any other line of the block stays in the rest, so a difference there is reported.
fn split_vlans(text: &str) -> (Vlans, String) {
    let mut vlans = Vlans::new();
    let mut rest = String::with_capacity(text.len());
    let mut open: Option<u32> = None;
    for line in text.lines() {
        let line = line.trim_end_matches('\r');
        let header = line
            .strip_prefix("vlan ")
            .filter(|id| !id.is_empty() && id.bytes().all(|b| b.is_ascii_digit()))
            .and_then(|id| id.parse::<u32>().ok());
        if let Some(id) = header {
            vlans.insert(id, None);
            open = Some(id);
            continue;
        }
        if let (Some(id), Some(name)) = (open, line.strip_prefix(" name ")) {
            vlans.insert(id, Some(name.trim().to_owned()));
            continue;
        }
        if !line.starts_with(' ') {
            open = None;
        }
        rest.push_str(line);
        rest.push('\n');
    }
    (vlans, rest)
}

fn skipped(kind: &str, vlan: u32) -> Value {
    json!({"kind": kind, "vlan": vlan.to_string()})
}

/// The plan that takes `current` to `target`, both SANITIZED texts of the same asset.
pub fn plan(model: &Model, current: &str, target: &str) -> Result<Plan, DiffError> {
    let (now, now_rest) = split_vlans(current);
    let (wanted, wanted_rest) = split_vlans(target);
    let action = model.actions.get(VLAN_ACTION);
    // A name line that a redaction of the model matches (or that is already redacted) is not a value to write back: the
    // sanitized text no longer holds what the equipment had (L2).
    let redactions: Vec<_> = model
        .sanitization
        .values()
        .filter_map(|redaction| pattern::compile(&redaction.pattern).ok())
        .collect();
    let mut plan = Plan::default();
    for (id, name) in &wanted {
        if now.get(id) == Some(name) {
            continue;
        }
        let Some(name) = name else {
            plan.not_restorable.push(skipped("vlan_without_name", *id));
            continue;
        };
        let line = format!(" name {name}");
        if name.contains("<redacted>")
            || redactions.iter().any(|redaction| redaction.is_match(&line))
        {
            plan.not_restorable.push(skipped("vlan_sanitized", *id));
            continue;
        }
        let params = BTreeMap::from([
            ("id".to_owned(), id.to_string()),
            ("name".to_owned(), name.clone()),
        ]);
        if action.is_some_and(|action| render_commands(action, &params).is_ok()) {
            plan.predicted.push(json!({
                "vlan": id.to_string(),
                "from": now.get(id).cloned().flatten(),
                "to": name,
            }));
            plan.steps.push(Step {
                action: VLAN_ACTION.to_owned(),
                params,
                rule_id: None,
                policy_id: None,
            });
        } else {
            plan.not_restorable
                .push(skipped("vlan_not_expressible", *id));
        }
    }
    for id in now.keys().filter(|id| !wanted.contains_key(id)) {
        plan.not_restorable.push(skipped("vlan_removal", *id));
    }
    let volatile: Vec<&str> = model
        .normalization
        .volatile_lines
        .iter()
        .map(String::as_str)
        .collect();
    let rest = diff::compare(
        &now_rest,
        &wanted_rest,
        &Options {
            volatile_patterns: &volatile,
            ..Options::default()
        },
    )?;
    if !rest.identical {
        plan.not_restorable.push(json!({
            "kind": "other_lines",
            "added": rest.summary.added,
            "removed": rest.summary.removed,
            "changed": rest.summary.changed,
        }));
    }
    Ok(plan)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tarantula_device_model::parse_source;

    fn model(actions: &str) -> Model {
        let document = format!(
            r#"{{"schema":"tarantula.model/v1","id":"t","identity":{{"vendor":"v","platform":"p","family":"f"}},
            "transports":[{{"kind":"ssh"}}],
            "flows":{{"dump":{{"transport":"ssh","capability":"config.collect","steps":[{{"op":"send","text":"show"}}]}}}},
            "actions":{actions},"capabilities":["config.collect"]}}"#
        );
        parse_source(document.as_bytes()).expect("the model parses")
    }

    const SET_VLAN: &str = r#"{"set_vlan":{"transport":"ssh","params":{"id":{"type":"integer","min":2,"max":4094},"name":{"type":"string","pattern":"[a-z]{1,8}","max_len":8}},"commands":["vlan {{id}}","name {{name}}"]}}"#;

    #[test]
    fn only_what_the_action_expresses_becomes_a_step() {
        let current =
            "hostname a\nvlan 10\n name voz\nvlan 30\n name velho\nvlan 40\n name sobra\n!\n";
        let target = "hostname a\nvlan 10\n name dados\nvlan 20\n name novo\nvlan 30\n name velho\nvlan 1\n name Default\nvlan 50\nntp server 1.1.1.1\n";
        let plan = plan(&model(SET_VLAN), current, target).expect("plan");
        let ids: Vec<_> = plan
            .steps
            .iter()
            .map(|s| (s.params["id"].as_str(), s.params["name"].as_str()))
            .collect();
        // 10 renamed and 20 created; 30 is equal and so is not a step.
        assert_eq!(ids, [("10", "dados"), ("20", "novo")]);
        let kinds: Vec<_> = plan
            .not_restorable
            .iter()
            .map(|v| (v["kind"].as_str().unwrap(), v["vlan"].as_str()))
            .collect();
        // 1 (reserved id: the action refuses it), 50 (no name), 40 (removal), and the lines the actions do not write.
        assert_eq!(
            kinds,
            [
                ("vlan_not_expressible", Some("1")),
                ("vlan_without_name", Some("50")),
                ("vlan_removal", Some("40")),
                ("other_lines", None)
            ]
        );
    }

    #[test]
    fn a_model_without_the_action_restores_nothing_and_says_so() {
        let plan = plan(&model("{}"), "", "vlan 10\n name voz\n").expect("plan");
        assert!(plan.steps.is_empty());
        assert_eq!(plan.not_restorable[0]["kind"], "vlan_not_expressible");
    }

    #[test]
    fn a_name_line_that_a_redaction_matches_is_never_written_back() {
        let mut model = model(SET_VLAN);
        model.sanitization.insert(
            "secret_name".into(),
            tarantula_device_model::model::Redaction {
                pattern: "^( name )segredo$".into(),
                replacement: "${1}<redacted>".into(),
            },
        );
        let plan = plan(
            &model,
            "",
            "vlan 10
 name segredo
vlan 20
 name livre
",
        )
        .expect("plan");
        let steps: Vec<_> = plan.steps.iter().map(|s| s.params["id"].as_str()).collect();
        assert_eq!(steps, ["20"], "control: the other VLAN is restored");
        assert_eq!(plan.not_restorable[0]["kind"], "vlan_sanitized");
    }
}
