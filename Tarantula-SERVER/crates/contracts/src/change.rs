//! Mudanças em equipamento (04-T5; DEC-019/020/035/036/071/126 #4/129): as partes PURAS do contrato,
//! compartilhadas pelo SERVER (que decide) e pelo executor do AGENT (04-T6, que as consome):
//!
//! * a **máquina de estados** da mudança (`transition_allowed`; o banco guarda a mesma tabela, e um
//!   teste do SERVER confere que as duas concordam);
//! * os **passos** de uma mudança (`Step`, 1 a 20) e o **comando renderizado** do modelo (`render_commands`:
//!   só `{{param}}` declarado, valor aprovado por `Param::accepts`; o AGENT renderiza de novo do modelo
//!   assinado e compara o *digest* — o texto do comando nunca vem da política nem do cliente);
//! * o *digest* da prévia (`preview_digest`): o que a pessoa confirma é exatamente o que será executado;
//! * o relatório do executor, `TARANTULA_AGENT_CHANGE_RESULT_V1` (`parse_report`): estrito, com teto e
//!   coerência de contagens (um `applied` só vale com todos os comandos reconhecidos).
//!
//! Nada aqui lê banco, relógio ou rede. Conteúdo de equipamento (a saída) é dado, nunca instrução.

use std::collections::BTreeMap;

use ring::digest::{Context, SHA256};
use serde::{Deserialize, Serialize};
use tarantula_device_model::{
    is_name,
    model::{Action, Param},
};

/// Passos de uma mudança (Pergunta 13: "corrigir tudo" de um ativo é UMA mudança de até 20 passos).
pub const MAX_STEPS: usize = 20;
/// Validade da prévia (provisório, DEC-015: não é capacidade medida).
pub const PREVIEW_TTL_SECONDS: i64 = 600;
/// Janela da autorização online (sem `offline_ok`; provisório, 04-T7 a refina com o teto do tipo).
pub const ONLINE_WINDOW_SECONDS: i64 = 900;
/// Janela para a coleta de verificação concluir e a regra ser reavaliada (provisório).
pub const VERIFY_WINDOW_SECONDS: i64 = 180;
/// Mudanças não manuais de uma regra num ativo em 24 h corridas antes de a regra ser bloqueada (P-47).
pub const CYCLE_LIMIT: i64 = 3;
/// Teto do relatório (bem abaixo dos 64 KiB do evento, DEC-082).
pub const MAX_REPORT_BYTES: usize = 16 * 1024;
pub const MAX_OUTPUT_BYTES: usize = 8 * 1024;
pub const REPORT_PREFIX: &[u8] = b"TARANTULA_AGENT_CHANGE_RESULT_V1\n";
const DIGEST_LABEL: &[u8] = b"tarantula/change-preview/v1";
/// Teto de um comando renderizado (igual ao do AGENT).
pub const MAX_RENDERED_BYTES: usize = 4096;
const MAX_PARAM_VALUE_CHARS: usize = 256;

// ---------------------------------------------------------------------------------------------
// Estados
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum State {
    Requested,
    Authorized,
    Prepared,
    Started,
    Verifying,
    Completed,
    Failed,
    Uncertain,
    Cancelled,
}

impl State {
    pub const ALL: [Self; 9] = [
        Self::Requested,
        Self::Authorized,
        Self::Prepared,
        Self::Started,
        Self::Verifying,
        Self::Completed,
        Self::Failed,
        Self::Uncertain,
        Self::Cancelled,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Requested => "requested",
            Self::Authorized => "authorized",
            Self::Prepared => "prepared",
            Self::Started => "started",
            Self::Verifying => "verifying",
            Self::Completed => "completed",
            Self::Failed => "failed",
            Self::Uncertain => "uncertain",
            Self::Cancelled => "cancelled",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|state| state.as_str() == value)
    }

    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::Completed | Self::Failed | Self::Cancelled)
    }
}

/// Toda transição permitida; qualquer outra (pular estado, voltar, sair de terminal, `completed` para
/// algo) é recusada, aqui e no banco (`changes_guard`, migração 0230). Quem pode fazer cada uma e com que
/// condição é o contrato (`04-T5-mudancas.md`); esta tabela só diz se o par existe.
pub fn transition_allowed(from: State, to: State) -> bool {
    use State::*;
    matches!(
        (from, to),
        (Requested, Authorized | Cancelled)
            | (Authorized, Prepared | Failed | Cancelled)
            | (
                Prepared,
                Started | Verifying | Failed | Uncertain | Cancelled
            )
            | (Started, Verifying | Failed | Uncertain)
            | (Verifying, Completed | Failed)
            | (Uncertain, Verifying | Completed | Failed)
    )
}

/// Quem pediu a mudança. `Approval` e `Automatic` nascem do sistema (uma avaliação de política) e entram
/// na contagem do ciclo; `Manual` nunca é bloqueada por ele.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Origin {
    Manual,
    Approval,
    Automatic,
}

impl Origin {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Manual => "manual",
            Self::Approval => "approval",
            Self::Automatic => "automatic",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        [Self::Manual, Self::Approval, Self::Automatic]
            .into_iter()
            .find(|origin| origin.as_str() == value)
    }

    /// O tipo de teto de escrita (DEC-035, 04-T7) a que a origem pertence.
    pub const fn action_type(self) -> &'static str {
        match self {
            Self::Manual => "manual",
            Self::Approval | Self::Automatic => "remediation",
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Passos e comandos
// ---------------------------------------------------------------------------------------------

/// Um passo: uma ação PUBLICADA do modelo e os valores literais dos seus parâmetros. `rule_id` e
/// `policy_id` (os dois ou nenhum) ligam o passo à regra que ele corrige; sem eles é manual.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Step {
    pub action: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub params: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_id: Option<String>,
}

fn token(value: &str, max: usize) -> bool {
    (1..=max).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

/// A forma dos passos (a conferência contra o modelo é a da prévia). Devolve o nome do campo ruim.
pub fn validate_steps(steps: &[Step]) -> Result<(), &'static str> {
    if steps.is_empty() || steps.len() > MAX_STEPS {
        return Err("steps");
    }
    for step in steps {
        if !is_name(&step.action) {
            return Err("action");
        }
        if step.params.len() > 16 {
            return Err("params");
        }
        for (name, value) in &step.params {
            if !is_name(name)
                || value.chars().count() > MAX_PARAM_VALUE_CHARS
                || value.is_empty()
                || value.chars().any(char::is_control)
            {
                return Err("params");
            }
        }
        match (&step.rule_id, &step.policy_id) {
            (None, None) => {}
            (Some(rule), Some(policy)) if is_name(rule) && token(policy, 64) => {}
            _ => return Err("rule_id"),
        }
    }
    Ok(())
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RenderError {
    /// O valor nomeia um parâmetro que a ação não declara.
    UnknownParam(String),
    /// A ação declara um parâmetro que o passo não deu.
    MissingParam(String),
    /// `Param::accepts` recusou o valor.
    Rejected(String),
    /// Marcador malformado, nome inválido, comando longo demais ou com caractere de controle.
    Template,
}

impl RenderError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::UnknownParam(_) => "param_unknown",
            Self::MissingParam(_) => "param_missing",
            Self::Rejected(_) => "param_rejected",
            Self::Template => "command_template_invalid",
        }
    }
}

/// Os comandos da ação com os valores já aprovados. Cada `{{nome}}` é substituído UMA vez (o valor
/// inserido nunca é reexpandido); fora dos marcadores o texto é o do modelo. Mesma semântica de
/// `render_action_command` do AGENT: um valor que o tipo não aceita não entra, nem por escape.
pub fn render_commands(
    action: &Action,
    values: &BTreeMap<String, String>,
) -> Result<Vec<String>, RenderError> {
    for name in values.keys() {
        if !action.params.contains_key(name) {
            return Err(RenderError::UnknownParam(name.clone()));
        }
    }
    for (name, param) in &action.params {
        match values.get(name) {
            None => return Err(RenderError::MissingParam(name.clone())),
            Some(value) if !param.accepts(value) => {
                return Err(RenderError::Rejected(name.clone()));
            }
            Some(_) => {}
        }
    }
    action
        .commands
        .iter()
        .map(|template| render_one(template, &action.params, values))
        .collect()
}

fn render_one(
    template: &str,
    params: &BTreeMap<String, Param>,
    values: &BTreeMap<String, String>,
) -> Result<String, RenderError> {
    let mut out = String::new();
    let mut rest = template;
    while let Some(start) = rest.find("{{") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        let end = after.find("}}").ok_or(RenderError::Template)?;
        let name = &after[..end];
        if !is_name(name) || !params.contains_key(name) {
            return Err(RenderError::Template);
        }
        out.push_str(values.get(name).ok_or(RenderError::Template)?);
        rest = &after[end + 2..];
        if out.len() > MAX_RENDERED_BYTES {
            return Err(RenderError::Template);
        }
    }
    out.push_str(rest);
    if out.len() > MAX_RENDERED_BYTES || out.chars().any(char::is_control) {
        return Err(RenderError::Template);
    }
    Ok(out)
}

// ---------------------------------------------------------------------------------------------
// Digest da prévia
// ---------------------------------------------------------------------------------------------

/// Uma pré-condição já avaliada (o que a pessoa vê e o que o *digest* cobre).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EvaluatedPrecondition {
    pub step: usize,
    pub fact: String,
    pub op: String,
    pub value: Option<String>,
    pub met: bool,
}

fn put(context: &mut Context, bytes: &[u8]) {
    context.update(&(bytes.len() as u64).to_be_bytes());
    context.update(bytes);
}

/// `SHA-256("tarantula/change-preview/v1" ‖ organização ‖ ativo ‖ modelo ‖ passos ‖ comandos ‖ versão-base
/// ‖ pré-condições)`, cada campo com prefixo de tamanho (sem ambiguidade de fronteira). A confirmação o
/// recomputa com o estado de agora: qualquer divergência é `409 preview_stale`.
pub fn preview_digest(
    organization_id: &str,
    asset_id: &str,
    model_sha256: &[u8; 32],
    steps: &[Step],
    commands: &[Vec<String>],
    base_version_id: Option<&[u8]>,
    preconditions: &[EvaluatedPrecondition],
) -> [u8; 32] {
    let mut context = Context::new(&SHA256);
    put(&mut context, DIGEST_LABEL);
    put(&mut context, organization_id.as_bytes());
    put(&mut context, asset_id.as_bytes());
    put(&mut context, model_sha256);
    // `Step` serializa a struct em ordem fixa e os parâmetros em `BTreeMap`: forma canônica estável.
    put(&mut context, &serde_json::to_vec(steps).unwrap_or_default());
    context.update(&(commands.len() as u64).to_be_bytes());
    for step in commands {
        context.update(&(step.len() as u64).to_be_bytes());
        for command in step {
            put(&mut context, command.as_bytes());
        }
    }
    put(&mut context, base_version_id.unwrap_or_default());
    context.update(&(preconditions.len() as u64).to_be_bytes());
    for item in preconditions {
        put(&mut context, &(item.step as u64).to_be_bytes());
        put(&mut context, item.fact.as_bytes());
        put(&mut context, item.op.as_bytes());
        put(
            &mut context,
            item.value.as_deref().unwrap_or_default().as_bytes(),
        );
        put(&mut context, &[u8::from(item.met)]);
    }
    let mut out = [0_u8; 32];
    out.copy_from_slice(context.finish().as_ref());
    out
}

// ---------------------------------------------------------------------------------------------
// Relatório do executor
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Applied,
    Rejected,
    Partial,
    Uncertain,
    Refused,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TimeProof {
    Trusted,
    Untrusted,
}

/// Só recusas TERMINAIS: `time_untrusted` adia e nunca é relatado (04-T6).
///
/// `storage_full` (03-T5c): o volume do AGENT está pausado pela guarda de disco (DEC-025); nada foi escrito nem aberto
/// no equipamento. Substitui o adiamento `storage_paused` da 04-T6: o SERVER vê a mudança falhar, como a coleta.
///
/// `organization_suspended` (04-T7, revisão M3): organização suspensa, a escrita não executa. O SERVER não entrega o
/// job; o AGENT que já o tem **adia** com este motivo (DEC-070/071: não encerra, reavalia com o pacote ativo e a
/// validade original limita, `expired`). O código fica na lista fechada por compatibilidade do relatório.
///
/// `unreachable` (04-T7, pedido do Sênior da 04-T6): o equipamento não respondeu à leitura prévia (conexão recusada,
/// tempo esgotado, sessão fechada) — nada foi escrito; é diferente de `precondition_failed`, em que o equipamento
/// respondeu e o estado não é o avaliado.
pub const REFUSAL_CODES: [&str; 18] = [
    "not_authorized",
    "expired",
    "revoked",
    "replay",
    "scope",
    "digest_mismatch",
    "model_mismatch",
    "precondition_failed",
    "host_key_changed",
    "telnet_not_enabled",
    "offline_not_allowed",
    "organization_expired",
    "credential_unavailable",
    "action_not_writable",
    "busy",
    "unreachable",
    "organization_suspended",
    "storage_full",
];

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ChangeResult {
    pub v: u32,
    pub job_id: String,
    pub change_id: String,
    pub attempt: u32,
    pub authorization_id: String,
    pub asset_id: String,
    pub outcome: Outcome,
    #[serde(default)]
    pub refusal_code: Option<String>,
    pub steps_total: u32,
    pub steps_applied: u32,
    pub commands_total: u32,
    pub commands_attempted: u32,
    pub commands_acked: u32,
    #[serde(default)]
    pub first_failed_index: Option<u32>,
    /// Hashes da normalizada: só administradores os conhecem (índice, regra 12).
    #[serde(default)]
    pub base_sha256: Option<String>,
    #[serde(default)]
    pub post_sha256: Option<String>,
    pub time_proof: TimeProof,
    pub started_at_unix: i64,
    pub finished_at_unix: i64,
    pub output: String,
    pub offline: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReportError {
    /// Não é o relatório (prefixo), passa do teto, JSON/esquema fora do contrato.
    Malformed,
    /// O JSON é do esquema, mas o conteúdo se contradiz.
    Inconsistent,
}

fn hex_of(text: &str, length: usize) -> bool {
    text.len() == length && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn plain_id(text: &str) -> bool {
    (1..=64).contains(&text.len())
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

/// Lê e confere o relatório. Campo desconhecido, chave de tipo errado, texto acima do teto ou contagens
/// que se contradizem: recusado inteiro (o SERVER fecha o job `failed/report_rejected` e o resultado do
/// AGENT fica preservado, DEC-128).
pub fn parse_report(payload: &[u8]) -> Result<ChangeResult, ReportError> {
    let body = payload
        .strip_prefix(REPORT_PREFIX)
        .filter(|body| body.len() + REPORT_PREFIX.len() <= MAX_REPORT_BYTES)
        .ok_or(ReportError::Malformed)?;
    let report: ChangeResult = serde_json::from_slice(body).map_err(|_| ReportError::Malformed)?;
    let consistent = report.v == 1
        && plain_id(&report.job_id)
        && plain_id(&report.change_id)
        && plain_id(&report.asset_id)
        && report.attempt >= 1
        && hex_of(&report.authorization_id, 32)
        && report.base_sha256.as_deref().is_none_or(|h| hex_of(h, 64))
        && report.post_sha256.as_deref().is_none_or(|h| hex_of(h, 64))
        && report.output.len() <= MAX_OUTPUT_BYTES
        && report
            .output
            .chars()
            .all(|c| !c.is_control() || matches!(c, '\n' | '\t'))
        && report.steps_total as usize <= MAX_STEPS
        && report.steps_applied <= report.steps_total
        && report.commands_acked <= report.commands_attempted
        && report.commands_attempted <= report.commands_total
        && report
            .first_failed_index
            .is_none_or(|index| index < report.commands_total)
        && match report.outcome {
            Outcome::Refused => report
                .refusal_code
                .as_deref()
                .is_some_and(|code| REFUSAL_CODES.contains(&code)),
            _ => report.refusal_code.is_none(),
        }
        && match report.outcome {
            // `applied` só com todos os comandos reconhecidos: nada de "aplicado" por omissão.
            Outcome::Applied => {
                report.steps_applied == report.steps_total
                    && report.commands_total > 0
                    && report.commands_acked == report.commands_total
            }
            // `rejected`: nenhum comando teve efeito provado. `partial`: algum, mas não todos.
            Outcome::Rejected => report.commands_acked == 0,
            Outcome::Partial => {
                report.commands_acked > 0 && report.commands_acked < report.commands_total
            }
            // A recusa é anterior a qualquer byte de escrita.
            Outcome::Refused => report.commands_attempted == 0,
            Outcome::Uncertain => true,
        };
    if consistent {
        Ok(report)
    } else {
        Err(ReportError::Inconsistent)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn action() -> Action {
        serde_json::from_value(serde_json::json!({
            "transport": "ssh",
            "params": {"vlan": {"type": "integer", "min": 1, "max": 4094}, "name": {"type": "string", "pattern": "^[a-z]{1,8}$", "max_len": 8}},
            "commands": ["vlan {{vlan}}", "name {{name}}"]
        }))
        .expect("action")
    }

    fn values(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect()
    }

    #[test]
    fn the_transition_table_is_the_contract_and_nothing_leaves_a_terminal_state() {
        let mut allowed = 0;
        for from in State::ALL {
            for to in State::ALL {
                if transition_allowed(from, to) {
                    allowed += 1;
                    assert!(!from.is_terminal(), "{from:?} -> {to:?}");
                }
            }
        }
        assert_eq!(allowed, 18);
        assert!(!transition_allowed(State::Uncertain, State::Started));
        assert!(!transition_allowed(State::Uncertain, State::Prepared));
        assert!(!transition_allowed(State::Completed, State::Verifying));
        assert!(!transition_allowed(State::Requested, State::Prepared));
    }

    #[test]
    fn the_command_comes_from_the_model_and_only_an_approved_value_enters() {
        let rendered = render_commands(&action(), &values(&[("vlan", "10"), ("name", "voz")]));
        assert_eq!(
            rendered,
            Ok(vec!["vlan 10".to_owned(), "name voz".to_owned()])
        );
        for hostile in [
            values(&[("vlan", "10\nshutdown"), ("name", "voz")]),
            values(&[("vlan", "0"), ("name", "voz")]),
            values(&[("vlan", "10"), ("name", "VOZ; reload")]),
        ] {
            assert!(matches!(
                render_commands(&action(), &hostile),
                Err(RenderError::Rejected(_))
            ));
        }
        assert_eq!(
            render_commands(&action(), &values(&[("vlan", "10")])),
            Err(RenderError::MissingParam("name".into()))
        );
        assert_eq!(
            render_commands(
                &action(),
                &values(&[("vlan", "10"), ("name", "voz"), ("extra", "x")])
            ),
            Err(RenderError::UnknownParam("extra".into()))
        );
    }

    fn preview(vlan: &str, base: Option<&[u8]>, met: bool) -> [u8; 32] {
        let step = Step {
            action: "set_vlan".into(),
            params: values(&[("vlan", vlan)]),
            rule_id: None,
            policy_id: None,
        };
        preview_digest(
            "org",
            "asset",
            &[7; 32],
            &[step],
            &[vec![format!("vlan {vlan}")]],
            base,
            &[EvaluatedPrecondition {
                step: 0,
                fact: "mode".into(),
                op: "equals".into(),
                value: Some("a".into()),
                met,
            }],
        )
    }

    #[test]
    fn the_digest_covers_the_steps_the_base_and_the_preconditions() {
        let base = [1_u8; 16];
        let first = preview("10", Some(&base), true);
        assert_eq!(first, preview("10", Some(&base), true));
        assert_ne!(first, preview("11", Some(&base), true));
        assert_ne!(first, preview("10", Some(&[2_u8; 16]), true));
        assert_ne!(first, preview("10", None, true));
        assert_ne!(first, preview("10", Some(&base), false));
    }

    #[test]
    fn a_step_list_has_one_to_twenty_well_formed_steps() {
        let step = |action: &str, rule: Option<&str>, policy: Option<&str>| Step {
            action: action.to_owned(),
            params: BTreeMap::new(),
            rule_id: rule.map(str::to_owned),
            policy_id: policy.map(str::to_owned),
        };
        assert!(validate_steps(&[step("a", None, None)]).is_ok());
        assert!(validate_steps(&[step("a", Some("r"), Some("p1"))]).is_ok());
        assert_eq!(validate_steps(&[]), Err("steps"));
        assert_eq!(
            validate_steps(&vec![step("a", None, None); 21]),
            Err("steps")
        );
        assert!(validate_steps(&vec![step("a", None, None); 20]).is_ok());
        assert_eq!(validate_steps(&[step("A b", None, None)]), Err("action"));
        assert_eq!(
            validate_steps(&[step("a", Some("r"), None)]),
            Err("rule_id")
        );
    }

    fn report(mutate: impl FnOnce(&mut serde_json::Value)) -> Vec<u8> {
        let mut value = serde_json::json!({
            "v": 1, "job_id": "j1", "change_id": "c1", "attempt": 1,
            "authorization_id": "a".repeat(32), "asset_id": "x1", "outcome": "applied",
            "refusal_code": null, "steps_total": 2, "steps_applied": 2, "commands_total": 3,
            "commands_attempted": 3, "commands_acked": 3, "first_failed_index": null,
            "base_sha256": "b".repeat(64), "post_sha256": "c".repeat(64), "time_proof": "trusted",
            "started_at_unix": 10, "finished_at_unix": 11, "output": "ok", "offline": false
        });
        mutate(&mut value);
        let mut payload = REPORT_PREFIX.to_vec();
        payload.extend_from_slice(value.to_string().as_bytes());
        payload
    }

    #[test]
    fn a_report_is_strict_and_applied_needs_every_command_acknowledged() {
        assert!(parse_report(&report(|_| {})).is_ok());
        // chave desconhecida, prefixo ausente, acima do teto
        assert_eq!(
            parse_report(&report(|v| v["extra"] = serde_json::json!(1))),
            Err(ReportError::Malformed)
        );
        assert_eq!(parse_report(b"{}"), Err(ReportError::Malformed));
        assert_eq!(
            parse_report(&report(
                |v| v["output"] = serde_json::json!("x".repeat(MAX_REPORT_BYTES))
            )),
            Err(ReportError::Malformed)
        );
        // "applied" com um comando sem reconhecimento é mentira
        assert_eq!(
            parse_report(&report(|v| v["commands_acked"] = serde_json::json!(2))),
            Err(ReportError::Inconsistent)
        );
        // recusa sem código, código de adiamento (não é terminal), efeito em recusa
        for bad in [
            |v: &mut serde_json::Value| v["outcome"] = serde_json::json!("refused"),
            |v: &mut serde_json::Value| {
                v["outcome"] = serde_json::json!("refused");
                v["refusal_code"] = serde_json::json!("time_untrusted");
            },
            |v: &mut serde_json::Value| {
                v["outcome"] = serde_json::json!("refused");
                v["refusal_code"] = serde_json::json!("expired");
            },
        ] {
            assert_eq!(parse_report(&report(bad)), Err(ReportError::Inconsistent));
        }
        assert!(
            parse_report(&report(|v| {
                v["outcome"] = serde_json::json!("refused");
                v["refusal_code"] = serde_json::json!("expired");
                v["commands_attempted"] = serde_json::json!(0);
                v["commands_acked"] = serde_json::json!(0);
                v["steps_applied"] = serde_json::json!(0);
            }))
            .is_ok()
        );
        // `unreachable` é recusa terminal da lista fechada (04-T7); um código fora dela continua inconsistente.
        let refused = |code: &str| {
            report(|v| {
                v["outcome"] = serde_json::json!("refused");
                v["refusal_code"] = serde_json::json!(code);
                v["commands_attempted"] = serde_json::json!(0);
                v["commands_acked"] = serde_json::json!(0);
                v["steps_applied"] = serde_json::json!(0);
            })
        };
        assert_eq!(REFUSAL_CODES.len(), 18);
        assert!(parse_report(&refused("organization_suspended")).is_ok());
        assert!(parse_report(&refused("unreachable")).is_ok());
        // 03-T5c: o volume pausado é recusa terminal; o adiamento antigo `storage_paused` continua fora da lista.
        assert!(parse_report(&refused("storage_full")).is_ok());
        assert_eq!(
            parse_report(&refused("storage_paused")),
            Err(ReportError::Inconsistent)
        );
        assert_eq!(
            parse_report(&refused("not_reachable")),
            Err(ReportError::Inconsistent)
        );
        // uma saída com caractere de controle (ESC) não passa
        assert_eq!(
            parse_report(&report(|v| v["output"] = serde_json::json!("a\u{1b}[31m"))),
            Err(ReportError::Inconsistent)
        );
    }
}
