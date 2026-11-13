//! The signed `WriteAuthorization` of a change (04-T7; DEC-019/020/026/035/036/071/126 #4/130).
//!
//! Two locks guard a write to equipment (index, rule 1): the `change.apply` grant of whoever confirms, decided by
//! `changes::confirm`, and THIS authorization, which the AGENT verifies by itself (`Tarantula-AGENT/src/write_gate.rs`)
//! before it opens a session. The SERVER signs it with the key that signs the operation packages (a dedicated
//! Ed25519 key, `TARANTULA_PACKAGE_SIGNING_KEY`), under its own domain label: a package signature never holds as an
//! authorization. No private key is created or kept here: [`WriteSigner`] only wraps the existing signer.
//!
//! * **Issued in the confirmation** ([`issue`], called by `POST changes/{id}/confirm` in the transaction of the
//!   accept, DEC-071): the window of the authorization is the window the change was accepted with
//!   (`authorized_until`): online 15 minutes; offline the ceiling of the type (`write_policy`, 7 days at most), and
//!   offline only when the organization turned it on (DEC-020). The ceiling and the switch are checked here and in
//!   the database (trigger), so neither the owner nor a hand-made statement gets what the policy refuses. Nothing
//!   renews it: re-sending never extends `valid_until`; a renewal is a NEW change (DEC-035).
//! * **Bound to what was previewed:** AGENT, asset, model, the digest of the rendered commands, the hash of the
//!   normalized configuration the preview was over, the transport, the two switches of Telnet and the approved host
//!   keys, all as of the instant of the accept. The hash of the configuration is only in the signed body (administrators
//!   alone may know it): never in a row, the audit trail, the outbox or an answer.
//! * **Revoked** by the database when the change is cancelled (or its cancellation is requested), fails, or when the
//!   AGENT or its binding is revoked (triggers of migration 0250); the AGENT learns it at its next `JobStart`
//!   (`CancelRequested`). A suspended organization or user does NOT revoke: accepted work keeps its validity (DEC-071).
//! * **Checked in the report** ([`reconcile_report`]): the `authorization_id` the AGENT reports must be the one issued
//!   (a refusal that could not name one, all zeros, is accepted); a report against an authorization that had already
//!   expired or been revoked is registered and changes nothing (DEC-071); one that arrives after `valid_until`
//!   without trusted time is `late_unverified`: accepted, audited and announced, never undone.
//!
//! Production issues with the key it is configured with (07-T16): `main.rs` calls `AppState::with_write_authority` when
//! `TARANTULA_PACKAGE_SIGNING_KEY` is set and valid. Without that key there is no signer, the change has no authorization
//! and its job is never handed out (fail closed).

use ring::rand::{SecureRandom, SystemRandom};
use serde_json::json;
use sqlx::{Postgres, Transaction};
use tarantula_contracts::{
    agent_session::{TerminalAuthorization, TerminalAuthorizationBody},
    change::{ChangeResult, Outcome, TimeProof},
    operation_package::KEY_ID_LEN,
    terminal,
    write_authorization::{
        MAX_APPROVED_HOST_KEYS, TRIGGER_DELIVERED_CHANGE, WriteAuthorizationBody, action_digest,
        signing_input,
    },
    write_authorization_codec,
};
use tarantula_device_model::hex;

use crate::{
    changes::{self, ChangeError},
    credential_delivery::PackageSigner,
    jobs::{self, JobError},
    operation_package::key_id_of,
    outbox::{self, NewEvent},
};

/// The signer of the authorizations: the key that signs the operation packages, under the domain label of the
/// authorization. Created once by `serve` from the same `PackageSigner`.
pub struct WriteSigner {
    signer: PackageSigner,
    key_id: [u8; KEY_ID_LEN],
}

impl WriteSigner {
    /// 05-T7: the envelope of a terminal authorization: the body, and its signature by the SAME key under the domain
    /// label of the terminal (`tarantula/terminal-authorization/signature/v1\0`, applied HERE by
    /// `terminal::signing_input`). The label is internal on purpose: the signer exposes no way to sign arbitrary bytes, so
    /// no other caller can produce an envelope under another label (a package, a bundle) or sign a body it assembled
    /// itself; the terminal passes the body it built from the immutable row of the database. No key is created or kept.
    pub(crate) fn sign_terminal(&self, body: &TerminalAuthorizationBody) -> TerminalAuthorization {
        let bytes = terminal::encode_body(body);
        let signature = self.signer.sign(&terminal::signing_input(&bytes));
        TerminalAuthorization {
            body: bytes,
            signature,
            key_id: self.key_id.to_vec(),
        }
    }
}

impl WriteSigner {
    pub fn new(signer: PackageSigner) -> Self {
        let key_id = key_id_of(&signer.public_key());
        Self { signer, key_id }
    }

    /// The key the AGENTs trust (public); the same they hold for the packages.
    pub fn public_key(&self) -> [u8; 32] {
        self.signer.public_key()
    }

    fn seal(&self, body: &WriteAuthorizationBody) -> Vec<u8> {
        let bytes = write_authorization_codec::encode_body(body);
        let signature = self.signer.sign(&signing_input(&bytes));
        write_authorization_codec::seal(bytes, signature, self.key_id)
    }
}

/// Why an authorization was not issued (the confirmation is then refused and nothing is accepted).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum IssueError {
    /// No AGENT serves the asset now (an active schedule of an active identity and binding).
    NoAgent,
    /// More than one AGENT serves it: which one is authorized would be a guess.
    AgentAmbiguous,
    /// The version the preview was over has no hash on record.
    NoBase,
    /// More approved host keys than the authorization carries (a silent cut would be another scope).
    HostKeys,
    /// A step the model no longer renders, or a transport that does not write.
    NotRenderable,
    /// The database refused it: `scope`, `window`, `offline_disabled`, `above_ceiling`, `already_issued`.
    Refused(&'static str),
    Database,
}

fn refusal(error: &sqlx::Error) -> IssueError {
    if let sqlx::Error::Database(database) = error {
        if database.code().as_deref() == Some("23505") {
            return IssueError::Refused("already_issued");
        }
        let message = database.message();
        for code in [
            "scope",
            "window",
            "offline_disabled",
            "above_ceiling",
            "already_issued",
        ] {
            if message == format!("write_authorization: {code}") {
                return IssueError::Refused(code);
            }
        }
        if message == "write_authorization: agent" {
            return IssueError::NoAgent;
        }
        if database.code().as_deref() == Some("23514") {
            // The CHECK of the window (`not_before`, `valid_until`): the window the caller asked for is not one.
            return IssueError::Refused("window");
        }
    }
    IssueError::Database
}

fn plain(error: ChangeError) -> IssueError {
    match error {
        ChangeError::NotFound => IssueError::Refused("scope"),
        _ => IssueError::Database,
    }
}

/// The authorization issued: its id (16 bytes, the one the AGENT reports) and the instant it stops being valid.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Issued {
    pub id: [u8; 16],
    pub valid_until_unix: i64,
}

type ChangeRow = (
    String,
    String,
    Option<String>,
    String,
    bool,
    Vec<u8>,
    Option<String>,
);
type Facts = (
    i32,
    Option<Vec<u8>>,
    Option<Vec<u8>>,
    bool,
    bool,
    Vec<String>,
);

/// Signs and records the authorization of a change that was just confirmed, in the transaction of the confirmation
/// (organization context set, the change `authorized`). `now_unix` is the instant of the accept (the clock that
/// computed `authorized_until`); `valid_until_unix` is that `authorized_until`: the authorization never outlives the
/// window the change was accepted with. Audits `write_authorization.issued` in the name of whoever confirmed.
pub async fn issue(
    tx: &mut Transaction<'_, Postgres>,
    signer: &WriteSigner,
    organization_id: &str,
    change_id: &str,
    now_unix: i64,
    valid_until_unix: i64,
) -> Result<Issued, IssueError> {
    let row: Option<ChangeRow> = sqlx::query_as(
        "SELECT asset_id,origin,authorized_by,action_type,offline_ok,model_sha256,automation_authorization_id FROM tarantula.changes WHERE organization_id=$1 AND id=$2",
    )
    .bind(organization_id)
    .bind(change_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|e| refusal(&e))?;
    let Some((
        asset_id,
        origin,
        Some(authorized_by),
        action_type,
        offline_ok,
        model_sha256,
        automation_id,
    )) = row
    else {
        return Err(IssueError::Refused("scope"));
    };
    let facts: Option<Facts> = sqlx::query_as(
        "SELECT agent_count,agent_instance_id,base_sha256,telnet_organization,telnet_asset,host_keys FROM tarantula.write_authorization_facts($1,$2)",
    )
    .bind(organization_id)
    .bind(change_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|e| refusal(&e))?;
    let Some((agents, agent, base, telnet_organization, telnet_asset, host_keys)) = facts else {
        return Err(IssueError::Refused("scope"));
    };
    let agent = match (agents, agent) {
        (1, Some(agent)) if agent.len() == 16 => agent,
        (0, _) => return Err(IssueError::NoAgent),
        _ => return Err(IssueError::AgentAmbiguous),
    };
    let base = base.ok_or(IssueError::NoBase)?;
    if host_keys.len() > MAX_APPROVED_HOST_KEYS {
        return Err(IssueError::HostKeys);
    }
    // What the AGENT will render from the signed model: the commands of every step, and the transport that writes.
    let steps = changes::steps_of(tx, organization_id, change_id)
        .await
        .map_err(plain)?;
    let model: [u8; 32] = model_sha256
        .as_slice()
        .try_into()
        .map_err(|_| IssueError::NotRenderable)?;
    let published = changes::load_model(tx, &model)
        .await
        .map_err(plain)?
        .ok_or(IssueError::NotRenderable)?;
    let commands = changes::render_for(tx, organization_id, change_id)
        .await
        .map_err(plain)?;
    if steps.is_empty() || commands.len() != steps.len() || commands.iter().any(Vec::is_empty) {
        return Err(IssueError::NotRenderable);
    }
    let transport = steps
        .first()
        .and_then(|step| published.model.actions.get(&step.action))
        .map(|action| action.transport.as_str())
        .filter(|transport| matches!(*transport, "ssh" | "telnet"))
        .ok_or(IssueError::NotRenderable)?;
    let mut id = [0_u8; 16];
    SystemRandom::new()
        .fill(&mut id)
        .map_err(|_| IssueError::Database)?;
    let body = WriteAuthorizationBody {
        id: id.to_vec(),
        organization_id: organization_id.to_owned(),
        agent_instance_id: agent.clone(),
        asset_id: asset_id.clone(),
        change_id: change_id.to_owned(),
        attempt: 1,
        model_sha256: model_sha256.clone(),
        action_digest: action_digest(&commands).to_vec(),
        expected_base_sha256: base,
        origin: origin.clone(),
        // An automatic change is signed in the name of the authorization of automation (04-T7), a person's in theirs.
        authorized_by: automation_id
            .clone()
            .unwrap_or_else(|| authorized_by.clone()),
        action_type: action_type.clone(),
        offline_ok,
        trigger: TRIGGER_DELIVERED_CHANGE.to_owned(),
        issued_at: now_unix,
        not_before: now_unix,
        valid_until: valid_until_unix,
        verify_read: true,
        transport: transport.to_owned(),
        telnet_org_enabled: telnet_organization,
        telnet_asset_enabled: telnet_asset,
        approved_host_keys: host_keys,
    };
    let envelope = signer.seal(&body);
    sqlx::query("SELECT tarantula.write_authorization_issue($1,$2,$3,$4,$5,$6,$7,$8)")
        .bind(organization_id)
        .bind(change_id)
        .bind(id.as_slice())
        .bind(&agent)
        .bind(now_unix)
        .bind(now_unix)
        .bind(valid_until_unix)
        .bind(&envelope)
        .execute(&mut **tx)
        .await
        .map_err(|e| refusal(&e))?;
    // The system issues for an automatic change: nobody is in the context, so the audit has no actor (migration 0560).
    let actor = automation_id.is_none().then_some(authorized_by.as_str());
    jobs::audit(
        tx,
        organization_id,
        actor,
        "write_authorization.issued",
        "completed",
        json!({
            "change_id": change_id, "asset_id": asset_id, "authorization_id": hex(&id),
            "action_type": action_type, "offline_ok": offline_ok, "origin": origin,
            "valid_until_unix_seconds": valid_until_unix,
        }),
    )
    .await
    .map_err(|_| IssueError::Database)?;
    Ok(Issued {
        id,
        valid_until_unix,
    })
}

/// The person who revoked (cancelled the change that carried it) is on the audit trail. Called where a person's
/// cancellation just happened; when no authorization was issued (or one was used) it audits nothing. One that a database
/// restore revoked (`restored`) is not the person's doing: the audit of the restore (`restore.held`) already counts it.
pub(crate) async fn audit_revoked(
    tx: &mut Transaction<'_, Postgres>,
    organization_id: &str,
    actor: &str,
    change_id: &str,
) -> Result<(), JobError> {
    let revoked: Option<(Vec<u8>, String, String)> = sqlx::query_as(
        "SELECT id,asset_id,revoked_code FROM tarantula.write_authorizations WHERE organization_id=$1 AND change_id=$2 AND state='revoked' AND revoked_code<>'restored'",
    )
    .bind(organization_id)
    .bind(change_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|_| JobError::Database)?;
    if let Some((id, asset_id, code)) = revoked {
        jobs::audit(
            tx,
            organization_id,
            Some(actor),
            "write_authorization.revoked",
            "completed",
            json!({"change_id": change_id, "asset_id": asset_id, "authorization_id": hex(&id), "code": code}),
        )
        .await?;
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Reconciled {
    /// Nothing on record to contradict (or the report is recorded): the report goes on.
    Fine,
    /// The report names an authorization that was not the one issued: refused, nothing closes.
    Mismatch,
}

fn id_bytes(text: &str) -> Option<[u8; 16]> {
    if text.len() != 32 {
        return None;
    }
    let mut out = [0_u8; 16];
    for (slot, pair) in out.iter_mut().zip(text.as_bytes().chunks_exact(2)) {
        let nibble = |byte: u8| match byte {
            b'0'..=b'9' => Some(byte - b'0'),
            b'a'..=b'f' => Some(byte - b'a' + 10),
            _ => None,
        };
        *slot = nibble(pair[0])? << 4 | nibble(pair[1])?;
    }
    Some(out)
}

fn outcome_text(outcome: Outcome) -> &'static str {
    match outcome {
        Outcome::Applied => "applied",
        Outcome::Rejected => "rejected",
        Outcome::Partial => "partial",
        Outcome::Uncertain => "uncertain",
        Outcome::Refused => "refused",
    }
}

/// The report of an AGENT against the authorization of its change, in the transaction that closes the job (system
/// context, organization set). Idempotent: the same report twice registers once.
pub(crate) async fn reconcile_report(
    tx: &mut Transaction<'_, Postgres>,
    organization_id: &str,
    change_id: &str,
    agent: &[u8],
    report: &ChangeResult,
) -> Result<Reconciled, IssueError> {
    let id = id_bytes(&report.authorization_id).ok_or(IssueError::Refused("scope"))?;
    let outcome = outcome_text(report.outcome);
    let verdict: String =
        sqlx::query_scalar("SELECT tarantula.write_authorization_report($1,$2,$3,$4,$5,$6,$7)")
            .bind(organization_id)
            .bind(change_id)
            .bind(id.as_slice())
            .bind(agent)
            .bind(outcome)
            .bind(report.offline)
            .bind(match report.time_proof {
                TimeProof::Trusted => "trusted",
                TimeProof::Untrusted => "untrusted",
            })
            .fetch_one(&mut **tx)
            .await
            .map_err(|e| refusal(&e))?;
    let details = json!({"change_id": change_id, "authorization_id": hex(&id), "code": outcome, "offline_ok": report.offline});
    match verdict.as_str() {
        "mismatch" => return Ok(Reconciled::Mismatch),
        "late_unverified" => {
            jobs::audit(
                tx,
                organization_id,
                None,
                "write_authorization.late_unverified",
                "failed",
                details,
            )
            .await
            .map_err(|_| IssueError::Database)?;
            // For the alert of T8 (`change_offline_unverified`): ids and codes only.
            outbox::enqueue(
                tx,
                &NewEvent {
                    organization_id,
                    aggregate_type: "change",
                    aggregate_id: change_id,
                    event_type: "write_authorization.late_unverified",
                    dedupe_key: &format!("{change_id}:write_authorization.late_unverified"),
                    payload: &json!({"change_id": change_id, "authorization_id": hex(&id), "code": outcome}),
                },
            )
            .await
            .map_err(|_| IssueError::Database)?;
        }
        "recorded" if report.offline => {
            jobs::audit(
                tx,
                organization_id,
                None,
                "write_authorization.reconciled",
                "completed",
                details,
            )
            .await
            .map_err(|_| IssueError::Database)?;
        }
        _ => {}
    }
    Ok(Reconciled::Fine)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_authorization_id_is_32_lowercase_hex_characters() {
        assert_eq!(id_bytes(&"0".repeat(32)), Some([0; 16]));
        assert_eq!(id_bytes(&"ab".repeat(16)), Some([0xab; 16]));
        assert_eq!(id_bytes(&"AB".repeat(16)), None);
        assert_eq!(id_bytes(&"a".repeat(31)), None);
        assert_eq!(id_bytes(&"g".repeat(32)), None);
    }
}
