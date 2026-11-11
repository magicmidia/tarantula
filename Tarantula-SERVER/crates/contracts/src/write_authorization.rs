//! A `WriteAuthorization` assinada (04-T7, o formato que o executor do AGENT, 04-T6, verifica): o que o
//! Ed25519 do SERVER assina, os campos do corpo e o *digest* dos comandos. Sem criptografia aqui (so a
//! fonte unica dos bytes e dos tetos), no molde de `operation_package`.
//!
//! O corpo e uma mensagem Protobuf ESCRITA A MAO (`prost::Message`), nao gerada: o SERVER ainda nao a emite
//! (04-T7 e a proxima trilha). Os numeros de campo abaixo sao o contrato; quando T7 a declarar em
//! `agent_session.proto` deve manter exatamente estas tags e tipos (o corpo assinado e opaco para o
//! transporte: `JobAssignment.write_authorization` leva o envelope serializado).
//!
//! A assinatura cobre EXATAMENTE os bytes de `WriteAuthorizationEnvelope.body`, com rotulo de dominio
//! proprio (distinto do rotulo do pacote e do das credenciais: uma assinatura de pacote nunca vale como
//! autorizacao). O AGENT verifica a assinatura ANTES de decodificar qualquer campo.

use ring::digest::{Context, SHA256};

/// O rotulo de dominio da assinatura; `\0` termina o rotulo.
pub const SIGNING_LABEL: &[u8] = b"tarantula/write-authorization/signature/v1\0";
/// Identificador da autorizacao (uso unico no AGENT).
pub const ID_LEN: usize = 16;
/// Teto do envelope inteiro (o SERVER guarda `changes.write_authorization` com este teto).
pub const MAX_ENVELOPE_BYTES: usize = 8 * 1024;
/// Maximo da instalacao para `valid_until - issued_at` (DEC-035; 04-T7: constante de instalacao).
pub const MAX_WRITE_AUTH_SECONDS: i64 = 7 * 86_400;
/// Impressoes digitais de chave de host aprovadas que a autorizacao carrega (so para pacote vazio).
pub const MAX_APPROVED_HOST_KEYS: usize = 4;
/// O unico `trigger` da v1 (DEC-130 #1): o AGENT nao detecta nem decide correcao sozinho.
pub const TRIGGER_DELIVERED_CHANGE: &str = "delivered_change";

/// O que a assinatura Ed25519 do SERVER cobre: o rotulo e o corpo inteiro, com prefixo de comprimento
/// (u32 big-endian).
pub fn signing_input(body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(SIGNING_LABEL.len() + 4 + body.len());
    out.extend_from_slice(SIGNING_LABEL);
    out.extend_from_slice(&(body.len() as u32).to_be_bytes());
    out.extend_from_slice(body);
    out
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct WriteAuthorizationEnvelope {
    /// `WriteAuthorizationBody` serializado: os bytes que a assinatura cobre.
    #[prost(bytes = "vec", tag = "1")]
    pub body: Vec<u8>,
    #[prost(bytes = "vec", tag = "2")]
    pub signature: Vec<u8>,
    /// Os primeiros 16 bytes do SHA-256 da chave PUBLICA: so ESCOLHE a chave, nunca valida nada.
    #[prost(bytes = "vec", tag = "3")]
    pub key_id: Vec<u8>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct WriteAuthorizationBody {
    /// 16 bytes aleatorios; uso unico no AGENT.
    #[prost(bytes = "vec", tag = "1")]
    pub id: Vec<u8>,
    #[prost(string, tag = "2")]
    pub organization_id: String,
    #[prost(bytes = "vec", tag = "3")]
    pub agent_instance_id: Vec<u8>,
    #[prost(string, tag = "4")]
    pub asset_id: String,
    #[prost(string, tag = "5")]
    pub change_id: String,
    #[prost(uint32, tag = "6")]
    pub attempt: u32,
    #[prost(bytes = "vec", tag = "7")]
    pub model_sha256: Vec<u8>,
    /// `action_digest` dos comandos renderizados (ver a funcao abaixo).
    #[prost(bytes = "vec", tag = "8")]
    pub action_digest: Vec<u8>,
    /// SHA-256 da configuracao normalizada que o SERVER avaliou; obrigatorio. So administradores o veem.
    #[prost(bytes = "vec", tag = "9")]
    pub expected_base_sha256: Vec<u8>,
    /// `manual` | `approval` | `automatic`.
    #[prost(string, tag = "10")]
    pub origin: String,
    #[prost(string, tag = "11")]
    pub authorized_by: String,
    /// `remediation` | `restore` | `manual` (os tipos do teto).
    #[prost(string, tag = "12")]
    pub action_type: String,
    #[prost(bool, tag = "13")]
    pub offline_ok: bool,
    /// `delivered_change` (v1).
    #[prost(string, tag = "14")]
    pub trigger: String,
    #[prost(int64, tag = "15")]
    pub issued_at: i64,
    #[prost(int64, tag = "16")]
    pub not_before: i64,
    /// Primeiro segundo SEM validade: o intervalo e `[not_before, valid_until)`.
    #[prost(int64, tag = "17")]
    pub valid_until: i64,
    /// Autoriza a leitura de verificacao/reconciliacao no mesmo contexto.
    #[prost(bool, tag = "18")]
    pub verify_read: bool,
    /// `ssh` | `telnet`.
    #[prost(string, tag = "19")]
    pub transport: String,
    #[prost(bool, tag = "20")]
    pub telnet_org_enabled: bool,
    #[prost(bool, tag = "21")]
    pub telnet_asset_enabled: bool,
    #[prost(string, repeated, tag = "22")]
    pub approved_host_keys: Vec<String>,
}

/// O *digest* dos comandos de uma mudanca: `SHA-256("tarantula/change-commands/v1" ‖ passos ‖ comandos)`,
/// cada campo com prefixo de tamanho (sem ambiguidade de fronteira). Os comandos sao os RENDERIZADOS (cada
/// `{{param}}` ja trocado pelo valor aprovado): o SERVER o calcula ao emitir e o AGENT o recalcula do modelo
/// assinado e dos parametros do `JobAssignment`; discordancia ⇒ `refused(digest_mismatch)`.
pub fn action_digest(steps: &[Vec<String>]) -> [u8; 32] {
    fn put(context: &mut Context, bytes: &[u8]) {
        context.update(&(bytes.len() as u64).to_be_bytes());
        context.update(bytes);
    }
    let mut context = Context::new(&SHA256);
    put(&mut context, b"tarantula/change-commands/v1");
    context.update(&(steps.len() as u64).to_be_bytes());
    for commands in steps {
        context.update(&(commands.len() as u64).to_be_bytes());
        for command in commands {
            put(&mut context, command.as_bytes());
        }
    }
    let mut out = [0_u8; 32];
    out.copy_from_slice(context.finish().as_ref());
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use prost::Message;

    #[test]
    fn the_digest_covers_every_command_and_the_step_boundaries() {
        let one = vec![vec!["a".to_owned(), "b".to_owned()]];
        let split = vec![vec!["a".to_owned()], vec!["b".to_owned()]];
        let other = vec![vec!["a".to_owned(), "c".to_owned()]];
        assert_eq!(action_digest(&one), action_digest(&one));
        assert_ne!(action_digest(&one), action_digest(&split));
        assert_ne!(action_digest(&one), action_digest(&other));
        // "ab" e "a","b" nao se confundem (prefixo de tamanho).
        assert_ne!(
            action_digest(&[vec!["ab".to_owned()]]),
            action_digest(&[vec!["a".to_owned(), "b".to_owned()]])
        );
    }

    #[test]
    fn the_envelope_round_trips_and_the_label_is_not_the_packages() {
        let envelope = WriteAuthorizationEnvelope {
            body: vec![1, 2, 3],
            signature: vec![4; 64],
            key_id: vec![5; 16],
        };
        let bytes = envelope.encode_to_vec();
        assert_eq!(
            WriteAuthorizationEnvelope::decode(bytes.as_slice()),
            Ok(envelope)
        );
        assert_ne!(
            signing_input(b"x"),
            crate::operation_package::signing_input(b"x")
        );
    }
}
