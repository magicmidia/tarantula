//! O pacote de operacao assinado (02-T13, protocolo 1.3): o que o Ed25519 do SERVER assina e os
//! tetos que SERVER e AGENT aplicam. Sem criptografia aqui: so a fonte unica dos bytes e dos limites.
//!
//! A assinatura cobre EXATAMENTE os bytes de `OperationPackage.body` (a mensagem serializada), com
//! um rotulo proprio (dominio separado da assinatura de credenciais, que usa outro rotulo). O AGENT
//! verifica a assinatura antes de decodificar qualquer campo; por isso nenhum campo e confiado sem
//! o selo, e nao ha reserializacao canonica a manter igual nos dois lados.

/// O pacote existe a partir da versao menor 3 do protocolo.
pub const MIN_PROTOCOL_MINOR: u32 = 3;
pub const SIGNATURE_LEN: usize = 64;
pub const AGENT_ID_LEN: usize = 16;
/// Teto do corpo serializado. O quadro da sessao aceita 2 MiB e o cliente 4 MiB por mensagem; um
/// pacote acima disto nao e emitido (o AGENT segue com o que tem) e pede paginacao no desenho.
pub const MAX_BODY_BYTES: usize = 1024 * 1024;
/// Validade maxima aceita pelo AGENT, a partir da emissao.
pub const MAX_PACKAGE_VALIDITY_SECONDS: i64 = 400 * 86_400;
/// Tolerancia entre o relogio do SERVER e o tempo comprovado do AGENT para uma emissao "no futuro".
pub const MAX_ISSUE_SKEW_SECONDS: i64 = 300;
/// Tetos de itens por secao (o corpo tambem e limitado em bytes).
pub const MAX_ASSETS: usize = 5_000;
pub const MAX_STATUS_SCHEDULES: usize = 10_000;
pub const MAX_HOST_KEYS: usize = 20_000;
pub const MAX_CREDENTIAL_REFERENCES: usize = 20_000;
/// Chaves revogadas entregues por ativo (as mais recentes): as aprovadas sao uma por algoritmo.
pub const MAX_REVOKED_KEYS_PER_ASSET: usize = 8;

const SIGNING_LABEL: &[u8] = b"tarantula/operation-package/signature/v1\0";

/// O que a assinatura Ed25519 do SERVER cobre: o rotulo de dominio e o corpo inteiro, com prefixo de
/// comprimento (u32 big-endian).
pub fn signing_input(body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(SIGNING_LABEL.len() + 4 + body.len());
    out.extend_from_slice(SIGNING_LABEL);
    out.extend_from_slice(&(body.len() as u32).to_be_bytes());
    out.extend_from_slice(body);
    out
}

/// Serializacao e leitura do corpo (fora da geracao do binding, que compila este crate vazio).
#[cfg(not(feature = "proto-gen"))]
pub mod codec {
    use prost::Message;

    use crate::agent_session::OperationPackageBody;

    pub fn encode_body(body: &OperationPackageBody) -> Vec<u8> {
        body.encode_to_vec()
    }

    /// Le o corpo ja autenticado. Erro: bytes que nao sao uma mensagem valida (o chamador trata
    /// como pacote malformado).
    pub fn decode_body(bytes: &[u8]) -> Result<OperationPackageBody, prost::DecodeError> {
        OperationPackageBody::decode(bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_signature_covers_the_label_and_every_body_byte() {
        let input = signing_input(b"abc");
        assert!(input.starts_with(b"tarantula/operation-package/signature/v1\0"));
        assert!(input.ends_with(b"abc"));
        assert_ne!(signing_input(b"abc"), signing_input(b"abd"));
        // A body cannot be read as the prefix of a longer one.
        assert_ne!(
            signing_input(b"ab"),
            signing_input(b"abc")[..input.len() - 1].to_vec()
        );
    }
}
