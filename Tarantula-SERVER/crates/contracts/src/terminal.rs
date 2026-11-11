//! O terminal remoto (05-T0; a logica e de 05-T7 no SERVER e 05-T8 no AGENT): o que a assinatura de
//! `TerminalAuthorization` cobre (rotulo de dominio PROPRIO), os tetos dos quadros e a checagem de forma que os
//! dois lados aplicam a cada quadro. Sem criptografia aqui, no molde de `operation_package`: so a fonte
//! unica dos bytes e dos limites.
//!
//! A assinatura cobre EXATAMENTE os bytes de `TerminalAuthorization.body` (a mensagem serializada), com um
//! rotulo distinto do do pacote e do da `WriteAuthorization`: uma assinatura de um nunca vale como a de
//! outro. O AGENT verifica ANTES de decodificar qualquer campo.

/// Rotulo de dominio da assinatura; `\0` termina o rotulo.
pub const SIGNING_LABEL: &[u8] = b"tarantula/terminal-authorization/signature/v1\0";
pub const SESSION_ID_LEN: usize = 16;
pub const AUTHORIZATION_ID_LEN: usize = 16;
pub const SIGNATURE_LEN: usize = 64;
/// Tamanho do `key_id` (o mesmo do pacote).
pub const KEY_ID_LEN: usize = crate::operation_package::KEY_ID_LEN;
/// Teto do envelope inteiro (corpo, assinatura e identificador de chave).
pub const MAX_ENVELOPE_BYTES: usize = 2 * 1024;
/// Janela de INICIO da autorizacao: `valid_until - issued_at` nunca passa disto (provisorio, 05-T7).
pub const MAX_TERMINAL_START_SECONDS: i64 = 120;
/// Quadros: entrada do usuario (SERVER -> AGENT), saida do equipamento (AGENT -> SERVER) e a janela de credito.
pub const MAX_INPUT_FRAME_BYTES: usize = 8 * 1024;
pub const MAX_OUTPUT_FRAME_BYTES: usize = 16 * 1024;
pub const WINDOW_BYTES: u32 = 256 * 1024;
pub const MIN_COLS: u32 = 20;
pub const MAX_COLS: u32 = 500;
pub const MIN_ROWS: u32 = 5;
pub const MAX_ROWS: u32 = 200;
pub const MAX_ORGANIZATION_ID_BYTES: usize = 64;
/// Um codigo (`TerminalOpenResult.code`, `TerminalClose.reason`): `[a-z][a-z0-9_]{0,47}`.
pub const MAX_CODE_CHARS: usize = 48;

/// O que a assinatura Ed25519 do SERVER cobre: o rotulo e o corpo inteiro, com prefixo de comprimento
/// (u32 big-endian).
pub fn signing_input(body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(SIGNING_LABEL.len() + 4 + body.len());
    out.extend_from_slice(SIGNING_LABEL);
    out.extend_from_slice(&(body.len() as u32).to_be_bytes());
    out.extend_from_slice(body);
    out
}

#[cfg(not(feature = "proto-gen"))]
pub use checks::*;

#[cfg(not(feature = "proto-gen"))]
mod checks {
    use prost::Message;

    use super::*;
    use crate::agent_session::{
        TerminalAuthorization, TerminalAuthorizationBody, TerminalClose, TerminalData,
        TerminalOpen, TerminalOpenResult, TerminalResize, TerminalWindow,
    };

    /// Os bytes do corpo: o que a assinatura cobre.
    pub fn encode_body(body: &TerminalAuthorizationBody) -> Vec<u8> {
        body.encode_to_vec()
    }

    /// Le o corpo ja autenticado (erro: nao e uma mensagem valida).
    pub fn decode_body(bytes: &[u8]) -> Result<TerminalAuthorizationBody, prost::DecodeError> {
        TerminalAuthorizationBody::decode(bytes)
    }

    fn ids(session_id: &[u8], organization_id: &[u8]) -> Result<(), &'static str> {
        if session_id.len() != SESSION_ID_LEN {
            return Err("session_id");
        }
        if organization_id.is_empty() || organization_id.len() > MAX_ORGANIZATION_ID_BYTES {
            return Err("organization_id");
        }
        Ok(())
    }

    fn code(code: &str) -> Result<(), &'static str> {
        let mut chars = code.chars();
        let valid = chars.next().is_some_and(|first| first.is_ascii_lowercase())
            && code.len() <= MAX_CODE_CHARS
            && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_');
        if valid { Ok(()) } else { Err("code") }
    }

    fn size(cols: u32, rows: u32) -> Result<(), &'static str> {
        if (MIN_COLS..=MAX_COLS).contains(&cols) && (MIN_ROWS..=MAX_ROWS).contains(&rows) {
            Ok(())
        } else {
            Err("size")
        }
    }

    /// O envelope assinado: forma e tamanho (a assinatura em si e do AGENT).
    pub fn check_authorization(authorization: &TerminalAuthorization) -> Result<(), &'static str> {
        if authorization.body.is_empty()
            || authorization.body.len() + authorization.signature.len() + authorization.key_id.len()
                > MAX_ENVELOPE_BYTES
        {
            return Err("authorization");
        }
        if authorization.signature.len() != SIGNATURE_LEN
            || authorization.key_id.len() != KEY_ID_LEN
        {
            return Err("authorization");
        }
        Ok(())
    }

    pub fn check_open(open: &TerminalOpen) -> Result<(), &'static str> {
        ids(&open.session_id, &open.organization_id)?;
        check_authorization(open.authorization.as_ref().ok_or("authorization")?)?;
        size(open.cols, open.rows)
    }

    pub fn check_open_result(result: &TerminalOpenResult) -> Result<(), &'static str> {
        ids(&result.session_id, &result.organization_id)?;
        code(&result.code)
    }

    /// Entrada do usuario, do SERVER ao AGENT.
    pub fn check_input(data: &TerminalData) -> Result<(), &'static str> {
        ids(&data.session_id, &data.organization_id)?;
        if data.data.is_empty() || data.data.len() > MAX_INPUT_FRAME_BYTES {
            return Err("data");
        }
        Ok(())
    }

    /// Saida do equipamento, do AGENT ao SERVER.
    pub fn check_output(data: &TerminalData) -> Result<(), &'static str> {
        ids(&data.session_id, &data.organization_id)?;
        if data.data.is_empty() || data.data.len() > MAX_OUTPUT_FRAME_BYTES {
            return Err("data");
        }
        Ok(())
    }

    pub fn check_resize(resize: &TerminalResize) -> Result<(), &'static str> {
        ids(&resize.session_id, &resize.organization_id)?;
        size(resize.cols, resize.rows)
    }

    pub fn check_close(close: &TerminalClose) -> Result<(), &'static str> {
        ids(&close.session_id, &close.organization_id)?;
        code(&close.reason)
    }

    /// Credito: nunca mais que a janela inteira de uma vez (zero e o aviso de vida).
    pub fn check_window(window: &TerminalWindow) -> Result<(), &'static str> {
        ids(&window.session_id, &window.organization_id)?;
        if window.credit_bytes > WINDOW_BYTES {
            return Err("credit_bytes");
        }
        Ok(())
    }
}
