//! Walk por GETBULK com limites duros: varbinds, iteracoes, prazo total e deteccao de laco de OID
//! (resposta que nao cresce). Estouro e erro tipado e o parcial volta dentro de `WalkFailure`,
//! nunca como sucesso (mesma regra do motor de coleta, 03-T4).
//!
//! O OID raiz e um PREFIXO de subarvore: instancias escalares (`sysDescr.0`) usam `get`.

use std::time::Duration;

use tokio::time::{Instant, timeout_at};

use super::{
    ber::Oid,
    client::{SnmpClient, SnmpError},
    pdu::{Value, VarBind},
};

/// Teto do prazo total do walk (valores maiores sao reduzidos, sem panico).
pub const MAX_WALK_DEADLINE: Duration = Duration::from_secs(600);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WalkLimits {
    pub max_varbinds: usize,
    pub max_iterations: usize,
    /// Prazo total do walk (todas as tentativas e pedidos).
    pub deadline: Duration,
    pub max_repetitions: u32,
}

impl Default for WalkLimits {
    fn default() -> Self {
        Self {
            max_varbinds: 10_000,
            max_iterations: 500,
            deadline: Duration::from_secs(60),
            max_repetitions: 25,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WalkError {
    Snmp(SnmpError),
    VarbindLimit,
    IterationLimit,
    Deadline,
    /// O agente devolveu um OID que nao e maior que o anterior (laco ou agente defeituoso).
    OidNotIncreasing,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalkFailure {
    pub error: WalkError,
    pub partial: Vec<VarBind>,
}

pub async fn walk(
    client: &mut SnmpClient,
    root: &Oid,
    limits: &WalkLimits,
) -> Result<Vec<VarBind>, WalkFailure> {
    let deadline = Instant::now() + limits.deadline.min(MAX_WALK_DEADLINE);
    let repetitions = limits.max_repetitions.max(1);
    let mut rows: Vec<VarBind> = Vec::new();
    let mut cursor = root.clone();
    for _ in 0..limits.max_iterations {
        let batch = match timeout_at(
            deadline,
            client.get_bulk(std::slice::from_ref(&cursor), repetitions),
        )
        .await
        {
            Err(_) => {
                return Err(WalkFailure {
                    error: WalkError::Deadline,
                    partial: rows,
                });
            }
            Ok(Err(error)) => {
                return Err(WalkFailure {
                    error: WalkError::Snmp(error),
                    partial: rows,
                });
            }
            Ok(Ok(batch)) => batch,
        };
        if batch.is_empty() {
            return Ok(rows);
        }
        for varbind in batch {
            if varbind.value == Value::EndOfMibView || !varbind.oid.starts_with(root) {
                return Ok(rows);
            }
            if varbind.oid <= cursor {
                return Err(WalkFailure {
                    error: WalkError::OidNotIncreasing,
                    partial: rows,
                });
            }
            if rows.len() >= limits.max_varbinds {
                return Err(WalkFailure {
                    error: WalkError::VarbindLimit,
                    partial: rows,
                });
            }
            cursor = varbind.oid.clone();
            rows.push(varbind);
        }
    }
    Err(WalkFailure {
        error: WalkError::IterationLimit,
        partial: rows,
    })
}
