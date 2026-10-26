//! Limites do contrato de renovacao (v1.1) que o protobuf nao expressa.

/// Teto do CSR em PEM de um `RenewalRequest`: o CSR DER aceito tem ate 4 KiB (~5,6 KiB em base64).
pub const MAX_CSR_PEM_BYTES: usize = 8 * 1024;
