//! Bytes canonicos da entrega de credenciais (03-T10, protocolo 1.2): o que o Ed25519 do SERVER
//! assina, a AAD do AES-256-GCM e o contexto do HKDF. Sem criptografia aqui: so a fonte unica das
//! sequencias de bytes, para que SERVER e AGENT nao as montem cada um do seu jeito.
//!
//! Toda parte de tamanho variavel leva prefixo de comprimento (u32 big-endian): nenhum par de
//! campos pode ser relido como outro.
//!
//! Os tipos gerados do protocolo nao entram nas assinaturas de proposito: a regeneracao do binding
//! compila este crate com o binding vazio (ver `README.md`).

/// A entrega existe a partir da versao menor 2 do protocolo.
pub const MIN_PROTOCOL_MINOR: u32 = 2;
pub const REQUEST_ID_LEN: usize = 16;
pub const AGENT_ID_LEN: usize = 16;
pub const X25519_LEN: usize = 32;
pub const NONCE_LEN: usize = 12;
pub const SIGNATURE_LEN: usize = 64;
/// Texto cifrado maximo de um pacote (o JSON da credencial tem ate ~20 KiB, mais o preenchimento).
pub const MAX_CIPHERTEXT_BYTES: usize = 32 * 1024;
/// Validade maxima de uma copia local, a partir da emissao (o SERVER tambem a respeita).
pub const MAX_BUNDLE_VALIDITY_SECONDS: i64 = 400 * 86_400;

const SIGNING_LABEL: &[u8] = b"tarantula/credential-bundle/signature/v1\0";
const AAD_LABEL: &[u8] = b"tarantula/credential-bundle/aad/v1\0";
pub const HKDF_SALT: &[u8] = b"tarantula/credential-bundle/ecies/v1";
const KDF_INFO_LABEL: &[u8] = b"tarantula/credential-bundle/aes-256-gcm\0";

fn push(out: &mut Vec<u8>, part: &[u8]) {
    out.extend_from_slice(&(part.len() as u32).to_be_bytes());
    out.extend_from_slice(part);
}

/// Os campos do pacote que a AAD cobre.
#[derive(Clone, Copy, Debug)]
pub struct BundleContext<'a> {
    pub organization_id: &'a [u8],
    pub credential_id: &'a str,
    pub request_id: &'a [u8],
    pub agent_instance_id: &'a [u8],
    pub secret_revision: u64,
    pub issued_at_unix_seconds: i64,
    pub valid_until_unix_seconds: i64,
}

// Fora da geracao do binding (feature `proto-gen`), o contexto sai direto da mensagem.
#[cfg(not(feature = "proto-gen"))]
impl<'a> From<&'a crate::agent_session::CredentialBundle> for BundleContext<'a> {
    fn from(bundle: &'a crate::agent_session::CredentialBundle) -> Self {
        Self {
            organization_id: &bundle.organization_id,
            credential_id: &bundle.credential_id,
            request_id: &bundle.request_id,
            agent_instance_id: &bundle.agent_instance_id,
            secret_revision: bundle.secret_revision,
            issued_at_unix_seconds: bundle.issued_at_unix_seconds,
            valid_until_unix_seconds: bundle.valid_until_unix_seconds,
        }
    }
}

/// Contexto autenticado do AES-GCM: organizacao, perfil, revisao do segredo, AGENT de destino,
/// pedido, emissao e validade. Abrir com qualquer outro valor falha.
pub fn aad(context: &BundleContext<'_>) -> Vec<u8> {
    let mut out = AAD_LABEL.to_vec();
    push(&mut out, context.organization_id);
    push(&mut out, context.credential_id.as_bytes());
    push(&mut out, context.request_id);
    push(&mut out, context.agent_instance_id);
    out.extend_from_slice(&context.secret_revision.to_be_bytes());
    out.extend_from_slice(&context.issued_at_unix_seconds.to_be_bytes());
    out.extend_from_slice(&context.valid_until_unix_seconds.to_be_bytes());
    out
}

/// Lista de contexto do HKDF: as duas chaves publicas da troca (o segredo derivado so serve a
/// este par).
pub fn kdf_info(server_public: &[u8], agent_public: &[u8]) -> Vec<u8> {
    let mut out = KDF_INFO_LABEL.to_vec();
    push(&mut out, server_public);
    push(&mut out, agent_public);
    out
}

/// O que a assinatura Ed25519 do SERVER cobre: a AAD, a chave publica efemera do SERVER, a do
/// AGENT (o pedido a que o pacote responde), o nonce e o texto cifrado inteiros.
pub fn signing_input(
    context: &BundleContext<'_>,
    server_public: &[u8],
    agent_public: &[u8],
    nonce: &[u8],
    ciphertext: &[u8],
) -> Vec<u8> {
    let mut out = SIGNING_LABEL.to_vec();
    push(&mut out, &aad(context));
    push(&mut out, server_public);
    push(&mut out, agent_public);
    push(&mut out, nonce);
    push(&mut out, ciphertext);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Clone)]
    struct Fields {
        organization_id: Vec<u8>,
        credential_id: String,
        request_id: Vec<u8>,
        agent_instance_id: Vec<u8>,
        secret_revision: u64,
        issued_at: i64,
        valid_until: i64,
        server_public: Vec<u8>,
        agent_public: Vec<u8>,
        nonce: Vec<u8>,
        ciphertext: Vec<u8>,
    }

    fn sample() -> Fields {
        Fields {
            organization_id: b"org-a".to_vec(),
            credential_id: "cred-1".into(),
            request_id: vec![1; REQUEST_ID_LEN],
            agent_instance_id: vec![2; AGENT_ID_LEN],
            secret_revision: 7,
            issued_at: 1_000,
            valid_until: 2_000,
            server_public: vec![3; X25519_LEN],
            agent_public: vec![9; X25519_LEN],
            nonce: vec![4; NONCE_LEN],
            ciphertext: vec![5; 40],
        }
    }

    fn signing(fields: &Fields) -> Vec<u8> {
        let context = BundleContext {
            organization_id: &fields.organization_id,
            credential_id: &fields.credential_id,
            request_id: &fields.request_id,
            agent_instance_id: &fields.agent_instance_id,
            secret_revision: fields.secret_revision,
            issued_at_unix_seconds: fields.issued_at,
            valid_until_unix_seconds: fields.valid_until,
        };
        signing_input(
            &context,
            &fields.server_public,
            &fields.agent_public,
            &fields.nonce,
            &fields.ciphertext,
        )
    }

    #[test]
    fn every_field_changes_the_signing_input() {
        let reference = signing(&sample());
        let mutations: [fn(&mut Fields); 11] = [
            |f| f.organization_id = b"org-b".to_vec(),
            |f| f.credential_id = "cred-2".into(),
            |f| f.request_id[0] ^= 1,
            |f| f.agent_instance_id[0] ^= 1,
            |f| f.secret_revision += 1,
            |f| f.issued_at += 1,
            |f| f.valid_until += 1,
            |f| f.server_public[0] ^= 1,
            |f| f.agent_public[0] ^= 1,
            |f| f.nonce[0] ^= 1,
            |f| f.ciphertext[0] ^= 1,
        ];
        for (index, mutate) in mutations.iter().enumerate() {
            let mut other = sample();
            mutate(&mut other);
            assert_ne!(signing(&other), reference, "mutation {index}");
        }
    }

    #[test]
    fn length_prefixes_stop_bytes_from_moving_between_fields() {
        let mut a = sample();
        a.organization_id = b"org-a".to_vec();
        a.credential_id = "xcred".into();
        let mut b = sample();
        b.organization_id = b"org-ax".to_vec();
        b.credential_id = "cred".into();
        assert_ne!(signing(&a), signing(&b));
    }
}
