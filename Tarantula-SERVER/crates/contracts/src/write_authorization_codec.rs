//! Os bytes de uma `WriteAuthorization` para o SERVER (04-T7): codificar o corpo, selar o envelope e abri-lo de
//! volta (as suítes verificam a assinatura de verdade). O formato e o rótulo de domínio são de
//! `write_authorization`; o SERVER não tem `prost` próprio, então a codificação mora aqui, ao lado do contrato
//! (no molde de `operation_package::codec`).

use prost::Message;

use crate::{
    operation_package::KEY_ID_LEN,
    write_authorization::{WriteAuthorizationBody, WriteAuthorizationEnvelope},
};

/// Os bytes do corpo: o que a assinatura cobre (`write_authorization::signing_input`).
pub fn encode_body(body: &WriteAuthorizationBody) -> Vec<u8> {
    body.encode_to_vec()
}

/// O envelope `{body, signature, key_id}` serializado, o que vai em `JobAssignment.write_authorization`.
pub fn seal(body: Vec<u8>, signature: Vec<u8>, key_id: [u8; KEY_ID_LEN]) -> Vec<u8> {
    WriteAuthorizationEnvelope {
        body,
        signature,
        key_id: key_id.to_vec(),
    }
    .encode_to_vec()
}

/// Um envelope aberto SEM verificar nada: só para quem já tem outro meio de confiar nele (as suítes do SERVER).
pub fn open(envelope: &[u8]) -> Option<(WriteAuthorizationEnvelope, WriteAuthorizationBody)> {
    let envelope = WriteAuthorizationEnvelope::decode(envelope).ok()?;
    let body = WriteAuthorizationBody::decode(envelope.body.as_slice()).ok()?;
    Some((envelope, body))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_sealed_envelope_opens_to_the_same_body() {
        let body = WriteAuthorizationBody {
            id: vec![1; 16],
            organization_id: "o".into(),
            valid_until: 9,
            ..Default::default()
        };
        let bytes = seal(encode_body(&body), vec![2; 64], [3; KEY_ID_LEN]);
        let (envelope, opened) = open(&bytes).expect("opens");
        assert_eq!(opened, body);
        assert_eq!(envelope.body, encode_body(&body));
        assert_eq!(envelope.key_id, vec![3; KEY_ID_LEN]);
        assert!(open(b"not an envelope").is_none());
    }
}
