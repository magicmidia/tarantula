//! Compatibilidade do contrato v1.1 (renovacao e rejeicoes tipadas) com o v1.0 ja implantado: uma
//! implementacao v1.0 (aqui reescrita a mao, so com o que ela conhecia) tem de ler os quadros v1.1
//! sem erro e sem concluir nada do campo que nao conhece, e o inverso. Valores de enum fora da
//! lista nunca viram um codigo conhecido.

use prost::Message;
use tarantula_contracts::agent_session::{
    AgentFrame, AgentHeartbeat, RenewalRequest, RenewalResponse, ServerFrame, SessionErrorCode,
    SessionRejected, agent_frame, server_frame,
};
use tarantula_contracts::renewal::MAX_CSR_PEM_BYTES;

/// O contrato v1.0, reduzido ao necessario para provar compatibilidade.
mod v1_0 {
    use prost::{Message, Oneof};

    #[derive(Clone, PartialEq, Message)]
    pub struct AgentFrame {
        #[prost(oneof = "agent_frame::Body", tags = "1, 3")]
        pub body: Option<agent_frame::Body>,
    }
    pub mod agent_frame {
        use super::*;
        #[derive(Clone, PartialEq, Oneof)]
        pub enum Body {
            #[prost(message, tag = "1")]
            Hello(AgentHello),
            #[prost(message, tag = "3")]
            Heartbeat(AgentHeartbeat),
        }
    }
    #[derive(Clone, PartialEq, Message)]
    pub struct AgentHello {
        #[prost(uint32, tag = "1")]
        pub protocol_major: u32,
        #[prost(uint32, tag = "2")]
        pub protocol_minor: u32,
    }
    #[derive(Clone, PartialEq, Message)]
    pub struct AgentHeartbeat {
        #[prost(uint64, tag = "2")]
        pub sequence: u64,
    }
    #[derive(Clone, PartialEq, Message)]
    pub struct ServerFrame {
        #[prost(oneof = "server_frame::Body", tags = "3, 4")]
        pub body: Option<server_frame::Body>,
    }
    pub mod server_frame {
        use super::*;
        #[derive(Clone, PartialEq, Oneof)]
        pub enum Body {
            #[prost(message, tag = "3")]
            Rejected(SessionRejected),
            #[prost(message, tag = "4")]
            Heartbeat(HeartbeatResponse),
        }
    }
    #[derive(Clone, PartialEq, Message)]
    pub struct SessionRejected {
        /// O v1.0 guarda o numero cru: um valor que ele nao conhece segue legivel.
        #[prost(int32, tag = "1")]
        pub code: i32,
        #[prost(bool, tag = "2")]
        pub retryable: bool,
        #[prost(string, tag = "3")]
        pub safe_message: String,
    }
    #[derive(Clone, PartialEq, Message)]
    pub struct HeartbeatResponse {
        #[prost(uint64, tag = "2")]
        pub sequence: u64,
    }
}

fn renewal_request() -> RenewalRequest {
    RenewalRequest {
        csr_pem: "-----BEGIN CERTIFICATE REQUEST-----\nAAAA\n-----END CERTIFICATE REQUEST-----\n"
            .to_owned(),
    }
}

#[test]
fn a_v1_0_server_reads_a_v1_1_renewal_frame_as_a_frame_it_does_not_understand() {
    let frame = AgentFrame {
        body: Some(agent_frame::Body::Renewal(renewal_request())),
    };
    let decoded = v1_0::AgentFrame::decode(frame.encode_to_vec().as_slice())
        .expect("um campo desconhecido nao e erro de decodificacao");
    assert!(
        decoded.body.is_none(),
        "o v1.0 nao pode tratar a renovacao como outro quadro"
    );
}

#[test]
fn a_v1_0_agent_reads_a_v1_1_renewal_response_without_error_and_without_a_body() {
    let frame = ServerFrame {
        body: Some(server_frame::Body::Renewal(RenewalResponse {
            certificate_chain_pem: "chain".to_owned(),
            not_after_unix_seconds: 1_800_000_000,
        })),
    };
    let decoded = v1_0::ServerFrame::decode(frame.encode_to_vec().as_slice()).unwrap();
    assert!(decoded.body.is_none());
}

#[test]
fn v1_0_frames_decode_unchanged_by_a_v1_1_peer() {
    let heartbeat = v1_0::AgentFrame {
        body: Some(v1_0::agent_frame::Body::Heartbeat(v1_0::AgentHeartbeat {
            sequence: 7,
        })),
    };
    let decoded = AgentFrame::decode(heartbeat.encode_to_vec().as_slice()).unwrap();
    assert_eq!(
        decoded.body,
        Some(agent_frame::Body::Heartbeat(AgentHeartbeat {
            boot_id: Vec::new(),
            sequence: 7
        }))
    );
    let hello = v1_0::AgentFrame {
        body: Some(v1_0::agent_frame::Body::Hello(v1_0::AgentHello {
            protocol_major: 1,
            protocol_minor: 0,
        })),
    };
    let decoded = AgentFrame::decode(hello.encode_to_vec().as_slice()).unwrap();
    let Some(agent_frame::Body::Hello(hello)) = decoded.body else {
        panic!("hello");
    };
    assert_eq!((hello.protocol_major, hello.protocol_minor), (1, 0));
}

#[test]
fn the_new_rejection_codes_keep_their_numbers_and_a_v1_0_peer_still_reads_the_number() {
    // Os numeros sao o contrato: nao mudam nunca.
    for (code, number) in [
        (SessionErrorCode::SessionErrorEnrollmentRequired, 9),
        (SessionErrorCode::SessionErrorPackageExpired, 10),
        (SessionErrorCode::SessionErrorTimeUntrusted, 11),
        (SessionErrorCode::SessionErrorSuperseded, 12),
        (SessionErrorCode::SessionErrorRenewalDenied, 13),
    ] {
        assert_eq!(code as i32, number);
        let frame = ServerFrame {
            body: Some(server_frame::Body::Rejected(SessionRejected {
                code: code as i32,
                retryable: false,
                safe_message: "x".to_owned(),
            })),
        };
        let Some(v1_0::server_frame::Body::Rejected(old)) =
            v1_0::ServerFrame::decode(frame.encode_to_vec().as_slice())
                .unwrap()
                .body
        else {
            panic!("rejected");
        };
        assert_eq!(old.code, number);
    }
    // Os codigos da v1.0 nao foram renumerados.
    assert_eq!(SessionErrorCode::SessionErrorCertificateRevoked as i32, 2);
    assert_eq!(SessionErrorCode::SessionErrorAssetNotFound as i32, 8);
}

#[test]
fn an_unknown_enum_value_never_becomes_a_known_code() {
    let from_the_future = v1_0::ServerFrame {
        body: Some(v1_0::server_frame::Body::Rejected(v1_0::SessionRejected {
            code: 4242,
            retryable: true,
            safe_message: "future".to_owned(),
        })),
    };
    let decoded = ServerFrame::decode(from_the_future.encode_to_vec().as_slice())
        .expect("valor de enum desconhecido decodifica");
    let Some(server_frame::Body::Rejected(rejected)) = decoded.body else {
        panic!("rejected");
    };
    assert_eq!(rejected.code, 4242, "o numero cru e preservado");
    assert!(
        SessionErrorCode::try_from(rejected.code).is_err(),
        "mas nao e nenhum codigo conhecido"
    );
    assert_eq!(
        SessionErrorCode::try_from(0),
        Ok(SessionErrorCode::SessionErrorUnspecified)
    );
}

#[test]
fn renewal_messages_round_trip_and_an_oversized_csr_is_over_the_contract_limit() {
    let request = renewal_request();
    let frame = AgentFrame {
        body: Some(agent_frame::Body::Renewal(request.clone())),
    };
    assert_eq!(
        AgentFrame::decode(frame.encode_to_vec().as_slice()).unwrap(),
        frame
    );
    let response = RenewalResponse {
        certificate_chain_pem: "pem".to_owned(),
        not_after_unix_seconds: 42,
    };
    assert_eq!(
        RenewalResponse::decode(response.encode_to_vec().as_slice()).unwrap(),
        response
    );
    assert!(request.csr_pem.len() <= MAX_CSR_PEM_BYTES);
    let oversized = RenewalRequest {
        csr_pem: "A".repeat(MAX_CSR_PEM_BYTES + 1),
    };
    // O protobuf nao limita o campo: quem aplica o teto e o receptor, contra esta constante.
    let wire = AgentFrame {
        body: Some(agent_frame::Body::Renewal(oversized)),
    }
    .encode_to_vec();
    let Some(agent_frame::Body::Renewal(decoded)) =
        AgentFrame::decode(wire.as_slice()).unwrap().body
    else {
        panic!("renewal");
    };
    assert!(decoded.csr_pem.len() > MAX_CSR_PEM_BYTES);
}
