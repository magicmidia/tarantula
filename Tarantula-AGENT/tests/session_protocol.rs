use prost::Message;
use tarantula_agent::protocol::{AgentFrame, AgentHello, PendingEventRef, agent_frame};

#[test]
fn hello_round_trips_through_the_shared_protocol_schema() {
    let frame = AgentFrame {
        body: Some(agent_frame::Body::Hello(AgentHello {
            protocol_major: 1,
            protocol_minor: 0,
            agent_instance_id: vec![0x11; 16],
            boot_id: vec![0x22; 16],
            pending: vec![PendingEventRef {
                organization_id: b"org-a".to_vec(),
                event_id: vec![0x33; 16],
                payload_sha256: vec![0x44; 32],
            }],
            organizations: vec![b"org-a".to_vec()],
            enrollment_token: b"TARENR_example-grant-token".to_vec(),
            packages_held: Vec::new(),
        })),
    };
    let encoded = frame.encode_to_vec();
    assert_eq!(AgentFrame::decode(encoded.as_slice()).unwrap(), frame);
}

#[test]
fn event_hash_and_identity_survive_wire_encoding() {
    let frame = AgentFrame {
        body: Some(agent_frame::Body::Event(
            tarantula_agent::protocol::AgentEvent {
                organization_id: b"org-a".to_vec(),
                event_id: vec![0x31; 16],
                payload_sha256: vec![0x42; 32],
                payload: b"synthetic event".to_vec(),
                boot_id: vec![0x53; 16],
                observed_at_unix_seconds: 1_800_000_000,
                binding_revision: 4,
            },
        )),
    };
    assert_eq!(
        AgentFrame::decode(frame.encode_to_vec().as_slice()).unwrap(),
        frame
    );
}
