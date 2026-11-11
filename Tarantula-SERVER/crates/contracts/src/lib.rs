pub mod agent_session {
    include!("generated/tarantula.agent.v1.rs");
}

pub mod agent_log;
pub mod change;
pub mod credential_bundle;
pub mod evaluation;
pub mod operation_package;
pub mod policy;
pub mod artifact {
    include!("generated/tarantula.artifact.v1.rs");
}

pub mod renewal;
pub mod schedule;
pub mod status_event;
pub mod write_authorization;
pub mod write_authorization_codec;
