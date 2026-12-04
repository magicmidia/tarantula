pub mod agent_session {
    include!("generated/tarantula.agent.v1.rs");
}

pub mod agent_log;
pub mod change;
pub mod cidr;
pub mod credential_bundle;
pub mod discovery_batch;
pub mod discovery_result;
pub mod evaluation;
pub mod host_key_report;
pub mod job_kind;
pub mod neighbors;
pub mod operation_package;
pub mod policy;
pub mod port_check;
pub mod artifact {
    include!("generated/tarantula.artifact.v1.rs");
}

pub mod renewal;
pub mod schedule;
pub mod snmp_engine;
pub mod status_event;
pub mod terminal;
pub mod write_authorization;
pub mod write_authorization_codec;
