//! 05-T0 (protocolo 1.5): a numeracao congelada, a compatibilidade com o contrato anterior e os tetos das
//! mensagens novas. O que e provado aqui:
//!
//! * nenhum numero de campo e repetido, nem reutilizado de um `reserved`, e o que o T0 acrescentou e EXATAMENTE a
//!   tabela congelada de `docs/arquitetura/ond05/05-T0-protocolo.md` (outra trilha nao acrescenta campo em
//!   silencio);
//! * o contrato de antes do T0 (fixture congelado) continua inteiro dentro do novo: nada removido, renumerado ou
//!   com outro tipo;
//! * um peer SEM os campos novos (escrito a mao com o que ele conhecia) le o quadro novo sem erro, ignora o
//!   que nao conhece e nao altera os campos antigos;
//! * cada mensagem nova aceita o maximo e recusa acima dele.

use std::collections::{BTreeMap, BTreeSet};

use prost::Message;
use tarantula_contracts::{
    agent_session::{
        AgentFrame, AssetAssignment, CredentialReference, DiscoveryAssignment,
        DiscoveryCredentialRef, DiscoveryResult, DiscoveryScopeEntry, DiscoveryWindow,
        JobAssignment, OperationPackageBody, PortCheckAssignment, ServerFrame,
        TerminalAuthorization, TerminalAuthorizationBody, TerminalClose, TerminalData,
        TerminalMode, TerminalOpen, TerminalOpenResult, TerminalResize, TerminalTransport,
        TerminalWindow, agent_frame, server_frame,
    },
    discovery_result, operation_package, port_check, terminal, write_authorization,
};

// ---------------------------------------------------------------------------------------------
// A tiny reader of the .proto (messages are flat; `oneof` fields belong to the message)
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
struct Field {
    ty: String,
    name: String,
    number: u32,
}

#[derive(Debug, Default)]
struct Block {
    fields: Vec<Field>,
    reserved: BTreeSet<u32>,
    problems: Vec<String>,
}

fn parse(proto: &str) -> BTreeMap<String, Block> {
    let mut blocks: BTreeMap<String, Block> = BTreeMap::new();
    let mut stack: Vec<Option<String>> = Vec::new();
    let mut current: Option<String> = None;
    for line in proto.lines() {
        let line = line.split("//").next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let words: Vec<&str> = line.split_whitespace().collect();
        if line.ends_with('{') {
            match words.first().copied() {
                Some("message") | Some("enum") => {
                    let name = words[1].to_owned();
                    blocks.entry(name.clone()).or_default();
                    stack.push(current.take());
                    current = Some(name);
                }
                // `oneof`, `service` and the like: the block does not change whose fields these are.
                _ => stack.push(current.clone()),
            }
            continue;
        }
        if line == "}" {
            current = stack.pop().unwrap_or(None);
            continue;
        }
        let Some(name) = current.clone() else {
            continue;
        };
        let block = blocks.get_mut(&name).expect("block");
        if let Some(rest) = line.strip_prefix("reserved ") {
            for token in rest.trim_end_matches(';').split(',') {
                if let Ok(number) = token.trim().parse::<u32>() {
                    block.reserved.insert(number);
                }
            }
            continue;
        }
        if let Some((left, right)) = line.trim_end_matches(';').split_once('=') {
            let number: u32 = right.trim().parse().expect("a field number");
            let left: Vec<&str> = left.split_whitespace().collect();
            let (ty, field) = match left.as_slice() {
                [field] => ("enum-value".to_owned(), (*field).to_owned()), // enum constant
                [.., ty, field] => ((*ty).to_owned(), (*field).to_owned()),
                [] => unreachable!(),
            };
            // `repeated` is part of the type of the field.
            let ty = if left.first() == Some(&"repeated") {
                format!("repeated {ty}")
            } else {
                ty
            };
            block.fields.push(Field {
                ty,
                name: field,
                number,
            });
        }
    }
    for (name, block) in &mut blocks {
        let mut numbers = BTreeSet::new();
        let mut names = BTreeSet::new();
        for field in &block.fields {
            if !numbers.insert(field.number) {
                block
                    .problems
                    .push(format!("{name}: the number {} is used twice", field.number));
            }
            if !names.insert(field.name.clone()) {
                block
                    .problems
                    .push(format!("{name}: the name {} is used twice", field.name));
            }
            if block.reserved.contains(&field.number) {
                block
                    .problems
                    .push(format!("{name}: {} reuses a reserved number", field.number));
            }
            let enum_value = field.ty == "enum-value";
            if !enum_value && (field.number == 0 || (19_000..=19_999).contains(&field.number)) {
                block.problems.push(format!(
                    "{name}: {} is not a usable field number",
                    field.number
                ));
            }
        }
    }
    blocks
}

fn current_proto() -> String {
    std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../protocol/agent_session.proto"
    ))
    .expect("agent_session.proto")
    .replace("\r\n", "\n")
}

fn frozen_proto() -> String {
    std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/agent_session_pre_ond05.proto"
    ))
    .expect("the contract as it was before 05-T0")
    .replace("\r\n", "\n")
}

/// The table of docs/arquitetura/ond05/05-T0-protocolo.md ("tabela final congelada"): what 05-T0 added to
/// messages that already existed, `Message field number`. Changing a number here is changing the protocol.
/// The last rows are not from 05-T0: 07-T20 (management_port) and FIM-B (`LogBatch.storage`, REQ-019) added them later,
/// purely additive (an old reader ignores them), reviewed. B4 added `OperationPackageBody.organization_state` (25) and its enum.
const ADDED_TO_EXISTING: &str = "
AgentFrame discovery_result 80
AgentFrame terminal_open_result 90
AgentFrame terminal_data 91
AgentFrame terminal_close 92
AgentFrame terminal_window 93
ServerFrame terminal_open 40
ServerFrame terminal_data 41
ServerFrame terminal_resize 42
ServerFrame terminal_close 43
ServerFrame terminal_window 44
JobAssignment discovery 17
JobAssignment port_check 18
OperationPackageBody discovery_scopes 23
OperationPackageBody terminal_read_credentials 24
AssetAssignment management_address 4
ScheduleAssetRef management_port 3
LogBatch storage 3
AgentFrame host_key_report 100
ServerFrame host_key_report_ack 60
OperationPackageBody organization_state 25
AssetAssignment snmp_engine_id 5
";

/// The messages and enums that did not exist before 05-T0, with every field: `Message field number`.
const NEW_MESSAGES: &str = "
DiscoveryAssignment run_id 1
DiscoveryAssignment scope_id 2
DiscoveryAssignment scope_revision 3
DiscoveryAssignment targets 4
DiscoveryAssignment tcp_ports 5
DiscoveryAssignment protocols 6
DiscoveryAssignment max_hosts 7
DiscoveryAssignment rate_hosts_per_second 8
DiscoveryAssignment concurrency 9
DiscoveryAssignment deadline_seconds 10
PortCheckAssignment check_id 1
PortCheckAssignment mode 2
PortCheckAssignment scope_id 3
PortCheckAssignment scope_revision 4
PortCheckAssignment asset_id 5
PortCheckAssignment ip 6
PortCheckAssignment ports 7
DiscoveryScopeEntry scope_id 1
DiscoveryScopeEntry revision 2
DiscoveryScopeEntry state 3
DiscoveryScopeEntry allow 4
DiscoveryScopeEntry exclude 5
DiscoveryScopeEntry tcp_ports 6
DiscoveryScopeEntry protocols 7
DiscoveryScopeEntry credentials 8
DiscoveryScopeEntry allow_snmp_v2c 9
DiscoveryScopeEntry window 10
DiscoveryScopeEntry max_hosts 11
DiscoveryScopeEntry rate_hosts_per_second 12
DiscoveryScopeEntry concurrency 13
DiscoveryCredentialRef credential_id 1
DiscoveryCredentialRef priority 2
DiscoveryCredentialRef secret_revision 3
DiscoveryCredentialRef expires_at_unix_seconds 4
DiscoveryWindow days_mask 1
DiscoveryWindow start_minute_utc 2
DiscoveryWindow end_minute_utc 3
StorageStatus level 1
StorageStatus free_mib 2
StorageStatus collection_paused 3
DiscoveryResult organization_id 1
DiscoveryResult job_id 2
DiscoveryResult fencing_token 3
DiscoveryResult seq 4
DiscoveryResult payload 5
HostKeyReport organization_id 1
HostKeyReport observations 2
HostKeyReport snmp_engines 3
HostKeyObservation asset_id 1
HostKeyObservation algorithm 2
HostKeyObservation fingerprint 3
SnmpEngineObservation asset_id 1
SnmpEngineObservation engine_id 2
SnmpEngineObservation authenticated 3
HostKeyReportAck organization_id 1
HostKeyReportAck stored 2
HostKeyReportAck refused 3
OrganizationState ORGANIZATION_STATE_ACTIVE 0
OrganizationState ORGANIZATION_STATE_SUSPENDED 1
TerminalMode TERMINAL_MODE_UNSPECIFIED 0
TerminalMode TERMINAL_MODE_READ 1
TerminalMode TERMINAL_MODE_WRITE 2
TerminalTransport TERMINAL_TRANSPORT_UNSPECIFIED 0
TerminalTransport TERMINAL_TRANSPORT_SSH 1
TerminalTransport TERMINAL_TRANSPORT_TELNET 2
TerminalAuthorization body 1
TerminalAuthorization signature 2
TerminalAuthorization key_id 3
TerminalAuthorizationBody id 1
TerminalAuthorizationBody session_id 2
TerminalAuthorizationBody organization_id 3
TerminalAuthorizationBody agent_instance_id 4
TerminalAuthorizationBody asset_id 5
TerminalAuthorizationBody user_id 6
TerminalAuthorizationBody mode 7
TerminalAuthorizationBody transport 8
TerminalAuthorizationBody host 9
TerminalAuthorizationBody port 10
TerminalAuthorizationBody credential_id 11
TerminalAuthorizationBody idle_seconds 12
TerminalAuthorizationBody max_seconds 13
TerminalAuthorizationBody issued_at_unix_seconds 14
TerminalAuthorizationBody not_before_unix_seconds 15
TerminalAuthorizationBody valid_until_unix_seconds 16
TerminalOpen session_id 1
TerminalOpen organization_id 2
TerminalOpen authorization 3
TerminalOpen cols 4
TerminalOpen rows 5
TerminalOpenResult session_id 1
TerminalOpenResult organization_id 2
TerminalOpenResult ok 3
TerminalOpenResult code 4
TerminalData session_id 1
TerminalData organization_id 2
TerminalData data 3
TerminalResize session_id 1
TerminalResize organization_id 2
TerminalResize cols 3
TerminalResize rows 4
TerminalClose session_id 1
TerminalClose organization_id 2
TerminalClose reason 3
TerminalWindow session_id 1
TerminalWindow organization_id 2
TerminalWindow credit_bytes 3
";

fn table(text: &str) -> BTreeSet<(String, String, u32)> {
    text.lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| {
            let parts: Vec<&str> = line.split_whitespace().collect();
            (
                parts[0].to_owned(),
                parts[1].to_owned(),
                parts[2].parse().unwrap(),
            )
        })
        .collect()
}

fn fields_of(
    blocks: &BTreeMap<String, Block>,
    only: Option<&BTreeSet<String>>,
) -> BTreeSet<(String, String, u32)> {
    blocks
        .iter()
        .filter(|(name, _)| only.is_none_or(|set| set.contains(*name)))
        .flat_map(|(name, block)| {
            block
                .fields
                .iter()
                .map(move |field| (name.clone(), field.name.clone(), field.number))
        })
        .collect()
}

// ---------------------------------------------------------------------------------------------
// Numbering (proof 5)
// ---------------------------------------------------------------------------------------------

#[test]
fn no_field_number_is_repeated_reused_or_unusable_in_the_contract() {
    let blocks = parse(&current_proto());
    assert!(blocks.len() > 40, "the reader saw the whole contract");
    let problems: Vec<&String> = blocks.values().flat_map(|block| &block.problems).collect();
    assert!(problems.is_empty(), "{problems:#?}");
}

#[test]
fn the_reader_does_catch_a_repeated_number_a_repeated_name_and_a_reserved_reuse() {
    // Control: the check above could pass because the reader finds nothing. Each of these must be reported.
    let repeated = current_proto().replace(
        "TerminalData terminal_data = 91;",
        "TerminalData terminal_data = 90;",
    );
    assert_ne!(repeated, current_proto(), "the mutation applied");
    let problems: Vec<String> = parse(&repeated)
        .values()
        .flat_map(|b| b.problems.clone())
        .collect();
    assert!(
        problems
            .iter()
            .any(|p| p.starts_with("AgentFrame: the number 90 is used twice")),
        "{problems:?}"
    );
    // `SessionAccepted` reserves 6: reusing it is a defect.
    let reuse = current_proto().replace("uint32 package_frames = 7;", "uint32 package_frames = 6;");
    assert!(
        parse(&reuse)
            .values()
            .flat_map(|b| &b.problems)
            .any(|p| p.contains("reuses a reserved number")),
        "a reserved number reused is detected"
    );
    let twice = "message M {\n  uint32 a = 1;\n  uint32 a = 2;\n}\n";
    assert!(
        parse(twice)
            .values()
            .flat_map(|b| &b.problems)
            .any(|p| p.contains("name a is used twice"))
    );
}

#[test]
fn what_05_t0_added_is_exactly_the_frozen_table() {
    let now = parse(&current_proto());
    let before = parse(&frozen_proto());
    // The existing messages: the fields now, minus the fields before, are the frozen additions.
    let existing: BTreeSet<String> = before.keys().cloned().collect();
    let added = &fields_of(&now, Some(&existing)) - &fields_of(&before, None);
    assert_eq!(
        added,
        table(ADDED_TO_EXISTING),
        "fields added to existing messages"
    );
    // The new messages and enums: exactly their frozen content.
    let new_names: BTreeSet<String> = now
        .keys()
        .filter(|name| !before.contains_key(*name))
        .cloned()
        .collect();
    assert_eq!(
        fields_of(&now, Some(&new_names)),
        table(NEW_MESSAGES),
        "content of the messages that are new"
    );
    // And the enum values keep the numbers the AGENT of v1 relies on (READ is the only mode it opens).
    assert_eq!(TerminalMode::Read as i32, 1);
    assert_eq!(TerminalMode::Write as i32, 2);
    assert_eq!(TerminalTransport::Ssh as i32, 1);
    assert_eq!(TerminalTransport::Telnet as i32, 2);
}

#[test]
fn the_contract_before_05_t0_is_whole_inside_the_new_one() {
    let now = parse(&current_proto());
    let before = parse(&frozen_proto());
    assert!(
        before.len() > 30,
        "the fixture is the real previous contract"
    );
    for (name, old) in &before {
        let new = now
            .get(name)
            .unwrap_or_else(|| panic!("{name} was removed"));
        for field in &old.fields {
            assert!(
                new.fields.contains(field),
                "{name}.{} changed or disappeared (number, name and type are the contract)",
                field.name
            );
        }
        assert!(
            old.reserved.is_subset(&new.reserved),
            "{name}: a reserved number was released"
        );
    }
}

// ---------------------------------------------------------------------------------------------
// Compatibility with a peer that does not know the new fields (proof 4)
// ---------------------------------------------------------------------------------------------

/// The contract as an AGENT or SERVER of before 05-T0 knew it, reduced to what the proofs read.
mod before {
    use prost::{Message, Oneof};

    #[derive(Clone, PartialEq, Message)]
    pub struct AgentFrame {
        #[prost(oneof = "agent_frame::Body", tags = "20, 23, 60")]
        pub body: Option<agent_frame::Body>,
    }
    pub mod agent_frame {
        use super::*;
        #[derive(Clone, PartialEq, Oneof)]
        pub enum Body {
            #[prost(message, tag = "20")]
            JobPoll(JobPoll),
            #[prost(message, tag = "23")]
            JobFinish(JobFinish),
            #[prost(message, tag = "60")]
            LogBatch(LogBatch),
        }
    }
    #[derive(Clone, PartialEq, Message)]
    pub struct JobPoll {
        #[prost(bytes = "vec", tag = "1")]
        pub organization_id: Vec<u8>,
        #[prost(uint32, tag = "2")]
        pub capacity: u32,
    }
    #[derive(Clone, PartialEq, Message)]
    pub struct JobFinish {
        #[prost(string, tag = "2")]
        pub job_id: String,
        #[prost(string, tag = "5")]
        pub code: String,
    }
    #[derive(Clone, PartialEq, Message)]
    pub struct LogBatch {
        #[prost(bytes = "vec", tag = "2")]
        pub payload: Vec<u8>,
    }
    #[derive(Clone, PartialEq, Message)]
    pub struct ServerFrame {
        #[prost(oneof = "server_frame::Body", tags = "20, 21")]
        pub body: Option<server_frame::Body>,
    }
    pub mod server_frame {
        use super::*;
        #[derive(Clone, PartialEq, Oneof)]
        pub enum Body {
            #[prost(message, tag = "20")]
            JobOffer(JobOffer),
            #[prost(message, tag = "21")]
            JobReply(JobReply),
        }
    }
    #[derive(Clone, PartialEq, Message)]
    pub struct JobOffer {
        #[prost(message, repeated, tag = "2")]
        pub assignments: Vec<JobAssignment>,
    }
    #[derive(Clone, PartialEq, Message)]
    pub struct JobReply {
        #[prost(string, tag = "2")]
        pub job_id: String,
    }
    #[derive(Clone, PartialEq, Message)]
    pub struct JobAssignment {
        #[prost(string, tag = "1")]
        pub job_id: String,
        #[prost(string, tag = "2")]
        pub asset_id: String,
        #[prost(uint64, tag = "4")]
        pub fencing_token: u64,
        #[prost(string, tag = "7")]
        pub flow: String,
        #[prost(string, tag = "10")]
        pub host: String,
        #[prost(string, tag = "13")]
        pub kind: String,
        #[prost(bytes = "vec", tag = "16")]
        pub write_authorization: Vec<u8>,
    }
    #[derive(Clone, PartialEq, Message)]
    pub struct OperationPackageBody {
        #[prost(uint64, tag = "3")]
        pub package_revision: u64,
        #[prost(bool, tag = "8")]
        pub telnet_organization_enabled: bool,
        #[prost(message, repeated, tag = "9")]
        pub assets: Vec<AssetAssignment>,
        #[prost(message, repeated, tag = "12")]
        pub credentials: Vec<CredentialReference>,
    }
    #[derive(Clone, PartialEq, Message)]
    pub struct AssetAssignment {
        #[prost(string, tag = "1")]
        pub asset_id: String,
        #[prost(string, tag = "2")]
        pub site_id: String,
        #[prost(bool, tag = "3")]
        pub telnet_asset_enabled: bool,
    }
    #[derive(Clone, PartialEq, Message)]
    pub struct CredentialReference {
        #[prost(string, tag = "1")]
        pub asset_id: String,
        #[prost(string, tag = "2")]
        pub credential_id: String,
    }
}

fn ids() -> (Vec<u8>, Vec<u8>) {
    (vec![7; 16], b"org-a".to_vec())
}

#[test]
fn an_old_peer_reads_every_new_frame_without_error_and_without_a_body() {
    let (session, organization) = ids();
    let agent_frames = [
        agent_frame::Body::DiscoveryResult(DiscoveryResult {
            organization_id: organization.clone(),
            job_id: "job".into(),
            fencing_token: 3,
            seq: 1,
            payload: discovery_result::PAYLOAD_PREFIX.to_vec(),
        }),
        agent_frame::Body::TerminalOpenResult(TerminalOpenResult {
            session_id: session.clone(),
            organization_id: organization.clone(),
            ok: true,
            code: "ok".into(),
        }),
        agent_frame::Body::TerminalData(TerminalData {
            session_id: session.clone(),
            organization_id: organization.clone(),
            data: b"out".to_vec(),
        }),
        agent_frame::Body::TerminalClose(TerminalClose {
            session_id: session.clone(),
            organization_id: organization.clone(),
            reason: "device_closed".into(),
        }),
        agent_frame::Body::TerminalWindow(TerminalWindow {
            session_id: session.clone(),
            organization_id: organization.clone(),
            credit_bytes: 1,
        }),
    ];
    for body in agent_frames {
        let bytes = AgentFrame { body: Some(body) }.encode_to_vec();
        let decoded =
            before::AgentFrame::decode(bytes.as_slice()).expect("an unknown field is not an error");
        assert!(
            decoded.body.is_none(),
            "the old peer must not read it as another frame"
        );
    }
    let server_frames = [
        server_frame::Body::TerminalOpen(TerminalOpen {
            session_id: session.clone(),
            organization_id: organization.clone(),
            authorization: Some(TerminalAuthorization::default()),
            cols: 80,
            rows: 24,
        }),
        server_frame::Body::TerminalData(TerminalData::default()),
        server_frame::Body::TerminalResize(TerminalResize::default()),
        server_frame::Body::TerminalClose(TerminalClose::default()),
        server_frame::Body::TerminalWindow(TerminalWindow::default()),
    ];
    for body in server_frames {
        let bytes = ServerFrame { body: Some(body) }.encode_to_vec();
        let decoded = before::ServerFrame::decode(bytes.as_slice())
            .expect("an unknown field is not an error");
        assert!(decoded.body.is_none());
    }
}

#[test]
fn an_old_peer_keeps_the_old_fields_of_a_job_a_package_and_an_asset_that_carry_new_ones() {
    let assignment = JobAssignment {
        job_id: "job-1".into(),
        asset_id: "asset-1".into(),
        fencing_token: 9,
        flow: "dump".into(),
        host: "192.0.2.7".into(),
        kind: "discovery.run".into(),
        write_authorization: vec![1, 2, 3],
        discovery: Some(DiscoveryAssignment {
            run_id: "run".into(),
            scope_id: "scope".into(),
            scope_revision: 4,
            targets: vec!["10.0.0.0/24".into()],
            tcp_ports: vec![22],
            protocols: vec!["icmp".into()],
            max_hosts: 256,
            rate_hosts_per_second: 50,
            concurrency: 64,
            deadline_seconds: 1_800,
        }),
        port_check: Some(PortCheckAssignment {
            check_id: "c".into(),
            ..Default::default()
        }),
        ..Default::default()
    };
    let old =
        before::JobAssignment::decode(assignment.encode_to_vec().as_slice()).expect("decodes");
    assert_eq!(
        (
            old.job_id.as_str(),
            old.asset_id.as_str(),
            old.fencing_token,
            old.flow.as_str()
        ),
        ("job-1", "asset-1", 9, "dump")
    );
    assert_eq!(
        (old.host.as_str(), old.kind.as_str()),
        ("192.0.2.7", "discovery.run")
    );
    assert_eq!(
        old.write_authorization,
        vec![1, 2, 3],
        "field 16 is not disturbed by 17 and 18"
    );

    let package = OperationPackageBody {
        package_revision: 5,
        telnet_organization_enabled: true,
        assets: vec![AssetAssignment {
            asset_id: "a".into(),
            site_id: "s".into(),
            telnet_asset_enabled: true,
            management_address: "192.0.2.7".into(),
            snmp_engine_id: vec![0x80, 0, 0, 1, 2],
        }],
        credentials: vec![CredentialReference {
            asset_id: "a".into(),
            credential_id: "c".into(),
            priority: 1,
            ..Default::default()
        }],
        discovery_scopes: vec![DiscoveryScopeEntry {
            scope_id: "scope".into(),
            state: "enabled".into(),
            ..Default::default()
        }],
        terminal_read_credentials: vec![CredentialReference {
            asset_id: "a".into(),
            credential_id: "read-only".into(),
            ..Default::default()
        }],
        ..Default::default()
    };
    let old =
        before::OperationPackageBody::decode(package.encode_to_vec().as_slice()).expect("decodes");
    assert_eq!(old.package_revision, 5);
    assert!(old.telnet_organization_enabled);
    assert_eq!(old.assets.len(), 1);
    assert_eq!(
        (
            old.assets[0].asset_id.as_str(),
            old.assets[0].site_id.as_str(),
            old.assets[0].telnet_asset_enabled
        ),
        ("a", "s", true)
    );
    // The read-only credentials of the terminal (24) are NOT the credentials of collection (12).
    assert_eq!(old.credentials.len(), 1);
    assert_eq!(old.credentials[0].credential_id, "c");
}

#[test]
fn a_new_peer_reads_what_an_old_one_wrote_with_the_new_fields_empty() {
    let old = before::JobOffer {
        assignments: vec![before::JobAssignment {
            job_id: "j".into(),
            kind: "facts.collect".into(),
            ..Default::default()
        }],
    };
    let frame = before::ServerFrame {
        body: Some(before::server_frame::Body::JobOffer(old)),
    };
    let decoded = ServerFrame::decode(frame.encode_to_vec().as_slice()).unwrap();
    let Some(server_frame::Body::JobOffer(offer)) = decoded.body else {
        panic!("a job offer");
    };
    assert_eq!(offer.assignments[0].kind, "facts.collect");
    assert!(offer.assignments[0].discovery.is_none() && offer.assignments[0].port_check.is_none());
    let asset = AssetAssignment::decode(
        before::AssetAssignment {
            asset_id: "a".into(),
            site_id: String::new(),
            telnet_asset_enabled: false,
        }
        .encode_to_vec()
        .as_slice(),
    )
    .unwrap();
    assert_eq!(
        asset.management_address, "",
        "no address in an old package: none, never a guess"
    );
}

// ---------------------------------------------------------------------------------------------
// Limits (proof 6): the maximum is accepted, one more is refused, and the field is named
// ---------------------------------------------------------------------------------------------

fn assignment() -> DiscoveryAssignment {
    DiscoveryAssignment {
        run_id: "run".into(),
        scope_id: "scope".into(),
        scope_revision: 1,
        targets: vec!["255.255.255.255/32".into(); discovery_result::MAX_TARGETS],
        tcp_ports: vec![65_535; discovery_result::MAX_TCP_PORTS],
        protocols: discovery_result::PROTOCOLS
            .iter()
            .map(|p| (*p).to_owned())
            .collect(),
        max_hosts: discovery_result::MAX_HOSTS_CEILING,
        rate_hosts_per_second: discovery_result::MAX_RATE_CEILING,
        concurrency: discovery_result::MAX_CONCURRENCY_CEILING,
        deadline_seconds: 1_800,
    }
}

#[test]
fn a_discovery_assignment_accepts_its_maximum_and_refuses_one_more_of_anything() {
    assert_eq!(discovery_result::check_assignment(&assignment()), Ok(()));
    let mut over = assignment();
    over.targets.push("10.0.0.0/8".into());
    assert_eq!(discovery_result::check_assignment(&over), Err("targets"));
    let mut over = assignment();
    over.tcp_ports.push(80);
    assert_eq!(discovery_result::check_assignment(&over), Err("tcp_ports"));
    let mut bad = assignment();
    bad.tcp_ports[0] = 0;
    assert_eq!(discovery_result::check_assignment(&bad), Err("tcp_ports"));
    let mut bad = assignment();
    bad.protocols.push("raw_syn".into());
    assert_eq!(discovery_result::check_assignment(&bad), Err("protocols"));
    let mut over = assignment();
    over.max_hosts += 1;
    assert_eq!(discovery_result::check_assignment(&over), Err("max_hosts"));
    let mut over = assignment();
    over.rate_hosts_per_second += 1;
    assert_eq!(
        discovery_result::check_assignment(&over),
        Err("rate_hosts_per_second")
    );
    let mut over = assignment();
    over.concurrency += 1;
    assert_eq!(
        discovery_result::check_assignment(&over),
        Err("concurrency")
    );
    let mut none = assignment();
    none.targets.clear();
    assert_eq!(discovery_result::check_assignment(&none), Err("targets"));
}

fn scope() -> DiscoveryScopeEntry {
    DiscoveryScopeEntry {
        scope_id: "scope".into(),
        revision: 1,
        state: "enabled".into(),
        allow: vec!["255.255.255.255/32".into(); discovery_result::MAX_ALLOW],
        exclude: vec!["255.255.255.255/32".into(); discovery_result::MAX_EXCLUDE],
        tcp_ports: vec![22; discovery_result::MAX_TCP_PORTS],
        protocols: vec!["snmp".into(); discovery_result::MAX_PROTOCOLS],
        credentials: vec![
            DiscoveryCredentialRef {
                credential_id: "c".into(),
                ..Default::default()
            };
            discovery_result::MAX_CREDENTIALS
        ],
        allow_snmp_v2c: false,
        window: Some(DiscoveryWindow {
            days_mask: 0x7f,
            start_minute_utc: 0,
            end_minute_utc: 1_439,
        }),
        max_hosts: 4_096,
        rate_hosts_per_second: 50,
        concurrency: 64,
    }
}

#[test]
fn a_scope_of_the_package_accepts_its_maximum_and_refuses_one_more() {
    assert_eq!(discovery_result::check_scope_entry(&scope()), Ok(()));
    let mut over = scope();
    over.allow.push("10.0.0.0/8".into());
    assert_eq!(discovery_result::check_scope_entry(&over), Err("allow"));
    let mut over = scope();
    over.exclude.push("10.0.0.0/8".into());
    assert_eq!(discovery_result::check_scope_entry(&over), Err("exclude"));
    let mut over = scope();
    over.credentials.push(DiscoveryCredentialRef {
        credential_id: "c".into(),
        ..Default::default()
    });
    assert_eq!(
        discovery_result::check_scope_entry(&over),
        Err("credentials")
    );
    let mut over = scope();
    over.tcp_ports.push(80);
    assert_eq!(discovery_result::check_scope_entry(&over), Err("tcp_ports"));
    let mut bad = scope();
    bad.state = "paused".into();
    assert_eq!(discovery_result::check_scope_entry(&bad), Err("state"));
    let mut bad = scope();
    bad.window = Some(DiscoveryWindow {
        days_mask: 0,
        start_minute_utc: 0,
        end_minute_utc: 1,
    });
    assert_eq!(discovery_result::check_scope_entry(&bad), Err("window"));
}

#[test]
fn a_discovery_batch_accepts_128_kib_and_refuses_one_byte_more_or_a_missing_prefix() {
    let mut payload = discovery_result::PAYLOAD_PREFIX.to_vec();
    payload.resize(discovery_result::MAX_BATCH_BYTES, b' ');
    let batch = DiscoveryResult {
        organization_id: b"org-a".to_vec(),
        job_id: "job".into(),
        fencing_token: 1,
        seq: 1,
        payload,
    };
    assert_eq!(discovery_result::check_result(&batch), Ok(()));
    let mut over = batch.clone();
    over.payload.push(b' ');
    assert_eq!(discovery_result::check_result(&over), Err("payload"));
    let mut other_prefix = batch;
    other_prefix.payload[..8].copy_from_slice(b"TARANTUL");
    other_prefix.payload[8] = b'X';
    assert_eq!(discovery_result::check_result(&other_prefix), Err("prefix"));
}

#[test]
fn a_port_check_accepts_16_ports_and_refuses_the_17th_and_the_forms_that_do_not_fit() {
    let ok = PortCheckAssignment {
        check_id: "check".into(),
        mode: "scope".into(),
        scope_id: "scope".into(),
        scope_revision: 1,
        asset_id: String::new(),
        ip: "10.0.0.7".into(),
        ports: (1..=port_check::MAX_PORTS as u32).collect(),
    };
    assert_eq!(port_check::check_assignment(&ok), Ok(()));
    let mut over = ok.clone();
    over.ports.push(17);
    assert_eq!(port_check::check_assignment(&over), Err("ports"));
    // The `asset` form names the asset; the `scope` form does not; both name a scope (H4/L5).
    let mut asset = ok.clone();
    asset.mode = "asset".into();
    assert_eq!(port_check::check_assignment(&asset), Err("asset_id"));
    asset.asset_id = "asset-1".into();
    assert_eq!(port_check::check_assignment(&asset), Ok(()));
    let mut scope_with_asset = ok.clone();
    scope_with_asset.asset_id = "asset-1".into();
    assert_eq!(
        port_check::check_assignment(&scope_with_asset),
        Err("asset_id")
    );
    let mut no_scope = ok.clone();
    no_scope.scope_id.clear();
    assert_eq!(port_check::check_assignment(&no_scope), Err("scope_id"));
    let mut hostname = ok;
    hostname.ip = "router.example".into();
    assert_eq!(port_check::check_assignment(&hostname), Err("ip"));
}

fn session() -> (Vec<u8>, Vec<u8>) {
    (vec![9; terminal::SESSION_ID_LEN], b"org-a".to_vec())
}

#[test]
fn the_terminal_frames_accept_their_maximum_and_refuse_one_more() {
    let (session_id, organization_id) = session();
    let data = |len: usize| TerminalData {
        session_id: session_id.clone(),
        organization_id: organization_id.clone(),
        data: vec![b'x'; len],
    };
    assert_eq!(
        terminal::check_input(&data(terminal::MAX_INPUT_FRAME_BYTES)),
        Ok(())
    );
    assert_eq!(
        terminal::check_input(&data(terminal::MAX_INPUT_FRAME_BYTES + 1)),
        Err("data")
    );
    assert_eq!(terminal::check_input(&data(0)), Err("data"));
    assert_eq!(
        terminal::check_output(&data(terminal::MAX_OUTPUT_FRAME_BYTES)),
        Ok(())
    );
    assert_eq!(
        terminal::check_output(&data(terminal::MAX_OUTPUT_FRAME_BYTES + 1)),
        Err("data")
    );
    // A frame of the wrong session id is refused by shape before anyone looks at the bytes.
    let mut wrong = data(1);
    wrong.session_id.pop();
    assert_eq!(terminal::check_input(&wrong), Err("session_id"));
    let mut no_organization = data(1);
    no_organization.organization_id.clear();
    assert_eq!(
        terminal::check_output(&no_organization),
        Err("organization_id")
    );

    let window = |credit_bytes| TerminalWindow {
        session_id: session_id.clone(),
        organization_id: organization_id.clone(),
        credit_bytes,
    };
    assert_eq!(
        terminal::check_window(&window(terminal::WINDOW_BYTES)),
        Ok(())
    );
    assert_eq!(
        terminal::check_window(&window(terminal::WINDOW_BYTES + 1)),
        Err("credit_bytes")
    );
    assert_eq!(
        terminal::check_window(&window(0)),
        Ok(()),
        "zero is the keep-alive"
    );

    let resize = |cols, rows| TerminalResize {
        session_id: session_id.clone(),
        organization_id: organization_id.clone(),
        cols,
        rows,
    };
    for (cols, rows) in [
        (terminal::MIN_COLS, terminal::MIN_ROWS),
        (terminal::MAX_COLS, terminal::MAX_ROWS),
    ] {
        assert_eq!(terminal::check_resize(&resize(cols, rows)), Ok(()));
    }
    for (cols, rows) in [
        (terminal::MIN_COLS - 1, 24),
        (terminal::MAX_COLS + 1, 24),
        (80, terminal::MIN_ROWS - 1),
        (80, terminal::MAX_ROWS + 1),
    ] {
        assert_eq!(
            terminal::check_resize(&resize(cols, rows)),
            Err("size"),
            "{cols}x{rows}"
        );
    }

    let close = |reason: &str| TerminalClose {
        session_id: session_id.clone(),
        organization_id: organization_id.clone(),
        reason: reason.to_owned(),
    };
    assert_eq!(terminal::check_close(&close("idle_timeout")), Ok(()));
    for bad in [
        "",
        "Idle",
        "a b",
        "9x",
        &"a".repeat(terminal::MAX_CODE_CHARS + 1),
    ] {
        assert_eq!(terminal::check_close(&close(bad)), Err("code"), "{bad:?}");
    }
    assert_eq!(
        terminal::check_close(&close(&"a".repeat(terminal::MAX_CODE_CHARS))),
        Ok(())
    );
    let result = TerminalOpenResult {
        session_id,
        organization_id,
        ok: false,
        code: "refused_scope".into(),
    };
    assert_eq!(terminal::check_open_result(&result), Ok(()));
}

#[test]
fn a_terminal_open_carries_an_envelope_that_fits_2_kib_and_a_window_the_user_can_ask_for() {
    let (session_id, organization_id) = session();
    let envelope = |body_len: usize| TerminalAuthorization {
        body: vec![1; body_len],
        signature: vec![2; terminal::SIGNATURE_LEN],
        key_id: vec![3; terminal::KEY_ID_LEN],
    };
    let open = |authorization: Option<TerminalAuthorization>, cols, rows| TerminalOpen {
        session_id: session_id.clone(),
        organization_id: organization_id.clone(),
        authorization,
        cols,
        rows,
    };
    let at_the_limit =
        terminal::MAX_ENVELOPE_BYTES - terminal::SIGNATURE_LEN - terminal::KEY_ID_LEN;
    assert_eq!(
        terminal::check_open(&open(Some(envelope(at_the_limit)), 80, 24)),
        Ok(())
    );
    assert_eq!(
        terminal::check_open(&open(Some(envelope(at_the_limit + 1)), 80, 24)),
        Err("authorization")
    );
    assert_eq!(
        terminal::check_open(&open(None, 80, 24)),
        Err("authorization")
    );
    let mut short_signature = envelope(10);
    short_signature.signature.pop();
    assert_eq!(
        terminal::check_open(&open(Some(short_signature), 80, 24)),
        Err("authorization")
    );
    assert_eq!(
        terminal::check_open(&open(Some(envelope(10)), 19, 24)),
        Err("size")
    );
}

#[test]
fn the_signed_body_of_the_terminal_round_trips_and_its_label_is_its_own() {
    let body = TerminalAuthorizationBody {
        id: vec![1; terminal::AUTHORIZATION_ID_LEN],
        session_id: vec![2; terminal::SESSION_ID_LEN],
        organization_id: b"org-a".to_vec(),
        mode: TerminalMode::Read as i32,
        transport: TerminalTransport::Ssh as i32,
        host: "192.0.2.7".into(),
        port: 22,
        valid_until_unix_seconds: 9,
        ..Default::default()
    };
    let bytes = terminal::encode_body(&body);
    assert_eq!(terminal::decode_body(&bytes).unwrap(), body);
    assert!(terminal::decode_body(&[0xff, 0xff, 0xff]).is_err());

    // The four domains of the key that signs for the AGENTs (the terminal, the WriteAuthorization, the operation package and
    // the credential bundle) are different and none is the prefix of another: a signature over the very same bytes under
    // one label is not a signature under another. The label of the bundle is private to its module: written out here.
    let labels = [
        terminal::SIGNING_LABEL,
        write_authorization::SIGNING_LABEL,
        b"tarantula/operation-package/signature/v1\0".as_slice(),
        b"tarantula/credential-bundle/signature/v1\0".as_slice(),
    ];
    for (i, a) in labels.iter().enumerate() {
        for (j, b) in labels.iter().enumerate() {
            if i != j {
                assert!(!b.starts_with(a), "{i} is a prefix of {j}");
            }
        }
    }
    let inputs = [
        terminal::signing_input(&bytes),
        write_authorization::signing_input(&bytes),
        operation_package::signing_input(&bytes),
    ];
    assert_ne!(inputs[0], inputs[1]);
    assert_ne!(inputs[0], inputs[2]);
    assert_ne!(inputs[1], inputs[2]);
}
