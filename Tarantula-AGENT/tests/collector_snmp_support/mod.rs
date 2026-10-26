//! Agente SNMP simulado em tokio/UDP para os testes do cliente (03-T8). Fala v2c e v3 com a API
//! publica do proprio modulo (BER/PDU/USM); a independencia vem dos vetores de RFC/NIST em
//! `usm.rs` e do teste contra o `snmpd` real (ver `docs/desenvolvimento/agent-snmp.md`).
//! Cada "knob" provoca UMA falha de agente/atacante que o cliente precisa recusar.

#![allow(dead_code)]

use std::{
    collections::BTreeMap,
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicI64, AtomicU32, AtomicU64, AtomicUsize, Ordering::SeqCst},
    },
    time::Instant,
};

use tarantula_agent::collector::snmp::{
    ber::{self, Oid},
    pdu::{
        self, FLAG_AUTH, FLAG_PRIV, MsgData, Pdu, PduKind, ScopedPdu, UsmParams, V3Header, Value,
        VarBind,
    },
    usm::{self, AuthProto, SecurityLevel},
};
use tokio::{net::UdpSocket, task::JoinHandle};

pub fn oid(text: &str) -> Oid {
    Oid::parse(text).unwrap()
}

pub struct V3Config {
    pub user: String,
    pub proto: AuthProto,
    pub auth_pw: String,
    pub priv_pw: String,
    pub level: SecurityLevel,
}

pub enum Security {
    V2c(String),
    V3(V3Config),
}

#[derive(Default)]
pub struct Knobs {
    pub requests: AtomicUsize,
    pub drop_next: AtomicU32,
    pub bad_request_id: AtomicBool,
    pub bad_mac: AtomicBool,
    pub bad_community: AtomicBool,
    /// Segundos somados ao `engineTime` anunciado (negativo = relogio atrasado).
    pub time_skew: AtomicI64,
    pub other_source: AtomicBool,
    pub pad_bytes: AtomicUsize,
    /// Completa a resposta com zeros ate este tamanho total (0 = desligado).
    pub pad_to: AtomicUsize,
    pub downgrade: AtomicBool,
    pub downgrade_privacy: AtomicBool,
    /// 1 = Report SEM MAC `usmStatsNotInTimeWindows` com boots/tempo falsos; 2 = Report SEM MAC
    /// `usmStatsUnknownEngineIDs` com outro engine ID. Substitui a resposta real.
    pub forge: AtomicU32,
    /// Responde a todo pedido autenticado com Report AUTENTICADO `notInTimeWindows`.
    pub always_resync: AtomicBool,
    /// Respostas autenticas (MAC valido) anunciando outro engine ID.
    pub claim_other_engine: AtomicBool,
    /// Respostas autenticas com outro nome de usuario no cabecalho USM.
    pub reply_user: AtomicBool,
    pub loop_mode: AtomicBool,
    pub drop_all: AtomicBool,
    /// Somado so ao `engineBoots` das RESPOSTAS.
    pub reply_boots_delta: AtomicI64,
    /// Segundos somados so ao `engineTime` das RESPOSTAS (o agente aceita o pedido normalmente).
    pub reply_skew: AtomicI64,
}

pub struct FakeAgent {
    pub addr: SocketAddr,
    pub knobs: Arc<Knobs>,
    inner: Arc<Inner>,
    task: JoinHandle<()>,
}

impl Drop for FakeAgent {
    fn drop(&mut self) {
        self.task.abort();
    }
}

struct Inner {
    security: Security,
    engine_id: Vec<u8>,
    boots: AtomicU32,
    epoch: Instant,
    mib: BTreeMap<Oid, Value>,
    knobs: Arc<Knobs>,
    auth_key: Vec<u8>,
    priv_key: [u8; 16],
    salt: AtomicU64,
}

pub const OTHER_ENGINE_ID: [u8; 12] = [0x80, 0, 0x1f, 0x88, 0x80, 9, 9, 9, 9, 9, 9, 9];
pub const ENGINE_ID: [u8; 12] = [0x80, 0, 0x1f, 0x88, 0x80, 1, 2, 3, 4, 5, 6, 7];

impl FakeAgent {
    pub async fn start(security: Security, mib: BTreeMap<Oid, Value>) -> Self {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        let knobs = Arc::new(Knobs::default());
        let (mut auth_key, mut priv_key) = (Vec::new(), [0u8; 16]);
        if let Security::V3(config) = &security {
            let ku = usm::password_to_key(config.proto, config.auth_pw.as_bytes()).unwrap();
            auth_key = usm::localize(config.proto, &ku, &ENGINE_ID).to_vec();
            let pku = usm::password_to_key(config.proto, config.priv_pw.as_bytes()).unwrap();
            priv_key.copy_from_slice(&usm::localize(config.proto, &pku, &ENGINE_ID)[..16]);
        }
        let inner = Arc::new(Inner {
            security,
            engine_id: ENGINE_ID.to_vec(),
            boots: AtomicU32::new(7),
            epoch: Instant::now(),
            mib,
            knobs: knobs.clone(),
            auth_key,
            priv_key,
            salt: AtomicU64::new(0x1122_3344_5566_7788),
        });
        let worker = inner.clone();
        let task = tokio::spawn(async move {
            let other = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let mut buffer = vec![0u8; 65_536];
            loop {
                let Ok((length, from)) = socket.recv_from(&mut buffer).await else {
                    return;
                };
                worker.knobs.requests.fetch_add(1, SeqCst);
                if worker.knobs.drop_all.load(SeqCst) {
                    continue;
                }
                if worker.knobs.drop_next.load(SeqCst) > 0 {
                    worker.knobs.drop_next.fetch_sub(1, SeqCst);
                    continue;
                }
                let Some(mut reply) = worker.handle(&buffer[..length]) else {
                    continue;
                };
                reply.extend(vec![0u8; worker.knobs.pad_bytes.load(SeqCst)]);
                let pad_to = worker.knobs.pad_to.load(SeqCst);
                if reply.len() < pad_to {
                    reply.resize(pad_to, 0);
                }
                if worker.knobs.other_source.load(SeqCst) {
                    let _ = other.send_to(&reply, from).await;
                } else {
                    let _ = socket.send_to(&reply, from).await;
                }
            }
        });
        Self {
            addr,
            knobs,
            inner,
            task,
        }
    }

    /// O agente "reiniciou": `engineBoots` sobe e o tempo recomeca.
    pub fn reboot(&self) {
        self.inner.boots.fetch_add(1, SeqCst);
    }
}

impl Inner {
    fn engine_time(&self) -> u32 {
        let base = 1000 + self.epoch.elapsed().as_secs() as i64 + self.knobs.time_skew.load(SeqCst);
        base.clamp(0, i64::from(i32::MAX)) as u32
    }

    fn next_oid(&self, from: &Oid) -> (Oid, Value) {
        if self.knobs.loop_mode.load(SeqCst) {
            return (from.clone(), Value::Integer(0));
        }
        self.mib
            .range((
                std::ops::Bound::Excluded(from.clone()),
                std::ops::Bound::Unbounded,
            ))
            .next()
            .map(|(oid, value)| (oid.clone(), value.clone()))
            .unwrap_or_else(|| (from.clone(), Value::EndOfMibView))
    }

    fn answer(&self, request: &Pdu) -> Pdu {
        let mut varbinds = Vec::new();
        match request.kind {
            PduKind::Get => {
                for asked in &request.varbinds {
                    let value = self
                        .mib
                        .get(&asked.oid)
                        .cloned()
                        .unwrap_or(Value::NoSuchInstance);
                    varbinds.push(VarBind {
                        oid: asked.oid.clone(),
                        value,
                    });
                }
            }
            PduKind::GetNext => {
                for asked in &request.varbinds {
                    let (oid, value) = self.next_oid(&asked.oid);
                    varbinds.push(VarBind { oid, value });
                }
            }
            _ => {
                let mut cursors: Vec<Oid> =
                    request.varbinds.iter().map(|vb| vb.oid.clone()).collect();
                let mut done = vec![false; cursors.len()];
                for _ in 0..request.third.max(0) {
                    for (index, cursor) in cursors.iter_mut().enumerate() {
                        if done[index] {
                            continue;
                        }
                        let (oid, value) = self.next_oid(cursor);
                        done[index] = value == Value::EndOfMibView;
                        *cursor = oid.clone();
                        varbinds.push(VarBind { oid, value });
                    }
                }
            }
        }
        let skew = i32::from(self.knobs.bad_request_id.load(SeqCst));
        Pdu {
            kind: PduKind::Response,
            request_id: request.request_id.wrapping_add(skew),
            second: 0,
            third: 0,
            varbinds,
        }
    }

    fn handle(&self, datagram: &[u8]) -> Option<Vec<u8>> {
        match &self.security {
            Security::V2c(community) => {
                let (got, request) = pdu::decode_v2c(datagram).ok()?;
                if got != community.as_bytes() {
                    return None;
                }
                let mut sent = community.clone().into_bytes();
                if self.knobs.bad_community.load(SeqCst) {
                    sent.push(b'x');
                }
                Some(pdu::encode_v2c(&sent, &self.answer(&request)))
            }
            Security::V3(config) => self.handle_v3(config, datagram),
        }
    }

    fn report(
        &self,
        msg_id: i32,
        which: u32,
        authenticated: bool,
        config: Option<&V3Config>,
    ) -> Vec<u8> {
        let counter = Oid::parse(&format!("1.3.6.1.6.3.15.1.1.{which}.0")).unwrap();
        let pdu = Pdu {
            kind: PduKind::Report,
            request_id: 0,
            second: 0,
            third: 0,
            varbinds: vec![VarBind {
                oid: counter,
                value: Value::Counter32(1),
            }],
        };
        let scoped = ScopedPdu {
            context_engine_id: self.engine_id.clone(),
            context_name: Vec::new(),
            pdu,
        };
        let flags = if authenticated { FLAG_AUTH } else { 0 };
        self.pack(
            msg_id,
            flags,
            &scoped,
            config.map_or(&[][..], |c| c.user.as_bytes()),
            authenticated,
            false,
        )
    }

    /// Report SEM autenticacao com engine/boots/tempo escolhidos pelo "atacante".
    fn forged_report(
        &self,
        msg_id: i32,
        which: u32,
        engine: &[u8],
        boots: u32,
        time: u32,
    ) -> Vec<u8> {
        let counter = Oid::parse(&format!("1.3.6.1.6.3.15.1.1.{which}.0")).unwrap();
        let pdu = Pdu {
            kind: PduKind::Report,
            request_id: 0,
            second: 0,
            third: 0,
            varbinds: vec![VarBind {
                oid: counter,
                value: Value::Counter32(1),
            }],
        };
        let scoped = ScopedPdu {
            context_engine_id: engine.to_vec(),
            context_name: Vec::new(),
            pdu,
        };
        let usm_params = UsmParams {
            engine_id: engine.to_vec(),
            boots,
            time,
            ..UsmParams::default()
        };
        let header = V3Header {
            msg_id,
            max_size: 65_000,
            flags: 0,
        };
        pdu::encode_v3(&header, &usm_params, &scoped.encode()).0
    }

    fn pack(
        &self,
        msg_id: i32,
        flags: u8,
        scoped: &ScopedPdu,
        user: &[u8],
        sign: bool,
        encrypt: bool,
    ) -> Vec<u8> {
        let mut time = i64::from(self.engine_time());
        if scoped.pdu.kind == PduKind::Response {
            time = (time + self.knobs.reply_skew.load(SeqCst)).clamp(0, i64::from(i32::MAX));
        }
        let mut boots = i64::from(self.boots.load(SeqCst));
        if scoped.pdu.kind == PduKind::Response {
            boots += self.knobs.reply_boots_delta.load(SeqCst);
        }
        let (boots, time) = (boots.max(0) as u32, time as u32);
        let Security::V3(config) = &self.security else {
            unreachable!()
        };
        let mut usm_params = UsmParams {
            engine_id: if self.knobs.claim_other_engine.load(SeqCst) {
                OTHER_ENGINE_ID.to_vec()
            } else {
                self.engine_id.clone()
            },
            boots,
            time,
            user: if self.knobs.reply_user.load(SeqCst) {
                b"outro-usuario".to_vec()
            } else {
                user.to_vec()
            },
            auth: Vec::new(),
            privacy: Vec::new(),
        };
        let data = if encrypt {
            let salt = self.salt.fetch_add(1, SeqCst).to_be_bytes();
            let mut body = scoped.encode();
            usm::cfb128_encrypt(
                &self.priv_key,
                &usm::privacy_iv(boots, time, &salt),
                &mut body,
            );
            usm_params.privacy = salt.to_vec();
            ber::encode_octets(&body)
        } else {
            scoped.encode()
        };
        if sign {
            usm_params.auth = vec![0; config.proto.mac_len()];
        }
        let header = V3Header {
            msg_id,
            max_size: 65_000,
            flags,
        };
        let (mut out, offset) = pdu::encode_v3(&header, &usm_params, &data);
        if sign {
            let mut mac = usm::mac(config.proto, &self.auth_key, &out);
            if self.knobs.bad_mac.load(SeqCst) {
                mac[0] ^= 0x01;
            }
            out[offset..offset + mac.len()].copy_from_slice(&mac);
        }
        out
    }

    fn handle_v3(&self, config: &V3Config, datagram: &[u8]) -> Option<Vec<u8>> {
        let message = pdu::decode_v3(datagram).ok()?;
        let msg_id = message.header.msg_id;
        let flags = message.header.flags;
        if message.usm.engine_id.is_empty() || message.usm.engine_id != self.engine_id {
            return Some(self.report(msg_id, 4, false, None)); // unknownEngineIDs
        }
        match self.knobs.forge.load(SeqCst) {
            1 => return Some(self.forged_report(msg_id, 2, &self.engine_id, 99, 50_000)),
            2 => return Some(self.forged_report(msg_id, 4, &OTHER_ENGINE_ID, 1, 1)),
            _ => {}
        }
        if message.usm.user != config.user.as_bytes() {
            return Some(self.report(msg_id, 3, false, None));
        }
        let expected = match config.level {
            SecurityLevel::NoAuthNoPriv => 0,
            SecurityLevel::AuthNoPriv => FLAG_AUTH,
            SecurityLevel::AuthPriv => FLAG_AUTH | FLAG_PRIV,
        };
        if flags & (FLAG_AUTH | FLAG_PRIV) != expected {
            return Some(self.report(msg_id, 1, false, None));
        }
        if flags & FLAG_AUTH != 0 && self.knobs.always_resync.load(SeqCst) {
            return Some(self.report(msg_id, 2, true, Some(config)));
        }
        if flags & FLAG_AUTH != 0 {
            let mut zeroed = datagram.to_vec();
            zeroed[message.auth_range.clone()].fill(0);
            let mac = usm::mac(config.proto, &self.auth_key, &zeroed);
            if !usm::ct_eq(&mac, &datagram[message.auth_range.clone()]) {
                return Some(self.report(msg_id, 5, false, None));
            }
            let (boots, time) = (self.boots.load(SeqCst), i64::from(self.engine_time()));
            let outside =
                message.usm.boots != boots || (i64::from(message.usm.time) - time).abs() > 150;
            if outside {
                return Some(self.report(msg_id, 2, true, Some(config)));
            }
        }
        let scoped = match message.data {
            MsgData::Plain(scoped) => scoped,
            MsgData::Encrypted(mut body) => {
                let salt: [u8; 8] = message.usm.privacy.as_slice().try_into().ok()?;
                usm::cfb128_decrypt(
                    &self.priv_key,
                    &usm::privacy_iv(message.usm.boots, message.usm.time, &salt),
                    &mut body,
                );
                match ScopedPdu::decode(&body) {
                    Ok(scoped) => scoped,
                    Err(_) => return Some(self.report(msg_id, 6, false, None)),
                }
            }
        };
        let response = ScopedPdu {
            context_engine_id: self.engine_id.clone(),
            context_name: Vec::new(),
            pdu: self.answer(&scoped.pdu),
        };
        if self.knobs.downgrade.load(SeqCst) {
            return Some(self.pack(msg_id, 0, &response, config.user.as_bytes(), false, false));
        }
        if self.knobs.downgrade_privacy.load(SeqCst) {
            // autenticada (MAC correto) mas SEM cifrar: o atacante/agente defeituoso tira so a privacidade
            let user = config.user.as_bytes();
            return Some(self.pack(msg_id, FLAG_AUTH, &response, user, true, false));
        }
        Some(self.pack(
            msg_id,
            flags & (FLAG_AUTH | FLAG_PRIV),
            &response,
            config.user.as_bytes(),
            flags & FLAG_AUTH != 0,
            flags & FLAG_PRIV != 0,
        ))
    }
}

/// MIB de laboratorio: mesmos valores de `docs/desenvolvimento/lab-sim/fixtures/snmp`.
pub fn lab_mib() -> BTreeMap<Oid, Value> {
    let text = |s: &str| Value::OctetString(s.as_bytes().to_vec());
    let mut mib = BTreeMap::new();
    mib.insert(
        oid("1.3.6.1.2.1.1.1.0"),
        text("SIMULADOR TARANTULA (sintetico) - Cisco IOS XE 17.09.04a (simulado)"),
    );
    mib.insert(
        oid("1.3.6.1.2.1.1.2.0"),
        Value::Oid(oid("1.3.6.1.4.1.9.1.2290")),
    );
    mib.insert(oid("1.3.6.1.2.1.1.3.0"), Value::TimeTicks(123_456));
    mib.insert(oid("1.3.6.1.2.1.1.5.0"), text("SIM-IOS-01"));
    for (index, (descr, admin, oper)) in [
        ("GigabitEthernet0/0/0", 1, 1),
        ("GigabitEthernet0/0/1", 2, 2),
        ("GigabitEthernet0/0/2", 1, 1),
    ]
    .into_iter()
    .enumerate()
    {
        let index = index + 1;
        mib.insert(oid(&format!("1.3.6.1.2.1.2.2.1.2.{index}")), text(descr));
        mib.insert(
            oid(&format!("1.3.6.1.2.1.2.2.1.7.{index}")),
            Value::Integer(admin),
        );
        mib.insert(
            oid(&format!("1.3.6.1.2.1.2.2.1.8.{index}")),
            Value::Integer(oper),
        );
        mib.insert(
            oid(&format!("1.3.6.1.2.1.31.1.1.1.1.{index}")),
            text(&format!("Gi0/0/{}", index - 1)),
        );
    }
    for (key, chassis, port, name) in [
        (
            "1.1.1",
            &[0x00u8, 0x00, 0x5e, 0x00, 0x53, 0x99][..],
            "Gi0/1",
            "SIM-CORE-01",
        ),
        (
            "1.3.1",
            &[0x00, 0x00, 0x5e, 0x00, 0x54, 0x00],
            "eth1",
            "SIM-SRV-01",
        ),
    ] {
        mib.insert(
            oid(&format!("1.0.8802.1.1.2.1.4.1.1.5.{key}")),
            Value::OctetString(chassis.to_vec()),
        );
        mib.insert(oid(&format!("1.0.8802.1.1.2.1.4.1.1.7.{key}")), text(port));
        mib.insert(oid(&format!("1.0.8802.1.1.2.1.4.1.1.9.{key}")), text(name));
    }
    mib
}

/// MIB com `count` linhas numa coluna (para walk longo).
pub fn long_mib(count: u32) -> BTreeMap<Oid, Value> {
    (1..=count)
        .map(|n| {
            (
                oid(&format!("1.3.6.1.4.1.99999.1.{n}")),
                Value::Integer(i64::from(n)),
            )
        })
        .collect()
}
