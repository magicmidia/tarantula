//! Cliente SNMP de LEITURA sobre UDP (tokio): GET, GETNEXT e GETBULK em v2c (perfil legado) e v3/USM.
//!
//! Garantias (a resposta do equipamento e dado hostil):
//! * so aceita datagramas do endereco E porta alvo; qualquer outro e descartado em silencio;
//! * `msgID` e `request-id` aleatorios por pedido e conferidos na resposta (divergente = descartado);
//! * datagrama acima do limite = erro (`ResponseTooLarge`), nunca truncado nem alocado a mais;
//! * timeout por tentativa, retentativas finitas; o tempo total e `(retries + 1) * timeout`;
//! * v3: resposta autenticada so vale com MAC correto (tempo constante) e dentro da janela de
//!   150 s; nivel de seguranca da resposta nunca e menor que o pedido (sem rebaixamento);
//! * nada de segredo em `Debug`/erro; nenhuma escrita (so GET/GETNEXT/GETBULK existem aqui).

use std::{fmt, net::SocketAddr, time::Duration};

use ring::rand::{SecureRandom, SystemRandom};
use tokio::{
    net::UdpSocket,
    time::{Instant, timeout_at},
};
use zeroize::Zeroizing;

use super::{
    ber::Oid,
    pdu::{
        self, FLAG_AUTH, FLAG_PRIV, FLAG_REPORTABLE, MAX_ENGINE_ID, MsgData, Pdu, PduKind,
        ScopedPdu, UsmParams, V3Header, Value, VarBind,
    },
    usm::{self, Localized, SecurityLevel, UsmCredentials, Window},
};

pub const MIN_DATAGRAM: usize = 484;
pub const MAX_DATAGRAM: usize = super::ber::MAX_TLV_LEN;
/// Teto absoluto de max-repetitions por pedido.
pub const MAX_REPETITIONS_CEILING: u32 = 100;
/// Teto de OIDs por pedido.
pub const MAX_OIDS_PER_REQUEST: usize = 16;
/// Reajustes de tempo/engine por pedido (uma resposta de "fora da janela" ou "engine desconhecido").
const MAX_RESYNC: usize = 2;
/// Teto da espera por tentativa (evita `Instant + Duration::MAX`).
pub const MAX_TIMEOUT: Duration = Duration::from_secs(60);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SnmpError {
    /// Perfil recusado pela politica (v2c ou v3 de baixa seguranca sem opt-in).
    Denied(&'static str),
    InvalidRequest(&'static str),
    Timeout,
    Io(&'static str),
    ResponseTooLarge,
    /// `error-status` diferente de zero (`tooBig`, `noSuchName`, `authorizationError`...).
    Agent {
        status: i32,
        index: i32,
    },
    BadResponse(&'static str),
    UnsupportedSecurityLevel,
    UnknownUserName,
    UnknownEngineId,
    WrongDigest,
    DecryptionError,
    NotInTimeWindow,
    /// B7: o engine ID visto difere do FIXADO para o ativo (equipamento trocado ou impostor). Falha fechada, ANTES de
    /// qualquer mensagem autenticada: a credencial nao e usada contra ele.
    EngineIdChanged,
}

impl fmt::Display for SnmpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Denied(why) => write!(f, "snmp_denied:{why}"),
            Self::InvalidRequest(why) => write!(f, "snmp_invalid_request:{why}"),
            Self::Timeout => f.write_str("snmp_timeout"),
            Self::Io(why) => write!(f, "snmp_io:{why}"),
            Self::ResponseTooLarge => f.write_str("snmp_response_too_large"),
            Self::Agent { status, index } => write!(f, "snmp_agent_error:{status}@{index}"),
            Self::BadResponse(why) => write!(f, "snmp_bad_response:{why}"),
            Self::UnsupportedSecurityLevel => f.write_str("usm_unsupported_security_level"),
            Self::UnknownUserName => f.write_str("usm_unknown_user_name"),
            Self::UnknownEngineId => f.write_str("usm_unknown_engine_id"),
            Self::WrongDigest => f.write_str("usm_wrong_digest"),
            Self::DecryptionError => f.write_str("usm_decryption_error"),
            Self::NotInTimeWindow => f.write_str("usm_not_in_time_window"),
            Self::EngineIdChanged => f.write_str("snmp_engine_id_changed"),
        }
    }
}

impl std::error::Error for SnmpError {}

/// O que o chamador autoriza. TUDO desligado por padrao: v2c e legado; authNoPriv e noAuthNoPriv
/// sao de baixa seguranca. So authPriv (v3) passa sem opt-in explicito.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Policy {
    pub allow_v2c: bool,
    pub allow_v3_auth_no_priv: bool,
    pub allow_v3_no_auth_no_priv: bool,
}

pub enum Profile {
    V2c { community: Zeroizing<Vec<u8>> },
    V3(UsmCredentials),
}

impl Profile {
    pub fn v2c(community: &str) -> Result<Self, SnmpError> {
        if community.is_empty() || community.len() > 255 {
            return Err(SnmpError::InvalidRequest("community"));
        }
        Ok(Self::V2c {
            community: Zeroizing::new(community.as_bytes().to_vec()),
        })
    }

    fn check(&self, policy: &Policy) -> Result<(), SnmpError> {
        match self {
            Self::V2c { .. } if !policy.allow_v2c => Err(SnmpError::Denied("v2c_legacy_disabled")),
            Self::V3(credentials) => match credentials.level() {
                SecurityLevel::AuthPriv => Ok(()),
                SecurityLevel::AuthNoPriv if !policy.allow_v3_auth_no_priv => {
                    Err(SnmpError::Denied("v3_auth_no_priv_disabled"))
                }
                SecurityLevel::NoAuthNoPriv if !policy.allow_v3_no_auth_no_priv => {
                    Err(SnmpError::Denied("v3_no_auth_no_priv_disabled"))
                }
                _ => Ok(()),
            },
            Self::V2c { .. } => Ok(()),
        }
    }
}

impl fmt::Debug for Profile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::V2c { .. } => f.write_str("Profile::V2c"),
            Self::V3(credentials) => write!(f, "Profile::V3({credentials:?})"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Espera por tentativa.
    pub timeout: Duration,
    /// Retransmissoes depois da primeira tentativa.
    pub retries: u32,
    /// Maior datagrama de resposta aceito (e anunciado como `msgMaxSize`).
    pub max_datagram: usize,
    /// Teto de max-repetitions aceito em `get_bulk`.
    pub max_repetitions: u32,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(3),
            retries: 2,
            max_datagram: 16_384,
            max_repetitions: 25,
        }
    }
}

struct V3State {
    engine_id: Vec<u8>,
    boots: u32,
    time: u32,
    synced: Instant,
    keys: Localized,
    /// Engine confirmado por uma resposta autenticada (ou de dados em noAuthNoPriv): a partir
    /// daqui nenhum Report sem MAC o troca.
    pinned: bool,
}

impl V3State {
    /// Nossa nocao do tempo do motor remoto agora.
    fn now_time(&self) -> u32 {
        let elapsed = u32::try_from(self.synced.elapsed().as_secs()).unwrap_or(u32::MAX);
        self.time.saturating_add(elapsed).min(i32::MAX as u32)
    }
}

pub struct SnmpClient {
    socket: UdpSocket,
    target: SocketAddr,
    profile: Profile,
    limits: Limits,
    rng: SystemRandom,
    v3: Option<V3State>,
    /// B7: o engine ID fixado para o ativo (`None`: ainda nao ha; o primeiro autenticado sera aprendido pelo chamador).
    expected_engine: Option<Vec<u8>>,
    /// O engine que divergiu do fixado (para o chamador relatar a mudanca ao SERVER).
    refused_engine: Option<Vec<u8>>,
}

enum Step<T> {
    Ignore,
    Done(T),
    Fail(SnmpError),
}

/// Resultado de interpretar um datagrama v3 valido para o pedido em curso.
enum Outcome {
    Pdu(Pdu),
    /// Reajustar engine/boots/tempo e repetir o pedido.
    Adopt {
        engine_id: Vec<u8>,
        boots: u32,
        time: u32,
    },
}

impl SnmpClient {
    pub async fn connect(
        target: SocketAddr,
        profile: Profile,
        policy: Policy,
        mut limits: Limits,
    ) -> Result<Self, SnmpError> {
        profile.check(&policy)?;
        limits.max_datagram = limits.max_datagram.clamp(MIN_DATAGRAM, MAX_DATAGRAM);
        limits.max_repetitions = limits.max_repetitions.clamp(1, MAX_REPETITIONS_CEILING);
        limits.retries = limits.retries.min(5);
        limits.timeout = limits.timeout.min(MAX_TIMEOUT);
        if limits.timeout.is_zero() {
            return Err(SnmpError::InvalidRequest("timeout"));
        }
        let local: SocketAddr = if target.is_ipv4() {
            ([0, 0, 0, 0], 0).into()
        } else {
            ([0u16; 8], 0).into()
        };
        let socket = UdpSocket::bind(local)
            .await
            .map_err(|_| SnmpError::Io("bind"))?;
        Ok(Self {
            socket,
            target,
            profile,
            limits,
            rng: SystemRandom::new(),
            v3: None,
            expected_engine: None,
            refused_engine: None,
        })
    }

    /// B7: fixa o engine ID esperado do ativo (v3). Um engine diferente em qualquer momento e `EngineIdChanged` e nenhuma
    /// mensagem autenticada sai para ele. Chamar antes do primeiro pedido; so vale em v3.
    pub fn expect_engine_id(&mut self, engine_id: Option<Vec<u8>>) {
        self.expected_engine = engine_id;
    }

    /// B7: o engine ID so depois de uma resposta AUTENTICADA (a descoberta, RFC 3414 §4, nao e): e o que o chamador pode
    /// aprender como primeiro contato (TOFU). `None` em v2c ou antes de uma resposta com MAC valido.
    pub fn confirmed_engine_id(&self) -> Option<&[u8]> {
        // noAuthNoPriv marca `pinned` ao aceitar dado sem MAC: nao e autenticacao, entao nunca confirma um engine.
        let authenticated = matches!(&self.profile, Profile::V3(credentials) if credentials.level() != SecurityLevel::NoAuthNoPriv);
        self.v3
            .as_ref()
            .filter(|state| state.pinned && authenticated)
            .map(|state| state.engine_id.as_slice())
    }

    /// B7: depois de `EngineIdChanged`, o engine ID que o equipamento apresentou (nao autenticado), para relatar a mudanca.
    pub fn refused_engine_id(&self) -> Option<&[u8]> {
        self.refused_engine.as_deref()
    }

    pub fn limits(&self) -> &Limits {
        &self.limits
    }

    /// Engine ID do agente (v3), `None` em v2c ou antes do primeiro pedido. Depois da primeira
    /// resposta autenticada o engine fica FIXO na sessao; o chamador deve guardar/comparar este
    /// valor por ativo (a descoberta e nao autenticada, RFC 3414; ver agent-snmp.md).
    pub fn engine_id(&self) -> Option<&[u8]> {
        self.v3.as_ref().map(|state| state.engine_id.as_slice())
    }

    pub async fn get(&mut self, oids: &[Oid]) -> Result<Vec<VarBind>, SnmpError> {
        check_oids(oids)?;
        let response = self.request(PduKind::Get, 0, oids).await?;
        if response.varbinds.len() != oids.len()
            || response
                .varbinds
                .iter()
                .zip(oids)
                .any(|(got, asked)| &got.oid != asked)
        {
            return Err(SnmpError::BadResponse("get_oid_mismatch"));
        }
        Ok(response.varbinds)
    }

    pub async fn get_next(&mut self, oids: &[Oid]) -> Result<Vec<VarBind>, SnmpError> {
        check_oids(oids)?;
        let response = self.request(PduKind::GetNext, 0, oids).await?;
        if response.varbinds.len() != oids.len() {
            return Err(SnmpError::BadResponse("getnext_count"));
        }
        for (got, asked) in response.varbinds.iter().zip(oids) {
            if got.value != Value::EndOfMibView && got.oid <= *asked {
                return Err(SnmpError::BadResponse("getnext_not_increasing"));
            }
        }
        Ok(response.varbinds)
    }

    /// GETBULK com non-repeaters = 0 (todos os OIDs sao repetidores).
    pub async fn get_bulk(
        &mut self,
        oids: &[Oid],
        max_repetitions: u32,
    ) -> Result<Vec<VarBind>, SnmpError> {
        check_oids(oids)?;
        if max_repetitions == 0 || max_repetitions > self.limits.max_repetitions {
            return Err(SnmpError::InvalidRequest("max_repetitions"));
        }
        let response = self
            .request(PduKind::GetBulk, max_repetitions, oids)
            .await?;
        let ceiling = oids.len().saturating_mul(max_repetitions as usize);
        if response.varbinds.len() > ceiling {
            return Err(SnmpError::BadResponse("getbulk_too_many"));
        }
        Ok(response.varbinds)
    }

    async fn request(
        &mut self,
        kind: PduKind,
        max_repetitions: u32,
        oids: &[Oid],
    ) -> Result<Pdu, SnmpError> {
        let response = match self.profile {
            Profile::V2c { .. } => self.request_v2c(kind, max_repetitions, oids).await?,
            Profile::V3(_) => self.request_v3(kind, max_repetitions, oids).await?,
        };
        if response.second != 0 {
            return Err(SnmpError::Agent {
                status: response.second,
                index: response.third,
            });
        }
        Ok(response)
    }

    fn random_id(&self) -> Result<i32, SnmpError> {
        let mut bytes = [0u8; 4];
        self.rng
            .fill(&mut bytes)
            .map_err(|_| SnmpError::Io("rng"))?;
        Ok((u32::from_be_bytes(bytes) & 0x7FFF_FFFF) as i32)
    }

    fn build_pdu(
        &self,
        kind: PduKind,
        max_repetitions: u32,
        oids: &[Oid],
    ) -> Result<Pdu, SnmpError> {
        let request_id = self.random_id()?;
        Ok(match kind {
            PduKind::GetBulk => Pdu::bulk(request_id, max_repetitions as i32, oids),
            other => Pdu::request(other, request_id, oids),
        })
    }

    // ---------------------------------------------------------------------------------------
    // v2c
    // ---------------------------------------------------------------------------------------

    async fn request_v2c(
        &mut self,
        kind: PduKind,
        max_repetitions: u32,
        oids: &[Oid],
    ) -> Result<Pdu, SnmpError> {
        let Profile::V2c { community } = &self.profile else {
            return Err(SnmpError::InvalidRequest("profile"));
        };
        let request = self.build_pdu(kind, max_repetitions, oids)?;
        let datagram = pdu::encode_v2c(community, &request);
        let expected_id = request.request_id;
        exchange(
            &self.socket,
            self.target,
            &self.limits,
            &datagram,
            |bytes| {
                let Ok((got_community, response)) = pdu::decode_v2c(bytes) else {
                    return Step::Ignore;
                };
                let same_community = usm::ct_eq(&got_community, community);
                if same_community
                    && response.kind == PduKind::Response
                    && response.request_id == expected_id
                {
                    Step::Done(response)
                } else {
                    Step::Ignore
                }
            },
        )
        .await
    }

    // ---------------------------------------------------------------------------------------
    // v3
    // ---------------------------------------------------------------------------------------

    async fn request_v3(
        &mut self,
        kind: PduKind,
        max_repetitions: u32,
        oids: &[Oid],
    ) -> Result<Pdu, SnmpError> {
        for _ in 0..=MAX_RESYNC {
            if self.v3.is_none() {
                self.discover().await?;
            }
            let request = self.build_pdu(kind, max_repetitions, oids)?;
            let msg_id = self.random_id()?;
            let datagram = self.encode_v3_request(msg_id, &request)?;
            let outcome = {
                let Profile::V3(credentials) = &self.profile else {
                    return Err(SnmpError::InvalidRequest("profile"));
                };
                let Some(state) = self.v3.as_mut() else {
                    return Err(SnmpError::InvalidRequest("state"));
                };
                let expected = Expected {
                    msg_id,
                    request_id: request.request_id,
                };
                exchange(
                    &self.socket,
                    self.target,
                    &self.limits,
                    &datagram,
                    |bytes| interpret_v3(bytes, &expected, credentials, state),
                )
                .await?
            };
            match outcome {
                Outcome::Pdu(response) => return Ok(response),
                Outcome::Adopt {
                    engine_id,
                    boots,
                    time,
                } => self.adopt(engine_id, boots, time)?,
            }
        }
        Err(SnmpError::NotInTimeWindow)
    }

    fn adopt(&mut self, engine_id: Vec<u8>, boots: u32, time: u32) -> Result<(), SnmpError> {
        if self
            .expected_engine
            .as_deref()
            .is_some_and(|expected| expected != engine_id)
        {
            self.refused_engine = Some(engine_id);
            return Err(SnmpError::EngineIdChanged);
        }
        let Profile::V3(credentials) = &self.profile else {
            return Ok(());
        };
        let (keys, pinned) = match self.v3.take() {
            Some(state) if state.engine_id == engine_id => (state.keys, state.pinned),
            _ => (credentials.localize(&engine_id), false),
        };
        self.v3 = Some(V3State {
            engine_id,
            boots,
            time,
            synced: Instant::now(),
            keys,
            pinned,
        });
        Ok(())
    }
    /// RFC 3414 §4: pedido sem autenticacao e sem engine ID; o agente responde com Report e o seu
    /// engine ID, `engineBoots` e `engineTime`. Esses valores NAO autenticados so servem de ponto
    /// de partida: cada resposta posterior precisa de MAC valido e janela de tempo.
    async fn discover(&mut self) -> Result<(), SnmpError> {
        let Profile::V3(credentials) = &self.profile else {
            return Err(SnmpError::InvalidRequest("profile"));
        };
        let request = Pdu::request(PduKind::Get, self.random_id()?, &[]);
        let msg_id = self.random_id()?;
        let scoped = ScopedPdu {
            context_engine_id: Vec::new(),
            context_name: Vec::new(),
            pdu: request,
        };
        let header = V3Header {
            msg_id,
            max_size: self.limits.max_datagram as i32,
            flags: FLAG_REPORTABLE,
        };
        let (datagram, _) = pdu::encode_v3(&header, &UsmParams::default(), &scoped.encode());
        let found = exchange(&self.socket, self.target, &self.limits, &datagram, |bytes| {
            let Ok(message) = pdu::decode_v3(bytes) else { return Step::Ignore };
            let acceptable = message.header.msg_id == msg_id
                && message.header.flags & (FLAG_AUTH | FLAG_PRIV) == 0
                && (1..=MAX_ENGINE_ID).contains(&message.usm.engine_id.len())
                && message.usm.boots != usm::MAX_ENGINE_BOOTS
                && matches!(&message.data, MsgData::Plain(scoped) if scoped.pdu.kind == PduKind::Report);
            if acceptable {
                Step::Done((message.usm.engine_id, message.usm.boots, message.usm.time))
            } else {
                Step::Ignore
            }
        })
        .await?;
        if self
            .expected_engine
            .as_deref()
            .is_some_and(|expected| expected != found.0)
        {
            self.refused_engine = Some(found.0);
            return Err(SnmpError::EngineIdChanged);
        }
        let keys = credentials.localize(&found.0);
        self.v3 = Some(V3State {
            engine_id: found.0,
            boots: found.1,
            time: found.2,
            synced: Instant::now(),
            keys,
            pinned: false,
        });
        Ok(())
    }

    fn encode_v3_request(&self, msg_id: i32, request: &Pdu) -> Result<Vec<u8>, SnmpError> {
        let Profile::V3(credentials) = &self.profile else {
            return Err(SnmpError::InvalidRequest("profile"));
        };
        let Some(state) = &self.v3 else {
            return Err(SnmpError::InvalidRequest("state"));
        };
        let level = credentials.level();
        let (boots, time) = (state.boots, state.now_time());
        let scoped = ScopedPdu {
            context_engine_id: state.engine_id.clone(),
            context_name: Vec::new(),
            pdu: request.clone(),
        };
        let mut usm = UsmParams {
            engine_id: state.engine_id.clone(),
            boots,
            time,
            user: credentials.user.clone(),
            auth: Vec::new(),
            privacy: Vec::new(),
        };
        let msg_data = if level == SecurityLevel::AuthPriv {
            let key = state
                .keys
                .privacy_key()
                .ok_or(SnmpError::InvalidRequest("priv_key"))?;
            let mut salt = [0u8; 8];
            self.rng.fill(&mut salt).map_err(|_| SnmpError::Io("rng"))?;
            let mut cipher_text = scoped.encode();
            usm::cfb128_encrypt(key, &usm::privacy_iv(boots, time, &salt), &mut cipher_text);
            usm.privacy = salt.to_vec();
            super::ber::encode_octets(&cipher_text)
        } else {
            scoped.encode()
        };
        if let Some(proto) = credentials.proto() {
            usm.auth = vec![0; proto.mac_len()];
        }
        let header = V3Header {
            msg_id,
            max_size: self.limits.max_datagram as i32,
            flags: level.flags() | FLAG_REPORTABLE,
        };
        let (mut datagram, offset) = pdu::encode_v3(&header, &usm, &msg_data);
        if let Some(mac) = state.keys.sign(&datagram) {
            datagram[offset..offset + mac.len()].copy_from_slice(&mac);
        }
        Ok(datagram)
    }
}

struct Expected {
    msg_id: i32,
    request_id: i32,
}

/// Interpreta um datagrama v3 do alvo. Retorna `Ignore` para tudo que nao seja resposta
/// autentica do pedido em curso (lixo, outro `msgID`, MAC invalido, rebaixamento de nivel).
fn interpret_v3(
    bytes: &[u8],
    expected: &Expected,
    credentials: &UsmCredentials,
    state: &mut V3State,
) -> Step<Outcome> {
    let Ok(message) = pdu::decode_v3(bytes) else {
        return Step::Ignore;
    };
    if message.header.msg_id != expected.msg_id {
        return Step::Ignore;
    }
    let authenticated = message.header.flags & FLAG_AUTH != 0;
    let encrypted = message.header.flags & FLAG_PRIV != 0;

    if !authenticated {
        // So Report sem protecao e aceito sem MAC; e apenas diagnostico, nunca dado.
        if encrypted {
            return Step::Ignore;
        }
        let MsgData::Plain(scoped) = &message.data else {
            return Step::Ignore;
        };
        if scoped.pdu.kind != PduKind::Report {
            // resposta de dados sem autenticacao: so vale se NAO exigimos autenticacao
            return if credentials.level() == SecurityLevel::NoAuthNoPriv
                && scoped.pdu.kind == PduKind::Response
                && scoped.pdu.request_id == expected.request_id
                && message.usm.engine_id == state.engine_id
                && message.usm.user == credentials.user
            {
                state.pinned = true;
                Step::Done(Outcome::Pdu(scoped.pdu.clone()))
            } else {
                Step::Ignore
            };
        }
        return match classify_report(&scoped.pdu) {
            // Ate a primeira resposta autenticada o engine ainda pode ser trocado (RFC 3414 §4);
            // depois, um Report sem MAC com outro engine e so erro.
            Some(Report::UnknownEngineIds)
                if !state.pinned
                    && (1..=MAX_ENGINE_ID).contains(&message.usm.engine_id.len())
                    && message.usm.engine_id != state.engine_id =>
            {
                Step::Done(Outcome::Adopt {
                    engine_id: message.usm.engine_id,
                    boots: message.usm.boots,
                    time: message.usm.time,
                })
            }
            Some(Report::UnknownEngineIds) => Step::Fail(SnmpError::UnknownEngineId),
            // Sem MAC o tempo do Report nao e confiavel: espera o Report autenticado.
            Some(Report::NotInTimeWindow) => Step::Ignore,
            Some(Report::UnsupportedSecLevel) => Step::Fail(SnmpError::UnsupportedSecurityLevel),
            Some(Report::UnknownUserName) => Step::Fail(SnmpError::UnknownUserName),
            Some(Report::WrongDigest) => Step::Fail(SnmpError::WrongDigest),
            Some(Report::DecryptionError) => Step::Fail(SnmpError::DecryptionError),
            None => Step::Ignore,
        };
    }

    // Autenticada: exige que tenhamos pedido autenticacao, o mesmo engine e MAC correto.
    if credentials.level() == SecurityLevel::NoAuthNoPriv
        || message.usm.engine_id != state.engine_id
        || message.usm.user != credentials.user
        || !state.keys.verify(bytes, &message.auth_range)
    {
        return Step::Ignore;
    }
    state.pinned = true; // MAC valido com a chave localizada para este engine
    // Janela de tempo (RFC 3414 3.2 passo 7) so para mensagem autenticada.
    let window = usm::check_window(
        state.boots,
        state.now_time(),
        message.usm.boots,
        message.usm.time,
    );
    let adopt = Outcome::Adopt {
        engine_id: message.usm.engine_id.clone(),
        boots: message.usm.boots,
        time: message.usm.time,
    };

    let scoped = match message.data {
        MsgData::Plain(scoped) => {
            // Report autenticado vem em texto claro mesmo para authPriv (notInTimeWindows, como o
            // net-snmp); dado em texto claro quando pedimos confidencialidade e rebaixamento.
            let downgrade = scoped.pdu.kind != PduKind::Report
                && credentials.level() == SecurityLevel::AuthPriv;
            if encrypted || downgrade {
                return Step::Ignore;
            }
            scoped
        }
        MsgData::Encrypted(mut cipher_text) => {
            if credentials.level() != SecurityLevel::AuthPriv || !encrypted {
                return Step::Ignore;
            }
            let (Some(key), Ok(salt)) = (
                state.keys.privacy_key(),
                <[u8; 8]>::try_from(message.usm.privacy.as_slice()),
            ) else {
                return Step::Fail(SnmpError::DecryptionError);
            };
            usm::cfb128_decrypt(
                key,
                &usm::privacy_iv(message.usm.boots, message.usm.time, &salt),
                &mut cipher_text,
            );
            match ScopedPdu::decode(&cipher_text) {
                Ok(scoped) => scoped,
                Err(_) => return Step::Fail(SnmpError::DecryptionError),
            }
        }
    };

    if scoped.pdu.kind == PduKind::Report {
        // Report autenticado e deste pedido (msgID + MAC): fonte autorizada de tempo.
        return match classify_report(&scoped.pdu) {
            Some(Report::NotInTimeWindow) => Step::Done(adopt),
            Some(Report::UnsupportedSecLevel) => Step::Fail(SnmpError::UnsupportedSecurityLevel),
            Some(Report::UnknownUserName) => Step::Fail(SnmpError::UnknownUserName),
            Some(Report::UnknownEngineIds) => Step::Fail(SnmpError::UnknownEngineId),
            Some(Report::WrongDigest) => Step::Fail(SnmpError::WrongDigest),
            Some(Report::DecryptionError) => Step::Fail(SnmpError::DecryptionError),
            None => Step::Fail(SnmpError::BadResponse("report")),
        };
    }
    if scoped.pdu.kind != PduKind::Response || scoped.pdu.request_id != expected.request_id {
        return Step::Ignore;
    }
    match window {
        Window::Outside => Step::Fail(SnmpError::NotInTimeWindow),
        Window::Inside { advance } => {
            if advance {
                state.boots = message.usm.boots;
                state.time = message.usm.time;
                state.synced = Instant::now();
            }
            Step::Done(Outcome::Pdu(scoped.pdu))
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Report {
    UnsupportedSecLevel,
    NotInTimeWindow,
    UnknownUserName,
    UnknownEngineIds,
    WrongDigest,
    DecryptionError,
}

/// `usmStats*` = 1.3.6.1.6.3.15.1.1.N.0 (RFC 3414 §5).
fn classify_report(report: &Pdu) -> Option<Report> {
    let oid = &report.varbinds.first()?.oid;
    let arcs = oid.arcs();
    if arcs.len() != 11 || arcs[..9] != [1, 3, 6, 1, 6, 3, 15, 1, 1] || arcs[10] != 0 {
        return None;
    }
    Some(match arcs[9] {
        1 => Report::UnsupportedSecLevel,
        2 => Report::NotInTimeWindow,
        3 => Report::UnknownUserName,
        4 => Report::UnknownEngineIds,
        5 => Report::WrongDigest,
        6 => Report::DecryptionError,
        _ => return None,
    })
}

fn check_oids(oids: &[Oid]) -> Result<(), SnmpError> {
    if oids.is_empty() || oids.len() > MAX_OIDS_PER_REQUEST {
        return Err(SnmpError::InvalidRequest("oid_count"));
    }
    Ok(())
}

/// Envia e espera, com retransmissoes. Datagramas de outro endereco/porta nao contam.
async fn exchange<T>(
    socket: &UdpSocket,
    target: SocketAddr,
    limits: &Limits,
    request: &[u8],
    mut accept: impl FnMut(&[u8]) -> Step<T>,
) -> Result<T, SnmpError> {
    let mut buffer = vec![0u8; limits.max_datagram + 1];
    for _ in 0..=limits.retries {
        socket
            .send_to(request, target)
            .await
            .map_err(|_| SnmpError::Io("send"))?;
        let deadline = Instant::now() + limits.timeout;
        loop {
            let (length, from) = match timeout_at(deadline, socket.recv_from(&mut buffer)).await {
                Err(_) => break,
                Ok(Ok(received)) => received,
                // Windows: datagrama maior que o buffer (WSAEMSGSIZE) vira erro, nao truncamento.
                Ok(Err(error)) if error.raw_os_error() == Some(10040) => {
                    return Err(SnmpError::ResponseTooLarge);
                }
                // Windows: ICMP "porta inalcancavel" de um envio anterior (WSAECONNRESET); sem resposta.
                Ok(Err(error)) if error.kind() == std::io::ErrorKind::ConnectionReset => continue,
                Ok(Err(_)) => return Err(SnmpError::Io("recv")),
            };
            if from != target {
                continue;
            }
            if length > limits.max_datagram {
                return Err(SnmpError::ResponseTooLarge);
            }
            match accept(&buffer[..length]) {
                Step::Ignore => {}
                Step::Done(value) => return Ok(value),
                Step::Fail(error) => return Err(error),
            }
        }
    }
    Err(SnmpError::Timeout)
}
