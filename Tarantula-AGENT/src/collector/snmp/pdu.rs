//! Valores, PDUs e mensagens SNMPv2c/v3 (RFC 3416, 3412, 3414). So codifica o que o cliente de
//! LEITURA envia (GET/GETNEXT/GETBULK) e so decodifica o que ele aceita (Response/Report).

use std::ops::Range;

use super::ber::{
    self, BerError, Oid, Reader, TAG_COUNTER32, TAG_COUNTER64, TAG_END_OF_MIB_VIEW, TAG_GAUGE32,
    TAG_INTEGER, TAG_IP_ADDRESS, TAG_NO_SUCH_INSTANCE, TAG_NO_SUCH_OBJECT, TAG_NULL,
    TAG_OCTET_STRING, TAG_OID, TAG_OPAQUE, TAG_SEQUENCE, TAG_TIME_TICKS,
};

/// Teto de varbinds de um PDU decodificado (alocacao limitada).
pub const MAX_VARBINDS: usize = 512;
/// RFC 3411: engine ID de 5 a 32 octetos (aceitamos 1 a 32 de agentes pouco ortodoxos).
pub const MAX_ENGINE_ID: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    Integer(i64),
    OctetString(Vec<u8>),
    Null,
    Oid(Oid),
    IpAddress([u8; 4]),
    Counter32(u32),
    Gauge32(u32),
    TimeTicks(u32),
    Opaque(Vec<u8>),
    Counter64(u64),
    NoSuchObject,
    NoSuchInstance,
    EndOfMibView,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VarBind {
    pub oid: Oid,
    pub value: Value,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PduKind {
    Get,
    GetNext,
    GetBulk,
    Response,
    Report,
}

impl PduKind {
    fn tag(self) -> u8 {
        match self {
            Self::Get => 0xA0,
            Self::GetNext => 0xA1,
            Self::Response => 0xA2,
            Self::GetBulk => 0xA5,
            Self::Report => 0xA8,
        }
    }

    fn from_tag(tag: u8) -> Option<Self> {
        Some(match tag {
            0xA0 => Self::Get,
            0xA1 => Self::GetNext,
            0xA2 => Self::Response,
            0xA5 => Self::GetBulk,
            0xA8 => Self::Report,
            _ => return None,
        })
    }
}

/// `second` e `third` sao error-status/error-index, ou non-repeaters/max-repetitions no GETBULK.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pdu {
    pub kind: PduKind,
    pub request_id: i32,
    pub second: i32,
    pub third: i32,
    pub varbinds: Vec<VarBind>,
}

impl Pdu {
    pub fn request(kind: PduKind, request_id: i32, oids: &[Oid]) -> Self {
        let varbinds = oids
            .iter()
            .map(|oid| VarBind {
                oid: oid.clone(),
                value: Value::Null,
            })
            .collect();
        Self {
            kind,
            request_id,
            second: 0,
            third: 0,
            varbinds,
        }
    }

    pub fn bulk(request_id: i32, max_repetitions: i32, oids: &[Oid]) -> Self {
        Self {
            third: max_repetitions,
            ..Self::request(PduKind::GetBulk, request_id, oids)
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut list = Vec::new();
        for varbind in &self.varbinds {
            let mut pair = ber::encode_oid(&varbind.oid);
            pair.extend(encode_value(&varbind.value));
            list.extend(ber::tlv(TAG_SEQUENCE, &pair));
        }
        let mut body = ber::encode_i64(i64::from(self.request_id));
        body.extend(ber::encode_i64(i64::from(self.second)));
        body.extend(ber::encode_i64(i64::from(self.third)));
        body.extend(ber::tlv(TAG_SEQUENCE, &list));
        ber::tlv(self.kind.tag(), &body)
    }

    /// So os cinco tipos acima existem (SET, Trap, Inform... sao `UnexpectedTag`). O CLIENTE exige
    /// `Response`/`Report` em cada caminho; decodificar tambem os pedidos serve ao agente simulado.
    pub fn decode(reader: &mut Reader<'_>) -> Result<Self, BerError> {
        let (tag, range) = reader.read()?;
        let kind = PduKind::from_tag(tag).ok_or(BerError::UnexpectedTag)?;
        let mut body = reader.enter(range)?;
        let request_id = body.integer_i32()?;
        let second = body.integer_i32()?;
        let third = body.integer_i32()?;
        let mut list = body.sequence(TAG_SEQUENCE)?;
        body.finish()?;
        let mut varbinds = Vec::new();
        while !list.is_empty() {
            if varbinds.len() >= MAX_VARBINDS {
                return Err(BerError::TooLong);
            }
            let mut pair = list.sequence(TAG_SEQUENCE)?;
            let oid = pair.oid()?;
            let value = decode_value(&mut pair)?;
            pair.finish()?;
            varbinds.push(VarBind { oid, value });
        }
        Ok(Self {
            kind,
            request_id,
            second,
            third,
            varbinds,
        })
    }
}

fn encode_value(value: &Value) -> Vec<u8> {
    match value {
        Value::Integer(v) => ber::encode_i64(*v),
        Value::OctetString(v) => ber::tlv(TAG_OCTET_STRING, v),
        Value::Null => ber::tlv(TAG_NULL, &[]),
        Value::Oid(v) => ber::encode_oid(v),
        Value::IpAddress(v) => ber::tlv(TAG_IP_ADDRESS, v),
        Value::Counter32(v) => ber::encode_unsigned(TAG_COUNTER32, u64::from(*v)),
        Value::Gauge32(v) => ber::encode_unsigned(TAG_GAUGE32, u64::from(*v)),
        Value::TimeTicks(v) => ber::encode_unsigned(TAG_TIME_TICKS, u64::from(*v)),
        Value::Opaque(v) => ber::tlv(TAG_OPAQUE, v),
        Value::Counter64(v) => ber::encode_unsigned(TAG_COUNTER64, *v),
        Value::NoSuchObject => ber::tlv(TAG_NO_SUCH_OBJECT, &[]),
        Value::NoSuchInstance => ber::tlv(TAG_NO_SUCH_INSTANCE, &[]),
        Value::EndOfMibView => ber::tlv(TAG_END_OF_MIB_VIEW, &[]),
    }
}

fn decode_value(reader: &mut Reader<'_>) -> Result<Value, BerError> {
    let (tag, range) = reader.read()?;
    let bytes = reader.bytes(&range);
    Ok(match tag {
        TAG_INTEGER => Value::Integer(ber::decode_i64(bytes)?),
        TAG_OCTET_STRING => Value::OctetString(bytes.to_vec()),
        TAG_NULL if bytes.is_empty() => Value::Null,
        TAG_OID => Value::Oid(Oid::from_ber(bytes)?),
        TAG_IP_ADDRESS => Value::IpAddress(bytes.try_into().map_err(|_| BerError::BadInteger)?),
        TAG_COUNTER32 => Value::Counter32(ber::decode_u32(bytes)?),
        TAG_GAUGE32 => Value::Gauge32(ber::decode_u32(bytes)?),
        TAG_TIME_TICKS => Value::TimeTicks(ber::decode_u32(bytes)?),
        TAG_OPAQUE => Value::Opaque(bytes.to_vec()),
        TAG_COUNTER64 => Value::Counter64(ber::decode_u64(bytes)?),
        TAG_NO_SUCH_OBJECT if bytes.is_empty() => Value::NoSuchObject,
        TAG_NO_SUCH_INSTANCE if bytes.is_empty() => Value::NoSuchInstance,
        TAG_END_OF_MIB_VIEW if bytes.is_empty() => Value::EndOfMibView,
        _ => return Err(BerError::UnexpectedTag),
    })
}

// ----------------------------------------------------------------------------------------------
// v2c
// ----------------------------------------------------------------------------------------------

pub const VERSION_V2C: i64 = 1;
pub const VERSION_V3: i64 = 3;

pub fn encode_v2c(community: &[u8], pdu: &Pdu) -> Vec<u8> {
    let mut body = ber::encode_i64(VERSION_V2C);
    body.extend(ber::encode_octets(community));
    body.extend(pdu.encode());
    ber::tlv(TAG_SEQUENCE, &body)
}

/// Versao 1 (v2c) esperada; devolve a comunidade que veio e o PDU.
pub fn decode_v2c(datagram: &[u8]) -> Result<(Vec<u8>, Pdu), BerError> {
    let mut root = Reader::new(datagram)?;
    let mut message = root.sequence(TAG_SEQUENCE)?;
    root.finish()?;
    if message.integer()? != VERSION_V2C {
        return Err(BerError::UnexpectedTag);
    }
    let community = message.octet_string()?;
    let community = message.bytes(&community).to_vec();
    let pdu = Pdu::decode(&mut message)?;
    message.finish()?;
    Ok((community, pdu))
}

// ----------------------------------------------------------------------------------------------
// v3
// ----------------------------------------------------------------------------------------------

pub const FLAG_AUTH: u8 = 0x01;
pub const FLAG_PRIV: u8 = 0x02;
pub const FLAG_REPORTABLE: u8 = 0x04;
pub const SECURITY_MODEL_USM: i64 = 3;

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct UsmParams {
    pub engine_id: Vec<u8>,
    pub boots: u32,
    pub time: u32,
    pub user: Vec<u8>,
    pub auth: Vec<u8>,
    pub privacy: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScopedPdu {
    pub context_engine_id: Vec<u8>,
    pub context_name: Vec<u8>,
    pub pdu: Pdu,
}

impl ScopedPdu {
    /// Texto claro do ScopedPDU que o cliente envia (so GET/GETNEXT/GETBULK).
    pub fn encode(&self) -> Vec<u8> {
        let mut body = ber::encode_octets(&self.context_engine_id);
        body.extend(ber::encode_octets(&self.context_name));
        body.extend(self.pdu.encode());
        ber::tlv(TAG_SEQUENCE, &body)
    }

    pub fn decode(plain: &[u8]) -> Result<Self, BerError> {
        let mut root = Reader::new(plain)?;
        let mut scoped = root.sequence(TAG_SEQUENCE)?;
        root.finish()?;
        let engine = scoped.octet_string()?;
        let context_engine_id = scoped.bytes(&engine).to_vec();
        let name = scoped.octet_string()?;
        let context_name = scoped.bytes(&name).to_vec();
        let pdu = Pdu::decode(&mut scoped)?;
        scoped.finish()?;
        Ok(Self {
            context_engine_id,
            context_name,
            pdu,
        })
    }
}

/// O que `msgData` guarda: ScopedPDU em claro ou o texto cifrado.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MsgData {
    Plain(ScopedPdu),
    Encrypted(Vec<u8>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct V3Header {
    pub msg_id: i32,
    pub max_size: i32,
    pub flags: u8,
}

/// Mensagem v3 decodificada + onde ficou o campo de autenticacao na entrada original (para o MAC).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct V3Message {
    pub header: V3Header,
    pub usm: UsmParams,
    pub data: MsgData,
    /// Faixa do `msgAuthenticationParameters` no datagrama (para zerar antes de recalcular o MAC).
    pub auth_range: Range<usize>,
}

/// Monta a mensagem v3. `msg_data` ja vem codificado (ScopedPDU em claro ou OCTET STRING cifrado).
/// Devolve o datagrama e o deslocamento do campo de autenticacao (zerado, `usm.auth.len()` bytes).
pub fn encode_v3(header: &V3Header, usm: &UsmParams, msg_data: &[u8]) -> (Vec<u8>, usize) {
    let version = ber::encode_i64(VERSION_V3);
    let mut global = ber::encode_i64(i64::from(header.msg_id));
    global.extend(ber::encode_i64(i64::from(header.max_size)));
    global.extend(ber::encode_octets(&[header.flags]));
    global.extend(ber::encode_i64(SECURITY_MODEL_USM));
    let global = ber::tlv(TAG_SEQUENCE, &global);

    let mut before_auth = ber::encode_octets(&usm.engine_id);
    before_auth.extend(ber::encode_i64(i64::from(usm.boots)));
    before_auth.extend(ber::encode_i64(i64::from(usm.time)));
    before_auth.extend(ber::encode_octets(&usm.user));
    let auth = ber::encode_octets(&usm.auth);
    let mut usm_body = before_auth.clone();
    usm_body.extend(&auth);
    usm_body.extend(ber::encode_octets(&usm.privacy));
    let usm_seq = ber::tlv(TAG_SEQUENCE, &usm_body);
    let security = ber::encode_octets(&usm_seq);

    let mut body = version.clone();
    body.extend(&global);
    body.extend(&security);
    body.extend(msg_data);
    let message = ber::tlv(TAG_SEQUENCE, &body);

    // inicio do conteudo de `auth` = cabecalhos externos + o que vem antes dele
    let offset = ber::header_len(body.len())
        + version.len()
        + global.len()
        + ber::header_len(usm_seq.len())
        + ber::header_len(usm_body.len())
        + before_auth.len()
        + ber::header_len(usm.auth.len());
    (message, offset)
}

pub fn decode_v3(datagram: &[u8]) -> Result<V3Message, BerError> {
    let mut root = Reader::new(datagram)?;
    let mut message = root.sequence(TAG_SEQUENCE)?;
    root.finish()?;
    if message.integer()? != VERSION_V3 {
        return Err(BerError::UnexpectedTag);
    }
    let mut global = message.sequence(TAG_SEQUENCE)?;
    let msg_id = global.integer_i32()?;
    let max_size = global.integer_i32()?;
    let flags = global.octet_string()?;
    let [flags] = *global.bytes(&flags) else {
        return Err(BerError::BadLength);
    };
    if global.integer()? != SECURITY_MODEL_USM {
        return Err(BerError::UnexpectedTag);
    }
    global.finish()?;

    let security = message.octet_string()?;
    let mut usm_root = message.enter(security)?;
    let mut usm_seq = usm_root.sequence(TAG_SEQUENCE)?;
    usm_root.finish()?;
    let engine = usm_seq.octet_string()?;
    let engine_id = usm_seq.bytes(&engine).to_vec();
    if engine_id.len() > MAX_ENGINE_ID {
        return Err(BerError::TooLong);
    }
    let boots = u32::try_from(usm_seq.integer_i32()?).map_err(|_| BerError::BadInteger)?;
    let time = u32::try_from(usm_seq.integer_i32()?).map_err(|_| BerError::BadInteger)?;
    let user = usm_seq.octet_string()?;
    let user = usm_seq.bytes(&user).to_vec();
    let auth_range = usm_seq.octet_string()?;
    let auth = usm_seq.bytes(&auth_range).to_vec();
    let privacy = usm_seq.octet_string()?;
    let privacy = usm_seq.bytes(&privacy).to_vec();
    usm_seq.finish()?;

    let usm = UsmParams {
        engine_id,
        boots,
        time,
        user,
        auth,
        privacy,
    };
    let data = match message.peek_tag() {
        Some(TAG_OCTET_STRING) => {
            let range = message.octet_string()?;
            MsgData::Encrypted(message.bytes(&range).to_vec())
        }
        Some(TAG_SEQUENCE) => {
            let start = message.position();
            let range = message.expect(TAG_SEQUENCE)?;
            MsgData::Plain(ScopedPdu::decode(&datagram[start..range.end])?)
        }
        _ => return Err(BerError::UnexpectedTag),
    };
    message.finish()?;
    Ok(V3Message {
        header: V3Header {
            msg_id,
            max_size,
            flags,
        },
        usm,
        data,
        auth_range,
    })
}
