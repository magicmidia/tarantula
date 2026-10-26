//! BER estrito para SNMP (03-T8, DEC-127: sem crate SNMP de terceiros). Entrada hostil por premissa.
//!
//! O que e recusado (nunca ha pânico nem alocacao proporcional a um campo de comprimento):
//! * tag de varios bytes (`0x1F`), comprimento indefinido (`0x80`), reservado (`0xFF`), forma longa
//!   nao minima (zeros a esquerda ou valor < 128) e mais de 4 octetos de comprimento;
//! * comprimento acima do que resta no buffer ou acima de `MAX_TLV_LEN`; aninhamento acima de
//!   `MAX_DEPTH`; bytes sobrando depois do ultimo elemento esperado;
//! * OID vazio, com sub-identificador acima de `u32::MAX`, com zeros a esquerda (`0x80`) em um
//!   sub-identificador, truncado, ou com mais de `MAX_OID_ARCS` arcos;
//! * inteiros acima de 64 bits ou com sinal incompativel com o tipo (Counter/Gauge/TimeTicks).
//!
//! Inteiros com zeros/uns de preenchimento a mais sao aceitos desde que caibam no tipo (agentes
//! legados os emitem; nao ha risco de memoria): so o COMPRIMENTO e estritamente minimo.

use std::{fmt, ops::Range};

/// Maior elemento/mensagem aceito (o maior datagrama UDP util).
pub const MAX_TLV_LEN: usize = 65_507;
/// Aninhamento maximo (mensagem > ScopedPDU > PDU > lista > varbind > valor cabe em 8).
pub const MAX_DEPTH: usize = 8;
/// RFC 3416 §4.1: no maximo 128 sub-identificadores.
pub const MAX_OID_ARCS: usize = 128;

pub const TAG_INTEGER: u8 = 0x02;
pub const TAG_OCTET_STRING: u8 = 0x04;
pub const TAG_NULL: u8 = 0x05;
pub const TAG_OID: u8 = 0x06;
pub const TAG_SEQUENCE: u8 = 0x30;
pub const TAG_IP_ADDRESS: u8 = 0x40;
pub const TAG_COUNTER32: u8 = 0x41;
pub const TAG_GAUGE32: u8 = 0x42;
pub const TAG_TIME_TICKS: u8 = 0x43;
pub const TAG_OPAQUE: u8 = 0x44;
pub const TAG_COUNTER64: u8 = 0x46;
pub const TAG_NO_SUCH_OBJECT: u8 = 0x80;
pub const TAG_NO_SUCH_INSTANCE: u8 = 0x81;
pub const TAG_END_OF_MIB_VIEW: u8 = 0x82;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BerError {
    Truncated,
    /// Tag de varios bytes, comprimento indefinido/reservado ou forma longa nao minima.
    BadLength,
    TooLong,
    TooDeep,
    UnexpectedTag,
    TrailingBytes,
    BadInteger,
    BadOid,
}

impl fmt::Display for BerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Truncated => "ber_truncated",
            Self::BadLength => "ber_bad_length",
            Self::TooLong => "ber_too_long",
            Self::TooDeep => "ber_too_deep",
            Self::UnexpectedTag => "ber_unexpected_tag",
            Self::TrailingBytes => "ber_trailing_bytes",
            Self::BadInteger => "ber_bad_integer",
            Self::BadOid => "ber_bad_oid",
        })
    }
}

impl std::error::Error for BerError {}

/// Leitor sobre um buffer de raiz: devolve faixas absolutas, o que permite localizar o campo de
/// autenticacao do USM dentro da mensagem original sem copiar nem aritmetica de ponteiros.
#[derive(Clone, Copy)]
pub struct Reader<'a> {
    root: &'a [u8],
    pos: usize,
    end: usize,
    depth: usize,
}

impl<'a> Reader<'a> {
    pub fn new(root: &'a [u8]) -> Result<Self, BerError> {
        if root.len() > MAX_TLV_LEN {
            return Err(BerError::TooLong);
        }
        Ok(Self {
            root,
            pos: 0,
            end: root.len(),
            depth: 0,
        })
    }

    pub fn is_empty(&self) -> bool {
        self.pos >= self.end
    }

    /// Exige que nao sobre nada (rejeita lixo depois do ultimo elemento).
    pub fn finish(&self) -> Result<(), BerError> {
        if self.is_empty() {
            Ok(())
        } else {
            Err(BerError::TrailingBytes)
        }
    }

    /// Deslocamento absoluto do proximo elemento (inicio da tag).
    pub fn position(&self) -> usize {
        self.pos
    }

    pub fn peek_tag(&self) -> Option<u8> {
        (self.pos < self.end).then(|| self.root[self.pos])
    }

    /// Le o proximo TLV: `(tag, faixa do conteudo na raiz)`.
    pub fn read(&mut self) -> Result<(u8, Range<usize>), BerError> {
        let window = &self.root[..self.end];
        let tag = *window.get(self.pos).ok_or(BerError::Truncated)?;
        if tag & 0x1F == 0x1F {
            return Err(BerError::BadLength);
        }
        let first = *window.get(self.pos + 1).ok_or(BerError::Truncated)?;
        let (length, header) = match first {
            0x00..=0x7F => (usize::from(first), 2),
            0x80 | 0xFF => return Err(BerError::BadLength),
            _ => {
                let count = usize::from(first & 0x7F);
                if count > 4 {
                    return Err(BerError::BadLength);
                }
                let octets = window
                    .get(self.pos + 2..self.pos + 2 + count)
                    .ok_or(BerError::Truncated)?;
                if octets[0] == 0 {
                    return Err(BerError::BadLength);
                }
                let value = octets
                    .iter()
                    .fold(0usize, |acc, byte| (acc << 8) | usize::from(*byte));
                if value < 0x80 {
                    return Err(BerError::BadLength);
                }
                (value, 2 + count)
            }
        };
        if length > MAX_TLV_LEN {
            return Err(BerError::TooLong);
        }
        let start = self.pos + header;
        let stop = start.checked_add(length).ok_or(BerError::TooLong)?;
        if stop > self.end {
            return Err(BerError::Truncated);
        }
        self.pos = stop;
        Ok((tag, start..stop))
    }

    /// Le um TLV com a tag esperada.
    pub fn expect(&mut self, tag: u8) -> Result<Range<usize>, BerError> {
        let (found, range) = self.read()?;
        if found == tag {
            Ok(range)
        } else {
            Err(BerError::UnexpectedTag)
        }
    }

    /// Entra no conteudo de um elemento ja lido (profundidade + 1).
    pub fn enter(&self, range: Range<usize>) -> Result<Reader<'a>, BerError> {
        if self.depth + 1 > MAX_DEPTH {
            return Err(BerError::TooDeep);
        }
        Ok(Reader {
            root: self.root,
            pos: range.start,
            end: range.end,
            depth: self.depth + 1,
        })
    }

    /// `expect` + `enter` para SEQUENCE (e contextos constructed equivalentes).
    pub fn sequence(&mut self, tag: u8) -> Result<Reader<'a>, BerError> {
        let range = self.expect(tag)?;
        self.enter(range)
    }

    pub fn bytes(&self, range: &Range<usize>) -> &'a [u8] {
        &self.root[range.clone()]
    }

    pub fn integer(&mut self) -> Result<i64, BerError> {
        let range = self.expect(TAG_INTEGER)?;
        decode_i64(self.bytes(&range))
    }

    /// Inteiro i32 (msgID, request-id, error-status, boots...).
    pub fn integer_i32(&mut self) -> Result<i32, BerError> {
        i32::try_from(self.integer()?).map_err(|_| BerError::BadInteger)
    }

    pub fn octet_string(&mut self) -> Result<Range<usize>, BerError> {
        self.expect(TAG_OCTET_STRING)
    }

    pub fn oid(&mut self) -> Result<Oid, BerError> {
        let range = self.expect(TAG_OID)?;
        Oid::from_ber(self.bytes(&range))
    }
}

/// Inteiro com sinal de 1 a 8 octetos (complemento de dois).
pub fn decode_i64(bytes: &[u8]) -> Result<i64, BerError> {
    if bytes.is_empty() || bytes.len() > 8 {
        return Err(BerError::BadInteger);
    }
    let mut value: i64 = if bytes[0] & 0x80 != 0 { -1 } else { 0 };
    for byte in bytes {
        value = (value << 8) | i64::from(*byte);
    }
    Ok(value)
}

/// Inteiro sem sinal de 1 a 9 octetos (9 exige primeiro octeto zero); negativo e recusado.
pub fn decode_u64(bytes: &[u8]) -> Result<u64, BerError> {
    let digits = match bytes {
        [] => return Err(BerError::BadInteger),
        [first, ..] if first & 0x80 != 0 => return Err(BerError::BadInteger),
        _ => bytes.strip_prefix(&[0]).unwrap_or(bytes),
    };
    if digits.len() > 8 {
        return Err(BerError::BadInteger);
    }
    Ok(digits
        .iter()
        .fold(0u64, |acc, byte| (acc << 8) | u64::from(*byte)))
}

pub fn decode_u32(bytes: &[u8]) -> Result<u32, BerError> {
    u32::try_from(decode_u64(bytes)?).map_err(|_| BerError::BadInteger)
}

// ----------------------------------------------------------------------------------------------
// OID
// ----------------------------------------------------------------------------------------------

/// Identificador de objeto: ordem lexicografica por arco = ordem de MIB (GETNEXT).
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Oid(Vec<u32>);

impl Oid {
    /// Texto pontilhado (`1.3.6.1.2.1.1.1.0`, com ponto inicial opcional). Valida a forma que o
    /// BER consegue codificar.
    pub fn parse(text: &str) -> Result<Self, BerError> {
        let text = text.strip_prefix('.').unwrap_or(text);
        let arcs = text
            .split('.')
            .map(|part| {
                if part.is_empty() || part.len() > 10 || !part.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(BerError::BadOid);
                }
                part.parse::<u32>().map_err(|_| BerError::BadOid)
            })
            .collect::<Result<Vec<_>, _>>()?;
        Self::from_arcs(arcs)
    }

    pub fn from_arcs(arcs: Vec<u32>) -> Result<Self, BerError> {
        let valid = (2..=MAX_OID_ARCS).contains(&arcs.len())
            && arcs[0] <= 2
            && (arcs[0] == 2 || arcs[1] < 40);
        if valid {
            Ok(Self(arcs))
        } else {
            Err(BerError::BadOid)
        }
    }

    pub fn arcs(&self) -> &[u32] {
        &self.0
    }

    pub fn starts_with(&self, prefix: &Oid) -> bool {
        self.0.starts_with(&prefix.0)
    }

    /// `self` com um arco a mais; falha se passar de `MAX_OID_ARCS` (valida como `from_arcs`).
    pub fn child(&self, arc: u32) -> Result<Self, BerError> {
        let mut arcs = self.0.clone();
        arcs.push(arc);
        Self::from_arcs(arcs)
    }

    pub fn from_ber(bytes: &[u8]) -> Result<Self, BerError> {
        if bytes.is_empty() {
            return Err(BerError::BadOid);
        }
        let mut arcs: Vec<u32> = Vec::new();
        let mut current: u64 = 0;
        let mut at_start = true;
        for byte in bytes {
            if at_start && *byte == 0x80 {
                return Err(BerError::BadOid);
            }
            at_start = false;
            current = (current << 7) | u64::from(byte & 0x7F);
            if current > u64::from(u32::MAX) + 80 {
                return Err(BerError::BadOid);
            }
            if byte & 0x80 == 0 {
                if arcs.is_empty() {
                    let (first, second) = match current {
                        0..=39 => (0, current),
                        40..=79 => (1, current - 40),
                        _ => (2, current - 80),
                    };
                    arcs.push(first);
                    arcs.push(u32::try_from(second).map_err(|_| BerError::BadOid)?);
                } else {
                    arcs.push(u32::try_from(current).map_err(|_| BerError::BadOid)?);
                }
                if arcs.len() > MAX_OID_ARCS {
                    return Err(BerError::BadOid);
                }
                current = 0;
                at_start = true;
            }
        }
        // O ultimo octeto precisa ter o bit alto zerado (sub-identificador completo).
        if !at_start {
            Err(BerError::BadOid)
        } else {
            Self::from_arcs(arcs)
        }
    }

    pub fn to_ber(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.0.len() + 2);
        push_base128(&mut out, u64::from(self.0[0]) * 40 + u64::from(self.0[1]));
        for arc in &self.0[2..] {
            push_base128(&mut out, u64::from(*arc));
        }
        out
    }
}

fn push_base128(out: &mut Vec<u8>, value: u64) {
    let mut groups = [0u8; 10];
    let mut count = 0;
    let mut rest = value;
    loop {
        groups[count] = (rest & 0x7F) as u8;
        count += 1;
        rest >>= 7;
        if rest == 0 {
            break;
        }
    }
    for index in (0..count).rev() {
        out.push(groups[index] | if index == 0 { 0 } else { 0x80 });
    }
}

impl fmt::Display for Oid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (index, arc) in self.0.iter().enumerate() {
            if index > 0 {
                f.write_str(".")?;
            }
            write!(f, "{arc}")?;
        }
        Ok(())
    }
}

impl fmt::Debug for Oid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Oid({self})")
    }
}

// ----------------------------------------------------------------------------------------------
// Codificacao
// ----------------------------------------------------------------------------------------------

/// Octetos de cabecalho (tag + comprimento) de um conteudo com `len` octetos.
pub fn header_len(len: usize) -> usize {
    1 + match len {
        0..=0x7F => 1,
        0x80..=0xFF => 2,
        0x100..=0xFFFF => 3,
        0x1_0000..=0xFF_FFFF => 4,
        _ => 5,
    }
}

pub fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(header_len(content.len()) + content.len());
    out.push(tag);
    match content.len() {
        len @ 0..=0x7F => out.push(len as u8),
        len => {
            let bytes = (len as u32).to_be_bytes();
            let skip = bytes.iter().take_while(|b| **b == 0).count();
            out.push(0x80 | (4 - skip) as u8);
            out.extend_from_slice(&bytes[skip..]);
        }
    }
    out.extend_from_slice(content);
    out
}

pub fn encode_i64(value: i64) -> Vec<u8> {
    let bytes = value.to_be_bytes();
    let mut start = 0;
    while start < 7 {
        let redundant = (bytes[start] == 0x00 && bytes[start + 1] & 0x80 == 0)
            || (bytes[start] == 0xFF && bytes[start + 1] & 0x80 != 0);
        if !redundant {
            break;
        }
        start += 1;
    }
    tlv(TAG_INTEGER, &bytes[start..])
}

pub fn encode_octets(bytes: &[u8]) -> Vec<u8> {
    tlv(TAG_OCTET_STRING, bytes)
}

pub fn encode_oid(oid: &Oid) -> Vec<u8> {
    tlv(TAG_OID, &oid.to_ber())
}

/// Inteiro sem sinal (Counter/Gauge/TimeTicks/Counter64) com octeto zero quando o bit alto e 1.
pub fn encode_unsigned(tag: u8, value: u64) -> Vec<u8> {
    let bytes = value.to_be_bytes();
    let skip = bytes.iter().take_while(|b| **b == 0).count().min(7);
    let mut content = Vec::with_capacity(9);
    if bytes[skip] & 0x80 != 0 {
        content.push(0);
    }
    content.extend_from_slice(&bytes[skip..]);
    tlv(tag, &content)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn integer_round_trip_edges() {
        for value in [
            0i64,
            1,
            127,
            128,
            255,
            256,
            -1,
            -128,
            -129,
            i64::from(i32::MAX),
            i64::from(i32::MIN),
            i64::MAX,
            i64::MIN,
        ] {
            let encoded = encode_i64(value);
            let mut reader = Reader::new(&encoded).unwrap();
            assert_eq!(reader.integer().unwrap(), value, "{value}");
            reader.finish().unwrap();
        }
    }

    #[test]
    fn oid_known_encoding() {
        let oid = Oid::parse("1.3.6.1.2.1.1.1.0").unwrap();
        assert_eq!(oid.to_ber(), [0x2B, 6, 1, 2, 1, 1, 1, 0]);
        assert_eq!(Oid::from_ber(&oid.to_ber()).unwrap(), oid);
        // arco 2.999 usa o primeiro octeto composto (80 + 999)
        let big = Oid::parse("2.999.3").unwrap();
        assert_eq!(Oid::from_ber(&big.to_ber()).unwrap(), big);
    }

    #[test]
    fn rejects_non_minimal_and_indefinite_lengths() {
        for bad in [
            &[0x04u8, 0x80, 0x00][..],
            &[0x04, 0x81, 0x05, 1, 2, 3, 4, 5],
            &[0x04, 0x82, 0x00, 0x90],
            &[0x04, 0xFF],
            &[0x1F, 0x01, 0x00],
        ] {
            assert!(Reader::new(bad).unwrap().read().is_err(), "{bad:02x?}");
        }
    }

    #[test]
    fn rejects_huge_oid_subidentifier() {
        // 2^32 como sub-identificador
        assert!(Oid::from_ber(&[0x2B, 0x90, 0x80, 0x80, 0x80, 0x00]).is_err());
        assert!(
            Oid::from_ber(&[
                0x2B, 0x81, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x01
            ])
            .is_err()
        );
        // truncado e zero-padded
        assert!(Oid::from_ber(&[0x2B, 0x86]).is_err());
        assert!(Oid::from_ber(&[0x2B, 0x80, 0x01]).is_err());
        assert!(Oid::from_ber(&[]).is_err());
    }
}
