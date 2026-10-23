//! DER minimo para a PKI do AGENT (DEC-126): escrita com comprimento por funcao unica e teto,
//! leitura estrita (formas minimas, sem indefinido, sem tag longa, sem bytes sobrando) e o
//! calendario civil usado nos campos `Validity`.

use super::PkiError;

/// Teto do conteudo de qualquer elemento. Todo objeto deste modulo (CSR <= 4 KiB, certificado
/// < 2 KiB) cabe folgado; mais que isso e erro do chamador e nunca e truncado.
pub(super) const MAX_CONTENT: usize = 0xFFFF;

pub(super) const TAG_INTEGER: u8 = 0x02;
pub(super) const TAG_BIT_STRING: u8 = 0x03;
pub(super) const TAG_OCTET_STRING: u8 = 0x04;
pub(super) const TAG_OID: u8 = 0x06;
pub(super) const TAG_UTF8_STRING: u8 = 0x0c;
pub(super) const TAG_UTC_TIME: u8 = 0x17;
pub(super) const TAG_GENERALIZED_TIME: u8 = 0x18;
pub(super) const TAG_SEQUENCE: u8 = 0x30;
pub(super) const TAG_SET: u8 = 0x31;
pub(super) const TAG_BOOLEAN: u8 = 0x01;

/// Codifica o comprimento na unica forma minima permitida.
fn length(len: usize) -> Result<Vec<u8>, PkiError> {
    match len {
        0..=127 => Ok(vec![len as u8]),
        128..=255 => Ok(vec![0x81, len as u8]),
        256..=MAX_CONTENT => Ok(vec![0x82, (len >> 8) as u8, len as u8]),
        _ => Err(PkiError::Der),
    }
}

/// `tag || length || partes`.
pub(super) fn tlv(tag: u8, parts: &[&[u8]]) -> Result<Vec<u8>, PkiError> {
    let total: usize = parts.iter().map(|part| part.len()).sum();
    let mut out = vec![tag];
    out.extend_from_slice(&length(total)?);
    for part in parts {
        out.extend_from_slice(part);
    }
    Ok(out)
}

/// INTEGER positivo minimo a partir de bytes big-endian (zeros a esquerda removidos; prefixo
/// 0x00 quando o bit alto estaria ligado). Valor zero e recusado.
pub(super) fn positive_integer(big_endian: &[u8]) -> Result<Vec<u8>, PkiError> {
    let first = big_endian
        .iter()
        .position(|byte| *byte != 0)
        .ok_or(PkiError::Der)?;
    let digits = &big_endian[first..];
    if digits[0] & 0x80 != 0 {
        tlv(TAG_INTEGER, &[&[0x00], digits])
    } else {
        tlv(TAG_INTEGER, &[digits])
    }
}

pub(super) fn small_integer(value: u8) -> Result<Vec<u8>, PkiError> {
    tlv(TAG_INTEGER, &[&[value]])
}

/// Leitor estrito sobre um buffer.
#[derive(Clone, Copy)]
pub(super) struct Reader<'a> {
    data: &'a [u8],
}

pub(super) struct Element<'a> {
    pub tag: u8,
    pub content: &'a [u8],
    /// `tag || length || content` exatamente como estava no buffer.
    pub raw: &'a [u8],
}

impl<'a> Reader<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Self { data }
    }

    pub fn is_empty(&self) -> bool {
        self.data.is_empty()
    }

    pub fn read(&mut self) -> Result<Element<'a>, PkiError> {
        let data = self.data;
        let tag = *data.first().ok_or(PkiError::Der)?;
        // Tags de numero alto (0x1f) nao sao usadas em nenhum objeto aceito.
        if tag & 0x1f == 0x1f {
            return Err(PkiError::Der);
        }
        let first = *data.get(1).ok_or(PkiError::Der)?;
        let (header, len): (usize, usize) = match first {
            0..=0x7f => (2, usize::from(first)),
            0x81 => {
                let len = usize::from(*data.get(2).ok_or(PkiError::Der)?);
                if len < 128 {
                    return Err(PkiError::Der);
                }
                (3, len)
            }
            0x82 => {
                let high = usize::from(*data.get(2).ok_or(PkiError::Der)?);
                let low = usize::from(*data.get(3).ok_or(PkiError::Der)?);
                let len = (high << 8) | low;
                if len < 256 {
                    return Err(PkiError::Der);
                }
                (4, len)
            }
            // 0x80 (indefinido) e comprimentos de mais de dois bytes.
            _ => return Err(PkiError::Der),
        };
        let end = header.checked_add(len).ok_or(PkiError::Der)?;
        if data.len() < end {
            return Err(PkiError::Der);
        }
        self.data = &data[end..];
        Ok(Element {
            tag,
            content: &data[header..end],
            raw: &data[..end],
        })
    }

    pub fn expect(&mut self, tag: u8) -> Result<Element<'a>, PkiError> {
        let element = self.read()?;
        if element.tag == tag {
            Ok(element)
        } else {
            Err(PkiError::Der)
        }
    }

    /// Falha se sobrar qualquer byte.
    pub fn finish(self) -> Result<(), PkiError> {
        if self.data.is_empty() {
            Ok(())
        } else {
            Err(PkiError::Der)
        }
    }
}

/// Le o unico elemento de `data` (nada antes, nada depois).
pub(super) fn single(data: &[u8], tag: u8) -> Result<Element<'_>, PkiError> {
    let mut reader = Reader::new(data);
    let element = reader.expect(tag)?;
    reader.finish()?;
    Ok(element)
}

// ---- tempo -------------------------------------------------------------------------------------

/// Dias desde 1970-01-01 para a data civil (algoritmo de Howard Hinnant).
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let year_of_era = year - era * 400;
    let day_of_year = (153 * (month + if month > 2 { -3 } else { 9 }) + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let day_of_era = z - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let mp = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    (if month <= 2 { year + 1 } else { year }, month, day)
}

/// `UTCTime` (`YYMMDDHHMMSSZ`) de um instante unix. Fora de 1950..=2049 e erro (RFC 5280).
pub(super) fn utc_time(unix: i64) -> Result<Vec<u8>, PkiError> {
    let days = unix.div_euclid(86_400);
    let seconds = unix.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    if !(1950..=2049).contains(&year) {
        return Err(PkiError::Time);
    }
    let text = format!(
        "{:02}{:02}{:02}{:02}{:02}{:02}Z",
        year % 100,
        month,
        day,
        seconds / 3600,
        (seconds % 3600) / 60,
        seconds % 60
    );
    tlv(TAG_UTC_TIME, &[text.as_bytes()])
}

fn digits(text: &[u8]) -> Result<i64, PkiError> {
    if text.is_empty() || !text.iter().all(u8::is_ascii_digit) {
        return Err(PkiError::Time);
    }
    Ok(text
        .iter()
        .fold(0_i64, |value, digit| value * 10 + i64::from(digit - b'0')))
}

/// Instante unix de um `UTCTime` ou `GeneralizedTime` em UTC, sem fracao.
pub(super) fn parse_time(element: &Element<'_>) -> Result<i64, PkiError> {
    let (year, rest) = match element.tag {
        TAG_UTC_TIME if element.content.len() == 13 => {
            let yy = digits(&element.content[..2])?;
            (
                if yy >= 50 { 1900 + yy } else { 2000 + yy },
                &element.content[2..],
            )
        }
        TAG_GENERALIZED_TIME if element.content.len() == 15 => {
            (digits(&element.content[..4])?, &element.content[4..])
        }
        _ => return Err(PkiError::Time),
    };
    if rest.last() != Some(&b'Z') {
        return Err(PkiError::Time);
    }
    let month = digits(&rest[0..2])?;
    let day = digits(&rest[2..4])?;
    let hour = digits(&rest[4..6])?;
    let minute = digits(&rest[6..8])?;
    let second = digits(&rest[8..10])?;
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return Err(PkiError::Time);
    }
    let unix = days_from_civil(year, month, day) * 86_400 + hour * 3600 + minute * 60 + second;
    // Rejeita datas inexistentes (31 de fevereiro): a ida e volta precisa devolver o mesmo dia.
    if civil_from_days(unix.div_euclid(86_400)) != (year, month, day) {
        return Err(PkiError::Time);
    }
    Ok(unix)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lengths_use_only_the_minimal_forms_and_never_truncate() {
        for (len, header) in [
            (0_usize, vec![0x04, 0x00]),
            (127, vec![0x04, 0x7f]),
            (128, vec![0x04, 0x81, 0x80]),
            (255, vec![0x04, 0x81, 0xff]),
            (256, vec![0x04, 0x82, 0x01, 0x00]),
            (65_535, vec![0x04, 0x82, 0xff, 0xff]),
        ] {
            let encoded = tlv(TAG_OCTET_STRING, &[&vec![7; len]]).unwrap();
            assert_eq!(&encoded[..header.len()], header.as_slice());
            assert_eq!(encoded.len(), header.len() + len);
            let mut reader = Reader::new(&encoded);
            assert_eq!(reader.expect(TAG_OCTET_STRING).unwrap().content.len(), len);
            reader.finish().unwrap();
        }
        assert_eq!(
            tlv(TAG_OCTET_STRING, &[&vec![7; 65_536]]).unwrap_err(),
            PkiError::Der
        );
    }

    #[test]
    fn the_reader_rejects_non_minimal_indefinite_long_tag_and_truncated_forms() {
        for bad in [
            &[0x04, 0x81, 0x05, 1, 2, 3, 4, 5][..],
            &[0x04, 0x82, 0x00, 0x05, 1, 2, 3, 4, 5],
            &[0x04, 0x80, 0x00, 0x00],
            &[0x04, 0x83, 0x00, 0x00, 0x01, 0x01],
            &[0x1f, 0x01, 0x00],
            &[0x04, 0x05, 1, 2],
            &[0x04],
            &[],
        ] {
            assert!(Reader::new(bad).read().is_err(), "{bad:02x?}");
        }
        // Bytes sobrando depois do unico elemento.
        assert!(single(&[0x04, 0x01, 0x00, 0x00], TAG_OCTET_STRING).is_err());
        assert!(single(&[0x04, 0x01, 0x00], TAG_SEQUENCE).is_err());
    }

    #[test]
    fn integers_are_positive_and_minimal() {
        assert_eq!(positive_integer(&[0x00, 0x00, 0x7f]).unwrap(), [2, 1, 0x7f]);
        assert_eq!(
            positive_integer(&[0x00, 0x80, 0x01]).unwrap(),
            [2, 3, 0x00, 0x80, 0x01]
        );
        assert!(positive_integer(&[0, 0]).is_err());
        assert!(positive_integer(&[]).is_err());
    }

    #[test]
    fn time_round_trips_and_stays_inside_the_utctime_window() {
        for unix in [0_i64, 951_782_400, 1_792_713_600, 2_524_607_999] {
            let encoded = utc_time(unix).unwrap();
            let element = single(&encoded, TAG_UTC_TIME).unwrap();
            assert_eq!(parse_time(&element).unwrap(), unix);
        }
        assert!(
            utc_time(2_524_608_000).is_err(),
            "2050-01-01 needs GeneralizedTime"
        );
        assert!(utc_time(-2_000_000_000).is_err());
        // 2026-10-23T12:34:56Z
        let encoded = utc_time(1_792_758_896).unwrap();
        assert_eq!(&encoded[2..], b"261023123456Z");
    }

    #[test]
    fn impossible_dates_are_not_accepted() {
        let february = tlv(TAG_UTC_TIME, &[b"260231000000Z"]).unwrap();
        assert!(parse_time(&single(&february, TAG_UTC_TIME).unwrap()).is_err());
        let hour = tlv(TAG_UTC_TIME, &[b"261023240000Z"]).unwrap();
        assert!(parse_time(&single(&hour, TAG_UTC_TIME).unwrap()).is_err());
        let offset = tlv(TAG_UTC_TIME, &[b"2610231234+0300"]).unwrap();
        assert!(parse_time(&single(&offset, TAG_UTC_TIME).unwrap()).is_err());
    }
}
