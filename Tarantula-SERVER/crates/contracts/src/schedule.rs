//! Agendas generalizadas (03-T14): a definicao de slot, fuso e identidade de ocorrencia que o SERVER e
//! o AGENT compartilham. E o MESMO codigo nos dois lados (DEC-041: "SERVER e AGENT usam a mesma
//! definicao de slot/fuso; UTC e a referencia de execucao"); nenhuma regra de calendario existe fora
//! deste modulo.
//!
//! * **Cadencia.** `Cron` (5 campos, fuso IANA) ou `Interval` (segundos fixos a partir de uma
//!   ancora UTC). Um slot e um instante UTC em segundos; a execucao e sempre comparada em UTC.
//! * **Fuso sem banco de fusos.** O AGENT nao tem (nem deve ter) um banco IANA: o pacote assinado
//!   traz, por fuso, as transicoes de deslocamento da janela de validade (`ZoneRules`), calculadas
//!   pelo SERVER a partir do banco de fusos do PostgreSQL. A janela `[valid_from, valid_to]` das
//!   regras e o limite do que se enumera: fora dela a regra nao e conhecida e nada e inventado.
//! * **Horario local que nao existe (lacuna, primavera).** `02:30` numa noite em que o relogio salta
//!   de 02:00 para 03:00 e executado UMA vez, no instante que o deslocamento ANTERIOR a transicao da
//!   (03:30 local), e se o horario `03:30` tambem casa a expressao os dois coincidem num so slot
//!   (os slots sao um conjunto de instantes).
//! * **Horario local que existe duas vezes (sobreposicao, outono).** `01:30` numa noite em que o
//!   relogio volta de 02:00 para 01:00 e executado UMA vez, na PRIMEIRA ocorrencia (o instante mais
//!   cedo). Consequencia documentada: uma expressao que casa todas as horas (`0 * * * *`) nao executa
//!   a segunda passagem da hora repetida; quem precisa de cadencia regular usa `Interval`, que nao
//!   depende de fuso.
//! * **Dia do mes e dia da semana.** Como no cron tradicional: se os dois campos sao restritos (nenhum
//!   comeca por `*`), o dia casa se QUALQUER um casa; senao, os dois precisam casar.
//! * **Catch-up.** `due` devolve, para o intervalo `(coberto_ate, agora]`, UM slot (o mais recente) e
//!   quantos anteriores foram absorvidos: nunca uma tempestade de execucoes atrasadas.
//! * **Identidade.** `occurrence_id` = SHA-256 truncado de (organizacao, ativo, agenda, revisao, slot
//!   UTC): retransmitir ou reexecutar o mesmo slot da mesma revisao e sempre o mesmo identificador.

use ring::digest::{SHA256, digest};

/// Intervalo fixo minimo e maximo, em segundos.
pub const MIN_INTERVAL_SECONDS: u32 = 60;
pub const MAX_INTERVAL_SECONDS: u32 = 366 * 86_400;
pub const MAX_CRON_CHARS: usize = 128;
pub const MAX_ZONE_NAME_CHARS: usize = 64;
pub const MAX_ZONE_TRANSITIONS: usize = 128;
/// Maior deslocamento aceito de um fuso, em segundos (18 horas, acima do maior real).
pub const MAX_OFFSET_SECONDS: i32 = 18 * 3_600;
/// Teto de slots devolvidos por uma consulta (protege memoria e tempo; 400 dias de `* * * * *`
/// cabem: 576 000).
pub const MAX_SLOTS_PER_QUERY: usize = 1_000_000;

const DAY: i64 = 86_400;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScheduleError {
    /// Expressao cron mal formada (campo, faixa, passo ou numero de campos).
    CronSyntax,
    /// A expressao e valida mas nenhuma data do calendario a satisfaz (ex.: `0 0 31 2 *`).
    CronNeverFires,
    IntervalOutOfRange,
    /// Nome de fuso fora do formato IANA aceito.
    ZoneName,
    /// Regras de fuso inconsistentes (ordem, deslocamentos, janela).
    ZoneRules,
    TooManySlots,
    /// O intervalo pedido sai da janela em que as regras do fuso sao conhecidas.
    OutsideZoneRules,
}

impl ScheduleError {
    /// Codigo estavel, sem texto de entrada.
    pub fn code(self) -> &'static str {
        match self {
            Self::CronSyntax => "cron_invalid",
            Self::CronNeverFires => "cron_never_fires",
            Self::IntervalOutOfRange => "interval_out_of_range",
            Self::ZoneName => "time_zone_invalid",
            Self::ZoneRules => "zone_rules_invalid",
            Self::TooManySlots => "too_many_slots",
            Self::OutsideZoneRules => "outside_zone_rules",
        }
    }
}

impl std::fmt::Display for ScheduleError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.code())
    }
}

impl std::error::Error for ScheduleError {}

// ---------------------------------------------------------------------------------------------
// Calendario civil (algoritmos de Howard Hinnant, dominio publico)
// ---------------------------------------------------------------------------------------------

/// Dias desde 1970-01-01 de uma data civil proleptica gregoriana.
pub fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let year_of_era = year.rem_euclid(400);
    let month_index = i64::from((month + 9) % 12);
    let day_of_year = (153 * month_index + 2) / 5 + i64::from(day) - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

/// Data civil (ano, mes 1..=12, dia 1..=31) de um numero de dias desde 1970-01-01.
pub fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let shifted = days + 719_468;
    let era = shifted.div_euclid(146_097);
    let day_of_era = shifted.rem_euclid(146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_index = (5 * day_of_year + 2) / 153;
    let day = (day_of_year - (153 * month_index + 2) / 5 + 1) as u32;
    let month = if month_index < 10 {
        month_index + 3
    } else {
        month_index - 9
    } as u32;
    (if month <= 2 { year + 1 } else { year }, month, day)
}

fn is_leap(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
}

fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        2 if is_leap(year) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// Dia da semana (0 = domingo) de um numero de dias desde 1970-01-01 (uma quinta-feira).
fn weekday(days: i64) -> u32 {
    (days + 4).rem_euclid(7) as u32
}

// ---------------------------------------------------------------------------------------------
// Regras de fuso
// ---------------------------------------------------------------------------------------------

/// O deslocamento UTC de um fuso IANA ao longo de uma janela: `initial_offset` vale desde
/// `valid_from`; cada `(instante, deslocamento)` de `transitions` vale a partir do instante (UTC,
/// inclusive) ate a proxima transicao.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZoneRules {
    name: String,
    valid_from: i64,
    valid_to: i64,
    initial_offset: i32,
    transitions: Vec<(i64, i32)>,
}

/// `Area/Local` do banco IANA (ate tres segmentos) ou `UTC`: letras, digitos, `_`, `+`, `-`.
pub fn valid_zone_name(name: &str) -> bool {
    let segment = |part: &str| {
        !part.is_empty()
            && part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'+' | b'-'))
    };
    name.len() <= MAX_ZONE_NAME_CHARS
        && name.split('/').count() <= 3
        && name.split('/').all(segment)
        && name.bytes().next().is_some_and(|b| b.is_ascii_alphabetic())
}

impl ZoneRules {
    pub fn new(
        name: &str,
        valid_from: i64,
        valid_to: i64,
        initial_offset: i32,
        transitions: Vec<(i64, i32)>,
    ) -> Result<Self, ScheduleError> {
        if !valid_zone_name(name) {
            return Err(ScheduleError::ZoneName);
        }
        if valid_from >= valid_to
            || initial_offset.abs() > MAX_OFFSET_SECONDS
            || transitions.len() > MAX_ZONE_TRANSITIONS
        {
            return Err(ScheduleError::ZoneRules);
        }
        let mut previous = valid_from;
        for (at, offset) in &transitions {
            if *at <= previous || *at > valid_to || offset.abs() > MAX_OFFSET_SECONDS {
                return Err(ScheduleError::ZoneRules);
            }
            previous = *at;
        }
        Ok(Self {
            name: name.to_owned(),
            valid_from,
            valid_to,
            initial_offset,
            transitions,
        })
    }

    /// UTC sem transicoes, valido por (praticamente) todo o intervalo representavel.
    pub fn utc() -> Self {
        Self {
            name: "UTC".to_owned(),
            valid_from: i64::MIN / 4,
            valid_to: i64::MAX / 4,
            initial_offset: 0,
            transitions: Vec::new(),
        }
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn valid_from(&self) -> i64 {
        self.valid_from
    }

    pub fn valid_to(&self) -> i64 {
        self.valid_to
    }

    pub fn initial_offset(&self) -> i32 {
        self.initial_offset
    }

    pub fn transitions(&self) -> &[(i64, i32)] {
        &self.transitions
    }

    /// O deslocamento (segundos a leste de UTC) em vigor no instante `at`.
    pub fn offset_at(&self, at: i64) -> i32 {
        let after = self.transitions.partition_point(|(start, _)| *start <= at);
        match after {
            0 => self.initial_offset,
            n => self.transitions[n - 1].1,
        }
    }

    fn offset_range(&self) -> (i32, i32) {
        self.transitions
            .iter()
            .map(|(_, offset)| *offset)
            .chain(std::iter::once(self.initial_offset))
            .fold((i32::MAX, i32::MIN), |(lo, hi), o| (lo.min(o), hi.max(o)))
    }

    /// O instante UTC de um horario local (segundos desde 1970-01-01T00:00 "de parede"): o unico, se
    /// existe uma vez; o MAIS CEDO, se existe duas (sobreposicao); e, se nao existe (lacuna), o
    /// resultado do deslocamento anterior a transicao.
    pub fn resolve_local(&self, local: i64) -> Result<i64, ScheduleError> {
        let mut best: Option<i64> = None;
        let mut offsets: Vec<i32> = self.transitions.iter().map(|(_, o)| *o).collect();
        offsets.push(self.initial_offset);
        offsets.sort_unstable();
        offsets.dedup();
        for offset in offsets {
            let candidate = local - i64::from(offset);
            if self.offset_at(candidate) == offset {
                best = Some(best.map_or(candidate, |current| current.min(candidate)));
            }
        }
        if let Some(instant) = best {
            return Ok(instant);
        }
        // Lacuna: o horario local nao existe. Acha a transicao cujo intervalo inexistente o contem.
        let mut before = self.initial_offset;
        for (start, after) in &self.transitions {
            if *after > before {
                let lo = start + i64::from(before);
                let hi = start + i64::from(*after);
                if (lo..hi).contains(&local) {
                    return Ok(local - i64::from(before));
                }
            }
            before = *after;
        }
        Err(ScheduleError::ZoneRules)
    }
}

// ---------------------------------------------------------------------------------------------
// Cron
// ---------------------------------------------------------------------------------------------

/// Uma expressao cron de 5 campos (minuto hora dia-do-mes mes dia-da-semana), validada.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cron {
    minutes: u64,
    hours: u32,
    days: u32,
    months: u16,
    weekdays: u8,
    day_star: bool,
    weekday_star: bool,
}

fn number(text: &str) -> Result<u32, ScheduleError> {
    if text.is_empty() || text.len() > 2 || !text.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ScheduleError::CronSyntax);
    }
    text.parse().map_err(|_| ScheduleError::CronSyntax)
}

/// Um campo: lista de itens `*`, `n`, `a-b`, `*/s`, `a-b/s`, `a/s`. Devolve o conjunto de valores
/// (bits) e se o campo comeca por `*`. `max` e o maior valor escrito (7 no dia da semana); `star_max`,
/// o ultimo valor que `*` cobre.
fn field(text: &str, min: u32, max: u32, star_max: u32) -> Result<(u64, bool), ScheduleError> {
    if text.is_empty() {
        return Err(ScheduleError::CronSyntax);
    }
    let mut set = 0_u64;
    for item in text.split(',') {
        let (range, step) = match item.split_once('/') {
            Some((range, step)) => (range, Some(number(step)?)),
            None => (item, None),
        };
        let (low, high) = if range == "*" {
            (min, star_max)
        } else if let Some((low, high)) = range.split_once('-') {
            (number(low)?, number(high)?)
        } else {
            let low = number(range)?;
            (low, if step.is_some() { star_max } else { low })
        };
        if low < min || high > max || low > high {
            return Err(ScheduleError::CronSyntax);
        }
        let step = step.unwrap_or(1);
        if step == 0 || step > max {
            return Err(ScheduleError::CronSyntax);
        }
        let mut value = low;
        while value <= high {
            set |= 1_u64 << value;
            value += step;
        }
    }
    Ok((set, text.starts_with('*')))
}

impl Cron {
    pub fn parse(expression: &str) -> Result<Self, ScheduleError> {
        if expression.len() > MAX_CRON_CHARS
            || !expression
                .bytes()
                .all(|b| b.is_ascii() && (b == b' ' || !b.is_ascii_control()))
        {
            return Err(ScheduleError::CronSyntax);
        }
        let parts: Vec<&str> = expression.split_whitespace().collect();
        let [minute, hour, day, month, weekday] = parts.as_slice() else {
            return Err(ScheduleError::CronSyntax);
        };
        let (minutes, _) = field(minute, 0, 59, 59)?;
        let (hours, _) = field(hour, 0, 23, 23)?;
        let (days, day_star) = field(day, 1, 31, 31)?;
        let (months, _) = field(month, 1, 12, 12)?;
        let (weekdays, weekday_star) = field(weekday, 0, 7, 6)?;
        // Domingo pode ser escrito 0 ou 7.
        let weekdays = ((weekdays & 0x7f) | ((weekdays >> 7) & 1)) as u8;
        let cron = Self {
            minutes,
            hours: hours as u32,
            days: days as u32,
            months: months as u16,
            weekdays,
            day_star,
            weekday_star,
        };
        if !cron.fires_somewhere() {
            return Err(ScheduleError::CronNeverFires);
        }
        Ok(cron)
    }

    fn day_matches(&self, year: i64, month: u32, day: u32, weekday: u32) -> bool {
        if self.months & (1 << month) == 0 || day > days_in_month(year, month) {
            return false;
        }
        let by_day = self.days & (1 << day) != 0;
        let by_weekday = self.weekdays & (1 << weekday) != 0;
        if self.day_star || self.weekday_star {
            by_day && by_weekday
        } else {
            by_day || by_weekday
        }
    }

    /// Alguma data do ciclo de 28 anos (que cobre bissextos e dias da semana) a satisfaz.
    fn fires_somewhere(&self) -> bool {
        (2000..2028).any(|year| {
            let first = days_from_civil(year, 1, 1);
            (0..if is_leap(year) { 366 } else { 365 }).any(|offset| {
                let days = first + offset;
                let (y, m, d) = civil_from_days(days);
                self.day_matches(y, m, d, weekday(days))
            })
        })
    }
}

// ---------------------------------------------------------------------------------------------
// Cadencia e slots
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Cadence {
    Cron(Cron),
    /// Slots em `ancora + k * segundos`, `k >= 0`, em UTC (nao depende de fuso).
    Interval {
        seconds: u32,
        anchor: i64,
    },
}

impl Cadence {
    pub fn interval(seconds: u32, anchor: i64) -> Result<Self, ScheduleError> {
        if !(MIN_INTERVAL_SECONDS..=MAX_INTERVAL_SECONDS).contains(&seconds) {
            return Err(ScheduleError::IntervalOutOfRange);
        }
        Ok(Self::Interval { seconds, anchor })
    }

    pub fn cron(expression: &str) -> Result<Self, ScheduleError> {
        Cron::parse(expression).map(Self::Cron)
    }
}

/// Os slots `s` com `after < s <= until`, em ordem crescente e sem repeticao. Para `Cron` o intervalo
/// precisa estar dentro da janela das regras do fuso (use `ZoneRules::valid_from`/`valid_to`).
pub fn slots(
    cadence: &Cadence,
    zone: &ZoneRules,
    after: i64,
    until: i64,
) -> Result<Vec<i64>, ScheduleError> {
    if until <= after {
        return Ok(Vec::new());
    }
    match cadence {
        Cadence::Interval { seconds, anchor } => {
            let step = i64::from(*seconds);
            let first = if after < *anchor {
                0
            } else {
                (after - anchor) / step + 1
            };
            if until < *anchor {
                return Ok(Vec::new());
            }
            let last = (until - anchor) / step;
            if last < first {
                return Ok(Vec::new());
            }
            if (last - first + 1) as u128 > MAX_SLOTS_PER_QUERY as u128 {
                return Err(ScheduleError::TooManySlots);
            }
            Ok((first..=last).map(|k| anchor + k * step).collect())
        }
        Cadence::Cron(cron) => {
            if after < zone.valid_from || until > zone.valid_to {
                return Err(ScheduleError::OutsideZoneRules);
            }
            let (lowest, highest) = zone.offset_range();
            let first_day = (after + 1 + i64::from(lowest)).div_euclid(DAY) - 1;
            let last_day = (until + i64::from(highest)).div_euclid(DAY) + 1;
            let mut found: Vec<i64> = Vec::new();
            for days in first_day..=last_day {
                let (year, month, day) = civil_from_days(days);
                if !cron.day_matches(year, month, day, weekday(days)) {
                    continue;
                }
                for hour in (0..24).filter(|h| cron.hours & (1 << h) != 0) {
                    for minute in (0..60).filter(|m| cron.minutes & (1 << m) != 0) {
                        let local = days * DAY + i64::from(hour) * 3_600 + i64::from(minute) * 60;
                        let instant = zone.resolve_local(local)?;
                        if instant > after && instant <= until {
                            found.push(instant);
                            if found.len() > MAX_SLOTS_PER_QUERY {
                                return Err(ScheduleError::TooManySlots);
                            }
                        }
                    }
                }
            }
            found.sort_unstable();
            found.dedup();
            Ok(found)
        }
    }
}

/// O primeiro slot depois de `after` dentro de `horizon_seconds`, se houver.
pub fn next_slot(
    cadence: &Cadence,
    zone: &ZoneRules,
    after: i64,
    horizon_seconds: i64,
) -> Result<Option<i64>, ScheduleError> {
    let ceiling = match cadence {
        Cadence::Cron(_) => after.saturating_add(horizon_seconds).min(zone.valid_to),
        Cadence::Interval { .. } => after.saturating_add(horizon_seconds),
    };
    let mut reach = DAY.min(ceiling - after).max(0);
    loop {
        let found = slots(cadence, zone, after, after + reach)?;
        if let Some(first) = found.first() {
            return Ok(Some(*first));
        }
        if after + reach >= ceiling {
            return Ok(None);
        }
        reach = (reach * 8).min(ceiling - after);
    }
}

/// A execucao devida: o slot mais recente do intervalo e quantos slots anteriores foram absorvidos.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Due {
    pub slot: i64,
    pub absorbed: u64,
}

/// Catch-up (coalescencia): dos slots em `(covered_until, now]`, UMA execucao (o slot mais recente);
/// os anteriores contam em `absorbed` e nunca rodam. `None`: nada devido.
pub fn due(
    cadence: &Cadence,
    zone: &ZoneRules,
    covered_until: i64,
    now: i64,
) -> Result<Option<Due>, ScheduleError> {
    let after = match cadence {
        Cadence::Cron(_) => covered_until.max(zone.valid_from),
        Cadence::Interval { .. } => covered_until,
    };
    let now = match cadence {
        Cadence::Cron(_) => now.min(zone.valid_to),
        Cadence::Interval { .. } => now,
    };
    match cadence {
        // Sem materializar milhares de slots: o ultimo e a contagem saem da aritmetica.
        Cadence::Interval { seconds, anchor } if now >= *anchor && now > after => {
            let step = i64::from(*seconds);
            let first = if after < *anchor {
                0
            } else {
                (after - anchor) / step + 1
            };
            let last = (now - anchor) / step;
            Ok((last >= first).then(|| Due {
                slot: anchor + last * step,
                absorbed: (last - first) as u64,
            }))
        }
        Cadence::Interval { .. } => Ok(None),
        Cadence::Cron(_) => {
            let found = slots(cadence, zone, after, now)?;
            Ok(found.last().map(|slot| Due {
                slot: *slot,
                absorbed: (found.len() - 1) as u64,
            }))
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Identidade da ocorrencia
// ---------------------------------------------------------------------------------------------

const OCCURRENCE_LABEL: &[u8] = b"tarantula/schedule-occurrence/v1\0";

/// O identificador determinístico (32 hexadecimais) da ocorrencia de um slot: organizacao, ativo,
/// agenda, revisao da agenda e instante UTC programado. Vale para o job do SERVER (id do job) e para o
/// registro local do AGENT; retransmissao e reexecucao do mesmo slot da mesma revisao nao criam outro.
pub fn occurrence_id(
    organization_id: &str,
    asset_id: &str,
    schedule_id: &str,
    revision: u64,
    slot: i64,
) -> String {
    let mut material = OCCURRENCE_LABEL.to_vec();
    for part in [organization_id, asset_id, schedule_id] {
        // Comprimento antes do texto: ("ab","c") e ("a","bc") nunca colidem.
        material.extend_from_slice(&(part.len() as u16).to_be_bytes());
        material.extend_from_slice(part.as_bytes());
    }
    material.extend_from_slice(&revision.to_be_bytes());
    material.extend_from_slice(&slot.to_be_bytes());
    digest(&SHA256, &material).as_ref()[..16]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn utc(year: i64, month: u32, day: u32, hour: i64, minute: i64) -> i64 {
        days_from_civil(year, month, day) * DAY + hour * 3_600 + minute * 60
    }

    /// America/New_York em 2026: -5h, +1h em 2026-03-08 07:00Z, -1h em 2026-11-01 06:00Z.
    fn new_york() -> ZoneRules {
        ZoneRules::new(
            "America/New_York",
            utc(2026, 1, 1, 0, 0),
            utc(2027, 1, 1, 0, 0),
            -18_000,
            vec![
                (utc(2026, 3, 8, 7, 0), -14_400),
                (utc(2026, 11, 1, 6, 0), -18_000),
            ],
        )
        .unwrap()
    }

    /// Europe/Berlin em 2026: +1h, +2h em 2026-03-29 01:00Z, +1h em 2026-10-25 01:00Z.
    fn berlin() -> ZoneRules {
        ZoneRules::new(
            "Europe/Berlin",
            utc(2026, 1, 1, 0, 0),
            utc(2027, 1, 1, 0, 0),
            3_600,
            vec![
                (utc(2026, 3, 29, 1, 0), 7_200),
                (utc(2026, 10, 25, 1, 0), 3_600),
            ],
        )
        .unwrap()
    }

    /// Australia/Lord_Howe em 2026 (hemisferio sul, meia hora): +11:00 ate 2026-04-04 15:00Z, +10:30
    /// depois, +11:00 de novo a partir de 2026-10-03 15:30Z.
    fn lord_howe() -> ZoneRules {
        ZoneRules::new(
            "Australia/Lord_Howe",
            utc(2026, 1, 1, 0, 0),
            utc(2027, 1, 1, 0, 0),
            39_600,
            vec![
                (utc(2026, 4, 4, 15, 0), 37_800),
                (utc(2026, 10, 3, 15, 30), 39_600),
            ],
        )
        .unwrap()
    }

    fn cron(expression: &str) -> Cadence {
        Cadence::cron(expression).unwrap()
    }

    #[test]
    fn civil_calendar_round_trips_and_knows_the_epoch() {
        assert_eq!(days_from_civil(1970, 1, 1), 0);
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(weekday(0), 4);
        for days in [-800_000_i64, -1, 0, 19_000, 20_513, 365_000] {
            let (y, m, d) = civil_from_days(days);
            assert_eq!(days_from_civil(y, m, d), days);
        }
        assert_eq!(civil_from_days(days_from_civil(2028, 2, 29)), (2028, 2, 29));
        assert_eq!(utc(2026, 3, 8, 7, 0), 1_772_953_200);
    }

    #[test]
    fn a_daily_slot_in_a_zone_without_dst_is_fixed_in_utc() {
        let zone = ZoneRules::new(
            "America/Sao_Paulo",
            utc(2026, 1, 1, 0, 0),
            utc(2027, 1, 1, 0, 0),
            -10_800,
            vec![],
        )
        .unwrap();
        let found = slots(
            &cron("30 2 * * *"),
            &zone,
            utc(2026, 6, 1, 0, 0),
            utc(2026, 6, 4, 0, 0),
        )
        .unwrap();
        assert_eq!(
            found,
            vec![
                utc(2026, 6, 1, 5, 30),
                utc(2026, 6, 2, 5, 30),
                utc(2026, 6, 3, 5, 30)
            ]
        );
    }

    #[test]
    fn the_spring_gap_runs_once_at_the_instant_of_the_offset_before_the_transition() {
        // 02:30 de 2026-03-08 em Nova York nao existe: o relogio salta de 02:00 EST para 03:00 EDT.
        let found = slots(
            &cron("30 2 * * *"),
            &new_york(),
            utc(2026, 3, 7, 0, 0),
            utc(2026, 3, 10, 0, 0),
        )
        .unwrap();
        assert_eq!(
            found,
            vec![
                utc(2026, 3, 7, 7, 30), // 02:30 EST
                utc(2026, 3, 8, 7, 30), // "02:30" inexistente -> 07:30Z = 03:30 EDT
                utc(2026, 3, 9, 6, 30), // 02:30 EDT
            ]
        );
    }

    #[test]
    fn a_gap_slot_and_the_real_local_time_that_equals_it_are_one_slot() {
        // 02:30 (inexistente) e 03:30 casam, e os dois sao 07:30Z: um slot.
        let found = slots(
            &cron("30 2,3 * * *"),
            &new_york(),
            utc(2026, 3, 7, 12, 0),
            utc(2026, 3, 8, 12, 0),
        )
        .unwrap();
        assert_eq!(found, vec![utc(2026, 3, 8, 7, 30)]);
    }

    #[test]
    fn every_minute_inside_the_gap_is_pushed_forward_and_none_is_lost() {
        // "*/30 2 * * *" no dia da lacuna: 02:00 -> 03:00 EDT e 02:30 -> 03:30 EDT.
        let found = slots(
            &cron("*/30 2 * * *"),
            &new_york(),
            utc(2026, 3, 8, 0, 0),
            utc(2026, 3, 9, 0, 0),
        )
        .unwrap();
        assert_eq!(found, vec![utc(2026, 3, 8, 7, 0), utc(2026, 3, 8, 7, 30)]);
    }

    #[test]
    fn the_fall_overlap_runs_once_at_the_first_occurrence() {
        // 01:30 de 2026-11-01 em Nova York existe duas vezes (EDT 05:30Z e EST 06:30Z): so a primeira.
        let found = slots(
            &cron("30 1 * * *"),
            &new_york(),
            utc(2026, 10, 31, 0, 0),
            utc(2026, 11, 3, 0, 0),
        )
        .unwrap();
        assert_eq!(
            found,
            vec![
                utc(2026, 10, 31, 5, 30), // 01:30 EDT
                utc(2026, 11, 1, 5, 30),  // 01:30 EDT, a primeira
                utc(2026, 11, 2, 6, 30),  // 01:30 EST
            ]
        );
    }

    #[test]
    fn an_hourly_cron_skips_the_repeated_hour_and_an_interval_does_not() {
        // Limite documentado do cron: "0 * * * *" nao tem a segunda passagem de 01:00 (06:00Z).
        let from = utc(2026, 11, 1, 3, 0);
        let to = utc(2026, 11, 1, 9, 0);
        let hourly = slots(&cron("0 * * * *"), &new_york(), from, to).unwrap();
        assert!(hourly.contains(&utc(2026, 11, 1, 5, 0)));
        assert!(!hourly.contains(&utc(2026, 11, 1, 6, 0)));
        let fixed = slots(&Cadence::interval(3_600, 0).unwrap(), &new_york(), from, to).unwrap();
        assert!(fixed.contains(&utc(2026, 11, 1, 6, 0)));
        assert_eq!(fixed.len(), 6);
    }

    #[test]
    fn berlin_and_lord_howe_follow_their_own_transitions() {
        let found = slots(
            &cron("0 2 * * *"),
            &berlin(),
            utc(2026, 3, 28, 0, 0),
            utc(2026, 3, 30, 12, 0),
        )
        .unwrap();
        // 28/03 02:00 CET = 01:00Z; 29/03 02:00 nao existe (01:00Z -> 03:00 CEST): vira 03:00 CEST = 01:00Z;
        // 30/03 02:00 CEST = 00:00Z.
        assert_eq!(
            found,
            vec![
                utc(2026, 3, 28, 1, 0),
                utc(2026, 3, 29, 1, 0),
                utc(2026, 3, 30, 0, 0)
            ]
        );
        let autumn = slots(
            &cron("30 2 * * *"),
            &berlin(),
            utc(2026, 10, 24, 0, 0),
            utc(2026, 10, 27, 0, 0),
        )
        .unwrap();
        // 25/10 02:30 existe duas vezes (CEST 00:30Z e CET 01:30Z): a primeira.
        assert_eq!(
            autumn,
            vec![
                utc(2026, 10, 24, 0, 30),
                utc(2026, 10, 25, 0, 30),
                utc(2026, 10, 26, 1, 30)
            ]
        );
        // Lord Howe: em 2026-10-04 o relogio salta de 02:00 (+10:30) para 02:30 (+11:00).
        let south = slots(
            &cron("15 2 * * *"),
            &lord_howe(),
            utc(2026, 10, 3, 0, 0),
            utc(2026, 10, 6, 0, 0),
        )
        .unwrap();
        // 03/10 02:15 +10:30 = 02/10 15:45Z (antes do intervalo); 04/10 02:15 nao existe -> 03/10 15:45Z;
        // 05/10 02:15 +11:00 = 04/10 15:15Z; 06/10 02:15 +11:00 = 05/10 15:15Z.
        assert_eq!(
            south,
            vec![
                utc(2026, 10, 3, 15, 45),
                utc(2026, 10, 4, 15, 15),
                utc(2026, 10, 5, 15, 15)
            ]
        );
    }

    #[test]
    fn invalid_expressions_are_refused() {
        for bad in [
            "",
            "* * * *",
            "* * * * * *",
            "60 * * * *",
            "* 24 * * *",
            "* * 0 * *",
            "* * 32 * *",
            "* * * 13 *",
            "* * * * 8",
            "5-1 * * * *",
            "*/0 * * * *",
            "*/ * * * *",
            "a * * * *",
            "1,,2 * * * *",
            "-1 * * * *",
            "1.5 * * * *",
            "@daily",
            "1 2 3 jan *",
            "1 2 3 4 mon",
            "*/100 * * * *",
        ] {
            assert_eq!(Cron::parse(bad), Err(ScheduleError::CronSyntax), "{bad:?}");
        }
        assert!(Cron::parse(&"1 ".repeat(100)).is_err());
        assert!(Cron::parse("1 2 3 4 \u{e9}").is_err());
        assert!(Cron::parse("1 2 3 4 5\u{0}").is_err());
    }

    #[test]
    fn an_expression_that_never_fires_is_refused() {
        for never in ["0 0 31 2 *", "0 0 30 2 *", "0 0 31 4,6,9,11 *"] {
            assert_eq!(
                Cron::parse(never),
                Err(ScheduleError::CronNeverFires),
                "{never}"
            );
        }
        // Existe (29 de fevereiro), ainda que raro.
        assert!(Cron::parse("0 0 29 2 *").is_ok());
        // Dia do mes OU dia da semana: "0 0 31 2 1" dispara toda segunda-feira de fevereiro.
        assert!(Cron::parse("0 0 31 2 1").is_ok());
    }

    #[test]
    fn day_of_month_and_day_of_week_follow_the_traditional_rule() {
        let zone = ZoneRules::utc();
        let from = utc(2026, 6, 1, 0, 0) - 1;
        let to = utc(2026, 7, 1, 0, 0);
        // Os dois restritos: o 15 OU toda segunda-feira (1, 8, 15, 22, 29 de junho de 2026 sao segundas).
        let either = slots(&cron("0 0 15 * 1"), &zone, from, to).unwrap();
        assert_eq!(either.len(), 5);
        assert!(either.contains(&utc(2026, 6, 15, 0, 0)));
        // Um dos dois e `*`: os dois precisam casar (segunda-feira E dia 15: 15/06/2026 e segunda).
        let both = slots(&cron("0 0 15 * *"), &zone, from, to).unwrap();
        assert_eq!(both, vec![utc(2026, 6, 15, 0, 0)]);
        // `*/7` comeca por `*`: dia do mes E segunda-feira (1, 8, 15, 22 e 29 de junho de 2026 sao segundas).
        let and = slots(&cron("0 0 */7 * 1"), &zone, from, to).unwrap();
        assert_eq!(and.len(), 5);
        // 7 e 0 sao domingo.
        let sundays = slots(&cron("0 0 * * 7"), &zone, from, to).unwrap();
        assert_eq!(sundays, slots(&cron("0 0 * * 0"), &zone, from, to).unwrap());
        assert_eq!(sundays.len(), 4);
    }

    #[test]
    fn steps_ranges_and_lists_expand_as_written() {
        let zone = ZoneRules::utc();
        let day = slots(
            &cron("10-40/15,55 6,18 * * *"),
            &zone,
            utc(2026, 6, 1, 0, 0) - 1,
            utc(2026, 6, 2, 0, 0) - 1,
        )
        .unwrap();
        let expected: Vec<i64> = [6, 18]
            .into_iter()
            .flat_map(|h| [10, 25, 40, 55].map(|m| utc(2026, 6, 1, h, m)))
            .collect();
        assert_eq!(day, expected);
    }

    #[test]
    fn interval_slots_follow_the_anchor_and_never_precede_it() {
        let cadence = Cadence::interval(300, 1_000).unwrap();
        let zone = ZoneRules::utc();
        assert_eq!(slots(&cadence, &zone, 0, 999).unwrap(), Vec::<i64>::new());
        assert_eq!(slots(&cadence, &zone, 0, 1_000).unwrap(), vec![1_000]);
        assert_eq!(
            slots(&cadence, &zone, 1_000, 1_900).unwrap(),
            vec![1_300, 1_600, 1_900]
        );
        assert!(Cadence::interval(59, 0).is_err());
        assert!(Cadence::interval(MAX_INTERVAL_SECONDS + 1, 0).is_err());
    }

    #[test]
    fn catch_up_runs_one_execution_for_everything_that_was_missed() {
        let zone = ZoneRules::utc();
        let every_five = cron("*/5 * * * *");
        // Uma hora fora: 12 slots perdidos, um so devido (o mais recente) e 11 absorvidos.
        let start = utc(2026, 6, 1, 10, 0);
        let due_now = due(&every_five, &zone, start, utc(2026, 6, 1, 11, 2))
            .unwrap()
            .unwrap();
        assert_eq!(due_now.slot, utc(2026, 6, 1, 11, 0));
        assert_eq!(due_now.absorbed, 11);
        // Nada devido antes do proximo slot.
        assert_eq!(
            due(
                &every_five,
                &zone,
                utc(2026, 6, 1, 11, 0),
                utc(2026, 6, 1, 11, 4)
            )
            .unwrap(),
            None
        );
        // O intervalo fixo da o mesmo resultado sem materializar nada: 30 dias de 60 s.
        let fixed = Cadence::interval(60, 0).unwrap();
        let month = due(&fixed, &zone, 1_000_000, 1_000_000 + 30 * 86_400 + 30)
            .unwrap()
            .unwrap();
        assert_eq!(month.slot, 1_000_000 + 30 * 86_400 + 20);
        assert_eq!(month.absorbed, 30 * 1_440);
    }

    #[test]
    fn catch_up_is_bounded_by_the_zone_window_not_by_invention() {
        let zone = new_york();
        let cadence = cron("0 12 * * *");
        // Antes do inicio das regras nada e inventado: o piso do intervalo sobe para `valid_from`.
        let due_now = due(
            &cadence,
            &zone,
            utc(2025, 12, 1, 0, 0),
            utc(2026, 1, 3, 0, 0),
        )
        .unwrap()
        .unwrap();
        assert_eq!(due_now.slot, utc(2026, 1, 2, 17, 0));
        assert_eq!(due_now.absorbed, 1);
        assert_eq!(
            slots(
                &cadence,
                &zone,
                utc(2025, 12, 1, 0, 0),
                utc(2026, 1, 3, 0, 0)
            ),
            Err(ScheduleError::OutsideZoneRules)
        );
    }

    #[test]
    fn next_slot_finds_a_rare_one_and_reports_none_beyond_the_horizon() {
        let zone = ZoneRules::utc();
        let leap_day = cron("0 0 29 2 *");
        assert_eq!(
            next_slot(&leap_day, &zone, utc(2026, 3, 1, 0, 0), 5 * 366 * DAY).unwrap(),
            Some(utc(2028, 2, 29, 0, 0))
        );
        assert_eq!(
            next_slot(&leap_day, &zone, utc(2026, 3, 1, 0, 0), 30 * DAY).unwrap(),
            None
        );
        assert_eq!(
            next_slot(&Cadence::interval(60, 0).unwrap(), &zone, 100, DAY).unwrap(),
            Some(120)
        );
    }

    #[test]
    fn zone_rules_reject_inconsistent_data() {
        let ok = || (utc(2026, 1, 1, 0, 0), utc(2027, 1, 1, 0, 0));
        let (from, to) = ok();
        assert!(ZoneRules::new("America/New_York", from, to, 0, vec![]).is_ok());
        assert_eq!(
            ZoneRules::new("bad zone", from, to, 0, vec![]),
            Err(ScheduleError::ZoneName)
        );
        assert_eq!(
            ZoneRules::new("EST5EDT,M3.2.0,M11.1.0", from, to, 0, vec![]),
            Err(ScheduleError::ZoneName)
        );
        assert_eq!(
            ZoneRules::new("../etc", from, to, 0, vec![]),
            Err(ScheduleError::ZoneName)
        );
        assert_eq!(
            ZoneRules::new("A", to, from, 0, vec![]),
            Err(ScheduleError::ZoneRules)
        );
        assert_eq!(
            ZoneRules::new("A", from, to, 19 * 3_600, vec![]),
            Err(ScheduleError::ZoneRules)
        );
        // Fora de ordem, repetida, antes do inicio ou depois do fim.
        for bad in [
            vec![(from + 10, 0), (from + 5, 0)],
            vec![(from + 10, 0), (from + 10, 3_600)],
            vec![(from, 0)],
            vec![(to + 1, 0)],
        ] {
            assert_eq!(
                ZoneRules::new("A", from, to, 0, bad),
                Err(ScheduleError::ZoneRules)
            );
        }
    }

    #[test]
    fn the_occurrence_id_is_deterministic_and_separates_every_component() {
        let base = occurrence_id("org", "asset", "sched", 3, 1_800_000_000);
        assert_eq!(
            base,
            occurrence_id("org", "asset", "sched", 3, 1_800_000_000)
        );
        assert_eq!(base.len(), 32);
        assert!(
            base.bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        );
        for other in [
            occurrence_id("orh", "asset", "sched", 3, 1_800_000_000),
            occurrence_id("org", "asseu", "sched", 3, 1_800_000_000),
            occurrence_id("org", "asset", "schee", 3, 1_800_000_000),
            occurrence_id("org", "asset", "sched", 4, 1_800_000_000),
            occurrence_id("org", "asset", "sched", 3, 1_800_000_001),
        ] {
            assert_ne!(base, other);
        }
        // Os limites entre os textos importam: ("ab", "c") nao e ("a", "bc").
        assert_ne!(
            occurrence_id("ab", "c", "s", 1, 0),
            occurrence_id("a", "bc", "s", 1, 0)
        );
        // Vetor fixo: a mudanca do formato e uma mudanca de contrato.
        assert_eq!(
            occurrence_id("o", "a", "s", 1, 0),
            "14ac90896aac073c6227b6d455ba6c73"
        );
    }
}
