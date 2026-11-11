//! IPv4 CIDR e a lista de negacao fixa da descoberta (05-T2): UMA implementacao, usada pelo SERVER (API e
//! pacote) e pelo AGENT (que cruza o pedido com o escopo do pacote antes de tocar qualquer IP).
//!
//! So IPv4 (Pergunta 7 do indice): um texto com `:` e `ipv6_unsupported`; qualquer outra forma que nao seja
//! `a.b.c.d/n` canonico (sem bits de host, sem zeros a esquerda, sem espacos) e `cidr_invalid`. Aritmetica de
//! `u32`, sem crate. Os codigos de erro sao os `422` estaveis do contrato.

use std::net::Ipv4Addr;

/// Uma rede IPv4 canonica: `network` nao tem bit de host.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Cidr {
    network: u32,
    prefix: u8,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CidrError {
    Invalid,
    Ipv6,
}

impl CidrError {
    pub const fn code(self) -> &'static str {
        match self {
            Self::Invalid => "cidr_invalid",
            Self::Ipv6 => "ipv6_unsupported",
        }
    }
}

/// Por que uma faixa nao pode ser sondada (`allow` de um escopo, ou alvo de uma execucao).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RangeError {
    /// Fora de RFC 1918 e de 100.64.0.0/10.
    NotPrivate,
    /// Cruza a lista de negacao fixa: nunca sondavel, nem a pedido de um administrador.
    Denied,
}

impl RangeError {
    pub const fn code(self) -> &'static str {
        match self {
            Self::NotPrivate => "range_not_private",
            Self::Denied => "range_denied",
        }
    }
}

const fn cidr(a: u8, b: u8, c: u8, d: u8, prefix: u8) -> Cidr {
    Cidr {
        network: u32::from_be_bytes([a, b, c, d]),
        prefix,
    }
}

/// A lista de negacao fixa (L3): usada por SERVER, descoberta, verificador de portas e terminal. Inclui
/// `100.100.100.200/32` (metadados de nuvem, DENTRO de 100.64.0.0/10).
pub const HARD_DENIED: [Cidr; 7] = [
    cidr(0, 0, 0, 0, 8),
    cidr(127, 0, 0, 0, 8),
    cidr(169, 254, 0, 0, 16),
    cidr(100, 100, 100, 200, 32),
    cidr(224, 0, 0, 0, 4),
    cidr(240, 0, 0, 0, 4),
    cidr(255, 255, 255, 255, 32),
];

/// O que um escopo pode conter: RFC 1918 e o espaco compartilhado de operadora (100.64.0.0/10).
pub const PRIVATE_RANGES: [Cidr; 4] = [
    cidr(10, 0, 0, 0, 8),
    cidr(172, 16, 0, 0, 12),
    cidr(192, 168, 0, 0, 16),
    cidr(100, 64, 0, 0, 10),
];

impl Cidr {
    /// `a.b.c.d/n` canonico.
    pub fn parse(text: &str) -> Result<Self, CidrError> {
        if text.contains(':') {
            return Err(CidrError::Ipv6);
        }
        let (address, prefix) = text.split_once('/').ok_or(CidrError::Invalid)?;
        let address = parse_ip(address)?;
        if prefix.is_empty()
            || prefix.len() > 2
            || !prefix.bytes().all(|byte| byte.is_ascii_digit())
            || (prefix.len() == 2 && prefix.starts_with('0'))
        {
            return Err(CidrError::Invalid);
        }
        let prefix: u8 = prefix.parse().map_err(|_| CidrError::Invalid)?;
        if prefix > 32 {
            return Err(CidrError::Invalid);
        }
        let cidr = Self {
            network: address,
            prefix,
        };
        if address & !cidr.mask() != 0 {
            return Err(CidrError::Invalid);
        }
        Ok(cidr)
    }

    const fn mask(self) -> u32 {
        if self.prefix == 0 {
            0
        } else {
            u32::MAX << (32 - self.prefix as u32)
        }
    }

    pub const fn first(self) -> u32 {
        self.network
    }

    pub const fn last(self) -> u32 {
        self.network | !self.mask()
    }

    pub const fn size(self) -> u64 {
        1_u64 << (32 - self.prefix as u32)
    }

    pub const fn contains_ip(self, ip: u32) -> bool {
        ip & self.mask() == self.network
    }

    /// `other` esta INTEIRO dentro de `self`.
    pub const fn contains(self, other: Self) -> bool {
        self.prefix <= other.prefix && self.contains_ip(other.network)
    }

    pub const fn overlaps(self, other: Self) -> bool {
        self.contains(other) || other.contains(self)
    }
}

impl std::fmt::Display for Cidr {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "{}/{}",
            Ipv4Addr::from(self.network),
            self.prefix
        )
    }
}

/// Um IPv4 literal em quatro octetos decimais (sem zeros a esquerda: `Ipv4Addr` os recusa).
pub fn parse_ip(text: &str) -> Result<u32, CidrError> {
    if text.contains(':') {
        return Err(CidrError::Ipv6);
    }
    text.parse::<Ipv4Addr>()
        .map(u32::from)
        .map_err(|_| CidrError::Invalid)
}

/// Uma faixa que um escopo pode permitir: dentro das privadas e sem tocar a lista de negacao.
pub fn check_range(range: Cidr) -> Result<(), RangeError> {
    if HARD_DENIED.iter().any(|denied| denied.overlaps(range)) {
        return Err(RangeError::Denied);
    }
    if !PRIVATE_RANGES.iter().any(|private| private.contains(range)) {
        return Err(RangeError::NotPrivate);
    }
    Ok(())
}

/// Intervalos `[first, last]` de uma lista, ordenados e fundidos (disjuntos).
fn merged(list: &[Cidr]) -> Vec<(u32, u32)> {
    let mut ranges: Vec<(u32, u32)> = list.iter().map(|c| (c.first(), c.last())).collect();
    ranges.sort_unstable();
    let mut out: Vec<(u32, u32)> = Vec::with_capacity(ranges.len());
    for (first, last) in ranges {
        match out.last_mut() {
            Some((_, end)) if u64::from(first) <= u64::from(*end) + 1 => *end = (*end).max(last),
            _ => out.push((first, last)),
        }
    }
    out
}

/// Enderecos UNICOS dos alvos menos as exclusoes (aritmetica de intervalos, sem enumerar).
pub fn effective_hosts(targets: &[Cidr], exclude: &[Cidr]) -> u64 {
    let targets = merged(targets);
    let exclude = merged(exclude);
    let total: u64 = targets
        .iter()
        .map(|(first, last)| u64::from(*last) - u64::from(*first) + 1)
        .sum();
    // Ambas as listas sao disjuntas: a soma dos cruzamentos par a par e exata.
    let removed: u64 = targets
        .iter()
        .flat_map(|(first, last)| {
            exclude.iter().map(move |(from, to)| {
                let low = (*first).max(*from);
                let high = (*last).min(*to);
                if low <= high {
                    u64::from(high) - u64::from(low) + 1
                } else {
                    0
                }
            })
        })
        .sum();
    total - removed
}

/// `ip` e um alvo efetivo: dentro de algum alvo e fora de toda exclusao.
pub fn is_effective(ip: u32, targets: &[Cidr], exclude: &[Cidr]) -> bool {
    targets.iter().any(|target| target.contains_ip(ip))
        && !exclude.iter().any(|excluded| excluded.contains_ip(ip))
}

/// Por que um alvo de execucao nao e aceito pelo escopo.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PermitError {
    /// Algum alvo nao esta inteiro dentro de uma entrada `allow`.
    OutOfScope,
    Range(RangeError),
}

impl PermitError {
    pub const fn code(self) -> &'static str {
        match self {
            Self::OutOfScope => "target_out_of_scope",
            Self::Range(error) => error.code(),
        }
    }
}

/// O alvo cabe no escopo: cada CIDR inteiro dentro de uma entrada de `allow` (um alvo que CONTEM o escopo, que o
/// cruza so em parte ou que o vizinha esta fora) e nenhum cruza a lista de negacao. Uma exclusao NAO tira o alvo
/// do escopo: so sai da contagem (`effective_hosts`).
pub fn permit(targets: &[Cidr], allow: &[Cidr]) -> Result<(), PermitError> {
    for target in targets {
        if !allow.iter().any(|entry| entry.contains(*target)) {
            return Err(PermitError::OutOfScope);
        }
        if HARD_DENIED.iter().any(|denied| denied.overlaps(*target)) {
            return Err(PermitError::Range(RangeError::Denied));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn c(text: &str) -> Cidr {
        Cidr::parse(text).unwrap_or_else(|error| panic!("{text}: {error:?}"))
    }

    #[test]
    fn parsing_is_strict_and_names_ipv6() {
        assert_eq!(c("10.0.0.0/24").to_string(), "10.0.0.0/24");
        assert_eq!(c("0.0.0.0/0").size(), 1 << 32);
        for bad in [
            "10.0.0.1/24",
            "10.0.0.0",
            "10.0.0.0/33",
            "10.0.0.0/",
            "10.0.0.0/024",
            "10.0.0.0/-1",
            " 10.0.0.0/24",
            "10.0.0.0/24 ",
            "10.0.0.256/24",
            "10.0.0/24",
            "010.0.0.0/24",
            "10.0.0.0/2 4",
            "",
            "/24",
        ] {
            assert_eq!(Cidr::parse(bad), Err(CidrError::Invalid), "{bad:?}");
        }
        for v6 in [
            "::1/128",
            "fe80::/10",
            "2001:db8::/32",
            "::ffff:10.0.0.1/128",
        ] {
            assert_eq!(Cidr::parse(v6), Err(CidrError::Ipv6), "{v6:?}");
        }
        assert_eq!(CidrError::Invalid.code(), "cidr_invalid");
        assert_eq!(CidrError::Ipv6.code(), "ipv6_unsupported");
    }

    #[test]
    fn a_range_is_private_and_never_crosses_the_fixed_denial_list() {
        for good in [
            "10.0.0.0/8",
            "172.16.0.0/12",
            "192.168.1.0/24",
            "100.64.0.0/11",
            "100.100.100.0/25",
        ] {
            assert_eq!(check_range(c(good)), Ok(()), "{good}");
        }
        // The cloud metadata address lives INSIDE 100.64.0.0/10 (L3): a range that holds it is denied.
        for denied in [
            "100.64.0.0/10",
            "100.100.100.200/32",
            "100.100.100.128/25",
            "127.0.0.1/32",
            "127.0.0.0/8",
            "169.254.169.254/32",
            "0.0.0.0/0",
            "0.0.0.0/8",
            "224.0.0.0/4",
            "239.1.1.0/24",
            "240.0.0.0/4",
            "255.255.255.255/32",
        ] {
            assert_eq!(check_range(c(denied)), Err(RangeError::Denied), "{denied}");
        }
        for public in [
            "8.8.8.0/24",
            "172.32.0.0/16",
            "192.169.0.0/16",
            "11.0.0.0/8",
            "100.128.0.0/10",
        ] {
            assert_eq!(
                check_range(c(public)),
                Err(RangeError::NotPrivate),
                "{public}"
            );
        }
        assert_eq!(RangeError::Denied.code(), "range_denied");
        assert_eq!(RangeError::NotPrivate.code(), "range_not_private");
    }

    #[test]
    fn effective_hosts_counts_the_unique_addresses_minus_the_exclusions() {
        assert_eq!(effective_hosts(&[c("10.0.0.0/24")], &[]), 256);
        // Overlapping and nested targets count once.
        assert_eq!(
            effective_hosts(
                &[c("10.0.0.0/24"), c("10.0.0.128/25"), c("10.0.0.0/24")],
                &[]
            ),
            256
        );
        // Adjacent ranges merge but do not double count.
        assert_eq!(
            effective_hosts(&[c("10.0.0.0/25"), c("10.0.0.128/25")], &[]),
            256
        );
        assert_eq!(
            effective_hosts(&[c("10.0.0.0/24")], &[c("10.0.0.0/26"), c("10.0.0.32/27")]),
            192
        );
        // An exclusion outside the targets removes nothing.
        assert_eq!(
            effective_hosts(&[c("10.0.0.0/24")], &[c("10.0.1.0/24")]),
            256
        );
        // The edge of the ceiling: 4096 and 4097.
        assert_eq!(effective_hosts(&[c("10.0.0.0/20")], &[]), 4096);
        assert_eq!(
            effective_hosts(&[c("10.0.0.0/20"), c("10.0.16.1/32")], &[]),
            4097
        );
        assert_eq!(effective_hosts(&[c("10.0.0.0/8")], &[c("10.0.0.0/8")]), 0);
    }

    #[test]
    fn a_target_is_effective_inside_the_targets_and_outside_the_exclusions() {
        let targets = [c("10.0.0.0/24")];
        let exclude = [c("10.0.0.128/25")];
        assert!(is_effective(
            parse_ip("10.0.0.5").unwrap(),
            &targets,
            &exclude
        ));
        assert!(!is_effective(
            parse_ip("10.0.0.200").unwrap(),
            &targets,
            &exclude
        ));
        assert!(!is_effective(
            parse_ip("10.0.1.5").unwrap(),
            &targets,
            &exclude
        ));
    }

    #[test]
    fn permit_checks_containment_and_a_neighbour_a_parent_or_a_part_are_all_out() {
        let allow = [c("10.0.0.0/24")];
        assert_eq!(permit(&[c("10.0.0.0/25")], &allow), Ok(()));
        assert_eq!(permit(&[c("10.0.0.0/24")], &allow), Ok(()));
        // An exclusion does not take a target out of the scope (it only leaves the count).
        assert_eq!(permit(&[c("10.0.0.128/25")], &allow), Ok(()));
        for out in [
            "10.0.1.0/24",
            "10.0.0.0/23",
            "0.0.0.0/0",
            "10.0.0.0/8",
            "192.168.0.0/24",
        ] {
            assert_eq!(
                permit(&[c(out)], &allow),
                Err(PermitError::OutOfScope),
                "{out}"
            );
        }
        // One good and one bad target: the whole request is out.
        assert_eq!(
            permit(&[c("10.0.0.0/25"), c("10.0.1.0/25")], &allow),
            Err(PermitError::OutOfScope)
        );
        // Defence in depth: a scope that (wrongly) allowed the metadata address still cannot sweep it.
        assert_eq!(
            permit(&[c("100.100.100.200/32")], &[c("100.100.100.0/24")]),
            Err(PermitError::Range(RangeError::Denied))
        );
        assert_eq!(PermitError::OutOfScope.code(), "target_out_of_scope");
    }
}
