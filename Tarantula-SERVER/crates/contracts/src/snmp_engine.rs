//! B7: shape of the SNMPv3 engine ID the SERVER pins per asset (RFC 3411 `SnmpEngineID`: 5..32 octets). Shared by the AGENT
//! (what it may send and accepts in a package) and the SERVER (what it accepts). The AGENT is not trusted.

pub const MIN_LEN: usize = 5;
pub const MAX_LEN: usize = 32;
/// Observations per report (the frame also carries host keys, which have their own limit).
pub const MAX_OBSERVATIONS: usize = 128;

pub fn is_valid(engine_id: &[u8]) -> bool {
    (MIN_LEN..=MAX_LEN).contains(&engine_id.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_five_to_thirty_two_octets_pass() {
        assert!(!is_valid(&[]) && !is_valid(&[1; 4]));
        assert!(is_valid(&[1; 5]) && is_valid(&[1; 32]));
        assert!(!is_valid(&[1; 33]));
    }
}
