//! A6 (03-T5/T13): limits and shape of `HostKeyReport`, shared by the AGENT (what it may send) and the SERVER (what it
//! accepts). The AGENT is not trusted: the SERVER checks every observation again, and the database once more.

use crate::agent_session::HostKeyObservation;

/// The report exists only for a session that negotiated 1.6. A SERVER below it does not know the frame (it would end the
/// session), so the AGENT keeps its candidates until the session speaks 1.6; and the SERVER refuses the frame below it.
pub const MIN_PROTOCOL_MINOR: u32 = 6;

const _: () = assert!(MIN_PROTOCOL_MINOR <= crate::job_kind::LATEST_MINOR);
/// Observations per frame. A frame over it is a protocol violation (the session ends).
pub const MAX_OBSERVATIONS: usize = 128;
/// Same list as the CHECK of `asset_host_keys` and `host_keys::CANONICAL_ALGORITHMS` of the AGENT.
pub const ALGORITHMS: [&str; 5] = [
    "ssh-ed25519",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
    "ssh-rsa",
];

/// Whether the observation has the shape the database accepts (it says nothing about the asset).
pub fn is_well_formed(observation: &HostKeyObservation) -> bool {
    (1..=64).contains(&observation.asset_id.len())
        && !observation.asset_id.chars().any(char::is_control)
        && ALGORITHMS.contains(&observation.algorithm.as_str())
        && observation
            .fingerprint
            .strip_prefix("SHA256:")
            .is_some_and(|rest| {
                rest.len() == 43
                    && rest
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/')
            })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn observation(algorithm: &str, fingerprint: &str) -> HostKeyObservation {
        HostKeyObservation {
            asset_id: "a1".into(),
            algorithm: algorithm.into(),
            fingerprint: fingerprint.into(),
        }
    }

    #[test]
    fn only_the_canonical_algorithms_and_the_openssh_fingerprint_shape_pass() {
        let good = format!("SHA256:{}", "A".repeat(43));
        assert!(is_well_formed(&observation("ssh-ed25519", &good)));
        assert!(!is_well_formed(&observation("rsa-sha2-512", &good)));
        assert!(!is_well_formed(&observation(
            "ssh-ed25519",
            &format!("SHA256:{}", "A".repeat(42))
        )));
        assert!(!is_well_formed(&observation(
            "ssh-ed25519",
            &format!("MD5:{}", "A".repeat(43))
        )));
        let mut hostile = observation("ssh-ed25519", &good);
        hostile.asset_id = "x\u{0}y".into();
        assert!(!is_well_formed(&hostile));
    }
}
