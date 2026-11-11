//! Liveness by ICMP and the neighbour cache, WITHOUT privilege (05-T3, A3-4; ARCHITECTURE: "ICMP que exija
//! privilégio adicional precisa de mecanismo mínimo revisado, sem executar todo o AGENT como administrador").
//!
//! * **Linux:** the unprivileged ping socket (`socket(AF_INET, SOCK_DGRAM, IPPROTO_ICMP)`), which the kernel allows
//!   when the group of the process is inside `net.ipv4.ping_group_range`. Without the permission the call fails and
//!   the answer is [`IcmpReply::Unavailable`]: the run falls back to TCP and its summary says `icmp_unavailable`. No
//!   raw socket, no `CAP_NET_RAW`, no helper binary.
//! * **Elsewhere (Windows today):** [`IcmpReply::Unavailable`]. `IcmpSendEcho` and `GetIpNetTable2` need the
//!   `Win32_NetworkManagement_IpHelper` feature of `windows-sys`, whose addition is a pending decision (P-01 report,
//!   Question 5 of the index); until then the AGENT on Windows probes by TCP only and reads no MAC. It is visible
//!   (`icmp_unavailable`), never silent.
//! * The MAC comes from the cache of neighbours the OS already holds (Linux: `/proc/net/arp`), for ONE address of
//!   the run, read when asked and not kept. It is evidence, not identity (a router with proxy ARP answers for
//!   others); there is no active ARP.

use std::net::Ipv4Addr;
use std::time::Duration;
#[cfg(target_os = "linux")]
use std::{net::SocketAddr, time::Instant};

use crate::discovery::IcmpReply;

/// One echo request, one attempt, bounded by `wait`.
#[cfg(target_os = "linux")]
pub async fn echo(ip: Ipv4Addr, wait: Duration) -> IcmpReply {
    use std::os::fd::FromRawFd;

    // SAFETY: `socket(2)` returns a fresh descriptor or -1; a descriptor is owned by the `UdpSocket` built from it
    // right below and closed when it is dropped.
    let fd = unsafe {
        libc::socket(
            libc::AF_INET,
            libc::SOCK_DGRAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            libc::IPPROTO_ICMP,
        )
    };
    if fd < 0 {
        return IcmpReply::Unavailable;
    }
    // SAFETY: `fd` is valid, open and owned by nobody else.
    let socket = unsafe { std::net::UdpSocket::from_raw_fd(fd) };
    let Ok(socket) = tokio::net::UdpSocket::from_std(socket) else {
        return IcmpReply::Unavailable;
    };
    let request = echo_request(1);
    let started = Instant::now();
    if socket
        .send_to(&request, SocketAddr::new(ip.into(), 0))
        .await
        .is_err()
    {
        // No route, no permission, a firewall: nothing answers, and nothing more is tried.
        return IcmpReply::Silent;
    }
    let mut buffer = [0_u8; 128];
    let answered = tokio::time::timeout(wait, async {
        loop {
            match socket.recv_from(&mut buffer).await {
                Ok((length, from)) if from.ip() == std::net::IpAddr::V4(ip) => {
                    // Echo reply: type 0. (The ping socket delivers only the replies to its own identifier.)
                    if length >= 8 && buffer[0] == 0 {
                        return true;
                    }
                }
                Ok(_) => {}
                Err(_) => return false,
            }
        }
    })
    .await;
    match answered {
        Ok(true) => IcmpReply::Alive {
            latency_ms: u32::try_from(started.elapsed().as_millis()).unwrap_or(u32::MAX),
        },
        _ => IcmpReply::Silent,
    }
}

#[cfg(not(target_os = "linux"))]
pub async fn echo(_ip: Ipv4Addr, _wait: Duration) -> IcmpReply {
    IcmpReply::Unavailable
}

/// ICMP echo request: type 8, code 0, checksum, identifier (the kernel replaces it on a ping socket), sequence and
/// eight bytes of payload.
#[cfg(any(target_os = "linux", test))]
fn echo_request(sequence: u16) -> [u8; 16] {
    let mut packet = [0_u8; 16];
    packet[0] = 8;
    packet[6..8].copy_from_slice(&sequence.to_be_bytes());
    packet[8..].copy_from_slice(b"tarantul");
    let mut sum: u32 = packet
        .chunks(2)
        .map(|pair| u32::from(u16::from_be_bytes([pair[0], pair[1]])))
        .sum();
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    packet[2..4].copy_from_slice(&(!(sum as u16)).to_be_bytes());
    packet
}

/// The MAC the OS holds for `ip`, if it has a COMPLETE entry (Linux: `/proc/net/arp`); `None` elsewhere.
pub fn neighbor_mac(ip: Ipv4Addr) -> Option<[u8; 6]> {
    #[cfg(target_os = "linux")]
    {
        use std::io::Read;
        let mut text = String::new();
        // A bounded read: the table of a LAN is a few KiB; nothing proportional to it is kept.
        std::fs::File::open("/proc/net/arp")
            .ok()?
            .take(1 << 20)
            .read_to_string(&mut text)
            .ok()?;
        parse_arp(&text, ip)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = ip;
        None
    }
}

/// `/proc/net/arp`: `IP address  HW type  Flags  HW address  Mask  Device`. Only a COMPLETE entry (flag 0x2) with a
/// non-zero address counts.
#[cfg(any(target_os = "linux", test))]
pub fn parse_arp(text: &str, ip: Ipv4Addr) -> Option<[u8; 6]> {
    let wanted = ip.to_string();
    for line in text.lines().skip(1) {
        let mut fields = line.split_whitespace();
        let (Some(address), Some(_kind), Some(flags), Some(mac)) =
            (fields.next(), fields.next(), fields.next(), fields.next())
        else {
            continue;
        };
        if address != wanted {
            continue;
        }
        let complete = u32::from_str_radix(flags.trim_start_matches("0x"), 16)
            .is_ok_and(|bits| bits & 0x2 != 0);
        let parts: Vec<&str> = mac.split(':').collect();
        if !complete || parts.len() != 6 {
            return None;
        }
        let mut bytes = [0_u8; 6];
        for (slot, part) in bytes.iter_mut().zip(&parts) {
            *slot = u8::from_str_radix(part, 16).ok()?;
        }
        return (bytes != [0; 6]).then_some(bytes);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    const TABLE: &str = "IP address       HW type     Flags       HW address            Mask     Device\n\
        10.0.0.1         0x1         0x2         aa:bb:cc:dd:ee:01     *        eth0\n\
        10.0.0.2         0x1         0x0         00:00:00:00:00:00     *        eth0\n\
        10.0.0.3         0x1         0x2         00:00:00:00:00:00     *        eth0\n\
        10.0.0.4         0x1         0x6         AA:BB:CC:DD:EE:04     *        eth0\n";

    #[test]
    fn only_a_complete_non_zero_entry_of_the_asked_address_is_a_mac() {
        let ip = |text: &str| text.parse::<Ipv4Addr>().unwrap();
        assert_eq!(
            parse_arp(TABLE, ip("10.0.0.1")),
            Some([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 1])
        );
        assert_eq!(
            parse_arp(TABLE, ip("10.0.0.4")),
            Some([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 4])
        );
        // Incomplete, all-zero, absent and a prefix of another address: nothing.
        assert_eq!(parse_arp(TABLE, ip("10.0.0.2")), None);
        assert_eq!(parse_arp(TABLE, ip("10.0.0.3")), None);
        assert_eq!(parse_arp(TABLE, ip("10.0.0.5")), None);
        assert_eq!(parse_arp(TABLE, ip("10.0.0.10")), None);
        assert_eq!(parse_arp("garbage\nnot a table", ip("10.0.0.1")), None);
    }

    #[test]
    fn the_echo_request_has_a_valid_checksum() {
        let packet = echo_request(7);
        assert_eq!(packet[0], 8);
        // The checksum of a message that includes its own checksum folds to 0xffff.
        let mut sum: u32 = packet
            .chunks(2)
            .map(|pair| u32::from(u16::from_be_bytes([pair[0], pair[1]])))
            .sum();
        while sum > 0xffff {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        assert_eq!(sum, 0xffff);
    }

    #[cfg(not(target_os = "linux"))]
    #[tokio::test]
    async fn where_there_is_no_unprivileged_mechanism_the_answer_says_so() {
        assert_eq!(
            echo("10.0.0.1".parse().unwrap(), Duration::from_millis(10)).await,
            IcmpReply::Unavailable
        );
        assert_eq!(neighbor_mac("10.0.0.1".parse().unwrap()), None);
    }
}
