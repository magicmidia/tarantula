//! Liveness by ICMP and the neighbour cache, WITHOUT privilege (05-T3, A3-4; ARCHITECTURE: "ICMP que exija
//! privilégio adicional precisa de mecanismo mínimo revisado, sem executar todo o AGENT como administrador").
//!
//! * **Linux:** the unprivileged ping socket (`socket(AF_INET, SOCK_DGRAM, IPPROTO_ICMP)`), which the kernel allows
//!   when the group of the process is inside `net.ipv4.ping_group_range`. Without the permission the call fails and
//!   the answer is [`IcmpReply::Unavailable`]: the run falls back to TCP and its summary says `icmp_unavailable`. No
//!   raw socket, no `CAP_NET_RAW`, no helper binary.
//! * **Windows:** `IcmpSendEcho` of `iphlpapi` (feature `Win32_NetworkManagement_IpHelper` of `windows-sys`, approved
//!   by the Manager on 11/11/2026): no privilege, no raw socket; the blocking call runs in `spawn_blocking`, bounded
//!   by `wait`. If the handle cannot be made the answer is [`IcmpReply::Unavailable`], visible like on Linux.
//! * **Elsewhere:** [`IcmpReply::Unavailable`] (probes by TCP only; visible, never silent).
//! * The MAC comes from the cache of neighbours the OS already holds (Linux: `/proc/net/arp`; Windows:
//!   `GetIpNetTable`, DYNAMIC entries only), for ONE address of the run, read when asked and not kept. It is
//!   evidence the AGENT did NOT verify, not identity (a router with proxy ARP answers for others; the cache is the
//!   OS's, not a probe of ours): the SERVER stores it as `os_neighbor_cache` and never identifies by it. There is no
//!   active ARP.
//! * **The functions take `&Permitted`** (B7): a bare address cannot reach them, so the gate of the scope cannot be
//!   walked around from inside the crate.

use std::net::Ipv4Addr;
use std::time::Duration;
#[cfg(target_os = "linux")]
use std::{net::SocketAddr, time::Instant};

use crate::{discovery::IcmpReply, discovery_scope::Permitted};

/// One echo request, one attempt, bounded by `wait`.
#[cfg(target_os = "linux")]
pub async fn echo(target: &Permitted, wait: Duration) -> IcmpReply {
    use std::os::fd::FromRawFd;

    let ip = target.ip();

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

#[cfg(windows)]
pub async fn echo(target: &Permitted, wait: Duration) -> IcmpReply {
    let ip = target.ip();
    // A panic of the blocking task is a bug, not a silent host: it reads as "no mechanism" and is visible.
    tokio::task::spawn_blocking(move || os::echo(ip, wait))
        .await
        .unwrap_or(IcmpReply::Unavailable)
}

#[cfg(not(any(target_os = "linux", windows)))]
pub async fn echo(_target: &Permitted, _wait: Duration) -> IcmpReply {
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

/// The MAC the OS holds for the address, if it has a COMPLETE entry (Linux: `/proc/net/arp`; Windows: the DYNAMIC
/// entries of `GetIpNetTable`); `None` elsewhere. Evidence the AGENT did not verify.
pub fn neighbor_mac(target: &Permitted) -> Option<[u8; 6]> {
    let ip = target.ip();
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
    #[cfg(windows)]
    {
        os::neighbor_mac(ip)
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        let _ = ip;
        None
    }
}

/// One entry of the neighbour table of the OS, as the Windows call hands it out.
#[cfg(any(windows, test))]
struct NeighborRow {
    /// The address in network byte order (as `IPAddr`).
    address: u32,
    length: u32,
    mac: [u8; 8],
    /// `MIB_IPNET_TYPE`: 3 dynamic (learned), 4 static, 2 invalid, 1 other.
    kind: i32,
}

/// Only a learned (DYNAMIC), 6-byte, non-zero entry of the asked address is a MAC; static entries (including the
/// broadcast and multicast ones the OS adds) and invalid ones are not.
#[cfg(any(windows, test))]
fn pick_mac(rows: &[NeighborRow], ip: Ipv4Addr) -> Option<[u8; 6]> {
    const DYNAMIC: i32 = 3;
    let wanted = u32::from_ne_bytes(ip.octets());
    let row = rows
        .iter()
        .find(|row| row.address == wanted && row.kind == DYNAMIC && row.length == 6)?;
    let mac: [u8; 6] = row.mac[..6].try_into().ok()?;
    (mac != [0; 6]).then_some(mac)
}

#[cfg(windows)]
mod os {
    //! The only `unsafe` of discovery on Windows: two documented calls of `iphlpapi`, no privilege.

    use std::{mem::size_of, net::Ipv4Addr, ptr, time::Duration};

    use windows_sys::Win32::{
        Foundation::{ERROR_INSUFFICIENT_BUFFER, INVALID_HANDLE_VALUE, NO_ERROR},
        NetworkManagement::IpHelper::{
            GetIpNetTable, ICMP_ECHO_REPLY, IP_SUCCESS, IcmpCloseHandle, IcmpCreateFile,
            IcmpSendEcho, MIB_IPNETROW_LH, MIB_IPNETTABLE,
        },
    };

    use super::{NeighborRow, pick_mac};
    use crate::discovery::IcmpReply;

    /// A neighbour table of a LAN is a few KiB; anything past this is not read (nothing proportional is kept).
    const MAX_TABLE_BYTES: u32 = 1 << 20;

    /// One echo, one attempt, blocking for at most `wait`.
    pub(super) fn echo(ip: Ipv4Addr, wait: Duration) -> IcmpReply {
        let destination = u32::from_ne_bytes(ip.octets());
        // SAFETY: no arguments; the result is a handle or INVALID_HANDLE_VALUE/null, checked right below.
        let handle = unsafe { IcmpCreateFile() };
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            return IcmpReply::Unavailable;
        }
        let payload = *b"tarantul";
        // 128 bytes, 8-aligned: ICMP_ECHO_REPLY (40) + the echoed payload (8) + 8 for an ICMP error, with room to spare.
        let mut buffer = [0_u64; 16];
        let milliseconds = u32::try_from(wait.as_millis()).unwrap_or(u32::MAX).max(1);
        // SAFETY: `handle` is valid; the request and the reply buffer are live and their sizes are the ones passed.
        let replies = unsafe {
            IcmpSendEcho(
                handle,
                destination,
                payload.as_ptr().cast(),
                payload.len() as u16,
                ptr::null(),
                buffer.as_mut_ptr().cast(),
                size_of::<[u64; 16]>() as u32,
                milliseconds,
            )
        };
        let latency = (replies > 0)
            .then(|| {
                // SAFETY: the call wrote at least one ICMP_ECHO_REPLY at the start of the 8-aligned buffer; the
                // pointer `Data` inside it is never followed.
                let reply = unsafe { &*buffer.as_ptr().cast::<ICMP_ECHO_REPLY>() };
                // A reply from ANOTHER address (a router saying "unreachable") does not prove this host alive.
                (reply.Status == IP_SUCCESS && reply.Address == destination)
                    .then_some(reply.RoundTripTime)
            })
            .flatten();
        // SAFETY: `handle` came from `IcmpCreateFile` and is closed exactly once.
        unsafe { IcmpCloseHandle(handle) };
        match latency {
            Some(latency_ms) => IcmpReply::Alive { latency_ms },
            None => IcmpReply::Silent,
        }
    }

    /// The learned MAC of `ip` in the neighbour table (read now, kept nowhere).
    pub(super) fn neighbor_mac(ip: Ipv4Addr) -> Option<[u8; 6]> {
        let mut size: u32 = 0;
        // SAFETY: a null table with size 0 only asks how much room the table needs.
        let first = unsafe { GetIpNetTable(ptr::null_mut(), &mut size, 0) };
        if first != ERROR_INSUFFICIENT_BUFFER || size == 0 || size > MAX_TABLE_BYTES {
            return None;
        }
        // 4-aligned (`u32`), as `MIB_IPNETTABLE` is.
        let mut buffer = vec![0_u32; (size as usize).div_ceil(4)];
        // SAFETY: the buffer holds `size` bytes (rounded up) and is live for the call.
        let result = unsafe { GetIpNetTable(buffer.as_mut_ptr().cast(), &mut size, 0) };
        if result != NO_ERROR {
            return None;
        }
        let table = buffer.as_ptr().cast::<MIB_IPNETTABLE>();
        // SAFETY: the call succeeded, so the header is initialised.
        let count = unsafe { (*table).dwNumEntries } as usize;
        // Never read past what the call said it wrote (4 bytes of header, then the rows).
        if 4_usize.saturating_add(count.saturating_mul(size_of::<MIB_IPNETROW_LH>()))
            > size as usize
        {
            return None;
        }
        // SAFETY: `count` rows follow the header inside the buffer (checked above).
        let first_row = unsafe { ptr::addr_of!((*table).table) }.cast::<MIB_IPNETROW_LH>();
        let rows: Vec<NeighborRow> = (0..count)
            .map(|index| {
                // SAFETY: `index < count`, inside the table.
                let row = unsafe { &*first_row.add(index) };
                NeighborRow {
                    address: row.dwAddr,
                    length: row.dwPhysAddrLen,
                    mac: row.bPhysAddr,
                    // SAFETY: both members of the union are 32-bit integers.
                    kind: unsafe { row.Anonymous.Type },
                }
            })
            .collect();
        pick_mac(&rows, ip)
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
    fn only_a_learned_six_byte_non_zero_entry_of_the_asked_address_is_a_windows_mac() {
        let ip: Ipv4Addr = "10.0.0.7".parse().unwrap();
        let address = u32::from_ne_bytes(ip.octets());
        let row = |address: u32, length: u32, mac: [u8; 8], kind: i32| NeighborRow {
            address,
            length,
            mac,
            kind,
        };
        let mac = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x07, 0, 0];
        // Control: a learned entry of the address is the MAC.
        assert_eq!(
            pick_mac(&[row(address, 6, mac, 3)], ip),
            Some([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x07])
        );
        // Static (broadcast/multicast and manual), invalid, another address, a short length and all-zero: nothing.
        for (name, entry) in [
            ("static", row(address, 6, mac, 4)),
            ("invalid", row(address, 6, mac, 2)),
            ("other", row(address, 6, mac, 1)),
            ("another address", row(address + 1, 6, mac, 3)),
            ("short", row(address, 4, mac, 3)),
            ("zero", row(address, 6, [0; 8], 3)),
        ] {
            assert_eq!(pick_mac(&[entry], ip), None, "{name}");
        }
        assert_eq!(pick_mac(&[], ip), None);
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

    /// A `Permitted` for 127.0.0.1 under the laboratory policy (the production policy denies loopback).
    fn loopback() -> Permitted {
        use tarantula_contracts::agent_session::{DiscoveryAssignment, DiscoveryScopeEntry};

        use crate::discovery_scope::{ScopePolicy, admit};
        let entry = DiscoveryScopeEntry {
            scope_id: "scope-1".into(),
            revision: 1,
            state: "enabled".into(),
            allow: vec!["127.0.0.0/24".into()],
            tcp_ports: vec![22],
            protocols: vec!["icmp".into()],
            max_hosts: 8,
            rate_hosts_per_second: 10,
            concurrency: 4,
            ..Default::default()
        };
        let request = DiscoveryAssignment {
            run_id: "run-1".into(),
            scope_id: "scope-1".into(),
            scope_revision: 1,
            targets: vec!["127.0.0.1/32".into()],
            protocols: vec!["icmp".into()],
            ..Default::default()
        };
        admit(Some(&entry), &request, &ScopePolicy::lab_loopback())
            .expect("the laboratory scope is admitted")
            .scope
            .permit("127.0.0.1".parse().unwrap())
            .expect("loopback is permitted in the laboratory")
    }

    #[cfg(not(any(target_os = "linux", windows)))]
    #[tokio::test]
    async fn where_there_is_no_unprivileged_mechanism_the_answer_says_so() {
        assert_eq!(
            echo(&loopback(), Duration::from_millis(10)).await,
            IcmpReply::Unavailable
        );
        assert_eq!(neighbor_mac(&loopback()), None);
    }

    /// Windows: `IcmpSendEcho` answers for loopback without privilege, and an address nobody holds is silence.
    #[cfg(windows)]
    #[tokio::test]
    async fn windows_echoes_loopback_without_privilege_and_reads_a_table_without_panicking() {
        match echo(&loopback(), Duration::from_secs(2)).await {
            IcmpReply::Alive { latency_ms } => assert!(latency_ms < 2_000),
            other => panic!("loopback must answer an echo: {other:?}"),
        }
        // The table is read (whatever it holds); loopback is never a learned neighbour.
        assert_eq!(neighbor_mac(&loopback()), None);
    }
}
