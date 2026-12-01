//! TCP connection table with owning process IDs (GetExtendedTcpTable).

use std::net::{Ipv4Addr, Ipv6Addr};

use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCPROW_OWNER_PID, TCP_TABLE_OWNER_PID_ALL,
};
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};

use crate::platform::RawConnection;

const ERROR_INSUFFICIENT_BUFFER: u32 = 122;

fn state_name(s: u32) -> &'static str {
    match s {
        1 => "CLOSED",
        2 => "LISTEN",
        3 => "SYN_SENT",
        4 => "SYN_RECEIVED",
        5 => "ESTABLISHED",
        6 => "FIN_WAIT_1",
        7 => "FIN_WAIT_2",
        8 => "CLOSE_WAIT",
        9 => "CLOSING",
        10 => "LAST_ACK",
        11 => "TIME_WAIT",
        12 => "DELETE_TCB",
        _ => "UNKNOWN",
    }
}

fn port(p: u32) -> u16 {
    u16::from_be((p & 0xFFFF) as u16)
}

/// Fetch the raw table for one address family into an 8-byte aligned buffer.
fn table(af: u32) -> Option<Vec<u64>> {
    let mut size: u32 = 0;
    unsafe {
        let r = GetExtendedTcpTable(
            std::ptr::null_mut(),
            &mut size,
            0,
            af,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        );
        if r != ERROR_INSUFFICIENT_BUFFER && r != 0 {
            return None;
        }
        // The table can grow between calls; retry a few times with headroom.
        for _ in 0..4 {
            size += 4096;
            let mut buf = vec![0u64; (size as usize).div_ceil(8)];
            let r = GetExtendedTcpTable(
                buf.as_mut_ptr().cast(),
                &mut size,
                0,
                af,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            );
            if r == 0 {
                return Some(buf);
            }
            if r != ERROR_INSUFFICIENT_BUFFER {
                return None;
            }
        }
    }
    None
}

pub fn connections() -> Vec<RawConnection> {
    let mut out = Vec::new();

    if let Some(buf) = table(AF_INET as u32) {
        unsafe {
            let base = buf.as_ptr() as *const u8;
            let n = *(base as *const u32) as usize;
            let rows = base.add(4) as *const MIB_TCPROW_OWNER_PID;
            for i in 0..n {
                let r = &*rows.add(i);
                out.push(RawConnection {
                    protocol: "TCP",
                    local_address: Ipv4Addr::from(r.dwLocalAddr.to_ne_bytes()).to_string(),
                    local_port: port(r.dwLocalPort),
                    remote_address: Ipv4Addr::from(r.dwRemoteAddr.to_ne_bytes()).to_string(),
                    remote_port: port(r.dwRemotePort),
                    state: state_name(r.dwState),
                    pid: r.dwOwningPid,
                });
            }
        }
    }

    if let Some(buf) = table(AF_INET6 as u32) {
        unsafe {
            let base = buf.as_ptr() as *const u8;
            let n = *(base as *const u32) as usize;
            let rows = base.add(4) as *const MIB_TCP6ROW_OWNER_PID;
            for i in 0..n {
                let r = &*rows.add(i);
                out.push(RawConnection {
                    protocol: "TCPv6",
                    local_address: Ipv6Addr::from(r.ucLocalAddr).to_string(),
                    local_port: port(r.dwLocalPort),
                    remote_address: Ipv6Addr::from(r.ucRemoteAddr).to_string(),
                    remote_port: port(r.dwRemotePort),
                    state: state_name(r.dwState),
                    pid: r.dwOwningPid,
                });
            }
        }
    }

    out
}
