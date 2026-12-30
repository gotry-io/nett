//! System calls rustix does not provide, or does not cover in every case: socket options that bind to an
//! interface or read a path's MTU, the peer credentials of a Unix socket, reading the kernel's clock error, and creating a TUN
//! interface. `unsafe` is used only here (CLAUDE.md "Code rules"): it hands the kernel pointers to local
//! data.
#![allow(unsafe_code)]

use std::io;
use std::os::fd::{AsRawFd, BorrowedFd};
use std::time::Duration;

/// Process ID and effective user ID of the peer process of a Unix socket (design/status.md section 3).
/// The kernel reports the PID of a peer outside this process's PID namespace (another container) as 0,
/// which rustix's `socket_peercred` cannot represent; reading `ucred` directly keeps the user ID in
/// that case.
pub(crate) fn peer_cred(fd: BorrowedFd<'_>) -> io::Result<(u32, u32)> {
    let mut cred = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let size = std::mem::size_of::<libc::ucred>();
    let mut len = libc::socklen_t::try_from(size).unwrap_or(libc::socklen_t::MAX);
    // SAFETY: the pointer and length describe the local `cred`; the kernel writes at most `len` bytes
    // into it during the call
    let rc = unsafe {
        libc::getsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&raw mut cred).cast(),
            &raw mut len,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    if usize::try_from(len).ok() != Some(size) {
        return Err(io::Error::other(
            "the kernel returned incomplete peer credentials",
        ));
    }
    Ok((u32::try_from(cred.pid).unwrap_or(0), cred.uid))
}

/// Associates an opened `/dev/net/tun` with the TUN interface named `name` (created if it does not
/// exist); sent and received packets carry no extra header.
pub(crate) fn tun_set_iff(fd: BorrowedFd<'_>, name: &str) -> io::Result<()> {
    tun_set_iff_flags(fd, name, (libc::IFF_TUN | libc::IFF_NO_PI) as libc::c_short)
}

/// Associates an opened `/dev/net/tun` with the TUN interface named `name`, requesting
/// `IFF_VNET_HDR` with TCP checksum and TSO offloads (ADR 0041). Returns `Ok(true)` when the
/// interface uses the 10-byte `virtio_net_hdr` prefix, or falls back to plain `IFF_NO_PI` and
/// returns `Ok(false)` on kernels that reject `IFF_VNET_HDR`.
pub(crate) fn tun_set_iff_vnet(fd: BorrowedFd<'_>, name: &str) -> io::Result<bool> {
    let vnet_flags = (libc::IFF_TUN | libc::IFF_NO_PI | libc::IFF_VNET_HDR) as libc::c_short;
    match tun_set_iff_flags(fd, name, vnet_flags) {
        Ok(()) => {}
        Err(e) if matches!(e.raw_os_error(), Some(libc::EINVAL | libc::EOPNOTSUPP)) => {
            tracing::debug!(error = %e, "tun: kernel rejected IFF_VNET_HDR, falling back to plain TUN");
            tun_set_iff(fd, name)?;
            return Ok(false);
        }
        Err(e) => return Err(e),
    }
    // Verify the kernel uses the standard 10-byte virtio_net_hdr before enabling TSO offloads.
    let mut hdr_sz: libc::c_int = 0;
    // SAFETY: `hdr_sz` is a local `c_int`; `TUNGETVNETHDRSZ` writes one `int` during this call
    let got_sz = unsafe { libc::ioctl(fd.as_raw_fd(), libc::TUNGETVNETHDRSZ, &raw mut hdr_sz) };
    if got_sz == 0 && hdr_sz == 10 {
        let offload: libc::c_ulong =
            (libc::TUN_F_CSUM | libc::TUN_F_TSO4 | libc::TUN_F_TSO6) as libc::c_ulong;
        // SAFETY: `TUNSETOFFLOAD` takes an unsigned flag bitmask by value
        let rc = unsafe { libc::ioctl(fd.as_raw_fd(), libc::TUNSETOFFLOAD, offload) };
        if rc != 0 {
            tracing::debug!(
                error = %io::Error::last_os_error(),
                "tun: TUNSETOFFLOAD failed; continuing with vnet header only"
            );
        }
    } else {
        tracing::debug!(
            hdr_sz,
            "tun: unexpected virtio_net_hdr size; leaving TSO off"
        );
    }
    Ok(true)
}

fn tun_set_iff_flags(fd: BorrowedFd<'_>, name: &str, flags: libc::c_short) -> io::Result<()> {
    if name.len() >= libc::IFNAMSIZ {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "interface name is too long",
        ));
    }
    let mut ifr_name = [0 as libc::c_char; libc::IFNAMSIZ];
    for (dst, src) in ifr_name.iter_mut().zip(name.bytes()) {
        *dst = src as libc::c_char;
    }
    let mut request = libc::ifreq {
        ifr_name,
        ifr_ifru: libc::__c_anonymous_ifr_ifru { ifru_flags: flags },
    };
    // SAFETY: `request` is a fully initialized ifreq with a NUL-terminated name; the kernel reads and writes
    // it only during this call
    let rc = unsafe { libc::ioctl(fd.as_raw_fd(), libc::TUNSETIFF, &raw mut request) };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Binds a socket to an interface: it only sends and receives packets through that interface.
pub(crate) fn bind_to_device(fd: BorrowedFd<'_>, name: &str) -> io::Result<()> {
    // SAFETY: the pointer points to the bytes of `name`, with its length; the kernel reads by length and
    // does not require a trailing NUL
    let rc = unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_BINDTODEVICE,
            name.as_ptr().cast(),
            u32::try_from(name.len()).unwrap_or(u32::MAX),
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// The path MTU the kernel knows for a connected socket: the interface's, or what a router on the way
/// reported.
pub(crate) fn path_mtu(fd: BorrowedFd<'_>, ipv6: bool) -> io::Result<usize> {
    let (level, option) = if ipv6 {
        (libc::IPPROTO_IPV6, libc::IPV6_MTU)
    } else {
        (libc::IPPROTO_IP, libc::IP_MTU)
    };
    let mut mtu: libc::c_int = 0;
    let size = std::mem::size_of::<libc::c_int>();
    let mut len = libc::socklen_t::try_from(size).unwrap_or(libc::socklen_t::MAX);
    // SAFETY: the pointer and length describe the local `mtu`; the kernel writes at most `len` bytes
    // into it during the call
    let rc = unsafe {
        libc::getsockopt(
            fd.as_raw_fd(),
            level,
            option,
            (&raw mut mtu).cast(),
            &raw mut len,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    usize::try_from(mtu).map_err(|_| io::Error::other("the kernel returned a negative MTU"))
}

/// The kernel's reported maximum clock error (`maxerror` of `adjtimex`), maintained by the time
/// synchronization service; without synchronization it grows by the second and eventually reaches 16
/// seconds. Read-only: no time variable is modified.
pub(crate) fn max_clock_error() -> io::Result<Duration> {
    // SAFETY: `timex` contains only integer fields and all zeros is a valid value; `modes` of 0 means read
    // only
    let mut tx: libc::timex = unsafe { std::mem::zeroed() };
    // SAFETY: the pointer points to the local `timex`, and the kernel writes it only during the call
    let rc = unsafe { libc::adjtimex(&mut tx) };
    if rc == -1 {
        return Err(io::Error::last_os_error());
    }
    Ok(Duration::from_micros(
        u64::try_from(tx.maxerror).unwrap_or(u64::MAX),
    ))
}
