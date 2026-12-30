//! Platform backend of the userspace data plane on Linux (DSM, old kernels, a machine that offers an
//! obfuscated port, and lab scenarios; design/userspace.md): the TUN interface is created through
//! `/dev/net/tun` and deleted when the mesh process exits; addresses, MTU and routes are configured
//! through rtnetlink, and where the kernel holds nett's nftables tables the filter, the Edge and
//! forwarding apply on the TUN with the kernel backend's rules (section 4.2).

use std::fs::{File, OpenOptions};
use std::io::{self, IoSlice, Read as _, Write as _};
use std::net::{SocketAddr, UdpSocket};
use std::os::fd::{AsFd, BorrowedFd};
use std::os::unix::fs::OpenOptionsExt as _;

use nett_core::prefix::IpPrefix;

use super::netlink::Socket;
use super::{kernel, rtnl, sync_addresses, sync_routes};
use crate::access::{EdgeSpec, FilterSpec, IngressSpec};
use crate::dataplane::{DataPlaneError, InterfaceSpec};
use crate::sys;
use crate::userspace::{Platform, Tun, dual_stack_udp};

pub struct LinuxTun {
    route: Socket,
    name: String,
    ifindex: Option<u32>,
    /// The kernel holds nett's nftables tables (design/userspace.md section 4.2).
    netfilter: bool,
}

impl LinuxTun {
    pub fn open() -> Result<Self, DataPlaneError> {
        Ok(Self {
            route: Socket::open(None).map_err(kernel("open rtnetlink socket"))?,
            name: String::new(),
            ifindex: None,
            netfilter: super::nftables()?,
        })
    }

    /// Leaves the kernel's nftables alone, as on a kernel without them: the lab stands a machine in
    /// for DSM with it (design/prototype.md scenario 38).
    #[cfg(feature = "lab")]
    #[must_use]
    pub fn without_netfilter(mut self) -> Self {
        self.netfilter = false;
        self
    }

    fn configure_link(&mut self, spec: &InterfaceSpec) -> Result<(), DataPlaneError> {
        let link = rtnl::get_link(&mut self.route, &spec.name)
            .map_err(kernel("look up interface"))?
            .ok_or_else(|| DataPlaneError::Protocol {
                op: "look up interface",
                detail: format!("{} vanished after creation", spec.name),
            })?;
        rtnl::set_mtu_up(&mut self.route, link.index, spec.mtu)
            .map_err(kernel("set interface mtu and up"))?;
        sync_addresses(&mut self.route, link.index, spec)?;
        self.ifindex = Some(link.index);
        Ok(())
    }
}

pub struct TunDevice {
    file: File,
    vnet_hdr: bool,
}

impl AsFd for TunDevice {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.file.as_fd()
    }
}

impl Tun for TunDevice {
    fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        (&self.file).read(buf)
    }

    fn send(&self, packet: &[u8]) -> io::Result<()> {
        (&self.file).write(packet).map(drop)
    }

    fn vnet_hdr(&self) -> bool {
        self.vnet_hdr
    }

    fn send_with_prefix(&self, prefix: &[u8], payload: &[u8]) -> io::Result<()> {
        let slices = [IoSlice::new(prefix), IoSlice::new(payload)];
        rustix::io::writev(&self.file, &slices)
            .map(drop)
            .map_err(io::Error::from)
    }
}

impl Platform for LinuxTun {
    type Tun = TunDevice;

    fn create(&mut self, spec: &InterfaceSpec) -> Result<TunDevice, DataPlaneError> {
        let os = |op| move |source| DataPlaneError::Os { op, source };
        // Kernel WireGuard keeps its interface and its probe copy when the process exits, so a
        // machine that moves to this data plane finds them (design/userspace.md section 4.2)
        rtnl::del_link(&mut self.route, &spec.name)
            .map_err(kernel("delete kernel WireGuard's mesh interface"))?;
        if self.netfilter {
            super::nft::remove_probe_copy()
                .map_err(kernel("remove kernel WireGuard's probe copy rules"))?;
        }
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open("/dev/net/tun")
            .map_err(os("open /dev/net/tun"))?;
        let vnet_hdr = sys::tun_set_iff_vnet(file.as_fd(), &spec.name)
            .map_err(os("create the TUN interface"))?;
        tracing::debug!(interface = %spec.name, vnet_hdr, "tun: interface created");
        self.name.clone_from(&spec.name);
        self.configure_link(spec)?;
        Ok(TunDevice { file, vnet_hdr })
    }

    fn configure(&mut self, spec: &InterfaceSpec) -> Result<(), DataPlaneError> {
        self.configure_link(spec)
    }

    fn bind_underlay(&self, port: u16) -> io::Result<UdpSocket> {
        dual_stack_udp(port)
    }

    fn bind_tunnel(&self, addr: SocketAddr) -> io::Result<UdpSocket> {
        let socket = UdpSocket::bind(addr)?;
        sys::bind_to_device(socket.as_fd(), &self.name)?;
        Ok(socket)
    }

    fn listen_tunnel(&self, addr: SocketAddr) -> io::Result<std::net::TcpListener> {
        let listener = std::net::TcpListener::bind(addr)?;
        sys::bind_to_device(listener.as_fd(), &self.name)?;
        Ok(listener)
    }

    fn sync_routes(&mut self, routes: &[IpPrefix]) -> Result<Vec<IpPrefix>, DataPlaneError> {
        sync_routes(&mut self.route, self.ifindex, routes)
    }

    fn netfilter(&self) -> bool {
        self.netfilter
    }

    fn apply_filter(&mut self, filter: &FilterSpec) -> Result<(), DataPlaneError> {
        super::filter::install_access(filter).map_err(kernel("install access rules"))
    }

    fn apply_edge(&mut self, edge: Option<&EdgeSpec>) -> Result<(), DataPlaneError> {
        if !self.netfilter {
            return match edge {
                None => Ok(()),
                Some(_) => Err(DataPlaneError::Unsupported(
                    "Edge source address translation without nftables",
                )),
            };
        }
        super::filter::install_edge(edge).map_err(kernel("install edge address rules"))
    }

    fn apply_ingress(&mut self, ingress: Option<&IngressSpec>) -> Result<(), DataPlaneError> {
        super::apply_ingress(ingress)
    }
}
