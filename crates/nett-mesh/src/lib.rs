//! Mesh process: platform-independent core (admission, measurement, path selection, switchover) plus
//! per-platform data plane backends (ADR 0013, 0018, design/mesh.md).

pub mod accepted;
pub mod access;
pub mod clock;
pub mod config;
pub mod coord;
pub mod dataplane;
pub mod devices;
pub mod dns;
pub mod engine;
pub mod event;
pub mod forward;
pub mod helper;
pub mod kex;
pub mod key;
#[cfg(feature = "lab")]
pub mod lab;
#[allow(unsafe_code)]
pub mod lan;
pub mod limits;
#[cfg(target_os = "linux")]
pub mod linux;
pub mod loopback;
#[cfg(target_os = "macos")]
pub mod macos;
pub mod members;
pub mod obfs;
pub mod open_files;
pub mod path;
mod port_messages;
pub mod probe;
mod prober;
pub mod punch;
pub mod routes;
pub mod run;
pub mod runtime;
pub mod serve;
pub mod sockbuf;
pub mod source;
pub mod status;
pub mod store;
// The local interface and the data planes both use the OS primitives.
#[cfg(target_os = "linux")]
#[path = "linux/sys.rs"]
mod sys;
#[cfg(target_os = "macos")]
#[path = "macos/sys.rs"]
mod sys;
#[cfg(test)]
mod testutil;
mod traffic;
#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
pub mod udp_batch;
pub mod userspace;
