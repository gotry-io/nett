//! nett-node, the part of the nett daemon that connects a machine to its Hub (design/hub.md section
//! 5, ADR 0013): it hands the desired state to the mesh in the same process, reports status and
//! installs new releases. The `agent` feature includes this role and its enrollment proof.
//! The Hub uses the HTTPS client and staged upgrade code without the agent.

pub mod config;
#[cfg(any(test, feature = "agent"))]
pub mod coord;
#[cfg(any(test, feature = "agent"))]
pub mod daemon;
pub mod fetch;
pub mod http;
#[cfg(any(test, feature = "agent"))]
pub mod join;
pub mod launch;
#[cfg(target_os = "macos")]
#[cfg(any(test, feature = "agent"))]
pub mod launchd;
#[cfg(target_os = "linux")]
#[cfg(any(test, feature = "agent"))]
pub mod layout;
#[cfg(any(test, feature = "agent"))]
pub mod platform;
#[cfg(any(test, feature = "agent"))]
pub mod services;
#[cfg(any(test, feature = "agent"))]
pub mod session;
pub mod tls;
#[cfg(any(test, feature = "agent"))]
pub mod upgrade;
pub mod upgrade_state;
pub mod url;
