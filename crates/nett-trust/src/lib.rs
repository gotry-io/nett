//! Verification of signed payloads, trust anchors, admission material and revocations, shared by
//! nett-node and the mesh (design/auth.md).
//!
//! The encoding rules are in design/auth.md section 10.5. Release signatures are in [`release`].
//! Generating signatures is in the `signing` feature, used by the signing tool, by new machines
//! when they enroll, and by lab tools and tests; the mesh only verifies.

/// Largest sealed Hub backup anywhere (design/hub.md section 8.2): below what the protocol
/// reassembles for one message. The database in it holds the site twice, in base64.
pub const MAX_BACKUP_BYTES: usize = 7 << 20;

pub mod admission;
pub mod anchors;
#[cfg(feature = "backup")]
pub mod backup;
pub mod canonical;
#[cfg(any(test, feature = "signing", feature = "backup"))]
mod derive;
pub mod encoding;
pub mod keys;
pub mod payload;
pub mod release;
pub mod revocation;
pub mod signed;
#[cfg(any(test, feature = "signing"))]
pub mod signing;
pub mod update;
