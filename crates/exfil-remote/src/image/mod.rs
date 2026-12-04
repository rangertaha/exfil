//! Container images: pull from a registry, lay the layers over each other,
//! and present the result to the engine as a [`RemoteFs`](exfil_engine::RemoteFs).
//!
//! - [`layers`] turns decompressed layer tars into the image's final
//!   filesystem, honouring overlay whiteouts, and remembers the files later
//!   layers deleted (still in the image, still extractable).

pub mod layers;
pub mod auth;
pub mod reference;
pub mod registry;
#[cfg(any(test, feature = "testreg"))]
pub mod testreg;
