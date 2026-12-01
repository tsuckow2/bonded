//! Re-export of the direct-path supervisor (4.117 slice 4,
//! transition only).
//!
//! The supervisor moved into `bonded-client` — [`PathSupervisorState`]
//! is owned by the [`SessionRuntime`] there and the dial task lives
//! in `bonded_client::path_supervisor` — so the client no longer
//! depends on the FFI's session stats. This module keeps the old
//! import path working for the transition (the FFI worker loop and
//! its tests still refer to it); the re-export is removed in
//! slice 7. New code imports from `bonded_client::path_supervisor`
//! directly.

pub use bonded_client::path_supervisor::{PathIndexMap, PathsUpdate, RedialOutcome};
