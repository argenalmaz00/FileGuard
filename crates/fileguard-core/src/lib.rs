//! FileGuard core domain model and user-mode reference policy engine.

pub mod models;
pub mod policy;

pub use models::*;
pub use policy::{evaluate, path_matches, process_listed, Evaluation, PolicyException, PolicyRule};
