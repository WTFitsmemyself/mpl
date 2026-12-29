//! Integrations with outside control planes.
//!
//! Every integration is off unless its config section is present, and each one
//! fails closed once configured: if it cannot be reached, the call is refused.

pub mod regulus;
