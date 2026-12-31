//! Fugu sits between Traefik and a service, asks CrowdSec AppSec about each request, and allows
//! or blocks it. The reasons are in docs/decisions.md.

mod ban;
mod body;
mod budget;
mod connect;
mod custom;
pub mod engine;
mod exclusion;
mod headers;
mod list;
pub mod log;
mod page;
pub mod policy;
mod proxy;
mod recent;
mod rules;
mod took;

pub use body::{LIMIT as BODY_LIMIT, TEXT_LIMIT};
pub use proxy::{Engines, Fugu, SERVICE_HEADER, serve};
