//! Desktop controller and interchangeable native and simulated devices.
#![forbid(unsafe_code)]

pub mod archive;
pub mod archive_package;
pub mod backend;
pub mod demo;
pub mod live;
pub mod products;
pub mod scan;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Page {
    Connect,
    Ready,
    Writing,
    Restart,
    Verified,
    Failed,
}
