#![forbid(unsafe_code)]

mod blocking;
mod protocol;

pub mod config;
pub mod controller;
pub mod failover;
#[cfg(any(target_os = "linux", test))]
mod kernel_map;
#[cfg(target_os = "linux")]
pub mod node;

pub mod csi {
    tonic::include_proto!("csi.v1");
}

pub mod lane {
    tonic::include_proto!("gamja.lane.v1");
}

pub const DRIVER: &str = "block.gamja.io";
