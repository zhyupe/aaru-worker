//! Protocol components shared by the paired and private transports.
pub mod bindings;
pub mod duplex;
#[cfg(target_os = "linux")]
pub mod linux_view;
#[cfg(windows)]
pub mod windows_view;
