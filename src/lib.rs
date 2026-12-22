pub mod catalog;
#[cfg(not(target_os = "android"))]
pub mod config;
#[cfg(not(target_os = "android"))]
pub mod connectivity;
#[cfg(feature = "gui")]
#[cfg_attr(target_os = "macos", path = "platform/macos/desktop.rs")]
#[cfg_attr(windows, path = "platform/windows/desktop.rs")]
pub mod desktop;
#[cfg(not(target_os = "android"))]
pub mod diagnostics;
#[cfg(target_os = "linux")]
pub mod domain_dns;
#[cfg(target_os = "linux")]
pub mod guard;
pub mod import;
#[cfg(any(target_os = "android", test))]
mod mobile;
#[cfg(not(target_os = "android"))]
pub mod network;
#[cfg(not(target_os = "android"))]
pub mod platform;
#[cfg(not(target_os = "android"))]
pub mod policy;
#[cfg(not(target_os = "android"))]
pub mod presets;
#[cfg_attr(windows, path = "platform/windows/privacy.rs")]
#[cfg(not(target_os = "android"))]
pub mod privacy;
#[cfg_attr(windows, path = "platform/windows/process.rs")]
#[cfg(not(target_os = "android"))]
pub mod process;
#[cfg(not(target_os = "android"))]
pub mod recovery;
#[cfg_attr(windows, path = "platform/windows/resolver.rs")]
#[cfg(not(target_os = "android"))]
pub mod resolver;
pub mod routing;
#[cfg(not(target_os = "android"))]
pub mod storage;
pub mod subscription;
#[cfg_attr(target_os = "macos", path = "platform/macos/system_proxy.rs")]
#[cfg_attr(windows, path = "platform/windows/system_proxy.rs")]
#[cfg(not(target_os = "android"))]
pub mod system_proxy;
#[cfg(not(target_os = "android"))]
pub mod trust;
#[cfg(target_os = "linux")]
mod tun_routes;
pub mod xray;

pub type Result<T> = std::result::Result<T, String>;
#[cfg(target_os = "linux")]
pub const CORE_VERSION: &str = "1.14.4-eivro.3";
pub const UPSTREAM_CORE_VERSION: &str = "1.14.4";
#[cfg(not(target_os = "linux"))]
pub const CORE_VERSION: &str = UPSTREAM_CORE_VERSION;
pub const MAX_IMPORT: usize = 2 * 1024 * 1024;
#[cfg_attr(target_os = "macos", path = "platform/macos/tun.rs")]
#[cfg_attr(windows, path = "platform/windows/tun.rs")]
#[cfg(not(target_os = "android"))]
pub mod tun;

#[cfg(not(target_os = "android"))]
mod process_profiles;
