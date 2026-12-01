//! Platform hooks (4.117 slice 3): the seam between the
//! platform-independent client runtime and the platform operations it
//! needs — socket protection, network binding, DNS resolution, and the
//! TUN sink.
//!
//! The runtime never calls a platform operation directly; it calls a
//! [`PlatformHooks`] method, and the implementation supplied by the
//! platform performs it. The Linux/desktop implementation is
//! [`CallbackPlatformHooks`]: the protect / network-bind behaviour it
//! performs is exactly the behaviour the call sites performed before
//! this slice (the `socket_protect` / `socket_network_bind` callbacks
//! from `ClientConfig`, no-ops when unconfigured), moved verbatim
//! behind the trait. DNS resolution is `tokio::net::lookup_host`, as
//! before. The TUN sink is the device the Linux packet loop creates;
//! on any other platform, or without an attached device, it errors.
//!
//! Logging is deliberately NOT a trait method: the `tracing` macros
//! the call sites already use are platform-independent, so they stay
//! at the call sites unchanged.
//!
//! [`FakePlatformHooks`] (test-only) records every call in order, so
//! tests can assert the runtime protects before dialing, binds to the
//! right network, resolves through the hook, and writes the right
//! bytes to the TUN sink.

use async_trait::async_trait;
use bonded_core::config::{ClientConfig, SocketNetworkBindFn, SocketProtectFn};
use std::net::SocketAddr;
use std::sync::Arc;
#[cfg(test)]
use std::sync::Mutex;

/// The platform operations the client runtime needs.
///
/// Every method is a verbatim move of behaviour the call sites
/// performed directly before slice 3:
///
/// * `protect_fd` / `bind_to_network` return `true` when there is
///   nothing to protect / bind (no callback configured) — the caller
///   proceeds exactly as it did when the callback was `None`.
/// * `resolve_host` resolves a `"host:port"` target the same way
///   `tokio::net::lookup_host` did at the call sites.
/// * `write_to_tun` writes to the attached TUN device; it errors when
///   no device is attached (the only production caller is the Linux
///   packet loop, which always attaches one).
#[async_trait]
pub trait PlatformHooks: Send + Sync {
    /// Protect `fd` from VPN capture (Android `VpnService.protect`).
    /// Returns `false` when protection failed — the caller must not
    /// dial on the socket.
    fn protect_fd(&self, fd: i32) -> bool;

    /// Bind `fd` to the network that owns `network_key` (Android
    /// `bindSocket`). Returns `false` when the bind failed.
    fn bind_to_network(&self, fd: i32, network_key: &str) -> bool;

    /// Whether a protect callback is configured. Used for the bench
    /// instrumentation log that reports, per dial, whether each
    /// callback was present.
    fn has_protect(&self) -> bool;

    /// Whether a network-bind callback is configured.
    fn has_network_bind(&self) -> bool;

    /// Resolve `target` (`"host:port"`) to socket addresses.
    async fn resolve_host(&self, target: &str) -> std::io::Result<Vec<SocketAddr>>;

    /// Write `bytes` to the TUN device. Errors when no TUN device is
    /// attached to these hooks.
    async fn write_to_tun(&self, bytes: &[u8]) -> std::io::Result<()>;
}

/// The Linux/desktop implementation: the platform behaviour, moved
/// verbatim from the call sites.
///
/// Protect / network-bind delegate to the `socket_protect` /
/// `socket_network_bind` callbacks from `ClientConfig` (installed by
/// the FFI from the Android `VpnService` on Android, absent on the
/// Linux CLI — where both are no-ops that return `true`). DNS is
/// `tokio::net::lookup_host`. The TUN sink is the device attached
/// with [`CallbackPlatformHooks::with_tun`] by the Linux packet loop,
/// or the writer callback attached with
/// [`CallbackPlatformHooks::with_tun_writer`] by the FFI (Android:
/// the JNI-owned TUN fd — there is no `tun` device on Android).
#[derive(Clone, Default)]
pub struct CallbackPlatformHooks {
    protect: Option<SocketProtectFn>,
    network_bind: Option<SocketNetworkBindFn>,
    #[cfg(target_os = "linux")]
    tun: Option<Arc<tun::AsyncDevice>>,
    /// Android TUN writer (4.117 slice 5): the FFI's JNI-owned TUN
    /// fd, as a plain writer callback. Checked before the Linux
    /// device (the two are never attached together).
    tun_writer: Option<Arc<dyn Fn(&[u8]) -> std::io::Result<()> + Send + Sync>>,
}

impl CallbackPlatformHooks {
    /// Build directly from the two platform callbacks (the FFI
    /// diagnostic probe path, which has no `ClientConfig`). No TUN
    /// device is attached.
    pub fn new(
        protect: Option<SocketProtectFn>,
        network_bind: Option<SocketNetworkBindFn>,
    ) -> Self {
        Self {
            protect,
            network_bind,
            #[cfg(target_os = "linux")]
            tun: None,
            tun_writer: None,
        }
    }

    /// Build from a client config: clone its (optional) platform
    /// callbacks. No TUN device is attached; the Linux packet loop
    /// attaches one with [`CallbackPlatformHooks::with_tun`].
    pub fn from_config(config: &ClientConfig) -> Self {
        Self::new(
            config.socket_protect.clone(),
            config.socket_network_bind.clone(),
        )
    }

    /// Attach the TUN device these hooks write to (Linux packet loop
    /// only). The loop keeps its own `Arc` to the same device for
    /// reads; both sides take `&self`, so sharing is safe.
    #[cfg(target_os = "linux")]
    pub fn with_tun(mut self, device: Arc<tun::AsyncDevice>) -> Self {
        self.tun = Some(device);
        self
    }

    /// Attach a TUN writer callback (FFI / Android only): the
    /// JNI-owned TUN fd, as a `&[u8] -> io::Result<()>` writer.
    /// `write_to_tun` calls it instead of the Linux device. A
    /// writer error means the packet was not delivered (the caller
    /// queues it), exactly as a failed direct write did before
    /// slice 5.
    pub fn with_tun_writer(
        mut self,
        writer: Arc<dyn Fn(&[u8]) -> std::io::Result<()> + Send + Sync>,
    ) -> Self {
        self.tun_writer = Some(writer);
        self
    }

    /// Bridge back to the config-callback shape for the one call site
    /// the trait cannot reach: `WireGuardTransport::new` in
    /// bonded-core takes `Option<&SocketProtectFn>`, and core cannot
    /// depend on the client trait. The returned callback routes
    /// through [`PlatformHooks::protect_fd`], so the FFI-installed
    /// callback still runs — just behind the trait. `None` when no
    /// protect callback is configured, exactly as the config field
    /// was `None` before.
    pub fn as_socket_protect_fn(&self) -> Option<SocketProtectFn> {
        if self.protect.is_none() {
            return None;
        }
        let hooks = self.clone();
        Some(SocketProtectFn(Arc::new(move |fd| hooks.protect_fd(fd))))
    }
}

#[async_trait]
impl PlatformHooks for CallbackPlatformHooks {
    fn protect_fd(&self, fd: i32) -> bool {
        match &self.protect {
            Some(protect) => protect.0(fd),
            None => true,
        }
    }

    fn bind_to_network(&self, fd: i32, network_key: &str) -> bool {
        match &self.network_bind {
            Some(bind) => bind.0(fd, network_key),
            None => true,
        }
    }

    fn has_protect(&self) -> bool {
        self.protect.is_some()
    }

    fn has_network_bind(&self) -> bool {
        self.network_bind.is_some()
    }

    async fn resolve_host(&self, target: &str) -> std::io::Result<Vec<SocketAddr>> {
        Ok(tokio::net::lookup_host(target).await?.collect())
    }

    async fn write_to_tun(&self, bytes: &[u8]) -> std::io::Result<()> {
        if let Some(writer) = &self.tun_writer {
            return writer(bytes);
        }
        #[cfg(target_os = "linux")]
        if let Some(device) = &self.tun {
            device.send(bytes).await?;
            return Ok(());
        }
        let _ = bytes;
        Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "no TUN device attached to these platform hooks",
        ))
    }
}

/// One recorded platform-hooks call, in call order.
#[cfg(test)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HookCall {
    ProtectFd(i32),
    BindToNetwork(i32, String),
    ResolveHost(String),
    TunWrite(Vec<u8>),
}

/// Test fake: records every call in order and returns configurable
/// results. `protect_fd` / `bind_to_network` succeed by default;
/// `resolve_host` falls back to a real `lookup_host` unless
/// [`FakePlatformHooks::set_resolve_addrs`] configures an answer, so
/// tests can use real loopback addresses without a fake DNS.
#[cfg(test)]
pub struct FakePlatformHooks {
    calls: Mutex<Vec<HookCall>>,
    protect_ok: Mutex<bool>,
    bind_ok: Mutex<bool>,
    has_protect: Mutex<bool>,
    has_network_bind: Mutex<bool>,
    resolve_addrs: Mutex<Option<Vec<SocketAddr>>>,
}

#[cfg(test)]
impl Default for FakePlatformHooks {
    fn default() -> Self {
        Self {
            calls: Mutex::new(Vec::new()),
            protect_ok: Mutex::new(true),
            bind_ok: Mutex::new(true),
            has_protect: Mutex::new(true),
            has_network_bind: Mutex::new(true),
            resolve_addrs: Mutex::new(None),
        }
    }
}

#[cfg(test)]
impl FakePlatformHooks {
    /// All recorded calls, in call order.
    pub fn calls(&self) -> Vec<HookCall> {
        self.calls
            .lock()
            .expect("fake hooks call log poisoned")
            .clone()
    }

    /// What `protect_fd` returns (`true` by default).
    pub fn set_protect_ok(&self, ok: bool) {
        *self.protect_ok.lock().expect("fake hooks lock poisoned") = ok;
    }

    /// What `bind_to_network` returns (`true` by default).
    pub fn set_bind_ok(&self, ok: bool) {
        *self.bind_ok.lock().expect("fake hooks lock poisoned") = ok;
    }

    /// What `has_protect` returns (`true` by default).
    pub fn set_has_protect(&self, has: bool) {
        *self.has_protect.lock().expect("fake hooks lock poisoned") = has;
    }

    /// What `has_network_bind` returns (`true` by default).
    pub fn set_has_network_bind(&self, has: bool) {
        *self
            .has_network_bind
            .lock()
            .expect("fake hooks lock poisoned") = has;
    }

    /// Fixed answer for `resolve_host` (`None` = real lookup).
    pub fn set_resolve_addrs(&self, addrs: Vec<SocketAddr>) {
        *self.resolve_addrs.lock().expect("fake hooks lock poisoned") = Some(addrs);
    }
}

#[cfg(test)]
#[async_trait]
impl PlatformHooks for FakePlatformHooks {
    fn protect_fd(&self, fd: i32) -> bool {
        self.calls
            .lock()
            .expect("fake hooks call log poisoned")
            .push(HookCall::ProtectFd(fd));
        *self.protect_ok.lock().expect("fake hooks lock poisoned")
    }

    fn bind_to_network(&self, fd: i32, network_key: &str) -> bool {
        self.calls
            .lock()
            .expect("fake hooks call log poisoned")
            .push(HookCall::BindToNetwork(fd, network_key.to_owned()));
        *self.bind_ok.lock().expect("fake hooks lock poisoned")
    }

    fn has_protect(&self) -> bool {
        *self.has_protect.lock().expect("fake hooks lock poisoned")
    }

    fn has_network_bind(&self) -> bool {
        *self
            .has_network_bind
            .lock()
            .expect("fake hooks lock poisoned")
    }

    async fn resolve_host(&self, target: &str) -> std::io::Result<Vec<SocketAddr>> {
        self.calls
            .lock()
            .expect("fake hooks call log poisoned")
            .push(HookCall::ResolveHost(target.to_owned()));
        if let Some(addrs) = self
            .resolve_addrs
            .lock()
            .expect("fake hooks lock poisoned")
            .clone()
        {
            return Ok(addrs);
        }
        Ok(tokio::net::lookup_host(target).await?.collect())
    }

    async fn write_to_tun(&self, bytes: &[u8]) -> std::io::Result<()> {
        self.calls
            .lock()
            .expect("fake hooks call log poisoned")
            .push(HookCall::TunWrite(bytes.to_vec()));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bonded_core::config::SocketNetworkBindFn;

    #[test]
    fn callback_hooks_protect_delegates_to_config_callback() {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let seen_clone = seen.clone();
        let mut config = ClientConfig::default();
        config.socket_protect = Some(SocketProtectFn(Arc::new(move |fd| {
            seen_clone.lock().unwrap().push(fd);
            fd == 7
        })));
        let hooks = CallbackPlatformHooks::from_config(&config);
        assert!(hooks.has_protect());
        assert!(!hooks.has_network_bind());
        assert!(hooks.protect_fd(7));
        assert!(!hooks.protect_fd(8));
        assert_eq!(*seen.lock().unwrap(), vec![7, 8]);
    }

    #[test]
    fn callback_hooks_protect_is_noop_without_callback() {
        let hooks = CallbackPlatformHooks::from_config(&ClientConfig::default());
        assert!(!hooks.has_protect());
        assert!(hooks.protect_fd(7));
    }

    #[test]
    fn callback_hooks_bind_delegates_to_config_callback() {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let seen_clone = seen.clone();
        let mut config = ClientConfig::default();
        config.socket_network_bind = Some(SocketNetworkBindFn(Arc::new(move |fd, key| {
            seen_clone.lock().unwrap().push((fd, key.to_owned()));
            key == "10.0.0.5"
        })));
        let hooks = CallbackPlatformHooks::from_config(&config);
        assert!(hooks.has_network_bind());
        assert!(hooks.bind_to_network(3, "10.0.0.5"));
        assert!(!hooks.bind_to_network(3, "192.168.1.2"));
        assert_eq!(
            *seen.lock().unwrap(),
            vec![(3, "10.0.0.5".to_owned()), (3, "192.168.1.2".to_owned())]
        );
    }

    #[test]
    fn callback_hooks_bind_is_noop_without_callback() {
        let hooks = CallbackPlatformHooks::from_config(&ClientConfig::default());
        assert!(!hooks.has_network_bind());
        assert!(hooks.bind_to_network(3, "10.0.0.5"));
    }

    #[tokio::test]
    async fn callback_hooks_resolve_uses_real_lookup() {
        let hooks = CallbackPlatformHooks::from_config(&ClientConfig::default());
        let addrs = hooks
            .resolve_host("127.0.0.1:9")
            .await
            .expect("resolve loopback");
        assert_eq!(addrs, vec![SocketAddr::from(([127, 0, 0, 1], 9))]);
    }

    #[tokio::test]
    async fn callback_hooks_tun_write_errors_without_device() {
        let hooks = CallbackPlatformHooks::from_config(&ClientConfig::default());
        let err = hooks
            .write_to_tun(b"packet")
            .await
            .expect_err("no device attached");
        assert_eq!(err.kind(), std::io::ErrorKind::NotFound);
    }

    #[tokio::test]
    async fn tun_writer_callback_receives_exact_bytes() {
        // 4.117 slice 5: the FFI's JNI TUN fd attaches as a writer
        // callback, and write_to_tun routes to it (not the Linux
        // device, which is absent here).
        let seen = Arc::new(Mutex::new(Vec::new()));
        let seen_clone = Arc::clone(&seen);
        let hooks = CallbackPlatformHooks::from_config(&ClientConfig::default())
            .with_tun_writer(Arc::new(move |bytes: &[u8]| {
                seen_clone.lock().unwrap().push(bytes.to_vec());
                Ok(())
            }));
        hooks.write_to_tun(b"pkt").await.expect("writer write");
        assert_eq!(*seen.lock().unwrap(), vec![b"pkt".to_vec()]);
    }

    #[tokio::test]
    async fn tun_writer_error_propagates_as_undelivered() {
        // A failed writer write is an error, so the caller queues
        // the packet — exactly as a failed direct TUN write did.
        let hooks = CallbackPlatformHooks::from_config(&ClientConfig::default())
            .with_tun_writer(Arc::new(|_: &[u8]| {
                Err(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "tun closed",
                ))
            }));
        let err = hooks
            .write_to_tun(b"pkt")
            .await
            .expect_err("writer failure must surface");
        assert_eq!(err.kind(), std::io::ErrorKind::BrokenPipe);
    }

    #[test]
    fn socket_protect_bridge_routes_through_protect_fd() {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let seen_clone = seen.clone();
        let mut config = ClientConfig::default();
        config.socket_protect = Some(SocketProtectFn(Arc::new(move |fd| {
            seen_clone.lock().unwrap().push(fd);
            true
        })));
        let hooks = CallbackPlatformHooks::from_config(&config);
        let bridged = hooks.as_socket_protect_fn().expect("callback configured");
        assert!(bridged.0(42));
        assert_eq!(*seen.lock().unwrap(), vec![42]);
    }

    #[test]
    fn socket_protect_bridge_is_none_without_callback() {
        let hooks = CallbackPlatformHooks::from_config(&ClientConfig::default());
        assert!(hooks.as_socket_protect_fn().is_none());
    }

    #[tokio::test]
    async fn fake_hooks_records_calls_in_order() {
        let hooks = FakePlatformHooks::default();
        assert!(hooks.protect_fd(5));
        assert!(hooks.bind_to_network(5, "10.0.0.5"));
        hooks
            .resolve_host("127.0.0.1:9")
            .await
            .expect("resolve loopback");
        hooks.write_to_tun(b"pkt").await.expect("fake tun write");
        assert_eq!(
            hooks.calls(),
            vec![
                HookCall::ProtectFd(5),
                HookCall::BindToNetwork(5, "10.0.0.5".to_owned()),
                HookCall::ResolveHost("127.0.0.1:9".to_owned()),
                HookCall::TunWrite(b"pkt".to_vec()),
            ]
        );
    }

    #[tokio::test]
    async fn fake_hooks_resolve_returns_configured_addrs() {
        let hooks = FakePlatformHooks::default();
        let addrs = vec![SocketAddr::from(([10, 0, 0, 5], 443))];
        hooks.set_resolve_addrs(addrs.clone());
        assert_eq!(
            hooks.resolve_host("example.invalid:443").await.unwrap(),
            addrs
        );
    }
}
