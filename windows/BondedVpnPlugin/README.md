# Bonded UWP VPN plugin — skeleton (4.104, issue #1)

A C++/WinRT Windows Runtime Component implementing
`Windows.Networking.Vpn.IVpnPlugIn`, driving the Rust core through
the plain C-ABI FFI (4.95). This is the plugin skeleton from issue
#1: project structure, plugin entry points wired to the FFI, and a
CI step that builds it — not a production VPN yet.

## Layout

| File | What it is |
| --- | --- |
| `BondedVpnPlugin.idl` | The `BondedVpnPlugin` runtime class (implements `IVpnPlugIn`). cppwinrt generates the headers + `.winmd` from it. |
| `BondedVpnPlugin.h` / `.cpp` | `Connect` / `Disconnect` / `Encapsulate` / `Decapsulate` / `GetKeepAlivePayload`, wired to `bonded_session_start/stop`, `bonded_tun_handle_outbound`, `bonded_tun_poll_inbound`. |
| `App.h` / `App.cpp` | Minimal foreground-application stub. A package must declare an Application; the plugin runs in the background task, not here. The management UI slice replaces this. |
| `pch.h` / `pch.cpp` | Precompiled header. |
| `BondedVpnPlugin.vcxproj` (+ `.filters`) | VS2022 (v143), x64 only, Release + Debug. Links the Rust staticlib `bonded_ffi.lib` (built by the CI job first) plus the system libs the Rust staticlib needs. |
| `Package.appxmanifest` | Package identity (placeholder — see below), `networkingVpnProvider` restricted capability, `vpnClient` background task whose entry point is the plugin class. |
| `Assets/` | Placeholder tile/logo PNGs (solid color) so the manifest validates. |

## How it works

- **Connect**: reads the session config JSON the management app
  wrote to the package `LocalFolder` as `bonded-session.json`
  (keys per `crates/bonded-ffi/include/bonded_ffi_desktop.h`:
  `serverAddress`, `serverPublicKey`, `storageDir`, ...), checks
  the FFI API version is 1, and calls `bonded_session_start`.
  On failure it reports the FFI last-error string through
  `VpnChannel.TerminateConnection`.
- **Encapsulate**: each L3 packet from the local stack goes into
  the core via `bonded_tun_handle_outbound`. Nothing is appended
  to `encapsulatedPackets`: the core sends on its own transports
  (QUIC / WSS / WireGuard), so there is no outer packet for the
  framework to send.
- **Decapsulate**: the framework's `encapBuffer` is ignored (the
  core receives on its own transports, not the framework's outer
  transport). Inbound packets are drained from
  `bonded_tun_poll_inbound` into fresh buffers from the
  framework's receive pool and appended to
  `decapsulatedPackets`. The drain is bounded (64 packets/call)
  and sized to the pool buffer's capacity, so an oversized packet
  stays queued instead of being dropped.
- **Disconnect**: `bonded_session_stop`. **GetKeepAlivePayload**:
  returns null — the core's transports keep themselves alive.
- **Threading**: session lifecycle is serialized with a mutex
  (the FFI session calls are not thread-safe against each other);
  packet I/O uses the FFI queues, which are safe from another
  thread.

## Known gaps (skeleton — not bugs to file separately)

1. **The channel is not started.** `Connect` starts the FFI
   session but does not call `VpnChannel.StartExistingTransports`:
   starting the channel needs the tunnel interface address,
   routes, DNS, and MTU the server assigns, and the FFI does not
   expose them yet (the snapshot has no tunnel-address field).
   The follow-up slice adds a tunnel-address surface to the FFI
   and starts the channel here, before `Connect` returns (the
   framework requires the channel to be started before `Connect`
   returns). Until then this plugin proves the shape, not a live
   tunnel.
2. **No management app.** Pairing, profile creation
   (`VpnPlugInProfile` via `VpnManagementAgent`), and writing
   `bonded-session.json` belong to the Flutter Windows runner
   (later slice). The foreground `App` is a stub.
3. **Package identity is a placeholder**
   (`Codingwell.BondedVpnPlugin`, `CN=Bonded`). Store submission
   needs a Partner Center identity Tom reserves, and the
   `networkingVpnProvider` restricted capability needs
   Microsoft's review. The CI package is unsigned (build check
   only); sideloading needs a signing cert trusted on the target.
4. **No live test.** The plugin has never run on Windows: it
   needs a real Windows 10/11 machine (or VM) with the Bonded
   profile installed. CI proves it builds + packages; activation
   and the tunnel are unverified until that machine exists.

## Building

CI: the `windows-uwp-plugin` job in
`.github/workflows/build-artifacts.yml` (runs on pull requests
and `workflow_dispatch` only, so an unverified job cannot turn
`main` red). It builds `bonded-ffi` for
`x86_64-pc-windows-msvc`, restores the C++/WinRT NuGet package,
builds the `.vcxproj` with MSBuild (Release x64), and packs an
unsigned `.msix` with MakeAppx from the Windows SDK.

Locally (on a Windows machine with VS2022 + the UWP workload):
`cargo build -p bonded-ffi --release --target
x86_64-pc-windows-msvc` from the repo root first (the project
links `target\x86_64-pc-windows-msvc\release\bonded_ffi.lib`),
then open the `.vcxproj` in Visual Studio or run
`msbuild BondedVpnPlugin.vcxproj /p:Configuration=Release
/p:Platform=x64`.
