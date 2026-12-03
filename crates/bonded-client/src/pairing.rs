//! Pairing entry points (4.117 slice 6): redeem / mint an invite
//! token and read this device's public key.
//!
//! The shared entry point both platform surfaces call (JNI
//! `MainActivity.native*` and the desktop C-ABI
//! `bonded_redeem/mint_invite_token` / `bonded_device_public_key`).
//! Moved verbatim from `bonded-ffi` — the FFI wrappers are thin
//! translation over these functions now. They dial the server
//! directly (their own tokio runtime, no session), so they take
//! plain strings and build their own base config; they hold no
//! session state.

use std::time::Duration;

use bonded_core::config::ClientConfig;
use bonded_core::session::{SessionFrame, SessionHeader, FLAG_PING, FLAG_PONG};
use bytes::Bytes;

use crate::session_runtime::{ensure_crypto_provider, SessionStartConfig};
use crate::{establish_transport_paths, ClientTransport};

/// The base config for a pairing dial: the server identity, the
/// storage dir, and the platform device model (4.119 slice 2b).
/// The model becomes `config.client.device_name`, which the auth
/// hello reports as `device_model` — the redeem dial's hello, and
/// any future hello-carrying pairing path. A blank model falls
/// back to the historical `"android-client"` label (see
/// [`SessionStartConfig::base_client_config`]); the desktop C-ABI
/// callers pass blank — they have no platform model, and their
/// signatures stay unchanged (macOS calls them at the current
/// arity). The Android JNI callers pass the device name.
fn pairing_client_config(
    server_address: &str,
    server_public_key: &str,
    storage_dir: &str,
    device_model: &str,
) -> ClientConfig {
    SessionStartConfig::base_client_config(
        server_address,
        "",
        server_public_key,
        std::path::Path::new(storage_dir),
        device_model,
    )
}

/// Redeem an invite token against the server (pairing).
///
/// Dials the server over TLS (wss first), so the crypto provider
/// is installed first — on desktop there is no `JNI_OnLoad` to do
/// it. The redeem dials with the same transport machinery the
/// session runtime uses, honoring the configured protocols (wss
/// first against production servers). This used to open the
/// plaintext naive-TCP handshake unconditionally, which a TLS
/// bootstrap endpoint rejects while handshaking — the server logs
/// a TLS "corrupt message" error and the redeem dies with
/// "unexpected end of file" — so pairing against a production
/// server could never succeed.
///
/// `device_model` is the platform device name (4.119 slice 2b):
/// the Android device name on the JNI path, blank on desktop.
/// It rides in the auth hello as `device_model`, so the server
/// records the real name instead of the `"android-client"` label
/// the redeem used to report.
pub fn redeem_invite_token(
    server_address: &str,
    server_public_key: &str,
    invite_token: &str,
    storage_dir: &str,
    device_model: &str,
) -> anyhow::Result<()> {
    ensure_crypto_provider();
    let mut config =
        pairing_client_config(server_address, server_public_key, storage_dir, device_model);
    config.client.invite_token = invite_token.to_owned();

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;

    runtime.block_on(async {
        let mut paths = establish_transport_paths(&config, 1).await?;
        let mut transport = paths.remove(0).1;
        complete_pairing_session_binding(&mut transport).await?;
        drop(transport);
        Ok::<(), anyhow::Error>(())
    })
}

/// Mint a bound invite for another device (QR-pairing flow),
/// authenticated by this device's existing pairing with the
/// server. Load-only on the keypair: minting requires a pairing,
/// so a missing key is an error, not a reason to create a fresh
/// (unauthorized) identity.
///
/// `device_model` is the platform device name (4.119 slice 2b),
/// threaded the same way as the redeem: the Android device name
/// on the JNI path, blank on desktop. Mint itself authenticates
/// with a signed bootstrap POST (no auth hello), so no
/// server-visible hello changes for mint today — but the config
/// now carries the real name, so any future hello-carrying mint
/// path reports it instead of the `"android-client"` label.
pub fn mint_invite_token(
    server_address: &str,
    server_public_key: &str,
    storage_dir: &str,
    target_device_key: &str,
    device_model: &str,
) -> anyhow::Result<String> {
    // Mint dials the server over TLS, so make sure the crypto
    // provider is installed — on desktop there is no JNI_OnLoad
    // to do it.
    ensure_crypto_provider();
    let config =
        pairing_client_config(server_address, server_public_key, storage_dir, device_model);
    let public_key_path = std::path::Path::new(&config.client.public_key_path);
    if !public_key_path.exists() {
        anyhow::bail!("device is not paired to this server (no device key found)");
    }
    let keypair = crate::load_or_create_device_keypair(
        std::path::Path::new(&config.client.private_key_path),
        public_key_path,
    )?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    runtime.block_on(crate::mint_invite::mint_invite_for_device(
        &config,
        &keypair,
        target_device_key,
    ))
}

/// This device's public key, creating the keypair if this is the
/// first run. The keypair is global per storage dir (not per
/// server), so a TV can display its identity in a pairing QR
/// before it knows any server.
pub fn device_public_key(storage_dir: &str) -> anyhow::Result<String> {
    // No hello is sent here, so no model is needed (blank).
    let config = pairing_client_config("", "", storage_dir, "");
    let keypair = crate::load_or_create_device_keypair(
        std::path::Path::new(&config.client.private_key_path),
        std::path::Path::new(&config.client.public_key_path),
    )?;
    Ok(keypair.public_key_b64)
}

/// Complete server-side session binding on an authenticated pairing
/// connection with a PING/PONG discovery exchange. The server binds
/// the session to the first frame it receives after authentication
/// (see resolve_session_binding on the server), so a bare connect +
/// auth + drop leaves it waiting for a frame that never comes and
/// the connection is discarded when the stream closes.
///
/// Public so the FFI's end-to-end tests can drive the pairing
/// exchange over a plaintext test transport (the production redeem
/// dials wss first, which a plaintext test server cannot serve);
/// production callers use [`redeem_invite_token`], which performs
/// this exchange once its transport is up.
pub async fn complete_pairing_session_binding(
    transport: &mut ClientTransport,
) -> anyhow::Result<()> {
    transport
        .send(SessionFrame {
            header: SessionHeader {
                connection_id: 0,
                sequence: 0,
                flags: FLAG_PING,
            },
            payload: Bytes::new(),
        })
        .await?;
    let pong = tokio::time::timeout(Duration::from_secs(10), transport.recv())
        .await
        .map_err(|_| {
            anyhow::anyhow!(
                "timed out waiting for the server to bind the pairing session"
            )
        })??;
    anyhow::ensure!(
        pong.header.flags & FLAG_PONG != 0,
        "unexpected first frame from server while redeeming invite token: flags={}",
        pong.header.flags
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(name: &str) -> std::path::PathBuf {
        std::env::temp_dir()
            .join("bonded-client-pairing-tests")
            .join(name)
    }

    #[test]
    fn device_public_key_creates_a_keypair_in_a_temp_dir() {
        let dir = temp_dir("device-key");
        std::fs::create_dir_all(&dir).expect("storage dir should be created");
        let key = device_public_key(dir.to_string_lossy().as_ref())
            .expect("device public key should be created");
        assert!(!key.is_empty());
        // A second call returns the same key (the keypair persists).
        let key2 = device_public_key(dir.to_string_lossy().as_ref())
            .expect("device public key should be stable");
        assert_eq!(key2, key);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn pairing_config_carries_supplied_device_model() {
        // The model the JNI caller supplies becomes the client
        // device name, which the redeem hello reports as
        // device_model (4.119 slice 2b) — the same name the
        // session path reports, so a fresh pairing no longer
        // records the "android-client" label.
        let config = pairing_client_config("127.0.0.1:8443", "server-pub", "/tmp", "Pixel 7a");
        assert_eq!(config.client.device_name, "Pixel 7a");
    }

    #[test]
    fn pairing_config_blank_device_model_falls_back_to_android_client() {
        // No model (the desktop callers): the historical label
        // stands, exactly as slice 2 left it.
        let config = pairing_client_config("127.0.0.1:8443", "server-pub", "/tmp", "");
        assert_eq!(config.client.device_name, "android-client");
        let blank = pairing_client_config("127.0.0.1:8443", "server-pub", "/tmp", "   ");
        assert_eq!(blank.client.device_name, "android-client");
    }

    #[test]
    fn mint_invite_without_a_pairing_fails() {
        let dir = temp_dir("mint-no-pairing");
        std::fs::create_dir_all(&dir).expect("storage dir should be created");
        let err = mint_invite_token(
            "127.0.0.1:1",
            "server-pub",
            dir.to_string_lossy().as_ref(),
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            "Pixel 7a",
        )
        .expect_err("mint without a pairing should fail");
        assert!(
            err.to_string().contains("not paired"),
            "mint error should say not paired: {err}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
