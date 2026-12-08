use crate::{
    cert_proof, establish_naive_tcp_session, establish_naive_tcp_session_with_bind,
    establish_naive_tcp_sessions, establish_transport_paths, ClientTransport,
};
use anyhow::Context;
use bonded_core::auth::{create_auth_challenge, sign_bytes, verify_auth_challenge, DeviceKeypair};
use bonded_core::config::{ClientConfig, ClientSection};
use bonded_core::session::{SessionFrame, SessionHeader};
use bonded_core::transport::{NaiveTcpTransport, QuicTransport, Transport, WebSocketTlsTransport};
use bytes::Bytes;
use quinn::ServerConfig as QuicServerConfig;
use rcgen::generate_simple_self_signed;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use serde_json::json;
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;
use tokio_rustls::TlsAcceptor;

fn temp_file_path(name: &str) -> PathBuf {
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock should be valid")
        .as_nanos();
    std::env::temp_dir().join(format!("bonded-client-integration-{name}-{stamp}.txt"))
}

fn test_client_config(addr: String, keypair: &DeviceKeypair) -> ClientConfig {
    let private_key_path = temp_file_path("private");
    let public_key_path = temp_file_path("public");
    fs::write(&private_key_path, format!("{}\n", keypair.private_key_b64))
        .expect("private key should write");
    fs::write(&public_key_path, format!("{}\n", keypair.public_key_b64))
        .expect("public key should write");

    ClientConfig {
        client: ClientSection {
            server_public_address: addr,
            private_key_path: private_key_path.to_string_lossy().to_string(),
            public_key_path: public_key_path.to_string_lossy().to_string(),
            ..ClientConfig::default().client
        },
        socket_protect: None,
        socket_network_bind: None,
    }
}

async fn server_handshake(stream: TcpStream, expected_public_key: &str) -> TcpStream {
    let (read_half, mut write_half) = stream.into_split();
    let mut reader = BufReader::new(read_half);

    let mut hello_line = String::new();
    reader
        .read_line(&mut hello_line)
        .await
        .expect("hello should be readable");
    let hello: serde_json::Value =
        serde_json::from_str(hello_line.trim_end()).expect("hello should parse");
    assert_eq!(
        hello["public_key_b64"].as_str().unwrap_or_default(),
        expected_public_key
    );

    let challenge_b64 = create_auth_challenge();
    let challenge = json!({ "challenge_b64": challenge_b64 });
    write_half
        .write_all(format!("{}\n", challenge).as_bytes())
        .await
        .expect("challenge should be written");

    let mut proof_line = String::new();
    reader
        .read_line(&mut proof_line)
        .await
        .expect("proof should be readable");
    let proof: serde_json::Value =
        serde_json::from_str(proof_line.trim_end()).expect("proof should parse");
    let signature_b64 = proof["signature_b64"]
        .as_str()
        .expect("signature should exist");
    verify_auth_challenge(expected_public_key, &challenge_b64, signature_b64)
        .expect("signature should verify");

    write_half
        .write_all(b"{\"status\":\"ok\"}\n")
        .await
        .expect("status should be written");

    reader
        .into_inner()
        .reunite(write_half)
        .expect("stream should reunite")
}

/// Fallible form of the websocket server handshake: the same
/// upgrade + hello/challenge/proof exchange, returning `Err`
/// instead of panicking. A server task uses this when a connecting
/// socket may be an abandoned speculative dial — a race loser the
/// client dropped mid-handshake — so it can skip that connection
/// and accept the next one instead of failing the test.
async fn try_websocket_server_handshake(
    stream: TcpStream,
    expected_public_key: &str,
) -> anyhow::Result<WebSocketTlsTransport> {
    let mut transport = WebSocketTlsTransport::accept(stream)
        .await
        .with_context(|| "websocket upgrade should succeed")?;

    let hello_line = transport
        .recv_text()
        .await
        .with_context(|| "websocket hello should be readable")?;
    let hello: serde_json::Value = serde_json::from_str(hello_line.trim_end())
        .with_context(|| "websocket hello should parse")?;
    anyhow::ensure!(
        hello["public_key_b64"].as_str().unwrap_or_default() == expected_public_key,
        "websocket hello public key should match"
    );

    let challenge_b64 = create_auth_challenge();
    let challenge = json!({ "challenge_b64": challenge_b64 });
    transport
        .send_text(&challenge.to_string())
        .await
        .with_context(|| "websocket challenge should be written")?;

    let proof_line = transport
        .recv_text()
        .await
        .with_context(|| "websocket proof should be readable")?;
    let proof: serde_json::Value = serde_json::from_str(proof_line.trim_end())
        .with_context(|| "websocket proof should parse")?;
    let signature_b64 = proof["signature_b64"]
        .as_str()
        .ok_or_else(|| anyhow::anyhow!("websocket signature should exist"))?;
    verify_auth_challenge(expected_public_key, &challenge_b64, signature_b64)
        .with_context(|| "websocket signature should verify")?;

    transport
        .send_text("{\"status\":\"ok\"}")
        .await
        .with_context(|| "websocket status should be written")?;

    Ok(transport)
}

async fn websocket_server_handshake(
    stream: TcpStream,
    expected_public_key: &str,
) -> WebSocketTlsTransport {
    try_websocket_server_handshake(stream, expected_public_key)
        .await
        .expect("websocket server handshake should succeed")
}

fn build_test_quic_server_config(cert_der: Vec<u8>, key_der: Vec<u8>) -> QuicServerConfig {
    let cert = CertificateDer::from(cert_der);
    let key = PrivateKeyDer::try_from(key_der).expect("valid private key DER");
    let mut tls_config = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)
        .expect("server TLS config should build");
    tls_config.alpn_protocols = vec![b"bonded-quic".to_vec()];

    let mut server_config = QuicServerConfig::with_crypto(Arc::new(
        quinn::crypto::rustls::QuicServerConfig::try_from(tls_config)
            .expect("QUIC crypto config should build"),
    ));
    let mut transport = quinn::TransportConfig::default();
    transport.max_concurrent_bidi_streams(4u32.into());
    server_config.transport_config(Arc::new(transport));
    server_config
}

fn build_test_h3_server_config(cert_der: Vec<u8>, key_der: Vec<u8>) -> QuicServerConfig {
    let cert = CertificateDer::from(cert_der);
    let key = PrivateKeyDer::try_from(key_der).expect("valid private key DER");
    let mut tls_config = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)
        .expect("server TLS config should build");
    tls_config.alpn_protocols = vec![b"h3".to_vec()];

    let mut server_config = QuicServerConfig::with_crypto(Arc::new(
        quinn::crypto::rustls::QuicServerConfig::try_from(tls_config)
            .expect("HTTP/3 crypto config should build"),
    ));
    let mut transport = quinn::TransportConfig::default();
    transport.max_concurrent_bidi_streams(4u32.into());
    server_config.transport_config(Arc::new(transport));
    server_config
}

fn build_test_tls_acceptor(cert_der: Vec<u8>, key_der: Vec<u8>) -> TlsAcceptor {
    let cert = CertificateDer::from(cert_der);
    let key = PrivateKeyDer::try_from(key_der).expect("valid private key DER");
    let tls_config = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)
        .expect("server TLS config should build");
    TlsAcceptor::from(Arc::new(tls_config))
}

/// Fallible form of the QUIC server handshake: the same
/// stream-accept + hello/challenge/proof exchange, returning `Err`
/// instead of panicking. A server task uses this when a connecting
/// socket may be an abandoned speculative dial — a race loser the
/// client dropped mid-handshake — so it can skip that connection
/// and accept the next one instead of failing the test.
async fn try_quic_server_handshake(
    connection: quinn::Connection,
    expected_public_key: &str,
) -> anyhow::Result<QuicTransport> {
    let mut transport = QuicTransport::from_server_connection(connection)
        .await
        .with_context(|| "QUIC transport should accept")?;

    let hello_line = transport
        .recv_text()
        .await
        .with_context(|| "QUIC hello should be readable")?;
    let hello: serde_json::Value =
        serde_json::from_str(hello_line.trim_end()).with_context(|| "QUIC hello should parse")?;
    // Assert the REAL server's schema (auth_handshake::ClientHello requires
    // public_key_b64). This mock previously asserted "public_key", which
    // codified the client's divergent hello and let it ship broken.
    anyhow::ensure!(
        hello["public_key_b64"].as_str().unwrap_or_default() == expected_public_key,
        "QUIC hello public key should match"
    );

    let challenge_b64 = create_auth_challenge();
    let challenge = json!({ "challenge_b64": challenge_b64 });
    transport
        .send_text(&challenge.to_string())
        .await
        .with_context(|| "QUIC challenge should be written")?;

    let proof_line = transport
        .recv_text()
        .await
        .with_context(|| "QUIC proof should be readable")?;
    let proof: serde_json::Value =
        serde_json::from_str(proof_line.trim_end()).with_context(|| "QUIC proof should parse")?;
    let signature_b64 = proof["signature_b64"]
        .as_str()
        .ok_or_else(|| anyhow::anyhow!("QUIC signature should exist"))?;
    verify_auth_challenge(expected_public_key, &challenge_b64, signature_b64)
        .with_context(|| "QUIC signature should verify")?;

    transport
        .send_text("{\"status\":\"ok\"}")
        .await
        .with_context(|| "QUIC status should be written")?;

    Ok(transport)
}

#[tokio::test]
async fn single_path_authenticated_frame_exchange() {
    let keypair = DeviceKeypair::generate();
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("listener should bind");
    let addr = listener.local_addr().expect("addr should resolve");

    let expected_public_key = keypair.public_key_b64.clone();
    let server_task = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.expect("accept should succeed");
        let stream = server_handshake(stream, &expected_public_key).await;
        let mut transport = NaiveTcpTransport::from_stream(stream);
        let frame = transport.recv().await.expect("frame should arrive");
        transport.send(frame).await.expect("echo should send");
    });

    let cfg = test_client_config(addr.to_string(), &keypair);
    let stream = establish_naive_tcp_session(&cfg)
        .await
        .expect("session should authenticate");
    let mut transport = NaiveTcpTransport::from_stream(stream);
    transport
        .send(SessionFrame {
            header: SessionHeader {
                connection_id: 5,
                sequence: 1,
                flags: 0,
            },
            payload: Bytes::from_static(b"hello"),
        })
        .await
        .expect("send should succeed");

    let echoed = transport.recv().await.expect("echo should arrive");
    assert_eq!(&echoed.payload[..], b"hello");

    server_task.await.expect("server task should join");

    let _ = fs::remove_file(&cfg.client.private_key_path);
    let _ = fs::remove_file(&cfg.client.public_key_path);
}

/// Frame-level transport overhead diagnostic, proven against the
/// loopback test server: a fixed 256 KiB payload is sent through a
/// single naive_tcp transport and echoed back, and the wire counters
/// + overhead calculation are asserted. This is the measurement
/// plumbing the app's diagnostic reports; the live TCP-through-tunnel
/// run additionally needs the server echo endpoint (see the plan),
/// which is not deployed, so the app does not yet run it live.
///
/// "Inside" bytes here are session frame payload bytes (the
/// frame-level analogue of TUN IP packet bytes: the bytes carried,
/// excluding the session frame header and length prefix, which are
/// wire overhead).
#[tokio::test]
async fn transport_overhead_diagnostic_measures_fixed_payload() {
    use bonded_core::overhead::{compute_overhead, OverheadInput};
    use std::time::Instant;

    const PAYLOAD_BYTES: usize = 256 * 1024;
    const FRAME_PAYLOAD: usize = 1024;
    const FRAMES: usize = PAYLOAD_BYTES / FRAME_PAYLOAD;

    let keypair = DeviceKeypair::generate();
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("listener should bind");
    let addr = listener.local_addr().expect("addr should resolve");

    let expected_public_key = keypair.public_key_b64.clone();
    let server_task = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.expect("accept should succeed");
        let stream = server_handshake(stream, &expected_public_key).await;
        let mut transport = NaiveTcpTransport::from_stream(stream);
        let mut echoed: usize = 0;
        while echoed < PAYLOAD_BYTES {
            let frame = transport.recv().await.expect("frame should arrive");
            echoed += frame.payload.len();
            transport.send(frame).await.expect("echo should send");
        }
    });

    let cfg = test_client_config(addr.to_string(), &keypair);
    let stream = establish_naive_tcp_session(&cfg)
        .await
        .expect("session should authenticate");
    let mut transport = NaiveTcpTransport::from_stream(stream);
    let before = transport
        .wire_stats()
        .expect("naive tcp should measure wire bytes");
    assert_eq!(
        before.tx_bytes,
        Some(0),
        "counters start at transport creation"
    );
    assert_eq!(before.rx_bytes, Some(0));

    let header_len = SessionFrame {
        header: SessionHeader {
            connection_id: 5,
            sequence: 0,
            flags: 0,
        },
        payload: Bytes::new(),
    }
    .encode()
    .len();

    let started = Instant::now();
    let mut sent_payload: usize = 0;
    for sequence in 0..FRAMES {
        transport
            .send(SessionFrame {
                header: SessionHeader {
                    connection_id: 5,
                    sequence: sequence as u64,
                    flags: 0,
                },
                payload: Bytes::from(vec![0xABu8; FRAME_PAYLOAD]),
            })
            .await
            .expect("send should succeed");
        sent_payload += FRAME_PAYLOAD;
    }
    let mut received_payload: usize = 0;
    while received_payload < PAYLOAD_BYTES {
        let echoed = transport.recv().await.expect("echo should arrive");
        received_payload += echoed.payload.len();
    }
    let elapsed = started.elapsed();

    let after = transport
        .wire_stats()
        .expect("naive tcp should measure wire bytes");
    let before_tx = before
        .tx_bytes
        .expect("naive tcp should measure wire bytes");
    let before_rx = before
        .rx_bytes
        .expect("naive tcp should measure wire bytes");
    let after_tx = after.tx_bytes.expect("naive tcp should measure wire bytes");
    let after_rx = after.rx_bytes.expect("naive tcp should measure wire bytes");
    let wire_tx = after_tx - before_tx;
    let wire_rx = after_rx - before_rx;

    // Exact framing: each frame costs its 4-byte length prefix plus
    // the session header on the wire; nothing else.
    assert_eq!(wire_tx, (sent_payload + FRAMES * (4 + header_len)) as u64);
    assert_eq!(wire_rx, (received_payload + FRAMES * (4 + header_len)) as u64);

    let report = compute_overhead(OverheadInput {
        payload_bytes: PAYLOAD_BYTES as u64,
        inside_tx_bytes: sent_payload as u64,
        inside_rx_bytes: received_payload as u64,
        wire_tx_bytes: Some(wire_tx),
        wire_rx_bytes: Some(wire_rx),
        elapsed,
    });
    assert_eq!(report.payload_bytes, PAYLOAD_BYTES as u64);
    assert_eq!(
        report.overhead_tx_bytes,
        Some((FRAMES * (4 + header_len)) as u64)
    );
    let ratio = report.overhead_tx_ratio.expect("ratio should exist");
    assert!(ratio < 0.05, "naive tcp overhead should be under 5%: {ratio}");
    assert!(report.payload_bandwidth_bps > 0.0);

    server_task.await.expect("server task should join");
    let _ = fs::remove_file(&cfg.client.private_key_path);
    let _ = fs::remove_file(&cfg.client.public_key_path);
}

#[tokio::test]
async fn h3_bootstrap_request_fetches_capabilities_after_cert_proof() {
    let _ = rustls::crypto::ring::default_provider().install_default();

    let cert = generate_simple_self_signed(vec!["127.0.0.1".to_owned()])
        .expect("self-signed cert should generate");
    let cert_der = cert.cert.der().to_vec();
    let key_der = cert.key_pair.serialize_der();
    let fingerprint = cert_proof::compute_fingerprint(&cert_der);
    let server_identity = DeviceKeypair::generate();
    let signature =
        sign_bytes(&server_identity, fingerprint.as_bytes()).expect("fingerprint should sign");

    let endpoint = quinn::Endpoint::server(
        build_test_h3_server_config(cert_der, key_der),
        "127.0.0.1:0".parse().expect("socket addr should parse"),
    )
    .expect("HTTP/3 endpoint should bind");
    let addr = endpoint.local_addr().expect("HTTP/3 addr should resolve");

    let server_task = tokio::spawn(async move {
        let incoming = endpoint.accept().await.expect("incoming should exist");
        let connection = incoming.await.expect("HTTP/3 handshake should succeed");
        let mut h3_conn = h3::server::builder()
            .build(h3_quinn::Connection::new(connection))
            .await
            .expect("HTTP/3 server connection should build");

        let mut request_count = 0usize;
        loop {
            let resolver = match h3_conn.accept().await {
                Ok(Some(resolver)) => resolver,
                Ok(None) => break,
                Err(err) if request_count >= 2 => {
                    let message = err.to_string();
                    if message.contains("H3_NO_ERROR") || message.contains("ApplicationClose") {
                        break;
                    }
                    panic!("HTTP/3 accept after requests should close cleanly: {err}");
                }
                Err(err) => panic!("HTTP/3 accept should succeed: {err}"),
            };
            let (request, mut stream) = resolver
                .resolve_request()
                .await
                .expect("HTTP/3 request should resolve");
            let body = if request.uri().path() == "/v1/bootstrap/cert-proof" {
                json!({
                    "cert_fingerprint": fingerprint,
                    "ed25519_signature": signature,
                })
                .to_string()
            } else if request.uri().path() == "/v1/bootstrap/capabilities" {
                json!({
                    "transports": ["h3"],
                    "wss": { "endpoint": addr.to_string() },
                })
                .to_string()
            } else {
                panic!("unexpected path: {}", request.uri().path());
            };

            let response = http::Response::builder()
                .status(http::StatusCode::OK)
                .header(http::header::CONTENT_TYPE, "application/json")
                .body(())
                .expect("HTTP/3 response should build");
            stream
                .send_response(response)
                .await
                .expect("HTTP/3 response headers should send");
            stream
                .send_data(Bytes::from(body))
                .await
                .expect("HTTP/3 response body should send");
            stream.finish().await.expect("HTTP/3 stream should finish");

            request_count += 1;
        }

        assert_eq!(
            request_count, 2,
            "server should handle cert-proof and capabilities requests"
        );
    });

    let mut cfg = test_client_config(addr.to_string(), &DeviceKeypair::generate());
    cfg.client.server_public_key = server_identity.public_key_b64.clone();
    cfg.client.tls_cert_fingerprint.clear();

    let body = super::request_bootstrap_json(
        &cfg,
        super::BootstrapScheme::H3,
        &addr.to_string(),
        "GET",
        "/v1/bootstrap/capabilities",
        None,
    )
    .await
    .expect("HTTP/3 bootstrap request should succeed");

    let parsed: serde_json::Value =
        serde_json::from_str(&body).expect("HTTP/3 bootstrap JSON should parse");
    assert_eq!(parsed["transports"], json!(["h3"]));

    server_task.await.expect("HTTP/3 server task should join");
    let _ = fs::remove_file(&cfg.client.private_key_path);
    let _ = fs::remove_file(&cfg.client.public_key_path);
}

#[tokio::test]
async fn h3_bootstrap_rejects_wrong_server_identity_key() {
    let _ = rustls::crypto::ring::default_provider().install_default();

    let cert = generate_simple_self_signed(vec!["127.0.0.1".to_owned()])
        .expect("self-signed cert should generate");
    let cert_der = cert.cert.der().to_vec();
    let key_der = cert.key_pair.serialize_der();
    let fingerprint = cert_proof::compute_fingerprint(&cert_der);
    let server_identity = DeviceKeypair::generate();
    let signature =
        sign_bytes(&server_identity, fingerprint.as_bytes()).expect("fingerprint should sign");

    let endpoint = quinn::Endpoint::server(
        build_test_h3_server_config(cert_der, key_der),
        "127.0.0.1:0".parse().expect("socket addr should parse"),
    )
    .expect("HTTP/3 endpoint should bind");
    let addr = endpoint.local_addr().expect("HTTP/3 addr should resolve");

    let server_task = tokio::spawn(async move {
        let incoming = endpoint.accept().await.expect("incoming should exist");
        let connection = incoming.await.expect("HTTP/3 handshake should succeed");
        let mut h3_conn = h3::server::builder()
            .build(h3_quinn::Connection::new(connection))
            .await
            .expect("HTTP/3 server connection should build");

        let mut request_count = 0usize;
        loop {
            let resolver = match h3_conn.accept().await {
                Ok(Some(resolver)) => resolver,
                Ok(None) => break,
                Err(err) if request_count >= 1 => {
                    let message = err.to_string();
                    if message.contains("H3_NO_ERROR") || message.contains("ApplicationClose") {
                        break;
                    }
                    panic!("HTTP/3 accept after request should close cleanly: {err}");
                }
                Err(err) => panic!("HTTP/3 accept should succeed: {err}"),
            };
            let (request, mut stream) = resolver
                .resolve_request()
                .await
                .expect("HTTP/3 request should resolve");
            assert_eq!(request.uri().path(), "/v1/bootstrap/cert-proof");

            let response = http::Response::builder()
                .status(http::StatusCode::OK)
                .header(http::header::CONTENT_TYPE, "application/json")
                .body(())
                .expect("HTTP/3 response should build");
            stream
                .send_response(response)
                .await
                .expect("HTTP/3 response headers should send");
            stream
                .send_data(Bytes::from(
                    json!({
                        "cert_fingerprint": fingerprint,
                        "ed25519_signature": signature,
                    })
                    .to_string(),
                ))
                .await
                .expect("HTTP/3 response body should send");
            stream.finish().await.expect("HTTP/3 stream should finish");
            request_count += 1;
        }

        assert_eq!(
            request_count, 1,
            "wrong identity trust should stop after cert-proof",
        );
    });

    let mut cfg = test_client_config(addr.to_string(), &DeviceKeypair::generate());
    cfg.client.server_public_key = DeviceKeypair::generate().public_key_b64;
    cfg.client.tls_cert_fingerprint.clear();

    let err = super::request_bootstrap_json(
        &cfg,
        super::BootstrapScheme::H3,
        &addr.to_string(),
        "GET",
        "/v1/bootstrap/capabilities",
        None,
    )
    .await
    .expect_err("HTTP/3 bootstrap should fail with the wrong identity key");

    assert!(
        err.to_string()
            .contains("cert-proof signature verification failed"),
        "unexpected error: {err}",
    );

    server_task.await.expect("HTTP/3 server task should join");
    let _ = fs::remove_file(&cfg.client.private_key_path);
    let _ = fs::remove_file(&cfg.client.public_key_path);
}

#[tokio::test]
async fn h3_bootstrap_retries_after_stale_cert_pin() {
    let _ = rustls::crypto::ring::default_provider().install_default();

    let cert = generate_simple_self_signed(vec!["127.0.0.1".to_owned()])
        .expect("self-signed cert should generate");
    let cert_der = cert.cert.der().to_vec();
    let key_der = cert.key_pair.serialize_der();
    let fingerprint = cert_proof::compute_fingerprint(&cert_der);
    let server_identity = DeviceKeypair::generate();
    let signature =
        sign_bytes(&server_identity, fingerprint.as_bytes()).expect("fingerprint should sign");

    let tcp_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("TLS bootstrap listener should bind");
    let addr = tcp_listener
        .local_addr()
        .expect("TLS bootstrap addr should resolve");
    let tls_acceptor = build_test_tls_acceptor(cert_der.clone(), key_der.clone());

    let tls_task = tokio::spawn(async move {
        let (stream, _) = tcp_listener
            .accept()
            .await
            .expect("TLS accept should succeed");
        let mut tls = tls_acceptor
            .accept(stream)
            .await
            .expect("TLS handshake should succeed");
        let mut raw = vec![0u8; 4096];
        let read = tls.read(&mut raw).await.expect("TLS request should read");
        let request = String::from_utf8(raw[..read].to_vec()).expect("TLS request should be utf8");
        assert!(request.starts_with("GET /v1/bootstrap/cert-proof "));

        let body = json!({
            "cert_fingerprint": fingerprint,
            "ed25519_signature": signature,
        })
        .to_string();
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body,
        );
        tls.write_all(response.as_bytes())
            .await
            .expect("TLS response should write");
        tls.shutdown()
            .await
            .expect("TLS response should close cleanly");
    });

    let endpoint = quinn::Endpoint::server(build_test_h3_server_config(cert_der, key_der), addr)
        .expect("HTTP/3 endpoint should bind");

    let h3_task = tokio::spawn(async move {
        let connection = loop {
            let incoming = endpoint.accept().await.expect("incoming should exist");
            match incoming.await {
                Ok(connection) => break connection,
                Err(_) => continue,
            }
        };
        let mut h3_conn = h3::server::builder()
            .build(h3_quinn::Connection::new(connection))
            .await
            .expect("HTTP/3 server connection should build");

        let mut request_count = 0usize;
        loop {
            let resolver = match h3_conn.accept().await {
                Ok(Some(resolver)) => resolver,
                Ok(None) => break,
                Err(err) if request_count >= 1 => {
                    let message = err.to_string();
                    if message.contains("H3_NO_ERROR") || message.contains("ApplicationClose") {
                        break;
                    }
                    panic!("HTTP/3 accept after request should close cleanly: {err}");
                }
                Err(err) => panic!("HTTP/3 accept should succeed: {err}"),
            };
            let (request, mut stream) = resolver
                .resolve_request()
                .await
                .expect("HTTP/3 request should resolve");
            assert_eq!(request.uri().path(), "/v1/bootstrap/capabilities");

            let body = json!({
                "transports": ["h3"],
                "wss": { "endpoint": addr.to_string() },
            })
            .to_string();
            let response = http::Response::builder()
                .status(http::StatusCode::OK)
                .header(http::header::CONTENT_TYPE, "application/json")
                .body(())
                .expect("HTTP/3 response should build");
            stream
                .send_response(response)
                .await
                .expect("HTTP/3 response headers should send");
            stream
                .send_data(Bytes::from(body))
                .await
                .expect("HTTP/3 response body should send");
            stream.finish().await.expect("HTTP/3 stream should finish");
            request_count += 1;
        }

        assert_eq!(
            request_count, 1,
            "server should handle one retried H3 request"
        );
    });

    let mut cfg = test_client_config(addr.to_string(), &DeviceKeypair::generate());
    cfg.client.server_public_key = server_identity.public_key_b64.clone();
    cfg.client.tls_cert_fingerprint = "sha256:deadbeef".to_owned();

    let body = super::request_bootstrap_json(
        &cfg,
        super::BootstrapScheme::H3,
        &addr.to_string(),
        "GET",
        "/v1/bootstrap/capabilities",
        None,
    )
    .await
    .expect("HTTP/3 bootstrap should recover from a stale pin");

    let parsed: serde_json::Value =
        serde_json::from_str(&body).expect("HTTP/3 bootstrap JSON should parse");
    assert_eq!(parsed["transports"], json!(["h3"]));

    tls_task.await.expect("TLS bootstrap task should join");
    h3_task.await.expect("HTTP/3 server task should join");
    let _ = fs::remove_file(&cfg.client.private_key_path);
    let _ = fs::remove_file(&cfg.client.public_key_path);
}

#[tokio::test]
async fn bound_single_path_uses_requested_local_address() {
    let keypair = DeviceKeypair::generate();
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("listener should bind");
    let addr = listener.local_addr().expect("addr should resolve");

    let expected_public_key = keypair.public_key_b64.clone();
    let server_task = tokio::spawn(async move {
        let (stream, peer_addr) = listener.accept().await.expect("accept should succeed");
        assert_eq!(peer_addr.ip().to_string(), "127.0.0.2");
        let stream = server_handshake(stream, &expected_public_key).await;
        let mut transport = NaiveTcpTransport::from_stream(stream);
        let frame = transport.recv().await.expect("frame should arrive");
        transport.send(frame).await.expect("echo should send");
    });

    let cfg = test_client_config(addr.to_string(), &keypair);
    let stream = establish_naive_tcp_session_with_bind(&cfg, "127.0.0.2")
        .await
        .expect("session should authenticate with requested bind address");
    let mut transport = NaiveTcpTransport::from_stream(stream);
    transport
        .send(SessionFrame {
            header: SessionHeader {
                connection_id: 7,
                sequence: 1,
                flags: 0,
            },
            payload: Bytes::from_static(b"bound-hello"),
        })
        .await
        .expect("send should succeed");

    let echoed = transport.recv().await.expect("echo should arrive");
    assert_eq!(&echoed.payload[..], b"bound-hello");

    server_task.await.expect("server task should join");

    let _ = fs::remove_file(&cfg.client.private_key_path);
    let _ = fs::remove_file(&cfg.client.public_key_path);
}

#[tokio::test]
async fn multipath_failover_continues_exchange() {
    let keypair = DeviceKeypair::generate();
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("listener should bind");
    let addr = listener.local_addr().expect("addr should resolve");

    let expected_public_key = keypair.public_key_b64.clone();
    let server_task = tokio::spawn(async move {
        let (first_stream, _) = listener
            .accept()
            .await
            .expect("first accept should succeed");
        let first_stream = server_handshake(first_stream, &expected_public_key).await;
        drop(first_stream);

        let (second_stream, _) = listener
            .accept()
            .await
            .expect("second accept should succeed");
        let second_stream = server_handshake(second_stream, &expected_public_key).await;
        let mut transport = NaiveTcpTransport::from_stream(second_stream);
        let frame = transport
            .recv()
            .await
            .expect("fallback frame should arrive");
        transport
            .send(frame)
            .await
            .expect("fallback echo should send");
    });

    let cfg = test_client_config(addr.to_string(), &keypair);
    let streams = establish_naive_tcp_sessions(&cfg, 2)
        .await
        .expect("both paths should authenticate");
    let mut paths: Vec<NaiveTcpTransport> = streams
        .into_iter()
        .map(NaiveTcpTransport::from_stream)
        .collect();

    let frame = SessionFrame {
        header: SessionHeader {
            connection_id: 9,
            sequence: 2,
            flags: 0,
        },
        payload: Bytes::from_static(b"survive"),
    };

    // Path 0 may already be closed at send time; either send or recv must fail.
    let first_send = paths[0].send(frame.clone()).await;
    if first_send.is_ok() {
        let timed_out = timeout(Duration::from_millis(300), paths[0].recv()).await;
        assert!(timed_out.is_err() || timed_out.unwrap().is_err());
    } else {
        assert!(first_send.is_err());
    }

    paths[1]
        .send(frame)
        .await
        .expect("fallback send should work");
    let echoed = paths[1].recv().await.expect("fallback echo should arrive");
    assert_eq!(&echoed.payload[..], b"survive");

    server_task.await.expect("server task should join");

    let _ = fs::remove_file(&cfg.client.private_key_path);
    let _ = fs::remove_file(&cfg.client.public_key_path);
}

#[tokio::test]
async fn multipath_can_mix_websocket_and_naive_tcp() {
    let keypair = DeviceKeypair::generate();
    let naive_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("naive listener should bind");
    let ws_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("websocket listener should bind");
    let naive_addr = naive_listener
        .local_addr()
        .expect("naive addr should resolve");
    let ws_addr = ws_listener.local_addr().expect("ws addr should resolve");

    let expected_public_key = keypair.public_key_b64.clone();
    let ws_public_key = expected_public_key.clone();
    let server_task = tokio::spawn(async move {
        let (naive_stream, _) = naive_listener
            .accept()
            .await
            .expect("naive accept should succeed");
        let naive_stream = server_handshake(naive_stream, &expected_public_key).await;
        let mut naive_transport = NaiveTcpTransport::from_stream(naive_stream);

        // Accept websocket connections in a loop: path 0 races naive
        // against wss, and when naive wins the client drops its
        // speculative wss dial — but that dial is already queued on
        // this listener, so the first accept here is the abandoned
        // dial and its handshake fails. Skip it and accept the next
        // connection (path 1's winning dial) instead of failing the
        // test on a race loser.
        let mut ws_transport = loop {
            let (ws_stream, _) = ws_listener
                .accept()
                .await
                .expect("websocket accept should succeed");
            match try_websocket_server_handshake(ws_stream, &ws_public_key).await {
                Ok(transport) => break transport,
                Err(err) => {
                    eprintln!("multipath test: skipping abandoned websocket dial: {err:#}");
                }
            }
        };

        let naive_frame = naive_transport
            .recv()
            .await
            .expect("naive frame should arrive");
        naive_transport
            .send(naive_frame)
            .await
            .expect("naive echo should send");

        let ws_frame = ws_transport.recv().await.expect("ws frame should arrive");
        ws_transport
            .send(ws_frame)
            .await
            .expect("ws echo should send");
    });

    let mut cfg = test_client_config(naive_addr.to_string(), &keypair);
    cfg.client.server_websocket_address = format!("ws://{ws_addr}");
    cfg.client.preferred_protocols = vec!["naive_tcp".to_owned(), "wss".to_owned()];
    // naive_tcp is an insecure debug transport: sanitize drops it
    // unless the client opts in (allow_insecure_debug_transports).
    // Without the opt-in the client never dials the naive listener,
    // so the server task blocks forever on its naive accept, never
    // accepts a websocket, and both wss attempts burn the full
    // establish timeout — the "deadline has elapsed" failure this
    // test showed on Linux, Windows, and macOS CI alike. The opt-in
    // restores the test's intent (one naive path + one wss path).
    cfg.client.allow_insecure_debug_transports = true;

    let mut paths = establish_transport_paths(&cfg, 2)
        .await
        .expect("mixed protocol paths should establish");
    let mut paths: Vec<ClientTransport> =
        paths.into_iter().map(|(_, transport)| transport).collect();

    let frame0 = SessionFrame {
        header: SessionHeader {
            connection_id: 11,
            sequence: 0,
            flags: 0,
        },
        payload: Bytes::from_static(b"naive-path"),
    };
    paths[0]
        .send(frame0)
        .await
        .expect("path 0 send should succeed");
    let echoed0 = paths[0].recv().await.expect("path 0 echo should arrive");
    assert_eq!(&echoed0.payload[..], b"naive-path");

    let frame1 = SessionFrame {
        header: SessionHeader {
            connection_id: 12,
            sequence: 0,
            flags: 0,
        },
        payload: Bytes::from_static(b"websocket-path"),
    };
    paths[1]
        .send(frame1)
        .await
        .expect("path 1 send should succeed");
    let echoed1 = paths[1].recv().await.expect("path 1 echo should arrive");
    assert_eq!(&echoed1.payload[..], b"websocket-path");

    server_task.await.expect("server task should join");

    let _ = fs::remove_file(&cfg.client.private_key_path);
    let _ = fs::remove_file(&cfg.client.public_key_path);
}

#[tokio::test]
async fn bind_aware_path_honors_websocket_first_preference() {
    let keypair = DeviceKeypair::generate();
    let naive_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("naive listener should bind");
    let ws_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("websocket listener should bind");
    let naive_addr = naive_listener
        .local_addr()
        .expect("naive addr should resolve");
    let ws_addr = ws_listener.local_addr().expect("ws addr should resolve");

    let expected_public_key = keypair.public_key_b64.clone();
    let ws_public_key = expected_public_key.clone();
    let naive_task = tokio::spawn(async move {
        let accepted = timeout(Duration::from_millis(500), naive_listener.accept()).await;
        if accepted.is_err() {
            return;
        }

        let (naive_stream, _) = accepted
            .expect("timeout should be handled")
            .expect("naive accept should succeed when connected");
        let naive_stream = server_handshake(naive_stream, &expected_public_key).await;
        let mut naive_transport = NaiveTcpTransport::from_stream(naive_stream);

        // If a NaiveTCP path is selected, a frame would arrive quickly; it should not.
        let naive_result = timeout(Duration::from_millis(300), naive_transport.recv()).await;
        assert!(naive_result.is_err(), "naive path should remain idle");
    });

    let ws_task = tokio::spawn(async move {
        let (ws_stream, _) = ws_listener
            .accept()
            .await
            .expect("websocket accept should succeed");
        let mut ws_transport = websocket_server_handshake(ws_stream, &ws_public_key).await;

        let ws_frame = ws_transport.recv().await.expect("ws frame should arrive");
        ws_transport
            .send(ws_frame)
            .await
            .expect("ws echo should send");
    });

    let mut cfg = test_client_config(naive_addr.to_string(), &keypair);
    cfg.client.server_websocket_address = format!("ws://{ws_addr}");
    cfg.client.preferred_protocols = vec!["wss".to_owned(), "naive_tcp".to_owned()];
    cfg.client.path_bind_addresses = vec!["127.0.0.2".to_owned()];

    let mut paths = establish_transport_paths(&cfg, 1)
        .await
        .expect("path should establish with websocket preference");
    let mut paths: Vec<ClientTransport> =
        paths.into_iter().map(|(_, transport)| transport).collect();
    assert_eq!(paths.len(), 1);
    assert!(matches!(paths[0], ClientTransport::WebSocket(_)));

    let frame = SessionFrame {
        header: SessionHeader {
            connection_id: 13,
            sequence: 0,
            flags: 0,
        },
        payload: Bytes::from_static(b"websocket-first"),
    };
    paths[0]
        .send(frame)
        .await
        .expect("websocket send should succeed");
    let echoed = paths[0].recv().await.expect("websocket echo should arrive");
    assert_eq!(&echoed.payload[..], b"websocket-first");

    ws_task.await.expect("ws task should join");
    naive_task.await.expect("naive task should join");

    let _ = fs::remove_file(&cfg.client.private_key_path);
    let _ = fs::remove_file(&cfg.client.public_key_path);
}

#[tokio::test]
async fn dead_first_path_does_not_veto_session() {
    // Regression (field, build 181): a phone whose path snapshot led
    // with a stale bind address (a network it had left) could not
    // connect at all — path 0 failing aborted establishment even with
    // a healthy path behind it. Establishment must skip the dead path,
    // fail it fast (not burn per-protocol timeouts on an address the
    // OS will not bind), and report the survivor under its true index.
    let _ = rustls::crypto::ring::default_provider().install_default();
    let keypair = DeviceKeypair::generate();
    let ws_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("ws listener should bind");
    let ws_addr = ws_listener.local_addr().expect("ws addr should resolve");
    let ws_public_key = keypair.public_key_b64.clone();
    let ws_task = tokio::spawn(async move {
        let (ws_stream, _) = ws_listener
            .accept()
            .await
            .expect("websocket accept should succeed");
        let mut ws_transport = websocket_server_handshake(ws_stream, &ws_public_key).await;
        let ws_frame = ws_transport.recv().await.expect("ws frame should arrive");
        ws_transport
            .send(ws_frame)
            .await
            .expect("ws echo should send");
    });

    let mut cfg = test_client_config(ws_addr.to_string(), &keypair);
    cfg.client.server_websocket_address = format!("ws://{ws_addr}");
    cfg.client.preferred_protocols = vec!["wss".to_owned()];
    // 192.0.2.1 is TEST-NET-1: never assigned to any interface.
    cfg.client.path_bind_addresses = vec!["192.0.2.1".to_owned(), "127.0.0.1".to_owned()];

    let started = std::time::Instant::now();
    let mut paths = establish_transport_paths(&cfg, 2)
        .await
        .expect("session must establish on the surviving path");
    assert!(
        started.elapsed() < Duration::from_secs(6),
        "dead path must fail fast, took {:?}",
        started.elapsed()
    );
    assert_eq!(paths.len(), 1);
    assert_eq!(paths[0].0, 1, "survivor must carry its true path index");
    assert!(matches!(paths[0].1, ClientTransport::WebSocket(_)));

    let frame = SessionFrame {
        header: SessionHeader {
            connection_id: 15,
            sequence: 0,
            flags: 0,
        },
        payload: Bytes::from_static(b"survivor-path"),
    };
    paths[0]
        .1
        .send(frame)
        .await
        .expect("survivor send should succeed");
    let echoed = paths[0].1.recv().await.expect("survivor echo should arrive");
    assert_eq!(&echoed.payload[..], b"survivor-path");

    ws_task.await.expect("ws task should join");
    let _ = fs::remove_file(&cfg.client.private_key_path);
    let _ = fs::remove_file(&cfg.client.public_key_path);
}

#[tokio::test]
async fn all_paths_dead_fails_establishment() {
    // The complement: when every path is dead, establishment still
    // fails — with an aggregate error, not a hang on protocol timeouts.
    let _ = rustls::crypto::ring::default_provider().install_default();
    let keypair = DeviceKeypair::generate();
    let mut cfg = test_client_config("127.0.0.1:9".to_owned(), &keypair);
    cfg.client.preferred_protocols = vec!["wss".to_owned()];
    cfg.client.path_bind_addresses = vec!["192.0.2.1".to_owned(), "192.0.2.2".to_owned()];

    let started = std::time::Instant::now();
    let result = establish_transport_paths(&cfg, 2).await;
    assert!(
        started.elapsed() < Duration::from_secs(6),
        "all-dead establishment must fail fast, took {:?}",
        started.elapsed()
    );
    let err = match result {
        Ok(_) => panic!("establishment with no live path must fail"),
        Err(err) => err,
    };
    assert!(
        err.to_string().contains("failed to establish any transport path"),
        "aggregate error expected, got: {err}"
    );

    let _ = fs::remove_file(&cfg.client.private_key_path);
    let _ = fs::remove_file(&cfg.client.public_key_path);
}

#[tokio::test]
async fn mixed_websocket_quic_failover_continues_exchange() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let keypair = DeviceKeypair::generate();
    let ws_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("websocket listener should bind");
    let ws_addr = ws_listener.local_addr().expect("ws addr should resolve");

    let cert = generate_simple_self_signed(vec!["127.0.0.1".to_owned()])
        .expect("test certificate should generate");
    let cert_der = cert.cert.der().to_vec();
    let key_der = cert.key_pair.serialize_der();
    let quic_server_config = build_test_quic_server_config(cert_der.clone(), key_der);
    let quic_endpoint = quinn::Endpoint::server(quic_server_config, ws_addr)
        .expect("QUIC endpoint should bind on same localhost port");
    let quic_accept_endpoint = quic_endpoint.clone();
    let (quic_done_tx, quic_done_rx) = tokio::sync::oneshot::channel::<()>();

    let expected_public_key = keypair.public_key_b64.clone();
    let ws_public_key = expected_public_key.clone();
    let ws_task = tokio::spawn(async move {
        let (ws_stream, _) = ws_listener
            .accept()
            .await
            .expect("websocket accept should succeed");
        let ws_transport = websocket_server_handshake(ws_stream, &ws_public_key).await;
        drop(ws_transport);
    });

    let quic_public_key = expected_public_key.clone();
    let quic_task = tokio::spawn(async move {
        // Accept QUIC connections in a loop: path 0 races wss
        // against h3, and when wss wins the client drops its
        // speculative h3 dial — but that dial may already have
        // completed its handshake here, so the first accept can be
        // the abandoned dial and its first recv fails ("closed by
        // peer: 0"). Skip it and accept the next connection (path
        // 1's winning dial) instead of failing the test on a race
        // loser. Only a connection that delivers a frame is served.
        let (mut transport, frame) = loop {
            let incoming = quic_accept_endpoint
                .accept()
                .await
                .expect("QUIC accept should yield a connection");
            let connection = match incoming.await {
                Ok(connection) => connection,
                Err(err) => {
                    eprintln!("failover test: skipping failed QUIC handshake: {err}");
                    continue;
                }
            };
            let candidate = match try_quic_server_handshake(connection, &quic_public_key).await {
                Ok(transport) => transport,
                Err(err) => {
                    eprintln!("failover test: skipping abandoned QUIC dial: {err:#}");
                    continue;
                }
            };
            let mut candidate = candidate;
            match candidate.recv().await {
                Ok(frame) => break (candidate, frame),
                Err(err) => {
                    eprintln!("failover test: skipping abandoned QUIC dial (no frame): {err:#}");
                    continue;
                }
            }
        };
        transport.send(frame).await.expect("QUIC echo should send");
        let _ = quic_done_rx.await;
    });

    let mut cfg = test_client_config(ws_addr.to_string(), &keypair);
    cfg.client.server_websocket_address = format!("ws://{ws_addr}");
    cfg.client.preferred_protocols = vec!["wss".to_owned(), "h3".to_owned()];
    cfg.client.tls_cert_fingerprint = cert_proof::compute_fingerprint(&cert_der);

    let mut paths = establish_transport_paths(&cfg, 2)
        .await
        .expect("mixed websocket/quic paths should establish");
    let mut paths: Vec<ClientTransport> =
        paths.into_iter().map(|(_, transport)| transport).collect();
    assert!(matches!(paths[0], ClientTransport::WebSocket(_)));
    assert!(matches!(paths[1], ClientTransport::Quic(_)));

    let frame = SessionFrame {
        header: SessionHeader {
            connection_id: 14,
            sequence: 0,
            flags: 0,
        },
        payload: Bytes::from_static(b"mixed-failover"),
    };

    let first_send = paths[0].send(frame.clone()).await;
    if first_send.is_ok() {
        let timed_out = timeout(Duration::from_millis(300), paths[0].recv()).await;
        assert!(timed_out.is_err() || timed_out.unwrap().is_err());
    } else {
        assert!(first_send.is_err());
    }

    paths[1]
        .send(frame)
        .await
        .expect("QUIC fallback send should work");
    let echoed = paths[1]
        .recv()
        .await
        .expect("QUIC fallback echo should arrive");
    assert_eq!(&echoed.payload[..], b"mixed-failover");
    let _ = quic_done_tx.send(());

    ws_task.await.expect("ws task should join");
    quic_task.await.expect("quic task should join");

    let _ = fs::remove_file(&cfg.client.private_key_path);
    let _ = fs::remove_file(&cfg.client.public_key_path);
}

/// Spawn a minimal TLS server that answers only the cert-proof request
/// (with a proof signed by `signing_key` over `fingerprint`) and drops any
/// other connection. Returns the bound address.
async fn spawn_cert_proof_only_server(
    cert_der: Vec<u8>,
    key_der: Vec<u8>,
    signing_key: &DeviceKeypair,
    fingerprint: String,
) -> String {
    let acceptor = build_test_tls_acceptor(cert_der, key_der);
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("proof server should bind");
    let addr = listener.local_addr().expect("proof server addr");
    let signature =
        sign_bytes(signing_key, fingerprint.as_bytes()).expect("fingerprint should sign");
    let body = json!({
        "cert_fingerprint": fingerprint,
        "ed25519_signature": signature,
    })
    .to_string();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            let body = body.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(stream).await else {
                    return;
                };
                let mut buf = vec![0u8; 8192];
                let Ok(n) = tls.read(&mut buf).await else {
                    return;
                };
                let request = String::from_utf8_lossy(&buf[..n]);
                if request.contains("/v1/bootstrap/cert-proof") {
                    let response = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = tls.write_all(response.as_bytes()).await;
                    let _ = tls.flush().await;
                    // Clean TLS shutdown (close_notify): the client's proof
                    // fetch reads to end-of-stream and treats an abrupt
                    // close as a transport error before it can parse.
                    let _ = tls.shutdown().await;
                }
                // Anything else (e.g. a websocket upgrade) is dropped: the
                // session attempt then fails for a non-identity reason.
            });
        }
    });
    addr.to_string()
}

#[tokio::test]
async fn identity_gate_fails_closed_on_wrong_paired_server_key() {
    let _ = rustls::crypto::ring::default_provider().install_default();

    let cert = generate_simple_self_signed(vec!["127.0.0.1".to_owned()])
        .expect("self-signed cert should generate");
    let cert_der = cert.cert.der().to_vec();
    let key_der = cert.key_pair.serialize_der();
    let fingerprint = cert_proof::compute_fingerprint(&cert_der);

    let real_server_identity = DeviceKeypair::generate();
    let addr = spawn_cert_proof_only_server(
        cert_der,
        key_der,
        &real_server_identity,
        fingerprint,
    )
    .await;

    let client_keypair = DeviceKeypair::generate();

    // Wrong pin: the client paired with some OTHER server's key. The proof
    // endpoint answers, but its signature cannot verify — establishment must
    // fail with the canonical identity error, not fall back or time out.
    let mut wrong_cfg = test_client_config(addr.clone(), &client_keypair);
    wrong_cfg.client.server_public_key = DeviceKeypair::generate().public_key_b64;
    wrong_cfg.client.preferred_protocols = vec!["wss".to_owned()];
    let wrong_result = timeout(
        Duration::from_secs(20),
        establish_transport_paths(&wrong_cfg, 1),
    )
    .await
    .expect("wrong-pin establishment should not hang");
    let wrong_err = match wrong_result {
        Ok(_) => panic!("wrong-pin establishment must fail"),
        Err(err) => err,
    };
    assert!(
        wrong_err.to_string().contains("Server identity verification failed"),
        "wrong pin must surface the canonical identity error, got: {wrong_err}"
    );

    // Right pin: the gate verifies and establishment proceeds — it still
    // fails against this proof-only mock (no websocket endpoint), but the
    // failure must NOT be the identity error.
    let mut right_cfg = test_client_config(addr.clone(), &client_keypair);
    right_cfg.client.server_public_key = real_server_identity.public_key_b64.clone();
    right_cfg.client.preferred_protocols = vec!["wss".to_owned()];
    let right_result = timeout(
        Duration::from_secs(20),
        establish_transport_paths(&right_cfg, 1),
    )
    .await
    .expect("right-pin establishment should not hang");
    let right_err = match right_result {
        Ok(_) => panic!("proof-only mock cannot complete a session"),
        Err(err) => err,
    };
    assert!(
        !right_err.to_string().contains("Server identity verification failed"),
        "right pin must pass the identity gate, got: {right_err}"
    );

    let _ = fs::remove_file(&wrong_cfg.client.private_key_path);
    let _ = fs::remove_file(&wrong_cfg.client.public_key_path);
    let _ = fs::remove_file(&right_cfg.client.private_key_path);
    let _ = fs::remove_file(&right_cfg.client.public_key_path);
}
