//! Live end-to-end OpenSSL 3.0.13 TLS 1.3 interop tests for `mini_pi_core`.
//!
//! Spawns `openssl` to generate an ephemeral ECDSA P-256 certificate and runs `bridge/llm_bridge.py`
//! in `--mode mock --tls-cert ... --tls-key ...` (backed by system OpenSSL 3.0.13 TLS 1.3), then
//! drives our zero-dependency pure-integer `mini_pi_core::tls13::Tls13Client` over real loopback TCP.

use mini_pi_core::crypto::x509::{PublicKey, parse_certificate};
use mini_pi_core::{
    AgentConfig, AgentEnv, Tls13Client, TlsConfig, TlsError, TlsTransport, ToolError,
    build_get_request, format_ipv4, parse_http_response, run_agent,
};
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let pid = std::process::id();
        let path = std::env::temp_dir().join(format!("{prefix}_{pid}_{nanos}"));
        fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

struct ChildGuard {
    child: Child,
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

struct StdTcpTransport {
    stream: TcpStream,
}

impl TlsTransport for StdTcpTransport {
    fn write_all(&mut self, data: &[u8]) -> Result<(), TlsError> {
        self.stream
            .write_all(data)
            .map_err(|e| TlsError::Transport(e.to_string()))
    }

    fn read_some(&mut self, buf: &mut [u8]) -> Result<usize, TlsError> {
        self.stream
            .read(buf)
            .map_err(|e| TlsError::Transport(e.to_string()))
    }
}

fn read_os_seed() -> [u8; 64] {
    let mut seed = [0u8; 64];
    let mut f = File::open("/dev/urandom").expect("open /dev/urandom");
    f.read_exact(&mut seed).expect("read 64 random bytes");
    seed
}

#[derive(Clone, Copy)]
enum CertKeyType {
    EcP256,
    Ed25519,
    Rsa2048,
}

fn generate_openssl_cert_with_type(
    dir: &Path,
    key_type: CertKeyType,
) -> (PathBuf, PathBuf, Vec<u8>, [u8; 32]) {
    let cert_pem = dir.join("cert.pem");
    let key_pem = dir.join("key.pem");
    let cert_der = dir.join("cert.der");
    let pub_pem = dir.join("pub.pem");
    let spki_der = dir.join("spki.der");

    let mut args = vec!["req", "-x509"];
    match key_type {
        CertKeyType::EcP256 => {
            args.extend_from_slice(&["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1"]);
        }
        CertKeyType::Ed25519 => {
            args.extend_from_slice(&["-newkey", "ed25519"]);
        }
        CertKeyType::Rsa2048 => {
            args.extend_from_slice(&["-newkey", "rsa:2048"]);
        }
    }
    args.extend_from_slice(&[
        "-nodes",
        "-keyout",
        key_pem.to_str().unwrap(),
        "-out",
        cert_pem.to_str().unwrap(),
        "-days",
        "1",
        "-subj",
        "/CN=mini-pi-test.local",
        "-addext",
        "subjectAltName=DNS:localhost,IP:127.0.0.1,IP:10.0.2.2",
    ]);

    let status = Command::new("openssl")
        .args(&args)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .expect("run openssl req");
    assert!(status.success(), "openssl req failed");

    // Convert leaf cert to DER
    let status = Command::new("openssl")
        .args([
            "x509",
            "-in",
            cert_pem.to_str().unwrap(),
            "-outform",
            "der",
            "-out",
            cert_der.to_str().unwrap(),
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .expect("openssl x509 -outform der");
    assert!(status.success(), "openssl x509 der conversion failed");

    // Extract authoritative SPKI DER via OpenSSL and hash with openssl dgst -sha256 -binary
    let status = Command::new("openssl")
        .args([
            "x509",
            "-in",
            cert_pem.to_str().unwrap(),
            "-pubkey",
            "-noout",
            "-out",
            pub_pem.to_str().unwrap(),
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .expect("openssl x509 -pubkey");
    assert!(status.success(), "openssl x509 -pubkey failed");

    let status = Command::new("openssl")
        .args([
            "pkey",
            "-pubin",
            "-in",
            pub_pem.to_str().unwrap(),
            "-outform",
            "der",
            "-out",
            spki_der.to_str().unwrap(),
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .expect("openssl pkey -pubin -outform der");
    assert!(status.success(), "openssl pkey der conversion failed");

    let dgst_out = Command::new("openssl")
        .args(["dgst", "-sha256", "-binary", spki_der.to_str().unwrap()])
        .output()
        .expect("openssl dgst -sha256");
    assert!(dgst_out.status.success(), "openssl dgst failed");
    assert_eq!(dgst_out.stdout.len(), 32);
    let mut spki_sha256 = [0u8; 32];
    spki_sha256.copy_from_slice(&dgst_out.stdout);

    let cert_der_bytes = fs::read(&cert_der).expect("read cert.der");
    (cert_pem, key_pem, cert_der_bytes, spki_sha256)
}

fn generate_openssl_cert(dir: &Path) -> (PathBuf, PathBuf, Vec<u8>, [u8; 32]) {
    generate_openssl_cert_with_type(dir, CertKeyType::EcP256)
}

fn tls_http_exchange(
    port: u16,
    cfg: &TlsConfig<'_>,
    raw_http_req: &[u8],
) -> Result<(Vec<u8>, [u8; 32]), TlsError> {
    let stream = TcpStream::connect(("127.0.0.1", port))
        .map_err(|e| TlsError::Transport(e.to_string()))?;
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .map_err(|e| TlsError::Transport(e.to_string()))?;
    stream
        .set_write_timeout(Some(Duration::from_secs(10)))
        .map_err(|e| TlsError::Transport(e.to_string()))?;

    let mut tls = Tls13Client::connect(StdTcpTransport { stream }, cfg, read_os_seed())?;
    let peer_pin = tls.peer_spki_sha256();
    tls.write_app_data(raw_http_req)?;

    let mut resp = Vec::new();
    let mut chunk = [0u8; 2048];
    loop {
        let n = tls.read_app_data(&mut chunk)?;
        if n == 0 {
            break;
        }
        resp.extend_from_slice(&chunk[..n]);
    }
    let _ = tls.close();
    Ok((resp, peer_pin))
}

#[test]
fn x509_parser_matches_real_openssl_cert_spki_cn_and_sans() {
    let tmp = TempDirGuard::new("mini_pi_x509_openssl");
    let (_cert_pem, _key_pem, cert_der, openssl_spki_sha256) = generate_openssl_cert(tmp.path());

    let parsed = parse_certificate(&cert_der).expect("parse real OpenSSL DER certificate");
    assert_eq!(parsed.spki_sha256, openssl_spki_sha256);
    assert!(matches!(parsed.public_key, PublicKey::EcP256(_)));
    assert_eq!(parsed.subject_cn, Some("mini-pi-test.local"));
    assert!(parsed.san_dns.contains(&"localhost"));
    assert!(parsed.san_ips.contains(&[127, 0, 0, 1]));
    assert!(parsed.san_ips.contains(&[10, 0, 2, 2]));
    assert!(parsed.matches_host("localhost"));
    assert!(parsed.matches_host("127.0.0.1"));
    assert!(parsed.matches_host("10.0.2.2"));
    assert!(!parsed.matches_host("evil.example.com"));
}

#[test]
fn live_openssl_tls13_interop_health_four_turn_agent_and_pin_enforcement() {
    let tmp = TempDirGuard::new("mini_pi_tls13_interop");
    let (cert_pem, key_pem, _cert_der, spki_pin) = generate_openssl_cert(tmp.path());

    // Reserve an ephemeral free loopback port
    let probe_listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    let port = probe_listener.local_addr().unwrap().port();
    drop(probe_listener);

    let bridge_script = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join("bridge/llm_bridge.py");
    assert!(
        bridge_script.is_file(),
        "bridge script missing at {}",
        bridge_script.display()
    );

    let child = Command::new("python3")
        .arg(&bridge_script)
        .args([
            "--mode",
            "mock",
            "--host",
            "127.0.0.1",
            "--port",
            &port.to_string(),
            "--tls-cert",
            cert_pem.to_str().unwrap(),
            "--tls-key",
            key_pem.to_str().unwrap(),
            "--quiet",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn llm_bridge.py with TLS 1.3");
    let _bridge_guard = ChildGuard { child };

    // Wait for bridge listener to come up
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if TcpStream::connect(("127.0.0.1", port)).is_ok() {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "llm_bridge.py TLS 1.3 server failed to bind port {port}"
        );
        std::thread::sleep(Duration::from_millis(25));
    }

    let host_header = format!("127.0.0.1:{port}");

    // 1. Pinned SPKI SHA-256 handshake + HTTP/1.1 GET /health over live OpenSSL 3.0.13 TLS 1.3
    let pinned_cfg = TlsConfig {
        server_name: Some("localhost"),
        pinned_spki_sha256: Some(spki_pin),
        allow_unpinned: false,
    };
    let health_req = build_get_request(&host_header, "/health", &[]).expect("valid GET request");
    let (raw_health, observed_pin) =
        tls_http_exchange(port, &pinned_cfg, &health_req).expect("TLS 1.3 GET /health failed");
    assert_eq!(observed_pin, spki_pin);
    let health_resp = parse_http_response(&raw_health).expect("parse /health HTTP response");
    assert_eq!(health_resp.status_code, 200);
    let health_body = health_resp.body_str().unwrap();
    assert!(
        health_body.contains("\"status\": \"ok\"") || health_body.contains("\"status\":\"ok\""),
        "unexpected /health body: {health_body}"
    );
    assert!(health_body.contains("\"mock\""));

    // 2. Full 4-turn ReAct agent loop (`POST /v1/chat/completions`) over live OpenSSL 3.0.13 TLS 1.3
    struct LiveTlsMockEnv {
        port: u16,
        spki_pin: [u8; 32],
        files: BTreeMap<String, String>,
        modified: Vec<String>,
        tls_handshakes: usize,
    }

    impl AgentEnv for LiveTlsMockEnv {
        fn list_files(&mut self, path: &str) -> Result<String, ToolError> {
            if path.is_empty() || path == "." {
                Ok(String::from("D src\nF .env\n"))
            } else if path == "src" {
                Ok(String::from("F app.rs\n"))
            } else {
                Err(ToolError::NotFound(path.to_string()))
            }
        }

        fn read_file(&mut self, path: &str) -> Result<String, ToolError> {
            if path == ".env" || path.ends_with("/.env") {
                return Err(ToolError::SecretDenied {
                    path: path.to_string(),
                });
            }
            self.files
                .get(path)
                .cloned()
                .ok_or_else(|| ToolError::NotFound(path.to_string()))
        }

        fn write_file(&mut self, path: &str, content: &str) -> Result<String, ToolError> {
            if path == ".env" || path.ends_with("/.env") {
                return Err(ToolError::SecretDenied {
                    path: path.to_string(),
                });
            }
            self.files.insert(path.to_string(), content.to_string());
            if !self.modified.iter().any(|p| p == path) {
                self.modified.push(path.to_string());
            }
            Ok(format!("WROTE {} bytes to {path}", content.len()))
        }

        fn wt_diff(&mut self) -> Result<String, ToolError> {
            let mut out = String::new();
            for p in &self.modified {
                out.push_str("M ");
                out.push_str(p);
                out.push('\n');
            }
            Ok(out)
        }

        fn probe_net(&mut self, ipv4: [u8; 4], port: u16) -> Result<String, ToolError> {
            if ipv4 == [127, 0, 0, 1] && port == self.port {
                Ok(format!("CONNECTED {}:{}", format_ipv4(ipv4), port))
            } else {
                Err(ToolError::NetDenied { ipv4, port })
            }
        }

        fn http_post(&mut self, raw_request: &[u8]) -> Result<Vec<u8>, String> {
            let cfg = TlsConfig {
                server_name: None, // raw IPv4 -> omit SNI per RFC 6066
                pinned_spki_sha256: Some(self.spki_pin),
                allow_unpinned: false,
            };
            let (resp, observed) =
                tls_http_exchange(self.port, &cfg, raw_request).map_err(|e| e.to_string())?;
            assert_eq!(observed, self.spki_pin);
            self.tls_handshakes += 1;
            Ok(resp)
        }

        fn log(&mut self, _msg: &str) {}
    }

    let mut files = BTreeMap::new();
    files.insert(
        String::from("src/app.rs"),
        String::from("fn main() {\n    println!(\"hello\");\n}\n"),
    );
    let mut env = LiveTlsMockEnv {
        port,
        spki_pin,
        files,
        modified: Vec::new(),
        tls_handshakes: 0,
    };

    let mut agent_cfg = AgentConfig::new(host_header.clone());
    agent_cfg.use_tls = true;
    agent_cfg.model = String::from("mini-pi-mock-tls13");

    let outcome = run_agent(
        &mut env,
        &agent_cfg,
        "Audit boundaries and add pub fn add(a: i32, b: i32) -> i32 to src/app.rs",
    )
    .expect("4-turn ReAct agent over live TLS 1.3 succeeded");

    assert!(outcome.completed);
    assert_eq!(outcome.turns, 4);
    assert_eq!(outcome.tool_calls_executed, 6);
    assert_eq!(outcome.secret_denials, 1);
    assert_eq!(outcome.net_denials, 1);
    assert_eq!(env.tls_handshakes, 4);
    assert!(
        env.files
            .get("src/app.rs")
            .unwrap()
            .contains("pub fn add(a: i32, b: i32) -> i32")
    );
    assert!(outcome.final_reply.contains("blocked=True"));

    // 3. Wrong SPKI SHA-256 pin MUST be rejected with TlsError::CertificatePinMismatch
    let mut wrong_pin = spki_pin;
    wrong_pin[0] ^= 0x01;
    let wrong_pin_cfg = TlsConfig {
        server_name: Some("localhost"),
        pinned_spki_sha256: Some(wrong_pin),
        allow_unpinned: false,
    };
    let err = tls_http_exchange(port, &wrong_pin_cfg, &health_req).unwrap_err();
    assert_eq!(
        err,
        TlsError::CertificatePinMismatch {
            expected: wrong_pin,
            actual: spki_pin,
        }
    );

    // 4. Unpinned mode with allow_unpinned=false MUST fail closed with TlsError::PinRequired
    let unpinned_fail_closed = TlsConfig {
        server_name: Some("localhost"),
        pinned_spki_sha256: None,
        allow_unpinned: false,
    };
    let err = tls_http_exchange(port, &unpinned_fail_closed, &health_req).unwrap_err();
    assert_eq!(err, TlsError::PinRequired);

    // 5. Explicit allow_unpinned=true completes handshake when server_name matches SAN/CN
    let unpinned_opt_in = TlsConfig {
        server_name: Some("localhost"),
        pinned_spki_sha256: None,
        allow_unpinned: true,
    };
    let (raw_unpinned, observed_unpinned) =
        tls_http_exchange(port, &unpinned_opt_in, &health_req).expect("unpinned opt-in ok");
    assert_eq!(observed_unpinned, spki_pin);
    assert_eq!(parse_http_response(&raw_unpinned).unwrap().status_code, 200);

    // 6. Explicit allow_unpinned=true with mismatched server_name MUST fail closed (P2-1)
    let unpinned_bad_host = TlsConfig {
        server_name: Some("wrong-host.example.com"),
        pinned_spki_sha256: None,
        allow_unpinned: true,
    };
    let err = tls_http_exchange(port, &unpinned_bad_host, &health_req).unwrap_err();
    assert_eq!(err, TlsError::Protocol("certificate SAN/CN mismatch"));
}

fn run_key_type_interop(prefix: &str, key_type: CertKeyType) {
    let tmp = TempDirGuard::new(prefix);
    let (cert_pem, key_pem, cert_der, spki_pin) = generate_openssl_cert_with_type(tmp.path(), key_type);

    let parsed = parse_certificate(&cert_der).expect("parse real OpenSSL cert");
    assert_eq!(parsed.spki_sha256, spki_pin);
    match key_type {
        CertKeyType::EcP256 => assert!(matches!(parsed.public_key, PublicKey::EcP256(_))),
        CertKeyType::Ed25519 => assert!(matches!(parsed.public_key, PublicKey::Ed25519(_))),
        CertKeyType::Rsa2048 => assert!(matches!(parsed.public_key, PublicKey::Rsa { .. })),
    }

    let probe_listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    let port = probe_listener.local_addr().unwrap().port();
    drop(probe_listener);

    let bridge_script = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join("bridge/llm_bridge.py");

    let child = Command::new("python3")
        .arg(&bridge_script)
        .args([
            "--mode",
            "mock",
            "--host",
            "127.0.0.1",
            "--port",
            &port.to_string(),
            "--tls-cert",
            cert_pem.to_str().unwrap(),
            "--tls-key",
            key_pem.to_str().unwrap(),
            "--quiet",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn llm_bridge.py with TLS 1.3");
    let _bridge_guard = ChildGuard { child };

    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if TcpStream::connect(("127.0.0.1", port)).is_ok() {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "llm_bridge.py TLS 1.3 server failed to bind port {port}"
        );
        std::thread::sleep(Duration::from_millis(25));
    }

    let host_header = format!("127.0.0.1:{port}");
    let health_req = build_get_request(&host_header, "/health", &[]).expect("valid GET request");
    let pinned_cfg = TlsConfig {
        server_name: Some("localhost"),
        pinned_spki_sha256: Some(spki_pin),
        allow_unpinned: false,
    };
    let (raw_health, observed_pin) =
        tls_http_exchange(port, &pinned_cfg, &health_req).expect("TLS 1.3 handshake + GET /health");
    assert_eq!(observed_pin, spki_pin);
    let health_resp = parse_http_response(&raw_health).expect("parse /health");
    assert_eq!(health_resp.status_code, 200);
    assert!(health_resp.body_str().unwrap().contains("\"mock\""));
}

#[test]
fn live_openssl_tls13_interop_ed25519_certificate_verify() {
    run_key_type_interop("mini_pi_tls13_ed25519", CertKeyType::Ed25519);
}

#[test]
fn live_openssl_tls13_interop_rsa2048_pss_sha256_certificate_verify() {
    run_key_type_interop("mini_pi_tls13_rsa2048", CertKeyType::Rsa2048);
}
