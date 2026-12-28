//! Runner adapter and local sandbox signal integration.
use ket_daemon::security::{signal, Context, Kind};

#[test]
#[cfg(unix)]
fn runner_forwards_only_security_signals_without_output() {
    use ket_daemon::security::{Forwarder, SecuritySink};
    use ket_lang::sandbox::{run_sandboxed_witness_with_policy, SandboxPolicy};
    use std::sync::{Arc, Mutex};

    #[derive(Default)]
    struct Capture(Mutex<Vec<String>>);
    impl SecuritySink for Capture {
        fn emit(&self, kind: Kind, _actor: Option<String>, context: &Context, code: &'static str) {
            let (name, payload) = signal(kind, context, code);
            assert_eq!(payload["certId"], "child");
            assert_eq!(payload["issuerCertId"], "parent");
            self.0.lock().unwrap().push(name);
        }
    }

    let sink = Arc::new(Capture::default());
    let runner = Forwarder(Some(sink.clone()));
    let context = Context {
        cert_id: Some("child".into()),
        issuer_cert_id: Some("parent".into()),
        ..Context::default()
    };
    let token = "synthetic-fixture-12345678";
    let policy = SandboxPolicy::default()
        .with_unsafe_allow_unsandboxed(true)
        .with_secret_env("KET_WITNESS_CANARY", token);
    let run = |script: &str| {
        let dir = tempfile::tempdir().unwrap();
        let output =
            run_sandboxed_witness_with_policy("/bin/sh", &["-c", script], dir.path(), &policy)
                .unwrap();
        assert!(!output.stdout.contains(token) && !output.stderr.contains(token));
        runner.sandbox("actor", &context, &output.telemetry);
        output
    };
    let mut ordinary = run("echo 'assertion failed' >&2; exit 1");
    assert!(!ordinary.success);
    assert!(sink.0.lock().unwrap().is_empty());
    assert!(!run("echo \"$KET_WITNESS_CANARY\"").success);
    assert!(!run("echo \"$KET_WITNESS_CANARY\" >&2").success);
    assert!(!run("echo \"$KET_WITNESS_CANARY\" > artifact").success);
    ordinary.telemetry.network_isolated = true;
    ordinary.telemetry.violations = vec![ket_core::SandboxViolationKind::NetworkBlocked];
    runner.sandbox("actor", &context, &ordinary.telemetry);
    assert_eq!(
        *sink.0.lock().unwrap(),
        [
            "security.canary_leak",
            "security.canary_leak",
            "security.canary_leak",
            "security.sandbox_violation"
        ]
    );
}

#[test]
fn expiry_is_exclusive_and_delegation_is_transitive() {
    use ket_crypto::ShortLivedCert;
    use ket_daemon::security::Restrictions;
    let mut limits = Restrictions::default();
    let cert = |id: &str, parent: &str| ShortLivedCert {
        cert_id: id.into(),
        issuer_cert_id: Some(parent.into()),
        actor_id: id.into(),
        issuer_id: parent.into(),
        subject_public_key_b64: String::new(),
        not_before: 1,
        not_after: 100,
        allowed_nodes: vec![],
        scope: None,
        issuer_signature: None,
    };
    let chain = std::collections::BTreeMap::from([("middle".into(), cert("middle", "root"))]);
    let leaf = cert("child", "middle");
    limits.tighten("parent", Some("root"), 50);
    limits.tighten("parent", Some("root"), 30);
    assert!(limits.stepped("child", Some(&leaf), &chain, 49));
    assert!(!limits.stepped("child", Some(&leaf), &chain, 50));
    assert!(!limits.stepped("sibling", None, &chain, 49));
    limits.tighten("child", None, 70);
    assert!(limits.stepped("child", None, &chain, 69));
    assert!(!limits.stepped("child", None, &chain, 70));
}

#[test]
fn signed_security_delivery_and_otlp_preserve_event_identity() {
    use ket_core::KetEvent;
    use ket_daemon::security::export;
    use serde_json::Value;
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::TcpListener;
    use std::time::Duration;
    let secret = "local-test-signing-key";
    if std::env::var_os("KET_TEST_DELIVERY_CHILD").is_none() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let mut child = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "signed_security_delivery_and_otlp_preserve_event_identity",
            ])
            .env("KET_TEST_DELIVERY_CHILD", "1")
            .env("KET_SECURITY_TENANT", "org/repo")
            .env("KET_SECURITY_WEBHOOK_URL", format!("{url}/hook"))
            .env("KET_SECURITY_WEBHOOK_SECRET", secret)
            .env("KET_SECURITY_OTLP_LOGS_URL", format!("{url}/v1/logs"))
            .stdin(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            for stream in listener.incoming().take(2) {
                let mut input = BufReader::new(stream.unwrap());
                let mut len = 0;
                let mut signature = String::new();
                for line in input.by_ref().lines() {
                    let line = line.unwrap();
                    if line.is_empty() {
                        break;
                    }
                    if let Some((name, value)) = line.split_once(':') {
                        if name.eq_ignore_ascii_case("content-length") {
                            len = value.trim().parse().unwrap();
                        }
                        if name.eq_ignore_ascii_case("x-ket-signature") {
                            signature = value.trim().into();
                        }
                    }
                }
                let mut body = vec![0; len];
                input.read_exact(&mut body).unwrap();
                input
                    .get_mut()
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .unwrap();
                tx.send((signature, body)).unwrap();
            }
        });
        let (sig, raw) = rx.recv_timeout(Duration::from_secs(10)).unwrap();
        assert!(ket_daemon::verify_webhook_signature(secret, &raw, &sig));
        assert!(!ket_daemon::verify_webhook_signature("wrong", &raw, &sig));
        let envelope: KetEvent = serde_json::from_slice(&raw).unwrap();
        assert_eq!(envelope.tenant, "org/repo");
        let (_, logs) = rx.recv_timeout(Duration::from_secs(10)).unwrap();
        let logs: Value = serde_json::from_slice(&logs).unwrap();
        let json = logs["resourceLogs"][0]["scopeLogs"][0]["logRecords"][0]["body"]["stringValue"]
            .as_str()
            .unwrap();
        assert_eq!(serde_json::from_str::<KetEvent>(json).unwrap(), envelope);
        drop(child.stdin.take());
        assert!(child.wait().unwrap().success());
    } else {
        let (name, payload) = signal(Kind::SandboxViolation, &Context::default(), "timeout");
        export(&KetEvent::new(1, &name, "org/other", payload.clone()));
        export(&KetEvent::new(2, name, "org/repo", payload));
        let _ = std::io::stdin().read(&mut [0]);
    }
}
