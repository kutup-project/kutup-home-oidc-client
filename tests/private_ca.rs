//! A provider whose certificate comes from a private CA (a reverse proxy's internal CA, for
//! example): refused without `ca_file`, used with it. The provider here is a TLS server on
//! 127.0.0.1 with the certificate in `tests/fixtures/tls`.

use std::path::PathBuf;
use std::sync::Arc;

use kutup_home_oidc_client::testing::FakeProvider;
use kutup_home_oidc_client::{Error, Oidc, OidcConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_rustls::rustls::pki_types::pem::PemObject;
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio_rustls::rustls::{self, ServerConfig};

const APP: &str = "https://books.example.com";

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/tls").join(name)
}

/// Serves a discovery document and an empty key set over TLS. Returns the issuer.
async fn tls_provider() -> String {
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(fixture("server.pem")).unwrap().map(Result::unwrap).collect();
    let key = PrivateKeyDer::from_pem_file(fixture("server.key")).unwrap();
    let config = ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let issuer = format!("https://127.0.0.1:{}", listener.local_addr().unwrap().port());
    let base = issuer.clone();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let (acceptor, base) = (acceptor.clone(), base.clone());
            tokio::spawn(async move {
                // a client that does not trust the certificate ends the handshake
                let Ok(mut tls) = acceptor.accept(tcp).await else { return };
                let mut request = Vec::new();
                let mut buf = [0u8; 1024];
                while !request.windows(4).any(|w| w == b"\r\n\r\n") {
                    match tls.read(&mut buf).await {
                        Ok(n) if n > 0 => request.extend_from_slice(&buf[..n]),
                        _ => return,
                    }
                }
                let body = if request.starts_with(b"GET /.well-known/openid-configuration ") {
                    format!(
                        r#"{{"issuer":"{base}","authorization_endpoint":"{base}/authorize","token_endpoint":"{base}/token","jwks_uri":"{base}/jwks"}}"#
                    )
                } else {
                    r#"{"keys":[]}"#.to_string()
                };
                let head = format!("HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n", body.len());
                let _ = tls.write_all(format!("{head}{body}").as_bytes()).await;
                let _ = tls.shutdown().await;
            });
        }
    });
    issuer
}

/// `[oidc]` for the TLS provider; the client secret file is the fake provider's.
fn config(secrets: &FakeProvider, issuer: &str, ca_file: Option<PathBuf>) -> OidcConfig {
    OidcConfig { issuer: issuer.into(), ca_file, ..secrets.config("books") }
}

#[tokio::test]
async fn a_private_ca_is_trusted_only_when_ca_file_names_it() {
    let secrets = FakeProvider::start().await;
    let issuer = tls_provider().await;

    // the built-in public CAs do not know this one, and the error says that it is the certificate
    let without = Oidc::new(config(&secrets, &issuer, None), APP).unwrap();
    match without.start("/", None, None).await {
        Err(Error::Provider(why)) => assert!(why.contains("certificate"), "the reason must be in the message: {why}"),
        other => panic!("a certificate from an unknown CA must be refused, got {:?}", other.map(|s| s.url)),
    }

    let with = Oidc::new(config(&secrets, &issuer, Some(fixture("ca.pem"))), APP).unwrap();
    let started = with.start("/", None, None).await.expect("the CA in ca_file is trusted");
    assert!(started.url.starts_with(&format!("{issuer}/authorize?")), "{}", started.url);
}

#[tokio::test]
async fn a_ca_file_that_cannot_be_used_is_a_configuration_error() {
    let secrets = FakeProvider::start().await;
    let missing = fixture("no-such-file.pem");
    match Oidc::new(config(&secrets, "https://accounts.example.com", Some(missing.clone())), APP) {
        Err(Error::Config(why)) => assert!(why.contains("ca_file") && why.contains("no-such-file.pem"), "{why}"),
        _ => panic!("a missing ca_file must be reported at start"),
    }
    // a PEM file without a certificate (here: a key)
    match Oidc::new(config(&secrets, "https://accounts.example.com", Some(fixture("server.key"))), APP) {
        Err(Error::Config(why)) => assert!(why.contains("no PEM certificate"), "{why}"),
        _ => panic!("a ca_file without certificates must be reported at start"),
    }
}
