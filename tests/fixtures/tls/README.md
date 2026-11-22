Test certificates for `tests/private_ca.rs`. They protect nothing.

- `ca.pem`: a CA made for this test only (its private key was thrown away).
- `server.pem`, `server.key`: a certificate of that CA for `localhost` / `127.0.0.1`, and its
  key. The test's own TLS server on 127.0.0.1 uses them.

Valid for 100 years. To make new ones: an EC P-256 CA with `basicConstraints=CA:TRUE`, and a
server certificate with `subjectAltName=DNS:localhost,IP:127.0.0.1` signed by it (`openssl req`,
`openssl x509 -req`).
