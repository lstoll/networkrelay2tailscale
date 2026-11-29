# Design

## Scope

The relay only terminates Apple network relay connections and bridges them
into a tailnet. Enrollment (configuration profiles) and certificate issuance
(an ACME CA with Apple `device-attest-01`) are a separate service; the relay
consumes only its CA bundle and the certificate identity contract below.

## Protocol

Observed on macOS / iOS 27 with a declarative
`com.apple.configuration.network.relay`:

- One long-lived TLS connection per device, device cert as the client cert,
  ALPN `h2`, classic HTTP/2 `CONNECT host:port` per destination. The hostname
  is sent, not an IP, so the relay resolves names (here via MagicDNS).
- No extended CONNECT / `:protocol`. Anything other than classic CONNECT gets
  501.
- Devices also `GET /.well-known/pvd` from the relay over HTTP/1.1 (with the
  cert). We answer 404 (no provisioning-domain info), so serve both `h2` and
  `http/1.1`.
- HTTP/3 (`HTTP3RelayURL`, CONNECT-UDP) is out of scope; omit it from the
  profile and devices stay on TCP.

## Device certificate contract

- **Trust:** a bundle of N device-only CA certificates. Don't trust a root
  that also signs unrelated intermediates: any `clientAuth` leaf under it would
  be accepted. Several entries allow intermediate rotation with overlap.
- **Leaf:** EKU `clientAuth`, KeyUsage `digitalSignature`, ECDSA P-256 (Secure
  Enclave), within validity. Devices never renew automatically and keep
  presenting expired certs, so the relay rejects expired *and* not-yet-valid
  certs and logs device-id + notAfter so enrollment can nag. Renewal is
  re-enrollment.
- **Identity:** exactly one URI SAN `urn:lds.li:device:v1:<user>:<device-id>`,
  split on `:` into exactly 6 fields. `<user>` is the normalised OIDC subject
  (`[a-z0-9._-]+`); `<device-id>` is the Apple-attested serial number,
  uppercase. Zero or multiple matching SANs → reject. Subject fields are
  informational only.
- **Revocation:** denylist by device-id (primary; also blocks re-enrollments of
  that device) and by `(issuer AKI, serial)`. No CRL/OCSP: relays are the only
  verifiers.

Verification runs at the TLS handshake (so bad clients never get an HTTP/2
connection) and again on every request (a cert can expire during a
long-lived connection). ACME TLS-ALPN-01 validation connections skip the
client-cert check.

## Authorization and egress

- CONNECT targets must equal or be under one of `NR_ALLOWED_SUFFIXES`; IP
  literals are refused. This keeps the relay from being an open proxy.
- Targets are dialled through an embedded `tsnet` node (persistent state, tagged
  auth key). Finer-grained control is tailnet ACLs on that node's tag.
- Tailnet services see the relay's node, not the device. Forwarding identity
  (PROXY v2 TLVs, a lookup service, per-device nodes) is deferred.

## Deployment (Fly.io)

- Dedicated IPv4 (the app must terminate TLS to see client certs; Fly's shared
  IPv4 requires its TLS handler). Raw TCP `[[services]]`, no handlers.
- One machine and volume (tsnet state + ACME cache). More regions can be added
  later; each machine needs its own volume, so it becomes its own tailnet node
  and requests its own server cert.
- Server cert for the public relay hostname from Let's Encrypt via TLS-ALPN-01.
- Secrets: `TS_AUTHKEY`, `NR_CLIENT_CA`, denylists.
- Real deployment config lives outside this (public) repository.

## Deferred

HTTP/3, multi-region, identity forwarding, per-device target policy, metrics.
