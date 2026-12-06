# Design

## Scope

The relay only terminates Apple network relay connections and bridges them
into a tailnet. Enrollment (configuration profiles) and certificate issuance
(an ACME CA with Apple `device-attest-01`) are a separate service; the relay
consumes only its CA bundle and the certificate identity contract below.

## Protocol

Observed on macOS / iOS 27 with a declarative
`com.apple.configuration.network.relay`:

- TLS 1.3 only: in TLS 1.2 the client certificate (and so the device
  identity) crosses the network in the clear. Default curve preferences, so
  the post-quantum X25519MLKEM768 hybrid is negotiated where supported.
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
- **Leaf:** EKU `clientAuth`, KeyUsage `digitalSignature`, ECDSA P-384 (Secure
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
- Targets are dialled through embedded `tsnet` nodes. Finer-grained control is
  tailnet ACLs on the nodes' tag.

### Identity forwarding: one node per device

Tunnels carry the device's own end-to-end TLS, so the relay can't add headers
without intercepting it (a device-trusted CA, HTTP-only). PROXY v2 doesn't
survive TLS-terminating proxies such as Tailscale Serve, and
`X-Forwarded-For` only carries the node IP. So identity is carried by the
tailnet itself: each device gets its own ephemeral node, and services use
WhoIs.

- Name `rd-<user>-<device-id lowercased>`: both halves of the stable key,
  parseable by splitting on the last `-`. Display-only cert fields are never
  used. Identities that don't fit a DNS label are refused rather than
  mangled.
- Lifecycle: started on first dial, shared by the device's tunnels, logged out
  and closed after an idle period. Ephemeral, in-memory state: nothing to
  persist. A cap bounds memory (each node is a full netstack).
- Joining: Tailscale workload identity federation with the Fly machine's OIDC
  token mints a single-use, ephemeral, tagged auth key per node. No Tailscale
  secret is stored.
- Trust is still "trust the relay" (it picks the names), but attribution is
  per connection and native to the tailnet, not a spoofable header. Services
  should only honour `rd-` names from nodes carrying the device-node tag, and
  only the relay's federated identity should be able to mint it. (App
  capabilities granted to a `svc:` destination don't appear in WhoIs, so they
  can't serve as the check there.)
- Fallback: a single shared persistent node (`TS_AUTHKEY`), where services see
  only the relay.

## Deployment (Fly.io)

- Dedicated IPv4 (the app must terminate TLS to see client certs; Fly's shared
  IPv4 requires its TLS handler). Raw TCP `[[services]]`, no handlers.
- Stateless: per-device tailnet nodes keep no state, and the server cert lives
  in S3, so there's no volume. Any number of machines across regions, with
  auto-stop when idle (Fly starts one on an incoming connection; devices
  holding a connection keep it running).
- Server cert (P-384 key) for the public relay hostname from Let's Encrypt.
  Stateless mode: DNS-01 on Route 53, stored AES-256-GCM sealed in S3 (the
  storage name is bound as additional data), renewed by whichever machine
  takes a conditional-write lock, AWS access via the Fly OIDC token. Fallback:
  autocert TLS-ALPN-01 with a volume cache, single machine only.
- Secrets: `NR_CERT_SEAL_KEY`, denylists (and `TS_AUTHKEY` in shared-node
  mode). `NR_CLIENT_CA` is public but set as a secret for convenience.
- Real deployment config lives outside this (public) repository.

## Deferred

HTTP/3 (QUIC connection migration interacts badly with anycast across
regions; little benefit for TCP-only tailnet services), per-device target
policy in the relay, metrics.
