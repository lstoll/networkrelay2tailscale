# networkrelay2tailscale

An [Apple network relay](https://developer.apple.com/documentation/devicemanagement/relay)
terminator that forwards device traffic into a [Tailscale](https://tailscale.com)
tailnet. Apple devices without the Tailscale app get transparent, per-domain
access to tailnet services, authenticated by a hardware-bound device
certificate.

```
device ──TLS (device cert)──► relay (Fly.io) ──tsnet──► tailnet host
          HTTP/2 CONNECT host:port
```

## How it works

- Devices keep one TLS connection to the relay, presenting their device
  certificate, and send an HTTP/2 `CONNECT host:port` per destination.
- The relay verifies the certificate (on the handshake and again on every
  request, since connections are long-lived), checks the target is under an
  allowed DNS suffix, and dials it through an embedded `tsnet` node, so
  MagicDNS names resolve inside the tailnet.
- Access control beyond that is tailnet ACLs on the relay node's tag.

See [DESIGN.md](DESIGN.md) for the certificate contract and rationale.

## Device certificates

Certificates are issued by a separate enrollment/ACME service (Apple
`device-attest-01`). The relay requires:

- a chain to a certificate in the configured CA bundle (trust a device-only CA,
  not a general-purpose root);
- EKU `clientAuth`, KeyUsage `digitalSignature`, ECDSA P-256 key;
- current validity: expired and not-yet-valid certs are rejected (Apple devices
  don't renew on their own, and keep presenting expired certs);
- exactly one URI SAN `urn:lds.li:device:v1:<user>:<device-id>`, where
  `<user>` matches `[a-z0-9._-]+` and `<device-id>` matches `[A-Z0-9]+`.

## Configuration

All via environment variables.

| Variable | Required | Description |
|---|---|---|
| `NR_ALLOWED_SUFFIXES` | yes | Comma-separated DNS suffixes CONNECT targets must be under (e.g. your `*.ts.net` tailnet name). IP literals are always refused. |
| `NR_CLIENT_CA` / `NR_CLIENT_CA_FILE` | yes | PEM bundle of trusted device CA certificates (may hold several, for rotation). |
| `NR_HOSTNAME` | yes\* | Public relay hostname; a Let's Encrypt cert is obtained via TLS-ALPN-01. |
| `NR_TLS_CERT`, `NR_TLS_KEY` | \* | Use a static server cert instead of ACME. |
| `TS_AUTHKEY` | first start | Tailscale auth key (use a tagged key). Node state persists in `NR_STATE_DIR`. |
| `NR_TS_HOSTNAME` | | Tailnet node name (default `tsbridge`). |
| `NR_STATE_DIR` | | State directory for tsnet and the ACME cache (default `/data`). |
| `NR_LISTEN` | | Listen address (default `:443`). |
| `NR_DENY_DEVICES` | | Comma-separated device-ids to reject. |
| `NR_DENY_CERTS` | | Comma-separated `<issuer AKI hex>:<serial hex>` certificates to reject. |
| `NR_ACME_EMAIL` | | Contact email for the ACME account. |
| `NR_LOG_LEVEL` | | `debug`, `info` (default), `warn`, `error`. |
| `NR_DIRECT_DIAL` | | `1` dials targets directly instead of via the tailnet (development only). |

## Deploying on Fly.io

See [`fly.example.toml`](fly.example.toml). `fly.toml` and `Dockerfile.fly` are
gitignored, so you can keep your real deploy config next to the source (e.g. a
`Dockerfile.fly` that is `FROM ghcr.io/lstoll/networkrelay2tailscale:main`).
Notes:

- A **dedicated IPv4** is required. Shared IPv4 only works with Fly's `tls`
  handler, which terminates TLS at the edge, so the app would never see the
  client certificate. Use a raw TCP `[[services]]` block with no handlers.
- Mount a volume for `NR_STATE_DIR` so the tailnet node identity and server
  certificate survive restarts.

Typical first deploy:

```sh
fly apps create <app>
fly ips allocate-v4 --app <app>
fly volumes create relay_data -r <region> -s 1 --app <app>
fly secrets set --app <app> TS_AUTHKEY=tskey-auth-... NR_CLIENT_CA="$(cat device-ca.pem)"
fly deploy
```

Then point `NR_HOSTNAME`'s DNS A record at the dedicated IPv4. The server
certificate is requested on the first TLS connection for that name.

More regions can be added later, but each machine has its own volume, becomes
its own tailnet node and requests its own server certificate. TLS-ALPN-01
validation arrives on the anycast IP and may reach a different machine, so a
shared certificate cache (or DNS-01) is needed before running more than one.

## Tailscale setup

1. Define a tag for the relay node in the tailnet policy, e.g.
   `"tagOwners": {"tag:relay-bridge": ["autogroup:admin"]}`.
2. Grant that tag access to what relayed devices may reach, e.g.
   ```json
   {"action": "accept", "src": ["tag:relay-bridge"], "dst": ["tag:web:443"]}
   ```
   This is the main access control: every device behind the relay gets the
   relay node's access.
3. Create a single-use, pre-approved auth key tagged `tag:relay-bridge` and
   set it as `TS_AUTHKEY`. It's only used on first start; node state persists
   on the volume. Tagged nodes have key expiry disabled by default.

## Operations

- **Logs** are JSON lines on stderr (`fly logs`). Each tunnel logs
  `tunnel open` / `tunnel closed` with `user`, `device`, `username`,
  `device_name`, `target`, bytes and duration. Rejections log
  `handshake rejected` / `request rejected` with the reason and, when
  parseable, the device identity and `not_after` — the place to spot devices
  that need re-enrolling.
- **Revoking a device:** add its device-id to `NR_DENY_DEVICES`
  (`fly secrets set` restarts the machine, dropping existing connections).
- **Rotating the device CA:** set `NR_CLIENT_CA` to a bundle containing both
  old and new CAs, switch issuance, then remove the old one once its leaves
  have expired.
- **Debugging on the device** (macOS): `/usr/bin/log show --last 10m --predicate
  'process == "nehelper" OR process == "nesessionmanager"' | grep -i relay`.
  `Unable to generate identity reference` means the profile was installed
  user-scoped; it must be `PayloadScope: System`, or the relay is reached
  with no client cert.
- **Testing:** don't test from a device whose relay profile points at the same
  relay you're debugging locally — the relay's own lookups and dials for the
  matched domain loop back through it.

## Development

```sh
go test -race ./...
golangci-lint run
```

To run locally without a tailnet, use a static cert and direct dialling:

```sh
NR_LISTEN=127.0.0.1:8443 NR_ALLOWED_SUFFIXES=example.test \
NR_CLIENT_CA_FILE=device-ca.pem NR_TLS_CERT=srv.pem NR_TLS_KEY=srv.key \
NR_DIRECT_DIAL=1 go run .
```

## Device configuration

Devices need a configuration profile with an ACME credential asset and a
`com.apple.configuration.network.relay` declaration pointing
`HTTP2RelayURL` at `https://<NR_HOSTNAME>/` with `MatchDomains` set to the
tailnet suffix. Generating these is the enrollment service's job. Devices that
also run the Tailscale app with MagicDNS will conflict with a relay for the
same domain.

## Not supported (yet)

HTTP/3 / CONNECT-UDP, forwarding device identity to tailnet services
(they see the relay's node), per-device target policy.
