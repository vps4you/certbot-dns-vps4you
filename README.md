# certbot-dns-vps4you

Certbot DNS-01 authenticator plugin powered by the **VPS4You REST API v2** using Python's standard library (zero mandatory third-party runtime dependencies; `certbot` is an optional extra).

## Installation

```bash
pip install ".[certbot]"
```

## Credentials File

Create `/etc/letsencrypt/vps4you.ini` with strict permissions (`chmod 600`):

```ini
# VPS4You scoped API token (dns_acme preset: dns:read, dns:write, domain:read)
dns_vps4you_api_token = v4y_live_...

# Optional overrides:
# dns_vps4you_api_url = https://vps4you.hu/api/v2
# dns_vps4you_ttl = 120
```

```bash
chmod 600 /etc/letsencrypt/vps4you.ini
```

## Usage

```bash
certbot certonly \
  --authenticator dns-vps4you \
  --dns-vps4you-credentials /etc/letsencrypt/vps4you.ini \
  --dns-vps4you-propagation-seconds 30 \
  -d example.hu \
  -d '*.example.hu'
```

## Security Properties

- Rejects non-HTTPS `dns_vps4you_api_url` unless targeting loopback or `VPS4YOU_ALLOW_INSECURE_HTTP=1`.
- Blocks cross-origin redirects to prevent `Authorization` header leakage.
- Caps response body size and retry backoff delays on `429` / `502` / `503` / `504`.
- Matches exact `(normalized_name, TXT, value)` tuples so concurrent apex and wildcard challenges do not collide.

## Running Tests

Offline with zero extra installs:

```bash
python3 -m unittest discover -s tests -v
```

## License

MIT — see [LICENSE](LICENSE).
