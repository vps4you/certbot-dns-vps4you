"""Stdlib HTTP client for the VPS4You REST API v2 DNS endpoints."""

from __future__ import annotations

from datetime import timezone
from email.utils import parsedate_to_datetime
from http import client as http_client
import ipaddress
import json
import math
import os
import re
import ssl
import threading
import time
from typing import Any
from urllib import error as urllib_error
from urllib import parse as urllib_parse
from urllib import request as urllib_request

DEFAULT_API_URL = "https://vps4you.hu/api/v2"
DEFAULT_TTL = 120
MIN_TTL = 60
MAX_TTL = 86400
DEFAULT_TIMEOUT = 30.0
MAX_RESPONSE_BYTES = 2 * 1024 * 1024  # 2 MiB
MAX_ERROR_MSG_BYTES = 512
MAX_RETRIES = 3
MAX_RETRY_DELAY = 15.0
BASE_RETRY_DELAY = 0.5
PAGE_SIZE = 100
MAX_PAGES = 1000
USER_AGENT = "certbot-dns-vps4you/0.1.0"
_BEARER_RE = re.compile(r"\bbearer\s+\S+", re.IGNORECASE)


class VPS4YouClientError(Exception):
    """Raised when communication with the VPS4You API v2 fails."""

    def __init__(
        self,
        message: str,
        *,
        status_code: int | None = None,
        code: str | None = None,
        request_id: str | None = None,
    ) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.code = code
        self.request_id = request_id


def clamp_ttl(ttl: int) -> int:
    """Clamp DNS TTL into VPS4You API v2 supported bounds [60, 86400]."""
    return max(MIN_TTL, min(MAX_TTL, int(ttl)))


def _idna_to_ascii(domain: str) -> str:
    if domain.isascii():
        return domain
    labels = []
    for label in domain.split("."):
        if not label or label in {"*", "@"} or label.startswith("_") or label.isascii():
            labels.append(label)
            continue
        try:
            labels.append(label.encode("idna").decode("ascii"))
        except UnicodeError:
            labels.append(label)
    return ".".join(labels)


def normalize_dns_name(name: str) -> str:
    """Normalize a DNS name to lowercase ASCII punycode without leading/trailing dots."""
    s = (name or "").strip().lower().rstrip(".").lstrip(".")
    while s.startswith("@."):
        s = s[2:].lstrip(".")
    if s == "@":
        return ""
    return _idna_to_ascii(s)


def resolve_record_fqdn(record_name: str, zone_domain: str) -> str:
    """Resolve an API DNS record name (relative or FQDN) against its zone."""
    zone = normalize_dns_name(zone_domain)
    name = normalize_dns_name(record_name)
    if not name:
        return zone
    if not zone or name == zone or name.endswith(f".{zone}"):
        return name
    return f"{name}.{zone}"


def unquote_txt(value: str) -> str:
    """Strip a single pair of surrounding double quotes if present."""
    v = (value or "").strip()
    if len(v) >= 2 and v[0] == '"' and v[-1] == '"':
        return v[1:-1]
    return v


def _is_loopback_host(host: str | None) -> bool:
    if not host:
        return False
    h = host.strip().lower()
    if h == "localhost":
        return True
    try:
        return ipaddress.ip_address(h).is_loopback
    except ValueError:
        return False


def _effective_port(parsed: urllib_parse.SplitResult) -> int | None:
    if parsed.port is not None:
        return parsed.port
    scheme = parsed.scheme.lower()
    if scheme == "https":
        return 443
    if scheme == "http":
        return 80
    return None


def _contains_control_char(value: str) -> bool:
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value)


def _contains_invalid_token_char(value: str) -> bool:
    return any(ord(ch) <= 0x20 or ord(ch) >= 0x7F for ch in value)


def _same_origin(a: urllib_parse.SplitResult, b: urllib_parse.SplitResult) -> bool:
    try:
        port_a = _effective_port(a)
        port_b = _effective_port(b)
    except ValueError:
        return False
    return (
        a.scheme.lower() == b.scheme.lower()
        and (a.hostname or "").lower() == (b.hostname or "").lower()
        and port_a == port_b
    )


def _env_bool(name: str) -> bool:
    return os.environ.get(name, "").strip().lower() in {"1", "true", "yes"}


def _validate_api_url(api_url: str, allow_insecure_http: bool) -> urllib_parse.SplitResult:
    if _contains_control_char(api_url):
        raise VPS4YouClientError("API URL must not contain control characters.")
    raw = api_url.strip().rstrip("/")
    parsed = urllib_parse.urlsplit(raw)
    if parsed.scheme not in {"https", "http"} or not parsed.netloc:
        raise VPS4YouClientError("API URL must include an http/https scheme and host.")
    if parsed.username is not None or parsed.password is not None:
        raise VPS4YouClientError("API URL must not embed user credentials.")
    if parsed.query or parsed.fragment:
        raise VPS4YouClientError("API URL must not include query parameters or fragments.")
    try:
        _ = parsed.port
    except ValueError:
        raise VPS4YouClientError("API URL contains an invalid port.") from None
    if parsed.scheme == "http" and not allow_insecure_http and not _is_loopback_host(parsed.hostname):
        raise VPS4YouClientError(
            "Non-HTTPS API URL rejected. Set VPS4YOU_ALLOW_INSECURE_HTTP=1 only for local testing."
        )
    return parsed


def _parse_retry_after(header_value: str | None, attempt: int) -> float:
    if header_value:
        raw = header_value.strip()
        try:
            secs = float(raw)
            if math.isfinite(secs):
                return max(0.0, min(MAX_RETRY_DELAY, secs))
        except ValueError:
            pass
        try:
            dt = parsedate_to_datetime(raw)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            delta = dt.timestamp() - time.time()
            return max(0.0, min(MAX_RETRY_DELAY, delta))
        except (TypeError, ValueError, OverflowError):
            pass
    return min(MAX_RETRY_DELAY, BASE_RETRY_DELAY * (2**attempt))


class _SameOriginRedirectHandler(urllib_request.HTTPRedirectHandler):
    """Prevents Authorization header leakage by blocking cross-origin redirects."""

    def __init__(self, base: urllib_parse.SplitResult) -> None:
        super().__init__()
        self._base = base

    def redirect_request(
        self,
        req: urllib_request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> urllib_request.Request | None:
        target = urllib_parse.urlsplit(newurl)
        if not _same_origin(self._base, target):
            raise urllib_error.HTTPError(
                req.full_url,
                code,
                f"Refusing cross-origin redirect to {target.scheme}://{target.netloc}",
                headers,
                fp,
            )
        return super().redirect_request(req, fp, code, msg, headers, newurl)


class VPS4YouClient:
    """Thread-safe minimal client for VPS4You API v2 DNS-01 operations."""

    def __init__(
        self,
        api_token: str,
        api_url: str = DEFAULT_API_URL,
        *,
        timeout: float = DEFAULT_TIMEOUT,
        allow_insecure_http: bool | None = None,
    ) -> None:
        token = (api_token or "").strip()
        if not token:
            raise VPS4YouClientError("VPS4You API token is required.")
        if _contains_invalid_token_char(token):
            raise VPS4YouClientError("VPS4You API token must contain only printable non-whitespace ASCII characters.")

        if allow_insecure_http is None:
            allow_insecure_http = _env_bool("VPS4YOU_ALLOW_INSECURE_HTTP")

        self._token = token
        self._base = _validate_api_url(api_url or DEFAULT_API_URL, allow_insecure_http)
        self._base_url = self._base.geturl().rstrip("/")
        self._timeout = float(timeout) if timeout and timeout > 0 else DEFAULT_TIMEOUT
        self._opener = urllib_request.build_opener(_SameOriginRedirectHandler(self._base))
        self._lock = threading.Lock()
        self._created_records: dict[tuple[str, str], list[tuple[int, int]]] = {}

    def _redact(self, text: str) -> str:
        if self._token:
            text = text.replace(self._token, "[REDACTED]")
            encoded = urllib_parse.quote_plus(self._token)
            if encoded != self._token:
                text = text.replace(encoded, "[REDACTED]")
        return _BEARER_RE.sub("Bearer [REDACTED]", text)

    def _build_url(self, path: str, query: dict[str, Any] | None = None) -> str:
        url = f"{self._base_url}/{path.lstrip('/')}"
        if query:
            url = f"{url}?{urllib_parse.urlencode(query)}"
        return url

    def _request_json(
        self,
        method: str,
        path: str,
        *,
        query: dict[str, Any] | None = None,
        payload: dict[str, Any] | None = None,
    ) -> Any:
        url = self._build_url(path, query)
        body_bytes = json.dumps(payload).encode("utf-8") if payload is not None else None
        idempotent = method.upper() in {"GET", "DELETE", "HEAD"}

        for attempt in range(MAX_RETRIES + 1):
            headers = {
                "Authorization": f"Bearer {self._token}",
                "Accept": "application/json",
                "User-Agent": USER_AGENT,
            }
            if body_bytes is not None:
                headers["Content-Type"] = "application/json"

            req = urllib_request.Request(url, data=body_bytes, headers=headers, method=method.upper())
            try:
                with self._opener.open(req, timeout=self._timeout) as resp:
                    raw = resp.read(MAX_RESPONSE_BYTES + 1)
                    if len(raw) > MAX_RESPONSE_BYTES:
                        raise VPS4YouClientError(f"API response exceeded {MAX_RESPONSE_BYTES} bytes.")
                    if not raw or not raw.strip():
                        return None
                    try:
                        return json.loads(raw.decode("utf-8"))
                    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                        raise VPS4YouClientError(
                            f"Failed to decode API JSON response: {self._redact(str(exc))[:256]}"
                        ) from None
            except urllib_error.HTTPError as exc:
                raw_err = b""
                if exc.fp is not None:
                    try:
                        raw_err = exc.read(MAX_RESPONSE_BYTES + 1)
                    except (OSError, http_client.HTTPException):
                        raw_err = b""
                status = exc.code
                retry_after = exc.headers.get("Retry-After") if exc.headers else None
                exc.close()

                should_retry = status == 429 or (idempotent and status in {502, 503, 504})
                if should_retry and attempt < MAX_RETRIES:
                    time.sleep(_parse_retry_after(retry_after, attempt))
                    continue

                raise self._parse_api_error(status, raw_err, exc.reason) from None
            except (urllib_error.URLError, TimeoutError, OSError, http_client.HTTPException) as exc:
                reason = exc.reason if isinstance(exc, urllib_error.URLError) else exc
                is_cert_err = isinstance(reason, ssl.SSLCertVerificationError)
                if idempotent and not is_cert_err and attempt < MAX_RETRIES:
                    time.sleep(min(MAX_RETRY_DELAY, BASE_RETRY_DELAY * (2**attempt)))
                    continue
                raise VPS4YouClientError(
                    f"Request {method.upper()} failed: {self._redact(str(reason))}"
                ) from None

        raise VPS4YouClientError(f"Request {method.upper()} exceeded retry budget.")

    def _parse_api_error(self, status: int, raw: bytes, fallback: Any) -> VPS4YouClientError:
        try:
            parsed = json.loads(raw.decode("utf-8"))
            err = parsed.get("error") if isinstance(parsed, dict) else None
            if isinstance(err, dict):
                code = self._redact(str(err.get("code") or ""))[:128]
                msg = self._redact(str(err.get("message") or fallback or ""))[:MAX_ERROR_MSG_BYTES]
                req_id = self._redact(str(parsed.get("request_id") or ""))[:128] or None
                suffix = f" (status={status}, code={code}, request_id={req_id})" if req_id else f" (status={status}, code={code})"
                return VPS4YouClientError(
                    f"VPS4You API error{suffix}: {msg}",
                    status_code=status,
                    code=code or None,
                    request_id=req_id,
                )
        except Exception:
            pass
        # Redact BEFORE truncating so secrets split across the byte boundary cannot leak.
        text = self._redact(raw.decode("utf-8", errors="replace").strip())[:256]
        if not text:
            text = self._redact(str(fallback or "HTTP error"))[:256]
        return VPS4YouClientError(f"VPS4You API error (status={status}): {text}", status_code=status)

    def list_domains(self) -> list[dict[str, Any]]:
        """List all accessible domains across all pages."""
        domains: list[dict[str, Any]] = []
        for page in range(1, MAX_PAGES + 1):
            resp = self._request_json("GET", "domains", query={"page": page, "per_page": PAGE_SIZE})
            data = resp.get("data", []) if isinstance(resp, dict) else []
            meta = resp.get("meta", {}) if isinstance(resp, dict) else {}
            if isinstance(data, list):
                domains.extend(item for item in data if isinstance(item, dict))
            total_pages = int(meta.get("total_pages") or 0) if isinstance(meta, dict) else 0
            if not data or (total_pages > 0 and page >= total_pages) or (total_pages == 0 and len(data) < PAGE_SIZE):
                break
        return domains

    def find_zone(self, domain: str) -> dict[str, Any]:
        """Find the active managed zone (status_code == 3) with the longest matching suffix."""
        target = normalize_dns_name(domain)
        if not target:
            raise VPS4YouClientError("Domain name must not be empty.")

        best: dict[str, Any] | None = None
        best_len = -1
        for item in self.list_domains():
            # VPS4You API v2 DNS endpoints strictly require active domains (status_code == 3).
            if int(item.get("status_code") or 0) != 3:
                continue
            zone_name = normalize_dns_name(str(item.get("domain") or ""))
            if not zone_name:
                continue
            if target != zone_name and not target.endswith(f".{zone_name}"):
                continue
            if len(zone_name) > best_len:
                copied = dict(item)
                copied["domain"] = zone_name
                best = copied
                best_len = len(zone_name)

        if best is None:
            raise VPS4YouClientError(f"No active managed VPS4You DNS zone found for '{target}'.")
        return best

    def list_dns_records(self, domain_id: int) -> list[dict[str, Any]]:
        """List all DNS records for a domain across all pages."""
        if int(domain_id) <= 0:
            raise VPS4YouClientError(f"Invalid domain ID: {domain_id}")
        encoded_id = urllib_parse.quote(str(int(domain_id)), safe="")
        records: list[dict[str, Any]] = []
        for page in range(1, MAX_PAGES + 1):
            resp = self._request_json(
                "GET",
                f"domains/{encoded_id}/dns",
                query={"page": page, "per_page": PAGE_SIZE},
            )
            data = resp.get("data", []) if isinstance(resp, dict) else []
            meta = resp.get("meta", {}) if isinstance(resp, dict) else {}
            if isinstance(data, list):
                records.extend(item for item in data if isinstance(item, dict))
            total_pages = int(meta.get("total_pages") or 0) if isinstance(meta, dict) else 0
            if not data or (total_pages > 0 and page >= total_pages) or (total_pages == 0 and len(data) < PAGE_SIZE):
                break
        return records

    def add_txt_record(
        self,
        domain: str,
        record_name: str,
        record_content: str,
        ttl: int = DEFAULT_TTL,
    ) -> dict[str, Any]:
        """Create a TXT record for an ACME DNS-01 challenge."""
        norm_name = normalize_dns_name(record_name)
        if not norm_name:
            raise VPS4YouClientError("TXT record name must not be empty.")
        if not record_content:
            raise VPS4YouClientError("TXT record value must not be empty.")

        zone = self.find_zone(domain or norm_name)
        domain_id = int(zone["id"])
        if domain_id <= 0:
            raise VPS4YouClientError(f"Invalid domain ID returned for zone '{zone.get('domain')}'.")
        encoded_id = urllib_parse.quote(str(domain_id), safe="")

        resp = self._request_json(
            "POST",
            f"domains/{encoded_id}/dns",
            payload={
                "name": norm_name,
                "type": "TXT",
                "data": record_content,
                "ttl": clamp_ttl(ttl),
            },
        )
        rec = resp.get("data", {}) if isinstance(resp, dict) else {}
        if isinstance(rec, dict):
            rec = dict(rec)
            rec["name"] = normalize_dns_name(str(rec.get("name") or norm_name))
            rec_id = rec.get("id")
            if rec_id is not None and int(rec_id) > 0:
                key = (norm_name, record_content)
                with self._lock:
                    self._created_records.setdefault(key, []).append((domain_id, int(rec_id)))
            return rec
        return {}

    def del_txt_record(self, domain: str, record_name: str, record_content: str) -> bool:
        """Delete TXT record(s) matching the exact (record_name, record_content) pair."""
        norm_name = normalize_dns_name(record_name)
        if not norm_name or not record_content:
            return False

        key = (norm_name, record_content)
        with self._lock:
            tracked = list(self._created_records.pop(key, []))

        deleted = False
        if tracked:
            for idx, (domain_id, rec_id) in enumerate(tracked):
                try:
                    if self._delete_record_id(domain_id, rec_id):
                        deleted = True
                except Exception:
                    with self._lock:
                        self._created_records.setdefault(key, []).extend(tracked[idx:])
                    raise
            return deleted

        # Fallback lookup when record was created in a separate process.
        zone = self.find_zone(domain or norm_name)
        domain_id = int(zone["id"])
        zone_domain = str(zone.get("domain") or "")
        for rec in self.list_dns_records(domain_id):
            if str(rec.get("type") or "").upper() != "TXT":
                continue
            if resolve_record_fqdn(str(rec.get("name") or ""), zone_domain) != norm_name:
                continue
            if unquote_txt(str(rec.get("data") or "")) != unquote_txt(record_content):
                continue
            rec_id = rec.get("id")
            if rec_id is not None and int(rec_id) > 0 and self._delete_record_id(domain_id, int(rec_id)):
                deleted = True
        return deleted

    def _delete_record_id(self, domain_id: int, record_id: int) -> bool:
        if int(domain_id) <= 0 or int(record_id) <= 0:
            raise VPS4YouClientError(f"Invalid domain/record ID ({domain_id}/{record_id}).")
        encoded_domain = urllib_parse.quote(str(int(domain_id)), safe="")
        encoded_record = urllib_parse.quote(str(int(record_id)), safe="")
        try:
            self._request_json("DELETE", f"domains/{encoded_domain}/dns/{encoded_record}")
            return True
        except VPS4YouClientError as exc:
            if exc.status_code == 404:
                return False
            raise
