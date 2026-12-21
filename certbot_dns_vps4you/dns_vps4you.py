"""Certbot DNS-01 Authenticator plugin for VPS4You API v2."""

from __future__ import annotations

import configparser
import logging
import os
import stat
from typing import Any, Callable
import warnings

from .client import DEFAULT_API_URL, DEFAULT_TTL, VPS4YouClient, VPS4YouClientError, clamp_ttl

logger = logging.getLogger(__name__)

try:
    from certbot import errors as certbot_errors
    from certbot.plugins import dns_common

    _BaseDNSAuthenticator = dns_common.DNSAuthenticator
    _PluginError = certbot_errors.PluginError
    HAS_CERTBOT = True
except ImportError:
    HAS_CERTBOT = False

    class _PluginError(Exception):  # type: ignore[no-redef]
        """Fallback error class when certbot is not installed."""

    class _SimpleCredentials:
        """Minimal INI credentials loader for offline/test usage without certbot."""

        def __init__(self, path: str, prefix: str = "") -> None:
            try:
                mode = os.stat(path).st_mode
                if mode & (stat.S_IRWXG | stat.S_IRWXO):
                    warnings.warn(
                        f"Unsafe permissions on credentials configuration file: {path} "
                        "(should not be accessible by group or others, e.g. chmod 600).",
                        UserWarning,
                        stacklevel=2,
                    )
            except OSError:
                pass
            self._parser = configparser.ConfigParser(interpolation=None)
            with open(path, "r", encoding="utf-8") as fh:
                content = fh.read()
            self._parser.read_string("[default]\n" + content)
            self._prefix = prefix

        def conf(self, name: str) -> str | None:
            key = f"{self._prefix}{name}"
            if self._parser.has_option("default", key):
                val = self._parser.get("default", key).strip()
                return val or None
            return None

    class _BaseDNSAuthenticator:  # type: ignore[no-redef]
        """Minimal fallback base class so unit tests run without certbot installed."""

        ttl: int = DEFAULT_TTL

        def __init__(self, config: Any, name: str) -> None:
            self.config = config
            self.name = name
            self.credentials: Any = None

        @classmethod
        def add_parser_arguments(
            cls,
            add: Callable[..., Any],
            default_propagation_seconds: int = 30,
        ) -> None:
            add("propagation-seconds", default=default_propagation_seconds, type=int)

        def _configure_credentials(
            self,
            key: str,
            label: str,
            required_keys: dict[str, str],
            validate: Callable[[Any], None] | None = None,
        ) -> Any:
            _ = (key, label)
            cred_prefix = self.name.replace("-", "_")
            cred_path = getattr(self.config, f"{cred_prefix}_credentials", None) or getattr(
                self.config, "credentials", None
            )
            if not cred_path:
                raise _PluginError("Credentials INI path is required.")
            creds = _SimpleCredentials(cred_path, prefix=f"{self.name.replace('-', '_')}_")
            for req_key, desc in required_keys.items():
                if not creds.conf(req_key):
                    raise _PluginError(f"Missing required credential '{req_key}' ({desc}).")
            if validate is not None:
                validate(creds)
            return creds


class Authenticator(_BaseDNSAuthenticator):
    """Obtain certificates using a DNS TXT record (if you are using VPS4You for DNS)."""

    description = "Obtain certificates using a DNS TXT record (if you are using VPS4You for DNS)."
    ttl = DEFAULT_TTL

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.credentials: Any = None
        self._client: VPS4YouClient | None = None

    @classmethod
    def add_parser_arguments(
        cls,
        add: Callable[..., Any],
        default_propagation_seconds: int = 30,
    ) -> None:
        super().add_parser_arguments(add, default_propagation_seconds)
        add("credentials", help="VPS4You credentials INI file.")
        add(
            "ttl",
            help=f"TTL for _acme-challenge TXT records (seconds, {DEFAULT_TTL} default, 60..86400).",
            default=DEFAULT_TTL,
            type=int,
        )

    def more_info(self) -> str:
        return (
            "This plugin configures a DNS TXT record to respond to a dns-01 challenge "
            "using the VPS4You REST API v2."
        )

    def _setup_credentials(self) -> None:
        self.credentials = self._configure_credentials(
            "credentials",
            "VPS4You credentials INI file",
            {
                "api_token": "Scoped VPS4You API v2 bearer token (dns_acme preset)",
            },
        )

    def _perform(self, domain: str, validation_name: str, validation: str) -> None:
        client = self._get_client()
        ttl = clamp_ttl(int(self._configured_ttl()))
        try:
            client.add_txt_record(domain, validation_name, validation, ttl=ttl)
        except VPS4YouClientError as exc:
            logger.debug("VPS4You add_txt_record failed for %s: %s", validation_name, exc)
            raise _PluginError(f"Error adding TXT record for {validation_name}: {exc}") from exc

    def _cleanup(self, domain: str, validation_name: str, validation: str) -> None:
        try:
            self._get_client().del_txt_record(domain, validation_name, validation)
        except VPS4YouClientError as exc:
            logger.warning("Unable to delete TXT record for %s: %s", validation_name, exc)

    def _configured_ttl(self) -> int:
        raw_cred_ttl = self.credentials.conf("ttl") if self.credentials is not None else None
        if raw_cred_ttl:
            try:
                return int(raw_cred_ttl)
            except ValueError as exc:
                raise _PluginError(f"Invalid dns_vps4you_ttl value: {raw_cred_ttl!r}") from exc
        if HAS_CERTBOT and hasattr(self, "conf"):
            try:
                val = self.conf("ttl")
                if val is not None:
                    return int(val)
            except Exception:
                pass
        return int(getattr(self.config, "dns_vps4you_ttl", self.ttl) or self.ttl)

    def _get_client(self) -> VPS4YouClient:
        if self._client is not None:
            return self._client
        if self.credentials is None:
            self._setup_credentials()

        token = self.credentials.conf("api_token")
        if not token:
            raise _PluginError("Missing dns_vps4you_api_token in credentials INI file.")
        api_url = self.credentials.conf("api_url") or DEFAULT_API_URL
        raw_insecure = self.credentials.conf("allow_insecure_http")
        allow_insecure: bool | None = None
        if raw_insecure is not None:
            allow_insecure = raw_insecure.strip().lower() in {"1", "true", "yes"}

        try:
            self._client = VPS4YouClient(
                api_token=token,
                api_url=api_url,
                allow_insecure_http=allow_insecure,
            )
        except VPS4YouClientError as exc:
            raise _PluginError(str(exc)) from exc
        return self._client
