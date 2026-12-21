"""Unit tests for the Certbot Authenticator wrapper."""

from __future__ import annotations

import builtins
import importlib.util
import os
import pathlib
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, patch
import warnings

from certbot_dns_vps4you.client import VPS4YouClientError
from certbot_dns_vps4you.dns_vps4you import Authenticator, HAS_CERTBOT, _PluginError


class TestAuthenticator(unittest.TestCase):
    def _write_creds(self, content: str, mode: int = 0o600) -> str:
        fd, path = tempfile.mkstemp(prefix="vps4you-creds-", suffix=".ini")
        os.write(fd, content.encode("utf-8"))
        os.close(fd)
        os.chmod(path, mode)
        self.addCleanup(lambda: os.path.exists(path) and os.unlink(path))
        return path

    def test_perform_and_cleanup_with_ini(self) -> None:
        creds_path = self._write_creds(
            "dns_vps4you_api_token = v4y_live_abc123\n"
            "dns_vps4you_api_url = https://vps4you.hu/api/v2\n"
            "dns_vps4you_ttl = 180\n"
        )
        cfg = SimpleNamespace(dns_vps4you_credentials=creds_path, dns_vps4you_ttl=120)
        auth = Authenticator(cfg, "dns-vps4you")
        auth._setup_credentials()

        mock_client = MagicMock()
        with patch.object(auth, "_get_client", return_value=mock_client):
            auth._perform("example.hu", "_acme-challenge.example.hu", "challenge-val")
            auth._cleanup("example.hu", "_acme-challenge.example.hu", "challenge-val")

        mock_client.add_txt_record.assert_called_once_with(
            "example.hu", "_acme-challenge.example.hu", "challenge-val", ttl=180
        )
        mock_client.del_txt_record.assert_called_once_with(
            "example.hu", "_acme-challenge.example.hu", "challenge-val"
        )

    def test_perform_loads_client_before_reading_ttl(self) -> None:
        creds_path = self._write_creds(
            "dns_vps4you_api_token = v4y_live_abc123\n"
            "dns_vps4you_ttl = 240\n"
        )
        cfg = SimpleNamespace(dns_vps4you_credentials=creds_path, dns_vps4you_ttl=120)
        auth = Authenticator(cfg, "dns-vps4you")
        mock_client = MagicMock()

        def fake_get_client():
            if auth.credentials is None:
                auth._setup_credentials()
            return mock_client

        with patch.object(auth, "_get_client", side_effect=fake_get_client):
            auth._perform("example.hu", "_acme-challenge.example.hu", "challenge-val")

        mock_client.add_txt_record.assert_called_once_with(
            "example.hu", "_acme-challenge.example.hu", "challenge-val", ttl=240
        )

    def test_world_readable_credentials_warns(self) -> None:
        creds_path = self._write_creds("dns_vps4you_api_token = v4y_live_abc123\n", mode=0o644)

        # Verify the fallback _SimpleCredentials class emits UserWarning on group/other permissions.
        module_path = pathlib.Path(__file__).resolve().parent.parent / "certbot_dns_vps4you" / "dns_vps4you.py"
        spec = importlib.util.spec_from_file_location("certbot_dns_vps4you._dns_vps4you_nocertbot", module_path)
        assert spec is not None and spec.loader is not None
        fallback_mod = importlib.util.module_from_spec(spec)
        fallback_mod.__package__ = "certbot_dns_vps4you"

        real_import = builtins.__import__

        def block_certbot(name, *args, **kwargs):
            if name == "certbot" or name.startswith("certbot."):
                raise ImportError("blocked for fallback test")
            return real_import(name, *args, **kwargs)

        with patch.object(builtins, "__import__", side_effect=block_certbot):
            spec.loader.exec_module(fallback_mod)

        self.assertFalse(fallback_mod.HAS_CERTBOT)
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always")
            fallback_mod._SimpleCredentials(creds_path, prefix="dns_vps4you_")
        self.assertTrue(
            any("Unsafe permissions" in str(w.message) for w in caught),
            f"Expected permission warning, got: {[str(w.message) for w in caught]}",
        )

        # Also verify the real certbot path logs a warning when certbot is installed.
        if HAS_CERTBOT:
            cfg = SimpleNamespace(dns_vps4you_credentials=creds_path, dns_vps4you_ttl=120)
            auth = Authenticator(cfg, "dns-vps4you")
            with self.assertLogs("certbot.plugins.dns_common", level="WARNING") as cm:
                auth._setup_credentials()
            self.assertTrue(any("Unsafe permissions" in msg for msg in cm.output))

    def test_perform_wraps_client_error(self) -> None:
        creds_path = self._write_creds("dns_vps4you_api_token = v4y_live_abc123\n")
        cfg = SimpleNamespace(dns_vps4you_credentials=creds_path, dns_vps4you_ttl=120)
        auth = Authenticator(cfg, "dns-vps4you")
        auth._setup_credentials()

        mock_client = MagicMock()
        mock_client.add_txt_record.side_effect = VPS4YouClientError("boom", status_code=502)
        with patch.object(auth, "_get_client", return_value=mock_client):
            with self.assertRaises(_PluginError):
                auth._perform("example.hu", "_acme-challenge.example.hu", "challenge-val")

    def test_missing_api_token_raises(self) -> None:
        creds_path = self._write_creds("dns_vps4you_api_url = https://vps4you.hu/api/v2\n")
        cfg = SimpleNamespace(dns_vps4you_credentials=creds_path, dns_vps4you_ttl=120)
        auth = Authenticator(cfg, "dns-vps4you")
        with self.assertRaises(_PluginError):
            auth._setup_credentials()

    def test_more_info_and_parser_arguments(self) -> None:
        recorded = []
        Authenticator.add_parser_arguments(lambda name, **kw: recorded.append(name))
        self.assertEqual(recorded.count("credentials"), 1)
        self.assertIn("ttl", recorded)
        self.assertIn("VPS4You", Authenticator(SimpleNamespace(), "dns-vps4you").more_info())


if __name__ == "__main__":
    unittest.main()
