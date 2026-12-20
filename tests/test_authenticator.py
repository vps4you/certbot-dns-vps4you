"""Unit tests for the Certbot Authenticator wrapper."""

from __future__ import annotations

import os
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, patch

from certbot_dns_vps4you.client import VPS4YouClientError
from certbot_dns_vps4you.dns_vps4you import Authenticator, _PluginError


class TestAuthenticator(unittest.TestCase):
    def _write_creds(self, content: str) -> str:
        fd, path = tempfile.mkstemp(prefix="vps4you-creds-", suffix=".ini")
        os.write(fd, content.encode("utf-8"))
        os.close(fd)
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
        self.assertIn("credentials", recorded)
        self.assertIn("ttl", recorded)
        self.assertIn("VPS4You", Authenticator(SimpleNamespace(), "dns-vps4you").more_info())


if __name__ == "__main__":
    unittest.main()
