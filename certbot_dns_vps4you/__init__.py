"""VPS4You API v2 DNS-01 authenticator plugin for Certbot."""

from .client import VPS4YouClient, VPS4YouClientError
from .dns_vps4you import Authenticator

__all__ = ["Authenticator", "VPS4YouClient", "VPS4YouClientError"]
__version__ = "0.1.0"
