"""Public-only HTTP transport for Guard and remote mail image inspection."""
import ipaddress
import os
import socket
from urllib.parse import urlsplit

from requests.adapters import HTTPAdapter
from urllib3.connection import HTTPConnection, HTTPSConnection
from urllib3.connectionpool import HTTPConnectionPool, HTTPSConnectionPool
from urllib3.exceptions import ConnectTimeoutError, NewConnectionError


class InvalidAddress(ValueError):
    """The destination is outside the allowed public network."""


def require_public(address):
    ip = ipaddress.ip_address(address)
    if ip.version == 6:
        if ip.ipv4_mapped:
            return require_public(ip.ipv4_mapped)
        # Exclude transition tunnels, scoped and special-use space, including
        # ranges classified differently by older supported Python versions.
        if (ip not in ipaddress.ip_network('2000::/3') or ip.sixtofour or ip.teredo
                or ip.is_site_local or ip.scope_id or ip in ipaddress.ip_network('3fff::/20')
                or ip in ipaddress.ip_network('2001::/23')):
            raise InvalidAddress()
    elif ip in ipaddress.ip_network('192.0.0.0/24') or ip in ipaddress.ip_network('192.88.99.0/24'):
        raise InvalidAddress()
    if not ip.is_global or ip.is_multicast or ip.is_reserved:
        raise InvalidAddress()


def public_endpoints(host, port):
    # Reject mixed public/private answers. Connect using the very same sockaddr
    # instead of handing the hostname to a second DNS lookup.
    answers = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    if not answers:
        raise socket.gaierror('No addresses')
    for family, _, _, _, endpoint in answers:
        if family not in (socket.AF_INET, socket.AF_INET6):
            raise InvalidAddress()
        require_public(endpoint[0])
    return answers


def check_destination(url, *, resolve=False):
    """Check literals locally. DNS is optional to preserve no-resolution mode."""
    try:
        parts = urlsplit(url)
        host = parts.hostname
        port = parts.port or (443 if parts.scheme == 'https' else 80)
        if (not host or parts.scheme not in ('http', 'https') or '%' in host
                or '\\' in parts.netloc or parts.username is not None):
            raise InvalidAddress()
        host = host.rstrip('.')
        if not host or host == 'localhost' or host.endswith('.localhost'):
            raise InvalidAddress()
        if ':' in host:
            require_public(host)
            return
        try:
            # Also recognize the shortened numeric IPv4 forms accepted by libc.
            address = socket.inet_ntoa(socket.inet_aton(host))
        except OSError:
            if resolve:
                public_endpoints(host, port)
        else:
            require_public(address)
    except ValueError as exc:
        raise InvalidAddress() from exc


class _PublicConnection:
    def _new_conn(self):
        # Leave the hostname untouched for HTTP Host, TLS SNI and verification.
        try:
            answers = public_endpoints(self.host, self.port)
        except OSError as exc:
            raise NewConnectionError(self, 'DNS lookup failed') from exc
        for family, kind, proto, _, endpoint in answers:
            sock = None
            try:
                sock = socket.socket(family, kind, proto)
                sock.settimeout(self.timeout)
                for option in self.socket_options or ():
                    sock.setsockopt(*option)
                if self.source_address:
                    sock.bind(self.source_address)
                sock.connect(endpoint)
                return sock
            except OSError as exc:
                if sock is not None:
                    sock.close()
                last_error = exc
        if isinstance(last_error, TimeoutError):
            raise ConnectTimeoutError(self, 'Connection timed out') from last_error
        raise NewConnectionError(self, 'Connection failed') from last_error


class _HTTP(_PublicConnection, HTTPConnection):
    pass


class _HTTPS(_PublicConnection, HTTPSConnection):
    pass


class _HTTPPool(HTTPConnectionPool):
    ConnectionCls = _HTTP


class _HTTPSPool(HTTPSConnectionPool):
    ConnectionCls = _HTTPS


class _PublicAdapter(HTTPAdapter):
    def init_poolmanager(self, *args, **kwargs):
        super().init_poolmanager(*args, **kwargs)
        self.poolmanager.pool_classes_by_scheme = {'http': _HTTPPool, 'https': _HTTPSPool}

    def send(self, request, **kwargs):
        check_destination(request.url)
        if kwargs.get('proxies'):
            raise InvalidAddress()
        return super().send(request, **kwargs)


def configure_public_session(session, *, verify=True):
    """Install the same policy on both schemes, including Requests redirects."""
    session.trust_env = False
    session.verify = verify and (os.getenv('REQUESTS_CA_BUNDLE') or os.getenv('CURL_CA_BUNDLE') or True)
    for scheme in ('https://', 'http://'):
        session.mount(scheme, _PublicAdapter())
