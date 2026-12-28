"""Safe, coarse reasons for failed Guard connections."""
import errno
import logging
import socket
from http.client import RemoteDisconnected

from requests.exceptions import ConnectTimeout

REASONS = {
    'dns': 'Could not look up the website address',
    'refused': 'The connection was refused',
    'reset': 'The connection closed unexpectedly',
    'unreachable': 'The network or website was unreachable',
    'timeout': 'The connection timed out',
    'unknown': 'Could not connect to the website',
}


def connection_reason(error):
    """Inspect wrapped socket errors without using their potentially private text."""
    pending = [error]
    seen = set()
    while pending:
        exc = pending.pop()
        if not isinstance(exc, BaseException) or id(exc) in seen:
            continue
        seen.add(id(exc))
        if isinstance(exc, socket.gaierror):
            return 'dns'
        if isinstance(exc, (TimeoutError, ConnectTimeout)):
            return 'timeout'
        if isinstance(exc, ConnectionRefusedError):
            return 'refused'
        if isinstance(exc, (ConnectionResetError, RemoteDisconnected, BrokenPipeError,
                            ConnectionAbortedError)):
            return 'reset'
        if isinstance(exc, OSError) and exc.errno in (
                errno.ENETUNREACH, errno.EHOSTUNREACH, errno.ENETDOWN, errno.EHOSTDOWN):
            return 'unreachable'
        # Requests and urllib3 wrap exceptions in args, reason and chained causes.
        pending.extend(exc.args)
        pending.append(getattr(exc, 'reason', None))
        pending.append(exc.__cause__ or (not exc.__suppress_context__ and exc.__context__))
    return 'unknown'


def log_connection_failure(error, *, preview=False):
    reason = connection_reason(error)
    logging.warning('%s connection failed [%s]: %s',
                    'Preview' if preview else 'Destination', reason, REASONS[reason])
    return reason
