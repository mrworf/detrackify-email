"""Exercise Guard through the Requests transport without making network connections."""
import errno
import socket
from http.client import RemoteDisconnected

import pytest
import requests
from urllib3.exceptions import ProtocolError

from guard.connection import connection_reason


@pytest.mark.parametrize('error, reason', [
    (socket.gaierror(socket.EAI_NONAME, 'private'), 'dns'),
    (ConnectionRefusedError('private'), 'refused'),
    (ConnectionResetError('private'), 'reset'),
    (OSError(errno.ENETUNREACH, 'private'), 'unreachable'),
    (OSError(errno.EHOSTUNREACH, 'private'), 'unreachable'),
    (TimeoutError('private'), 'timeout'),
    (RemoteDisconnected('private'), 'reset'),
    (ValueError('private'), 'unknown'),
])
def test_wrapped_errors(error, reason):
    assert connection_reason(requests.ConnectionError(ProtocolError('wrapper', error))) == reason


def test_exception_cycles_and_untrusted_messages():
    error = requests.ConnectionError('Connection refused')
    error.__cause__ = error
    assert connection_reason(error) == 'unknown'
