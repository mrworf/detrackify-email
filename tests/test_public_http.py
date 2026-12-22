"""Public address policy tests. No network connections are made."""
from io import BytesIO
import socket
from unittest.mock import patch

import pytest
import requests

from common.public_http import InvalidAddress, check_destination, configure_public_session
from detrackify_email.configuration import Configuration
from detrackify_email.detector import Detector


def endpoint(ip, port=443):
    family = socket.AF_INET6 if ':' in ip else socket.AF_INET
    return family, socket.SOCK_STREAM, 6, '', (ip, port)


@pytest.mark.parametrize('host', [
    'localhost', 'localhost.', 'x.localhost', '127.0.0.1', '10.0.0.1',
    '192.168.0.1', '172.20.1.2', '169.254.169.254', '100.64.0.1',
    '0.0.0.0', '224.0.0.1', '192.0.2.1', '[::1]', '[::]', '[fe80::1]',
    '[fc00::1]', '[ff02::1]', '[::ffff:127.0.0.1]', '[2001:db8::1]',
])
def test_non_public_literal_denied_without_dns(host):
    with patch('socket.getaddrinfo') as lookup, pytest.raises(InvalidAddress):
        check_destination('https://' + host)
    lookup.assert_not_called()


@pytest.mark.parametrize('scheme', ['http', 'https'])
def test_mixed_dns_denied_before_connect(scheme):
    with requests.Session() as session:
        configure_public_session(session)
        answers = [endpoint('1.1.1.1'), endpoint('fd00::1')]
        with patch('socket.getaddrinfo', return_value=answers), patch('socket.socket') as sock:
            with pytest.raises(InvalidAddress):
                session.get(scheme + '://mixed.example/', timeout=1)
            sock.assert_not_called()


def test_redirect_checks_next_address_and_pins_first_connection():
    reply = b'HTTP/1.1 302 Found\r\nLocation: https://next.example/\r\nContent-Length: 0\r\n\r\n'
    with requests.Session() as session:
        configure_public_session(session)
        answers = [[endpoint('1.1.1.1', 80)], [endpoint('10.0.0.1')]]
        with patch('socket.getaddrinfo', side_effect=answers) as lookup, patch('socket.socket') as sock:
            sock.return_value.makefile.return_value = BytesIO(reply)
            with pytest.raises(InvalidAddress):
                session.get('http://first.example/', timeout=1)
            assert [call.args[0] for call in lookup.call_args_list] == ['first.example', 'next.example']
            sock.return_value.connect.assert_called_once_with(('1.1.1.1', 80))
            assert b'Host: first.example' in sock.return_value.sendall.call_args.args[0]


def test_detector_observes_same_policy():
    with patch('socket.getaddrinfo', return_value=[endpoint('192.168.1.1')]), patch('socket.socket') as sock:
        result = Detector(Configuration()).interrogate_url('https://image.example/')
        assert result['detected'] == ['Invalid address']
        sock.assert_not_called()
