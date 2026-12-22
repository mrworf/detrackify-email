from unittest.mock import Mock, patch

import pytest
import requests

from common.http_limits import read_body, response_limit
from detrackify_guard import GuardServer
from guard.config import GuardConfig


def test_body_limit(monkeypatch):
    monkeypatch.setenv('DETRACKIFY_MAX_RESPONSE_BYTES', '4')
    response = Mock()
    response.iter_content.return_value = [b'ab', b'cd']
    assert read_body(response, response_limit()) == b'abcd'
    response.iter_content.return_value = [b'ab', b'cde']
    with pytest.raises(requests.RequestException):
        read_body(response, response_limit())


def test_get_closes_on_limit(monkeypatch):
    monkeypatch.setenv('DETRACKIFY_MAX_RESPONSE_BYTES', '4')
    server = GuardServer(GuardConfig(salt='unit-test-secret', resolve='get'))
    try:
        with patch('detrackify_guard.requests.Session') as sessions:
            response = sessions.return_value.get.return_value
            response.url = 'https://example.org/'
            response.iter_content.return_value = [b'12345']
            with pytest.raises(requests.RequestException):
                server._fetch_destination(response.url)
            response.close.assert_called_once()
            sessions.return_value.close.assert_called_once()
    finally:
        server.cache.close()


@pytest.mark.parametrize('value', [None, ''])
def test_default_body_limit(monkeypatch, value):
    if value is None:
        monkeypatch.delenv('DETRACKIFY_MAX_RESPONSE_BYTES', raising=False)
    else:
        monkeypatch.setenv('DETRACKIFY_MAX_RESPONSE_BYTES', value)
    limit = response_limit()
    assert limit == 5 * 1024 * 1024
    response = Mock()
    response.iter_content.return_value = [b'x' * 65536] * 80
    assert len(read_body(response, limit)) == limit
    response.iter_content.return_value.append(b'x')
    with pytest.raises(requests.RequestException):
        read_body(response, limit)


@pytest.mark.parametrize('value', ['0', '-1', 'invalid'])
def test_invalid_body_limit(monkeypatch, value):
    monkeypatch.setenv('DETRACKIFY_MAX_RESPONSE_BYTES', value)
    with pytest.raises(ValueError):
        response_limit()
