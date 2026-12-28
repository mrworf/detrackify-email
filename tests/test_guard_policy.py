"""Server-side Guard policy, independent of browser state."""
import base64
import json
from unittest.mock import patch

import pytest

from common.utils import SharedUtils
from detrackify_guard import GuardServer
from guard.config import GuardConfig


@pytest.fixture
def guard():
    server = GuardServer(GuardConfig(salt='fixture-secret', resolve='head',
                                     deny_on_warnings=['ssl_certificate']))
    yield server
    server.cache.close()


def link(server, **values):
    payload = dict(url='https://original.example/', **values)
    data = base64.urlsafe_b64encode(json.dumps(payload).encode()).decode()
    return dict(data=data, sha=SharedUtils.generate_hash(data, server.salt))


def test_admin_block_precedes_resolution(guard):
    client = guard.app.test_client()
    payload = link(guard, block='blacklisted')
    with patch('detrackify_guard.requests.Session') as session:
        result = client.post('/guard/resolve', json=payload).get_json()
        session.assert_not_called()
    assert result['block'] == 'blacklisted' and 'hash' not in result
    guard.deny_on_warnings = []
    response = client.post('/guard/{sha}/{data}'.format(**payload))
    assert response.status_code == 403 and 'Location' not in response.headers


def test_mandatory_resolution_and_cached_denial(guard, public_dns):
    client = guard.app.test_client()
    payload = link(guard)
    assert client.post('/guard/{sha}/{data}'.format(**payload)).status_code == 403
    entry = dict(url='https://final.example/', warning='ssl_certificate:invalid')
    with patch.object(guard.cache, 'get', return_value=entry):
        result = client.post('/guard/resolve', json=payload).get_json()
    assert result['block'] == 'warning_blocked:ssl_certificate'
    assert not {'hash', 'original_hash'} & result.keys()


def test_selected_destination_rechecked(guard, public_dns):
    client = guard.app.test_client()
    with patch.object(guard.cache, 'get', return_value=dict(url='https://final.example/')):
        result = client.post('/guard/resolve', json=link(guard, block='phishy')).get_json()
    for prefix in ('', 'original_'):
        form = dict(url=result[prefix + 'url'], sha=result[prefix + 'hash'])
        assert client.post('/guard/go', data=form).status_code == 302
        with patch.object(guard.blocklist, 'is_url_blacklisted', return_value=True):
            denied = client.post('/guard/go', data=form)
        assert denied.status_code == 403 and 'Location' not in denied.headers


def test_denied_certificate_never_retries_unverified(guard):
    guard.cfg.tls_mode = "lenient"
    import requests

    with patch('detrackify_guard.requests.Session') as sessions:
        sessions.return_value.head.side_effect = requests.exceptions.SSLError()
        result = guard.app.test_client().post('/guard/resolve', json=link(guard)).get_json()
    assert result['block'] == 'warning_blocked:ssl_certificate'
    sessions.assert_called_once()
    sessions.return_value.close.assert_called_once()


def test_non_public_address_is_terminal(guard):
    client = guard.app.test_client()
    with patch('socket.getaddrinfo', return_value=[(2, 1, 6, '', ('10.0.0.1', 443))]):
        result = client.post('/guard/resolve', json=link(guard)).get_json()
        assert result['block'] == 'invalid_address'
        assert 'hash' not in result
        assert not guard.cache.data
        url = 'https://original.example/'
        form = dict(url=url, sha=SharedUtils.generate_hash(url, guard.salt))
        denied = client.post('/guard/go', data=form)
        assert denied.status_code == 403 and 'Location' not in denied.headers
        assert b'invalid_address' in denied.data


def test_cached_destination_is_rechecked(guard):
    client = guard.app.test_client()
    with patch.object(guard.cache, 'get', return_value=dict(url='http://127.0.0.1/')), \
            patch('socket.getaddrinfo', return_value=[(2, 1, 6, '', ('1.1.1.1', 443))]):
        result = client.post('/guard/resolve', json=link(guard)).get_json()
    assert result == {'block': 'invalid_address', 'domains_match': False}


@pytest.mark.parametrize('mode', ['strict', 'lenient'])
@pytest.mark.parametrize('method', ['head', 'get'])
def test_certificate_preview_is_never_a_redirect_or_cached(guard, mode, method):
    import requests
    from unittest.mock import Mock

    guard.cfg.tls_mode = mode
    guard.resolve_get = method == 'get'
    guard.deny_on_warnings = []
    first, preview = Mock(), Mock()
    getattr(first, method).side_effect = requests.exceptions.SSLError()
    getattr(preview, method).return_value.url = 'https://preview.example/page'
    with patch('detrackify_guard.requests.Session', side_effect=[first, preview]) as sessions:
        result = guard.app.test_client().post('/guard/resolve', json=link(guard)).get_json()
    assert first.verify
    assert result['warning'].startswith('ssl_certificate:')
    assert result['url'] == 'https://original.example/'
    assert result['hash'] == SharedUtils.generate_hash(result['url'], guard.salt)
    assert 'original_hash' not in result and not result['title']
    assert not guard.cache.data
    if mode == 'strict':
        assert sessions.call_count == 1
        assert 'unverified_url' not in result
    else:
        assert sessions.call_count == 2 and preview.verify is False
        assert result['unverified_url'] == 'https://preview.example/page'
        preview.close.assert_called_once()


def test_lenient_preview_still_blocks_non_public_destination(guard):
    import requests
    from common.public_http import InvalidAddress

    guard.cfg.tls_mode = 'lenient'
    guard.deny_on_warnings = []
    with patch.object(guard, '_fetch_destination', side_effect=[
            requests.exceptions.SSLError(), InvalidAddress()]):
        result = guard.app.test_client().post('/guard/resolve', json=link(guard)).get_json()
    assert result['block'] == 'invalid_address'
    assert 'hash' not in result and 'unverified_url' not in result
    assert not guard.cache.data


def test_tls_mode_configuration(monkeypatch, tmp_path):
    assert GuardConfig(salt='test-salt').tls_mode == 'strict'
    monkeypatch.setenv('TLS_MODE', 'lenient')
    assert GuardConfig.from_env().tls_mode == 'lenient'
    path = tmp_path / 'guard.yml'
    path.write_text('common:\n  salt: unit-test-secret\nguard_server:\n  tls_mode: lenient\n')
    config = GuardConfig.from_yaml(str(path))
    config.validate()
    assert config.to_dict()['tls_mode'] == 'lenient'
    config.tls_mode = 'unknown'
    with pytest.raises(ValueError, match='TLS mode'):
        config.validate()


def test_lenient_preview_respects_destination_policy(guard):
    import requests

    guard.cfg.tls_mode = 'lenient'
    guard.deny_on_warnings = []
    blocked = 'https://blocked.example/'
    with patch.object(guard, '_fetch_destination', side_effect=[
            requests.exceptions.SSLError(), (blocked, '', None)]), patch.object(
                guard.blocklist, 'is_url_blacklisted', side_effect=lambda url: url == blocked):
        result = guard.app.test_client().post('/guard/resolve', json=link(guard)).get_json()
    assert result['block'] == 'blacklisted'
    assert 'hash' not in result and 'unverified_url' not in result
    assert not guard.cache.data


def test_service_requires_verified_final_mismatch(guard, public_dns):
    from services.registry import Registry
    guard.services = Registry()
    client = guard.app.test_client()
    target = 'https://buy.stripe.com/pay'

    def resolve(entry, **info):
        with patch.object(guard.cache, 'get', return_value=entry):
            return client.post('/guard/resolve', json=link(guard, **info)).get_json()

    success = dict(url=target, verified_status=200)
    sender = dict(domain='church.example')
    assert resolve(success, **sender)['known_service']['name'] == 'Stripe'
    for entry in [dict(url=target), dict(success, verified_status=404),
                  dict(success, url='https://unknown.example'),
                  dict(success, warning='connection_error:failed')]:
        assert 'known_service' not in resolve(entry, **sender)
    for info in [{}, dict(domain='stripe.com'), dict(sender, block='phishy'),
                 dict(sender, block='blacklisted')]:
        assert 'known_service' not in resolve(success, **info)
    with patch('detrackify_guard.requests.Session') as session:
        response = session.return_value.head.return_value
        response.status_code = 200
        response.url = target
        assert resolve(None, **sender)['known_service']['hostname'] == 'buy.stripe.com'
        assert next(iter(guard.cache.data.values()))['verified_status'] == 200


def test_connection_reason_cache_and_policy(guard, public_dns, caplog):
    import socket
    client = guard.app.test_client()
    payload = link(guard, domain='original.example')
    with patch('socket.getaddrinfo', side_effect=socket.gaierror(socket.EAI_NONAME, 'secret-detail')):
        result = client.post('/guard/resolve', json=payload).get_json()
    assert result['warning'].startswith('connection_error:')
    assert result['connection_reason'] == 'dns'
    assert '[dns]' in caplog.text
    assert 'secret-detail' not in caplog.text + str(result)
    assert 'known_service' not in result
    guard.deny_on_warnings = ['connection_error']
    with patch.object(guard, '_fetch_destination') as fetch:
        cached = client.post('/guard/resolve', json=payload).get_json()
        fetch.assert_not_called()
    assert cached['connection_reason'] == 'dns'
    assert cached['block'] == 'warning_blocked:connection_error'
    assert 'hash' not in cached
