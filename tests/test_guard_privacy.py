"""Privacy checks using synthetic data only."""
import base64
import json
import logging
import runpy
from unittest.mock import patch

import requests

from common.utils import SharedUtils
from detrackify_guard import GuardServer
from guard.config import GuardConfig


def test_private_resolution_logs(caplog, public_dns):
    marker = 'private-marker'
    server = GuardServer(GuardConfig(salt='test-salt', privacy=True, resolve='head'))
    client = server.app.test_client()
    data = base64.urlsafe_b64encode(json.dumps(dict(url=f'https://example.org/{marker}',
                                                    to=marker)).encode()).decode()
    sha = SharedUtils.generate_hash(data, server.salt)
    try:
        with caplog.at_level(logging.DEBUG), patch('detrackify_guard.requests.Session') as session:
            session.return_value.head.side_effect = requests.ConnectionError(marker)
            client.get('/guard/opts.js', headers={'Referer': f'https://guard.example/guard/{sha}/{data}'})
            result = client.post('/guard/resolve', json=dict(sha=sha, data=data)).get_json()
            assert result['warning'].startswith('connection_error:')
            assert client.post('/guard/go', data=dict(url=result['url'], sha=result['hash'])).status_code == 302
        for value in (marker, data, sha):
            assert value not in caplog.text
    finally:
        server.cache.close()


def test_default_access_log_omits_request_metadata(monkeypatch):
    monkeypatch.delenv('GUNICORN_ACCESS_LOG_FORMAT', raising=False)
    fmt = runpy.run_path('gunicorn.conf.py')['access_log_format']
    assert all(token not in fmt for token in ('%(r)', '%(U)', '%(q)', '%(f)'))
