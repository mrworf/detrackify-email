import sys
from unittest.mock import patch

import pytest

from detrackify_config import validate_config
from detrackify_guard import GuardServer, main
from guard.config import GuardConfig


def test_required_resolution(tmp_path, monkeypatch):
    path = tmp_path / 'guard.yml'
    path.write_text('common: {salt: test-fixture}\nguard_server: {known_services: true}\n')
    assert validate_config(str(path)) == 1
    monkeypatch.setattr(sys, 'argv', ['guard', '--known-services', '--salt', 'test-fixture'])
    assert main() == 1
    monkeypatch.setenv('KNOWN_SERVICES', 'true')
    monkeypatch.setenv('GUARD_SALT', 'test-fixture')
    monkeypatch.delenv('RESOLVE', raising=False)
    with pytest.raises(ValueError, match='requires URL resolution'):
        GuardConfig.from_env().validate()
    with pytest.raises(ValueError, match='requires URL resolution'):
        GuardServer(GuardConfig.from_yaml(str(path)))
    for mode in ('head', 'get'):
        monkeypatch.setenv('RESOLVE', mode)
        GuardConfig.from_env().validate()
    with patch('services.registry.Registry') as registry:
        GuardServer(GuardConfig(salt='test-fixture', known_services_file='missing'))
        registry.assert_not_called()


def test_missing_file():
    with pytest.raises(ValueError, match='missing'):
        GuardServer(GuardConfig(salt='test-fixture', resolve='head', known_services=True,
                                known_services_file='missing'))


def test_environment_application_factory(monkeypatch):
    import wsgi
    monkeypatch.setenv('CONFIG_FILE', '/missing-config')
    monkeypatch.setenv('GUARD_SALT', 'test-fixture')
    monkeypatch.setenv('KNOWN_SERVICES', 'true')
    monkeypatch.delenv('RESOLVE', raising=False)
    with pytest.raises(ValueError, match='requires URL resolution'):
        wsgi.create_app()


def test_invalid_configuration_exits_unsuccessfully():
    import subprocess
    result = subprocess.run([sys.executable, 'detrackify_guard.py', '--salt', 'test-fixture',
                             '--known-services'], capture_output=True, text=True, timeout=10)
    assert result.returncode == 1
    assert 'requires URL resolution' in result.stderr
