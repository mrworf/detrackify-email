from pathlib import Path

import pytest
import yaml

from detrackify_config import validate_config
from detrackify_email.configuration import Configuration
from detrackify_guard import GuardServer
from detrackify_url import generate_guarded_url
from guard.config import GuardConfig


def mail_config(salt, mode='mismatch'):
    config = Configuration()
    config.set(Configuration.CFG_GUARD_LINK, mode)
    config.set(Configuration.CFG_GUARD_SERVER, 'https://guard.example.org')
    config.set(Configuration.CFG_GUARD_SALT, salt)
    return config


def example_salts():
    for path in Path('examples').glob('config*.yml'):
        salt = yaml.safe_load(path.read_text()).get('common', {}).get('salt')
        if salt:
            yield salt


@pytest.mark.parametrize('salt', sorted(set(example_salts()) | {
    '  TeSt-SaLt-123  ', 'your_secure_salt_here', 'your-secure-salt-here',
    'my-super-secret-salt-123', 'your_shared_salt',
}))
def test_reject_examples_without_disclosing_value(salt, caplog):
    for validate in (GuardConfig(salt=salt).validate, mail_config(salt).validate_guard_config):
        with pytest.raises(ValueError, match='example salt') as error:
            validate()
        assert salt.strip().lower() not in (str(error.value) + caplog.text).lower()


def test_guard_disabled_ignores_unused_placeholder():
    mail_config('changeme123', 'off').validate_guard_config()


def test_custom_salt_preserved_exactly():
    salt = '  Changeme123-with-private-suffix  '
    guard = GuardConfig(salt=salt)
    mail = mail_config(salt)
    guard.validate()
    mail.validate_guard_config()
    assert guard.salt == mail.get(Configuration.CFG_GUARD_SALT) == salt


def test_environment_and_direct_entry_points(monkeypatch):
    monkeypatch.setenv('GUARD_SALT', 'changeme123')
    with pytest.raises(ValueError, match='example salt'):
        GuardServer(GuardConfig.from_env())
    with pytest.raises(ValueError, match='example salt'):
        generate_guarded_url('https://guard.example.org', 'changeme123',
                             'https://example.org', 'sender@example.org')


def test_config_check_rejects_active_examples_only(tmp_path):
    config = tmp_path / 'config.yml'
    common = 'common:\n  salt: changeme123\n'
    config.write_text(common + 'email:\n  guard:\n    link: mismatch\n')
    assert validate_config(str(config)) == 1
    config.write_text(common + 'email:\n  guard:\n    link: "off"\n')
    assert validate_config(str(config)) == 0
