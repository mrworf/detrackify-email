from pathlib import Path

import yaml

from guard.config import GuardConfig


def test_shipped_example_salts_warn_without_logging_value(caplog):
    for path in Path('examples').glob('config*.yml'):
        salt = yaml.safe_load(path.read_text()).get('common', {}).get('salt')
        if salt:
            caplog.clear()
            GuardConfig(salt=salt).validate()
            assert 'example salt' in caplog.text
            assert salt not in caplog.text


def test_custom_salt_has_no_placeholder_warning(caplog):
    GuardConfig(salt='local-unit-test-value').validate()
    assert 'example salt' not in caplog.text
