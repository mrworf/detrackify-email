import json
from unittest.mock import patch

from guard.resolve_cache import ResolveCache


def test_cache_expiry_and_private_snapshot(tmp_path):
    path = tmp_path / 'cache.json'
    cache = ResolveCache(path=path, max_age_days=1)
    try:
        cache.set('item', 'https://example.org')
        cache.save()
        assert path.stat().st_mode & 0o077 == 0
        assert json.loads(path.read_text())['item']['url'] == 'https://example.org'
        expiry = cache.get('item')['ts'] + 86400
        with patch('guard.resolve_cache.time.time', return_value=expiry):
            assert cache.get('item') is None
    finally:
        cache.close()
    assert json.loads(path.read_text()) == {}


def test_failed_update_keeps_existing_snapshot(tmp_path):
    path = tmp_path / 'cache.json'
    cache = ResolveCache(path=path)
    try:
        cache.save()
        cache.set('new', 'https://new.example')
        with patch('guard.resolve_cache.os.replace', side_effect=OSError):
            cache.save()
        assert json.loads(path.read_text()) == {}
        assert list(tmp_path.iterdir()) == [path]
    finally:
        cache.close()
