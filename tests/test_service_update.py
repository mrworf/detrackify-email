import json

import pytest

from services.update import ROOT, snapshot


def test_snapshot_integrity():
    with pytest.raises(ValueError, match='integrity'):
        snapshot({'version': '1.2.3', 'dist': {'integrity': 'wrong'}}, b'untrusted')


def test_normalized_snapshot():
    data = json.loads((ROOT / 'sources.json').read_text())
    assert list(data['services']) == sorted(data['services'])
    hosts = [h for entry in data['services'].values() for h in entry['domains']]
    assert len(hosts) == len(set(hosts)) > 2500


def test_report():
    from copy import deepcopy
    from services.report import report
    old = json.loads((ROOT / 'sources.json').read_text())
    new = deepcopy(old)
    new['services']['Stripe']['domains'].append('*.new.example')
    new['services']['New Service'] = dict(category='future-category', domains=['*.stripe.com'])
    new['services']['Stripe']['domains'].remove('*.stripe.com')
    new['services']['PayPal']['category'] = 'other'
    summary = report(old, new)
    assert '*.stripe.com: Stripe → New Service' in summary
    assert '*.new.example' in summary
    assert 'future-category' in summary
    assert 'Affected overrides' in summary
    new['services'].clear()
    with pytest.raises(ValueError, match='Unexpected loss'):
        report(old, new)


def test_archive_normalization_and_duplicate_rejection():
    import base64
    import hashlib
    import io
    import tarfile

    def build(domains):
        raw = json.dumps([dict(name='Example', category='future', domains=domains)]).encode()
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode='w:gz') as archive:
            item = tarfile.TarInfo('package/dist/entities-nostats.json')
            item.size = len(raw)
            archive.addfile(item, io.BytesIO(raw))
        data = buf.getvalue()
        digest = base64.b64encode(hashlib.sha512(data).digest()).decode()
        return snapshot(dict(version='1.0.0', dist=dict(integrity='sha512-' + digest)), data)

    assert build(['B.example.', 'a.example'])['services']['Example']['domains'] == [
        'a.example', 'b.example']
    with pytest.raises(ValueError, match='duplicate host'):
        build(['a.example', 'A.example'])
