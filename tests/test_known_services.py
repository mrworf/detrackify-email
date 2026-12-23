import json

import pytest
import yaml

from services.registry import Registry, LANGS, ROOT


def test_catalogues_and_defaults():
    registry = Registry()
    assert len(registry.categories) >= 26
    for lang in LANGS:
        for key, row in registry.text[lang]['categories'].items():
            assert set(row) == set(registry.text['en']['categories'][key])
    assert registry.match('https://BUY.stripe.com./a')['category'] == 'payment'
    assert registry.match('https://mailchi.mp')['name'] == 'Mailchimp'
    for url in ['https://buy.stripe.com.evil.net', 'https://notbuy.stripe.com',
                'https://www.dropbox.com', 'http://buy.stripe.com', 'https://buy.stripe.com@evil.org',
                'https://foo.list-manage.com', 'https://stripe.com', 'https://www.stripe.com']:
        assert registry.match(url) is None


def test_overrides(tmp_path):
    path = tmp_path / 'services.yml'
    path.write_text("""
categories:
  payment: {enabled: false}
  documents: {enabled: true}
  school:
    enabled: true
    translations:
      en: {name: School, description: 'School uses {service}', question: 'Expected?'}
services:
  stripe: {enabled: true}
  school: {name: School, domains: ['*.school.example', 'bücher.example'], category: school}
  specific: {name: Special, domains: [portal.school.example], category: events}
exclude: [no.school.example]
""")
    registry = Registry(path)
    assert registry.match('https://buy.stripe.com')
    assert not registry.match('https://www.paypal.com')
    assert registry.match('https://www.dropbox.com')
    assert registry.match('https://portal.school.example')['category'] == 'events'
    assert registry.match('https://test.school.example')['category'] == 'school'
    assert registry.match('https://xn--bcher-kva.example')['name'] == 'School'
    assert not registry.match('https://school.example')
    assert not registry.match('https://no.school.example')
    assert registry.text['fr']['categories']['school']['name'] == 'School'


@pytest.mark.parametrize('host', ['*.co.uk', '*.github.io', '127.0.0.1', 'buy.stripe.com', 'https://example.org'])
def test_invalid_domain(host, tmp_path):
    path = tmp_path / 'bad.yml'
    path.write_text(yaml.safe_dump({'services': {'new': dict(name='New', domains=[host], category='payment')}}))
    with pytest.raises(ValueError):
        Registry(path)


def test_new_category_stays_inactive():
    data = json.loads((ROOT / 'sources.json').read_text())
    data['services']['Future'] = {'category': 'future', 'domains': ['new.example']}
    assert Registry(snapshot=data).match('https://new.example') is None
