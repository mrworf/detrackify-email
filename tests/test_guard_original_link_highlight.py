import jinja2
import pytest

TEMPLATES = [
    'guard_warning.html',
    'guard_warning_ar.html',
    'guard_warning_de.html',
    'guard_warning_fr.html',
    'guard_warning_es.html',
    'guard_warning_sv.html',
    'guard_warning_da.html',
    'guard_warning_zh.html',
]


@pytest.mark.parametrize('template_name', TEMPLATES)
def test_original_url_has_highlight_class(template_name):
    """All guard_warning templates use the same baseline structure."""
    env = jinja2.Environment(loader=jinja2.FileSystemLoader('templates'))
    template = env.get_template(template_name)
    html = template.render(
        url='https://malicious.example',
        display='https://good.example',
        domain='good.example',
        block_reason='',
        resolve=True,
        ts=0,
        sender_email=None,
        sender_display=None,
    )
    assert 'class="fixed-logo"' in html
    assert 'class="fixed-watermark"' in html
    assert 'id="checking-state"' in html
    assert 'id="safe-state"' in html
    assert 'id="unsafe-state"' in html


@pytest.mark.parametrize('template_name', TEMPLATES)
@pytest.mark.parametrize('resolve', [True, False])
def test_responsive_guard_controls(template_name, resolve):
    """Both guard modes expose one accessible set of controls in each locale."""
    from bs4 import BeautifulSoup

    env = jinja2.Environment(loader=jinja2.FileSystemLoader('templates'))
    html = env.get_template(template_name).render(resolve=resolve, ts=0)
    page = BeautifulSoup(html, 'html.parser')
    assert page.select_one('meta[name=viewport]')['content'] == 'width=device-width, initial-scale=1'
    assert page.html['lang'] in template_name or template_name == 'guard_warning.html'
    if page.html['lang'] == 'ar':
        assert page.html['dir'] == 'rtl'
    assert page.select_one('.mobile-summary .exit-hint').get_text(strip=True)
    assert page.select_one('.mobile-summary .destination dd')['dir'] == 'ltr'
    assert page.select_one('#tech-original-url')['dir'] == 'ltr'
    assert len(page.select('form#continueForm #cont[disabled]')) == 1
    toggle = page.select_one('button#technical-details-section')
    assert toggle['aria-expanded'] == 'false'
    assert page.find(id=toggle['aria-controls']).select_one('#use-original-checkbox')
    assert len(page.select('svg.mobile-icon')) == (5 if resolve else 4)


@pytest.mark.parametrize('template_name', TEMPLATES)
def test_guard_script_preserves_plain_text(template_name):
    import json
    import re

    env = jinja2.Environment(loader=jinja2.FileSystemLoader('templates'), autoescape=True)
    value = "O'Brien & Co <Sales>\nLine 2"
    fields = dict.fromkeys(('display', 'sender_email', 'sender_display', 'block_reason'), value)
    html = env.get_template(template_name).render(**fields)
    for key in fields:
        match = re.search(rf'^    {key}: (.+?),?$', html, re.MULTILINE)
        assert match and '<Sales>' not in match[1]
        assert json.loads(match[1]) == value


@pytest.mark.parametrize('template_name', TEMPLATES)
def test_address_block_message_is_localized(template_name):
    env = jinja2.Environment(loader=jinja2.FileSystemLoader('templates'))
    html = env.get_template(template_name).render(resolve=True, ts=0)
    assert 'invalid_address: ' in html
    assert ('This link points to an invalid or non-public address.' in html) == (
        template_name == 'guard_warning.html')
