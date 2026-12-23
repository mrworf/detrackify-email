"""Local destination context. No service entry grants redirect permission."""
from functools import lru_cache
from pathlib import Path
import ipaddress
import json
import re
from urllib.parse import urlsplit

import idna
import yaml
from publicsuffixlist import PublicSuffixList

ROOT = Path(__file__).parent
LANGS = 'en de sv da es fr ar zh'.split()


@lru_cache(maxsize=1)
def suffixes():
    return PublicSuffixList()


def hostname(value):
    return idna.encode(value.removesuffix('.'), uts46=True, std3_rules=True).decode()


def pattern(value, *, upstream=False, exclusion=False):
    wildcard = value.startswith('*.')
    domain = hostname(value.removeprefix('*.'))
    try:
        ipaddress.ip_address(domain)
    except ValueError:
        if '.' in domain and not domain.split('.')[-1].isdigit():
            if exclusion or suffixes().privatesuffix(domain):
                return '*.' + domain if wildcard else domain
    if upstream:
        return None  # Public hosting suffixes are discovery data only.
    raise ValueError(f'Invalid or shared domain {value}')


def candidates(host):
    yield host
    while '.' in host:
        host = host.split('.', 1)[1]
        yield '*.' + host


class UniqueLoader(yaml.SafeLoader):
    """Reject silent replacement of a service or category in YAML."""

    def construct_mapping(self, node, deep=False):
        result = super().construct_mapping(node, deep=deep)
        if len(result) != len(node.value):
            raise ValueError(f'Duplicate key near line {node.start_mark.line + 1}')
        return result


def read(path):
    obj = yaml.load(Path(path).read_text(encoding='utf-8'), Loader=UniqueLoader)
    if not isinstance(obj, dict):
        raise ValueError(f'Expected a mapping in {path}')
    return obj


def check_keys(obj, allowed):
    if not isinstance(obj, dict) or set(obj) - set(allowed.split()):
        raise ValueError(f'Invalid known service settings, allowed keys are {allowed}')
    if 'enabled' in obj and type(obj['enabled']) is not bool:
        raise ValueError('enabled must be a boolean')
    for key in ('domains', 'exclude'):
        if key in obj and not isinstance(obj[key], list):
            raise ValueError(f'{key} must be a list')


def validate_text(row):
    check_keys(row, 'name description question caution')
    if not all(isinstance(row.get(k), str) and row[k].strip()
               for k in {'name', 'description', 'question'} | set(row)):
        raise ValueError('Incomplete category translation')
    if row['description'].count('{service}') != 1 or any(
            re.search('[{}]', v.replace('{service}', '') if k == 'description' else v)
            for k, v in row.items()):
        raise ValueError('Expected one {service} placeholder in description')


class Registry:
    def __init__(self, path=None, snapshot=None):
        try:
            self._load(path, snapshot)
        except (TypeError, AttributeError, KeyError, ValueError, OSError, yaml.YAMLError, idna.IDNAError) as exc:
            raise ValueError(f'Invalid known services configuration: {exc}') from exc

    def _load(self, path, snapshot):
        source = snapshot if snapshot is not None else json.loads((ROOT / 'sources.json').read_text())
        self.categories = read(ROOT / 'categories.yml')
        for definition in self.categories.values():
            check_keys(definition, 'enabled')
        self.text = {}
        for code in LANGS:
            strings = read(ROOT / 'translations' / f'{code}.yml')
            if (set(strings['categories']) != set(self.categories) or
                    not strings['button'] or not strings['heading']):
                raise ValueError(f'Incomplete service translations for {code}')
            for row in strings['categories'].values():
                validate_text(row)
            self.text[code] = strings

        entries = {}
        by_name = {}
        for name, row in source['services'].items():
            key = re.sub('[^a-z0-9]+', '-', name.lower()).strip('-')
            if key in entries:
                raise ValueError(f'Ambiguous service ID {key}')
            entries[key] = dict(row, name=name, upstream=True)
            by_name[name] = key
        self.excluded = set()
        aliases = {}
        original = {h: name for name, row in source['services'].items() for h in row['domains']}
        if not original:
            raise ValueError('Empty service snapshot')
        for layer in [read(ROOT / 'overrides.yml')] + ([read(path)] if path is not None else []):
            check_keys(layer, 'categories services exclude')
            for key, category in layer.get('categories', {}).items():
                if not isinstance(key, str) or not re.fullmatch('[a-z0-9-]+', key):
                    raise ValueError(f'Invalid category ID {key}')
                check_keys(category, 'enabled translations')
                if key not in self.categories:
                    if 'en' not in category.get('translations', {}):
                        raise ValueError(f'Missing English translation for {key}')
                    self.categories[key] = {'enabled': False}
                    for strings in self.text.values():
                        strings["categories"][key] = category["translations"]["en"]
                self.categories[key].update(category)
                translations = category.get('translations', {})
                for code, row in translations.items():
                    validate_text(row)
                    self.text[code]['categories'][key] = row
            self.excluded.update(pattern(p, exclusion=True) for p in layer.get('exclude', []))
            for key, settings in layer.get('services', {}).items():
                check_keys(settings, 'name source category domains enabled exclude')
                if 'source' in settings:
                    src = by_name[settings['source']]
                    if src != key and key in entries:
                        raise ValueError(f'Conflicting ID {key}')
                    aliases[key] = src
                ident = aliases.get(key, key)
                row = entries.setdefault(ident, {})
                if 'domains' in settings:
                    row['upstream'] = False
                row.update(settings)
                if row['category'] not in self.categories or not row['name'].strip() or not row['name'].isprintable():
                    raise ValueError(f'Invalid category or name for {key}')
                self.excluded.update(pattern(p, exclusion=True) for p in settings.get('exclude', []))

        self.index = {}
        for key, row in entries.items():
            category = row['category']
            active = (category in self.categories
                      and row.get('enabled', self.categories[category]['enabled']))
            for value in row['domains']:
                host = pattern(value, upstream=row.get('upstream', False))
                if not host:
                    continue
                if host in self.index or (host in original and by_name[original[host]] != key):
                    raise ValueError(f'Conflicting owner of {host}')
                self.index[host] = (row['name'], category) if active else None

    def active_patterns(self):
        return {host: item for host, item in self.index.items() if item and
                not self.excluded.intersection(candidates(host.replace('*.', 'example.')))}

    def match(self, url):
        try:
            parsed = urlsplit(url)
            if (parsed.scheme != 'https' or parsed.username is not None or
                    parsed.port not in (None, 443) or not parsed.hostname):
                return None
            host = hostname(parsed.hostname)
            keys = list(candidates(host))
            if self.excluded.intersection(keys) or not suffixes().privatesuffix(host):
                return None
            for key in keys:
                if key in self.index:
                    item = self.index[key]
                    if item:
                        return dict(name=item[0], category=item[1], hostname=host)
                    return None
        except (ValueError, idna.IDNAError):
            return None
        return None
