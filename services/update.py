"""Refresh only the normalized data from the published third-party-web package."""
import argparse
import base64
import gzip
import hashlib
import io
import json
from pathlib import Path
import re
import tarfile
from urllib.request import urlopen

ROOT = Path(__file__).parent
REGISTRY = 'https://registry.npmjs.org/third-party-web'
LIMIT = 8 * 1024 * 1024


def download(url):
    with urlopen(url, timeout=30) as response:
        data = response.read(LIMIT + 1)
    if len(data) > LIMIT:
        raise ValueError('Oversize download')
    return data


def snapshot(metadata, archive):
    version = metadata['version']
    integrity = 'sha512-' + base64.b64encode(hashlib.sha512(archive).digest()).decode()
    if integrity != metadata['dist']['integrity']:
        raise ValueError('Package integrity mismatch')
    with gzip.GzipFile(fileobj=io.BytesIO(archive)) as compressed:
        raw = compressed.read(4 * LIMIT + 1)
    if len(raw) > 4 * LIMIT:
        raise ValueError('Oversize archive')
    with tarfile.open(fileobj=io.BytesIO(raw), mode='r:') as package:
        member = package.getmember('package/dist/entities-nostats.json')
        if not member.isfile() or member.size > LIMIT:
            raise ValueError('Invalid data member')
        records = json.load(package.extractfile(member))
    names = set()
    hosts = set()
    services = {}
    for record in records:
        name, category = record['name'], record['category']
        if (not name.strip() or not name.isprintable() or name.casefold() in names
                or not re.fullmatch('[a-z0-9-]+', category)):
            raise ValueError(f'Invalid or duplicate service {name!r}')
        names.add(name.casefold())
        domains = record['domains']
        if not isinstance(domains, list):
            raise ValueError('Invalid domains')
        patterns = []
        for domain in domains:
            host = domain.lower().removesuffix('.')
            if host in hosts or not re.fullmatch(
                    r'(?:\*\.)?(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]+', host):
                raise ValueError(f'Invalid or duplicate host {host!r}')
            hosts.add(host)
            patterns.append(host)
        services[name] = dict(category=category, domains=sorted(patterns))
    return dict(version=version, integrity=integrity, services=services)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--dry-run', action='store_true')
    parser.add_argument('--report', type=Path)
    args = parser.parse_args()
    metadata = json.loads(download(REGISTRY + '/latest'))
    version = metadata['version']
    if not re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+', version):
        raise ValueError('Unexpected release version')
    new = snapshot(metadata, download(f'{REGISTRY}/-/third-party-web-{version}.tgz'))
    path = ROOT / 'sources.json'
    old = json.loads(path.read_text())
    if new == old:
        print('Already current')
        return
    from services.report import report
    summary = report(old, new)
    print(summary)
    if args.report:
        args.report.write_text(summary)
    if not args.dry_run:
        path.write_text(json.dumps(new, sort_keys=True, indent=2) + '\n')


if __name__ == '__main__':
    main()
