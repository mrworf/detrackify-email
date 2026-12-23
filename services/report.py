"""Compare the upstream inventory and the actual shipped configuration."""
from services.registry import Registry, ROOT, read


def owners(rows):
    return {host: name for name, row in rows.items() for host in row['domains']}


def report(old, new):
    before, after = old['services'], new['services']
    a, b = owners(before), owners(after)
    if len(before.keys() - after.keys()) > len(before) * .1 or len(a.keys() - b.keys()) > len(a) * .1:
        raise ValueError('Unexpected loss of over 10% of services or domains')
    changed = {name for name in before.keys() & after.keys() if before[name] != after[name]}
    moved = {h for h in a.keys() & b.keys() if a[h] != b[h]}
    added = b.keys() - a.keys()
    overrides = read(ROOT / 'overrides.yml')['services']
    affected = {key for key, row in overrides.items()
                if row.get('source') in changed or row.get('source', '') in before.keys() - after.keys()}
    lines = [f"Third Party Web {old['version']} → {new['version']}", '']

    def section(label, values):
        lines.append(f'### {label} ({len(values)})')
        # Render external names as literal text, never markup or mentions.
        lines.extend('    ' + item.replace('@', '＠') for item in sorted(values))
        lines.append('')

    section('Services added', after.keys() - before.keys())
    section('Services removed', before.keys() - after.keys())
    section('Domains added', {f'{h} ({b[h]})' for h in added})
    section('Domains removed', {f'{h} ({a[h]})' for h in a.keys() - b.keys()})
    section('Category changes', {f"{n}: {before[n]['category']} → {after[n]['category']}"
                                 for n in changed if before[n]['category'] != after[n]['category']})
    section('Explicit review required — new wildcards', {h for h in added if h.startswith('*.')})
    section('Explicit review required — ownership changes', {f'{h}: {a[h]} → {b[h]}' for h in moved})
    section('Affected overrides', affected)
    previous = Registry(snapshot=old)
    section('Disabled categories needing descriptions, questions and translations',
            {row['category'] for row in after.values()} - previous.categories.keys())
    try:
        current = Registry(snapshot=new)
    except ValueError as exc:
        lines.append(f'**Resolve registry conflict before merge**\n\n    {exc}')
    else:
        old_active, new_active = previous.active_patterns(), current.active_patterns()
        section('Newly eligible by default', new_active.keys() - old_active.keys())
        section('No longer eligible by default', old_active.keys() - new_active.keys())
        section('Changed active classifications', {h for h in old_active.keys() & new_active.keys()
                                                   if old_active[h] != new_active[h]})
    lines.append('- [ ] Review wildcards, ownership changes and affected overrides before merging.')
    return '\n'.join(lines) + '\n'
