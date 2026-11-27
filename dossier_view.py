"""Compact, deduplicated profile data; retain provenance without repeating it inline."""
import re


CITATION = re.compile(r'\s*\[S\d+(?:,\s*S\d+)*\]')


def split_list_value(value):
    """Split comma/semicolon lists outside parentheses; preserve citation provenance."""
    text = CITATION.sub('', value).strip()
    parts, start, depth = [], 0, 0
    for index, char in enumerate(text):
        if char in '([{':
            depth += 1
        elif char in ')]}':
            depth = max(0, depth - 1)
        elif char in ',;\n' and depth == 0:
            parts.append(text[start:index].strip(' •-\t'))
            start = index + 1
    parts.append(text[start:].strip(' •-\t'))
    return [part for part in parts if part]


def list_entries(profile, field, actor_name=''):
    reference = profile.get('attack_reference', {})
    canonical = profile.get('pipeline', {}).get('canonical_actor')
    if not canonical:
        canonical = next((o.get('name') for o in reference.get('stix_objects', [])
                          if o.get('type') == 'intrusion-set'), actor_name)
    normalize = lambda value: ' '.join(value.split()).casefold()
    entries = {}

    def add(value, label, refs):
        for name in split_list_value(value):
            key = normalize(name)
            if field == 'aliases' and key == normalize(canonical or ''):
                continue
            entry = entries.setdefault(key, {'name': name, 'provenance': []})
            provenance = label + (' [' + ', '.join(refs) + ']' if refs else '')
            if provenance not in entry['provenance']:
                entry['provenance'].append(provenance)

    if field == 'aliases':
        for name in reference.get('aliases', []):
            add(name, 'MITRE ATT&CK reference', [reference['source_id']] if reference.get('source_id') else [])
    claims = [c for c in profile.get('claims', []) if c.get('field') == field
              and c.get('review', {}).get('verdict') == 'supported'
              and c.get('review', {}).get('assessment_origin') == 'reviewer']
    for claim in claims:
        add(claim['value'], 'Model-reviewed', list(dict.fromkeys(e['source_id'] for e in claim['evidence'])))
    if not profile.get('claims'):
        for value in profile.get(field, []):
            refs = [sid for citation in CITATION.findall(value) for sid in re.findall(r'S\d+', citation)]
            add(value, 'Saved dossier alias' if field == 'aliases' else 'Saved dossier', refs)
    return [entries[key] for key in sorted(entries)]


def alias_entries(profile, actor_name=''):
    return list_entries(profile, 'aliases', actor_name)


def display_text(value):
    return CITATION.sub('', str(value)).strip()
