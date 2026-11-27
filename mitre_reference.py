"""Resolve exact ATT&CK groups and their direct, active STIX uses relationships."""
from copy import deepcopy

from intel_pipeline import LIFECYCLE


def active(obj):
    return not obj.get('revoked') and not obj.get('x_mitre_deprecated')


def external_id(obj, prefix):
    return next((r.get('external_id', '') for r in obj.get('external_references', [])
                 if r.get('source_name') == 'mitre-attack'
                 and r.get('external_id', '').startswith(prefix)), '')


def build_group_source(actor_name, objects):
    query = ' '.join(actor_name.casefold().split())
    matches = [o for o in objects if o.get('type') == 'intrusion-set' and active(o)
               and query in {' '.join(n.casefold().split())
                             for n in [o.get('name', ''), *o.get('aliases', [])]}]
    if not query or len(matches) != 1:
        return None
    group = matches[0]
    gid = external_id(group, 'G')
    if not gid:
        return None
    lookup = {o['id']: o for o in objects if 'id' in o and active(o)}
    retained_ids = {group["id"]}
    mappings = []
    seen = set()
    for rel in objects:
        if (rel.get('type') != 'relationship' or not active(rel)
                or rel.get('relationship_type') != 'uses'
                or rel.get('source_ref') != group['id']):
            continue
        technique = lookup.get(rel.get('target_ref'), {})
        if technique.get('type') != 'attack-pattern':
            continue
        tid = external_id(technique, 'T')
        if not tid or tid in seen:
            continue
        seen.add(tid)
        retained_ids.update((rel["id"], technique["id"]))
        tactics = [p['phase_name'] for p in technique.get('kill_chain_phases', [])
                   if p.get('kill_chain_name') == 'mitre-attack']
        mappings.append({'id': tid, 'name': technique.get('name', tid),
                         'tactic': ', '.join(tactics), 'tactics': tactics,
                         'description': rel.get('description') or 'Direct group uses relationship in ATT&CK.',
                         'relationship_id': rel['id'], 'stix_id': technique['id'],
                         'url': f"https://attack.mitre.org/techniques/{tid.replace('.', '/')}/"})
    mappings.sort(key=lambda m: m['id'])
    aliases = list(dict.fromkeys(a for a in group.get('aliases', [])
                                 if a.casefold() != group['name'].casefold()))
    # Preserve canonical objects and all referenced identities/markings unchanged.
    pending = list(retained_ids)
    while pending:
        obj = lookup.get(pending.pop())
        if obj is None:
            continue
        for ref in stix_references(obj):
            if ref not in retained_ids and ref in lookup:
                retained_ids.add(ref)
                pending.append(ref)
    snapshot = [deepcopy(lookup[oid]) for oid in sorted(retained_ids) if oid in lookup]
    collection = next((o for o in objects if o.get('type') == 'x-mitre-collection'), {})
    return {'category': 'MITRE', 'title': f"MITRE ATT&CK — {group['name']} ({gid})",
            'url': f'https://attack.mitre.org/groups/{gid}/',
            'body': group.get('description', '') + '\nAlso known as: ' + ', '.join(aliases),
            'content_type': 'attack_stix', 'attack_group_id': gid,
            'attack_aliases': aliases, 'attack_mappings': mappings,
            'attack_modified': group.get('modified'),
            'attack_version': collection.get('x_mitre_version'),
            'attack_stix_objects': snapshot}


def apply_attack_reference(profile, sources):
    """Keep authoritative reference relationships distinct from model-reviewed claims."""
    entries = [(f'S{i}', s) for i, s in enumerate(sources, 1)
               if s.get('content_type') == 'attack_stix' and s.get('attack_group_id')]
    if not entries:
        profile['pipeline']['attack_mapping'] = 'No exact, unambiguous ATT&CK group reference available.'
        return profile
    sid, source = entries[0]
    mappings = source.get('attack_mappings', [])
    profile['mitre_ttps'] = [{**m, 'description': m['description'] + f' [{sid}]',
                             'provenance': 'MITRE direct group uses relationship', 'source_id': sid}
                            for m in mappings]
    profile['attack_reference'] = {'group_id': source['attack_group_id'], 'source_id': sid,
                                  'url': source['url'], 'modified': source.get('attack_modified'),
                                  'aliases': source.get('attack_aliases', []),
                                  'stix_objects': deepcopy(source.get('attack_stix_objects', [])),
                                  'attack_version': source.get('attack_version'),
                                  'lifecycle': {}}
    # Reference behaviors are displayed separately; never masquerade as reviewed claims.
    for field in LIFECYCLE:
        tactics = {field.replace('_', '-')} if field != 'final_goal' else {'exfiltration', 'impact'}
        rows = [m for m in mappings if tactics.intersection(m['tactics'])]
        if rows:
            profile['attack_reference']['lifecycle'][field] = [
                f"{m['id']} — {m['name']}: {m['description']} [{sid}]" for m in rows]
    profile['pipeline']['attack_mapping'] = (
        f"{len(mappings)} direct ATT&CK group mappings; reference behaviors are not a reconstructed campaign or model-reviewed claims.")
    return profile


def stix_references(value):
    """Collect explicit STIX reference properties, including nested marking refs."""
    refs = set()
    if isinstance(value, dict):
        for key, child in value.items():
            if key.endswith('_ref') and isinstance(child, str) and '--' in child:
                refs.add(child)
            elif key.endswith('_refs') and isinstance(child, list):
                refs.update(item for item in child if isinstance(item, str) and '--' in item)
            refs.update(stix_references(child))
    elif isinstance(value, list):
        for child in value:
            refs.update(stix_references(child))
    return refs
