"""Offline STIX 2.1 and Navigator exports from retained evidence; no API calls."""
from copy import deepcopy
from datetime import datetime, timezone
import json
from pathlib import Path
import re
from urllib.parse import urlsplit
from uuid import uuid4

from claim_policy import primary_actor_name
from intel_pipeline import validate_claims, validate_reviews
from mitre_reference import active, external_id, stix_references


class ExportError(ValueError):
    """An export cannot be produced safely from this dossier."""


DISCLAIMER = ('Draft Ugroza research; model-supported claims have not been approved by a human. '
              'MITRE reference relationships are attributed to MITRE and are not independent '
              'corroboration, observations in your environment, or detection coverage.')


def export_filename(actor, kind):
    slug = re.sub(r'[^a-z0-9]+', '-', actor.casefold()).strip('-')[:64] or 'actor'
    if kind not in ('stix', 'navigator'):
        raise ExportError('Unknown export format.')
    return f'{slug}-{kind}.json'


def _source_map(profile, sources):
    if profile.get('schema_version') != 2:
        raise ExportError('Legacy dossier: re-analyze the actor before exporting.')
    if profile.get('pipeline', {}).get('source_count', len(sources)) != len(sources):
        raise ExportError('Saved source count does not match this dossier. Re-analyze before export.')
    return {f'S{i}': source for i, source in enumerate(sources, 1)}


def _supported_claims(profile, source_map, actor_name):
    sources = [{'source_id': sid, **{k: v for k, v in src.items() if k != 'source_id'}}
               for sid, src in source_map.items()]
    canonical_actor = primary_actor_name(actor_name, list(source_map.values()))
    claims = []
    ids = set()
    for claim in profile.get('claims', []):
        review = claim.get('review', {})
        if review.get('verdict') != 'supported' or review.get('assessment_origin') == 'validator':
            continue
        if review.get('assessment_origin') != 'reviewer':
            raise ExportError('Saved supported claims lack model-review provenance. Re-analyze before export.')
        try:
            validated = validate_claims({'claims': [claim]}, sources)[0]
            # Export must not silently repair evidence a second time.
            before = [(e.get('source_id'), e.get('quote')) for e in claim.get('evidence', [])]
            after = [(e['source_id'], e['quote']) for e in validated['evidence']]
            if before != after:
                raise ValueError('Saved evidence requires correction.')
            validate_reviews({'reviews': [review]}, [validated], sources,
                             actor_name=canonical_actor, require_field_check=True)
            if validated['claim_id'] in ids:
                raise ValueError('Duplicate supported claim ID.')
            ids.add(validated['claim_id'])
        except (ValueError, KeyError, TypeError, IndexError) as exc:
            raise ExportError(f"Supported claim {claim.get('claim_id', '?')} failed evidence/field validation: {exc} Re-analyze before export.") from exc
        claims.append(claim)
    return claims


def _reference(profile, source_map):
    reference = profile.get('attack_reference', {})
    if not reference:
        return [], None, []
    objects = reference.get('stix_objects', [])
    if not objects:
        raise ExportError('Saved dossier lacks original ATT&CK STIX objects. Re-analyze to enable reference exports.')
    source = source_map.get(reference.get('source_id'), {})
    if (source.get('content_type') != 'attack_stix'
            or source.get('attack_group_id') != reference.get('group_id')
            or source.get('attack_stix_objects') != objects):
        raise ExportError('ATT&CK snapshot does not match the retained source.')
    index = {}
    allowed = {'intrusion-set', 'attack-pattern', 'relationship', 'identity',
               'marking-definition', 'extension-definition'}
    for obj in objects:
        if not isinstance(obj, dict) or obj.get('type') not in allowed:
            raise ExportError('ATT&CK snapshot contains an unsupported object type.')
        oid = obj.get('id')
        if not isinstance(oid, str) or oid in index:
            raise ExportError('ATT&CK snapshot contains invalid or duplicate IDs.')
        if obj.get('type') != 'marking-definition' and obj.get('spec_version') != '2.1':
            raise ExportError('ATT&CK snapshot must use STIX 2.1. Re-analyze with the updated collector.')
        index[oid] = obj
    groups = [o for o in objects if o['type'] == 'intrusion-set' and active(o)
              and external_id(o, 'G') == reference.get('group_id')]
    if len(groups) != 1:
        raise ExportError('ATT&CK snapshot must contain exactly one matching active group.')
    group = groups[0]
    rows = []
    for obj in objects:
        if stix_references(obj) - index.keys():
            raise ExportError('ATT&CK snapshot has missing referenced objects; re-analyze before export.')
        if obj['type'] != 'relationship':
            continue
        target = index.get(obj.get('target_ref'), {})
        if (not active(obj) or obj.get('relationship_type') != 'uses'
                or obj.get('source_ref') != group['id']
                or target.get('type') != 'attack-pattern' or not active(target)):
            raise ExportError('Snapshot includes a relationship outside the active group-technique scope.')
        tid = external_id(target, 'T')
        if not re.fullmatch(r'T\d{4}(?:\.\d{3})?', tid):
            raise ExportError('ATT&CK technique is missing a valid external ID.')
        rows.append({'technique_id': tid, 'technique': target, 'relationship': obj})
    return deepcopy(objects), group, rows


def _validate_bundle(bundle):
    try:
        import stix2
        from stix2validator import ValidationOptions, validate_instance
    except ImportError as exc:
        raise ExportError('Install requirements.txt to enable STIX validation.') from exc
    known = {'intrusion-set', 'attack-pattern', 'relationship', 'identity',
             'marking-definition', 'extension-definition', 'note', 'grouping'}
    index = {o['id']: o for o in bundle['objects']}
    if len(index) != len(bundle['objects']):
        raise ExportError('STIX bundle contains duplicate object IDs.')
    try:
        for obj in bundle['objects']:
            if obj.get('type') not in known:
                raise ExportError('Unknown STIX object type in export.')
            # Custom MITRE properties are preserved only on known STIX object types.
            stix2.parse(obj, allow_custom=True, version='2.1')
            missing = stix_references(obj) - index.keys()
            if missing:
                raise ExportError('STIX export contains dangling object references.')
        result = validate_instance(bundle, ValidationOptions(version='2.1', enforce_refs=True))
    except ExportError:
        raise
    except Exception as exc:
        raise ExportError(f'STIX validation failed ({type(exc).__name__}).') from exc
    if not result.is_valid:
        raise ExportError('STIX standards validation failed: ' + '; '.join(str(e) for e in result.errors[:3]))
    return [str(w) for w in result.warnings]


def build_stix_export(actor, profile, sources):
    """Return JSON plus validation metadata. No report publication or IOC inference."""
    source_map = _source_map(profile, sources)
    claims = _supported_claims(profile, source_map, actor)
    canonical, group, rows = _reference(profile, source_map)
    if not claims and not canonical:
        raise ExportError('No supported claims or retained ATT&CK objects are available for export.')
    now = datetime.now(timezone.utc).isoformat(timespec='milliseconds').replace('+00:00', 'Z')
    producer_id = f'identity--{uuid4()}'
    producer = {'type': 'identity', 'spec_version': '2.1', 'id': producer_id,
                'created': now, 'modified': now, 'name': 'Ugroza research tool',
                'identity_class': 'system', 'description': 'Producer of draft automated research; not a human analyst.'}
    objects = [*canonical, producer]
    if group:
        actor_id = group['id']
    else:
        actor_id = f'intrusion-set--{uuid4()}'
        objects.append({'type': 'intrusion-set', 'spec_version': '2.1', 'id': actor_id,
                        'created': now, 'modified': now, 'created_by_ref': producer_id,
                        'name': actor.strip(), 'description': 'Research subject supplied by the user. ' + DISCLAIMER})
    for claim in claims:
        evidence = claim['evidence']
        cited_ids = list(dict.fromkeys([e['source_id'] for e in evidence] + claim['review']['source_ids']))
        refs = []
        for sid in cited_ids:
            source = source_map[sid]
            url = source.get('url', '')
            if urlsplit(url).scheme not in ('https', 'http') or not urlsplit(url).netloc:
                raise ExportError('A cited source lacks a usable HTTP(S) URL.')
            refs.append({'source_name': 'Ugroza source ' + sid, 'url': url,
                         'description': source.get('title', 'Retained public source')})
        quotes = '\n'.join(f"[{e['source_id']}] {e['quote']}" for e in evidence)
        pipeline = profile.get('pipeline', {})
        content = (f"{DISCLAIMER}\n\nClaim {claim['claim_id']} ({claim['field']}): {claim['value']}\n\n"
                   f"Claim type: {claim.get('claim_type', 'reported')}\n"
                   f"Assessment rationale: {claim.get('assessment_reason', 'Not applicable: reported finding')}\n\n"
                   f"Retained evidence:\n{quotes}\n\nAutomated review: {claim['review']['reason']}\n"
                   f"Field assessment: {claim['review'].get('field_reason', 'not recorded')}\n"
                   f"Field policy: {pipeline.get('category_policy_version', 'not recorded')}\n"
                   f"Review scope: {pipeline.get('review_scope', 'Retained source text')}\n"
                   f"Dossier generated: {pipeline.get('generated_at', 'unknown')}\n"
                   f"Extractor: {pipeline.get('extractor_model', 'unknown')}\n"
                   f"Reviewer: {pipeline.get('reviewer_model', 'unknown')}\n"
                   f"Prompt: {pipeline.get('prompt_version', 'unknown')}")
        objects.append({'type': 'note', 'spec_version': '2.1', 'id': f'note--{uuid4()}',
                        'created': now, 'modified': now, 'created_by_ref': producer_id,
                        'abstract': f"Model-supported {claim['field']} claim {claim['claim_id']}",
                        'content': content, 'object_refs': [actor_id],
                        'external_references': refs, 'labels': ['ugroza-draft', 'automated-review']})
    grouping = {'type': 'grouping', 'spec_version': '2.1', 'id': f'grouping--{uuid4()}',
                'created': now, 'modified': now, 'created_by_ref': producer_id,
                'name': f'Ugroza draft research: {actor.strip()}', 'context': 'suspicious-activity',
                'description': DISCLAIMER, 'labels': ['ugroza-draft'],
                'object_refs': [o['id'] for o in objects if o['type'] not in ('identity', 'marking-definition')]}
    objects.append(grouping)
    bundle = {'type': 'bundle', 'id': f'bundle--{uuid4()}', 'objects': objects}
    warnings = _validate_bundle(bundle)
    return {'json': json.dumps(bundle, ensure_ascii=False, indent=2),
            'filename': export_filename(actor, 'stix'), 'object_count': len(objects),
            'claim_count': len(claims), 'technique_count': len({r['technique_id'] for r in rows}),
            'warnings': warnings}


def validate_navigator_layer(layer):
    try:
        from jsonschema import Draft202012Validator, FormatChecker
    except ImportError as exc:
        raise ExportError('Install requirements.txt to enable Navigator validation.') from exc
    schema_path = Path(__file__).parent / 'schemas' / 'navigator-layer.schema.json'
    schema = json.loads(schema_path.read_text())
    errors = list(Draft202012Validator(schema, format_checker=FormatChecker()).iter_errors(layer))
    if errors:
        raise ExportError('Navigator layer validation failed: ' + errors[0].message)
    ids = [entry['techniqueID'] for entry in layer['techniques']]
    if len(ids) != len(set(ids)):
        raise ExportError('Navigator layer contains duplicate technique entries.')


def build_navigator_export(actor, profile, sources):
    source_map = _source_map(profile, sources)
    _, _, rows = _reference(profile, source_map)
    if not rows:
        raise ExportError('Navigator export requires direct ATT&CK group-technique relationships. Re-analyze with MITRE enabled.')
    reference = profile['attack_reference']
    # Group by external ID, preserving all reference procedure descriptions.
    entries = {}
    for row in rows:
        tid, rel = row['technique_id'], row['relationship']
        entry = entries.setdefault(tid, {
            'techniqueID': tid, 'color': '#4b7bec', 'enabled': True, 'comment': '',
            'links': [{'label': 'ATT&CK technique', 'url': f"https://attack.mitre.org/techniques/{tid.replace('.', '/')}/"},
                      {'label': 'ATT&CK group', 'url': reference['url']}],
            'metadata': [{'name': 'Provenance', 'value': 'MITRE ATT&CK direct group uses relationship'},
                         {'name': 'Source', 'value': reference['source_id']}]})
        entry['comment'] += rel.get('description', 'Direct group uses relationship.') + '\n'
        entry['metadata'].append({'name': 'Relationship ID', 'value': rel['id']})
    versions = {'navigator': '5.2.0', 'layer': '4.5'}
    attack_version = reference.get('attack_version')
    if isinstance(attack_version, str) and re.fullmatch(r'\d+(?:\.\d+)?', attack_version):
        versions['attack'] = attack_version
    layer = {'name': f'{actor.strip()} — ATT&CK reference', 'versions': versions,
             'domain': 'enterprise-attack', 'description': DISCLAIMER,
             'techniques': [entries[tid] for tid in sorted(entries)],
             'legendItems': [{'label': 'Reported group use in ATT&CK; not detection coverage or confidence', 'color': '#4b7bec'}],
             'metadata': [{'name': 'Dossier generated', 'value': str(profile.get('pipeline', {}).get('generated_at', 'unknown'))},
                          {'name': 'Scope', 'value': 'Direct reference relationships only; no numerical confidence scores'}]}
    validate_navigator_layer(layer)
    return {'json': json.dumps(layer, ensure_ascii=False, indent=2),
            'filename': export_filename(actor, 'navigator'), 'technique_count': len(entries),
            'warnings': [] if 'attack' in versions else ['ATT&CK release unavailable; Navigator will use its current release.']}
