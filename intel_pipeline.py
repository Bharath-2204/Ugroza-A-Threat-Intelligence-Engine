"""Evidence contracts and deterministic consolidation; no network or UI dependencies."""
import json
import re
from datetime import datetime, timezone

from claim_policy import category_issue
from evidence_text import match_retained_quote
from review_contract import ReviewFormatError, validate_review_format

LIFECYCLE = ('initial_access', 'execution', 'persistence', 'credential_access',
             'lateral_movement', 'defense_evasion', 'command_and_control', 'final_goal')
LIST_FIELDS = ('aliases', 'target_sectors', 'target_geographies', 'known_malware_tools')
FIELDS = (*LIST_FIELDS, 'origin', 'reported_language', 'motivation', 'recent_activity', *LIFECYCLE)
PROMPT_VERSION = 'extraction-review-v11'
MAX_CLAIMS = 40


def parse_object(raw, collection_key=None):
    """Parse JSON, allowing only explicit, stage-specific array envelopes.

    This normalizes packaging, never claim contents. Nested/mixed arrays, scalars,
    prose, and unknown shapes remain errors; downstream schema validation is required.
    """
    if collection_key not in (None, 'claims', 'reviews'):
        raise ValueError('Unknown model response stage.')
    text = raw.strip()
    if text.startswith('```'):
        text = re.sub(r'^```(?:json)?\s*', '', text)
        text = re.sub(r'\s*```$', '', text)
    value = json.loads(text)
    if isinstance(value, dict):
        return value
    if isinstance(value, list) and collection_key is not None:
        # Some models wrap the whole response object in a one-element array.
        if (len(value) == 1 and isinstance(value[0], dict)
                and set(value[0]) == {collection_key}
                and isinstance(value[0][collection_key], list)):
            return value[0]
        # Others return the requested records directly, omitting the outer key.
        required = ({'claim_id', 'field', 'value', 'evidence'}
                    if collection_key == 'claims'
                    else {'claim_id', 'verdict', 'reason', 'source_ids'})
        if all(isinstance(item, dict) and required.issubset(item) for item in value):
            return {collection_key: value}
    stage = f' for {collection_key}' if collection_key else ''
    raise ValueError(f'Model response{stage} has unsupported JSON structure '
                     f'({type(value).__name__}); expected an object'
                     + (' or an array of stage records.' if collection_key else '.'))


def require_text(value, label, limit=3000):
    if not isinstance(value, str) or not value.strip() or len(value) > limit:
        raise ValueError(f'{label} must be nonempty text (maximum {limit} characters).')
    return value.strip()


def prepare_sources(sources, max_chars=60000):
    """Keep source numbering stable; refuse oversized context rather than silently omit it."""
    prepared = []
    for index, source in enumerate(sources, 1):
        prepared.append({
            'source_id': f'S{index}',
            'title': require_text(source.get('title'), 'Source title'),
            'url': require_text(source.get('url'), 'Source URL'),
            'category': source.get('category', 'Unknown'),
            'body': require_text(source.get('body'), 'Source body', max_chars),
        })
    if not prepared:
        raise ValueError('At least one source is required.')
    if len(json.dumps(prepared, ensure_ascii=False)) > max_chars:
        raise ValueError('Source context exceeds the configured character budget. Reduce search depth.')
    return prepared


class EvidenceValidationError(ValueError):
    """A well-formed claim whose submitted evidence cannot be verified."""


def validate_claims(payload, sources, rejected=None):
    """Validate independently identifiable claims; quarantine malformed records.

    Standalone/export validation remains strict when rejected is omitted. Invalid
    envelopes, oversized batches and duplicate IDs still abort, because the batch
    cannot be safely identified. Never coerce or truncate a malformed claim value.
    """
    claims = payload.get('claims')
    if not isinstance(claims, list) or len(claims) > MAX_CLAIMS:
        raise ValueError(f'Extraction must contain a claims list of at most {MAX_CLAIMS} items.')
    source_map = {s['source_id']: s for s in sources}
    ids = set()
    validated = []

    def exclude(claim, index, reason, stage, cid=None):
        if rejected is None:
            raise ValueError(reason)
        raw = claim if isinstance(claim, dict) else {}
        value = raw.get('value')
        preview = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False)
        rejected.append({'claim_id': cid or f'item-{index}',
                         'field': raw.get('field') if isinstance(raw.get('field'), str) else '(invalid field)',
                         'value': preview[:300] + ('…' if len(preview) > 300 else ''),
                         'value_type': type(value).__name__, 'reason': reason,
                         'submitted_evidence': raw.get('evidence'), 'submitted_claim': claim,
                         'stage': stage, 'record_index': index})

    for index, claim in enumerate(claims, 1):
        try:
            if not isinstance(claim, dict):
                raise ValueError('Each claim must be an object.')
            cid = require_text(claim.get('claim_id'), 'Claim ID', 40)
        except ValueError as exc:
            exclude(claim, index, str(exc), 'claim_validation')
            continue
        if cid in ids:
            raise ValueError('Duplicate claim ID.')
        ids.add(cid)
        try:
            field = claim.get('field')
            if not isinstance(field, str) or field not in FIELDS:
                raise ValueError('Claim field must be a supported field name.')
            value = require_text(claim.get('value'), 'Claim value')
            kind = claim.get('claim_type', 'reported')
            if kind not in ('reported', 'assessment'):
                raise ValueError('claim_type must be reported or assessment.')
        except ValueError as exc:
            exclude(claim, index, str(exc), 'claim_validation', cid)
            continue
        try:
            evidence = _validate_evidence(cid, claim.get('evidence'), source_map)
        except EvidenceValidationError as exc:
            exclude(claim, index, str(exc), 'evidence_validation', cid)
            continue
        entry = {'claim_id': cid, 'field': field, 'value': value, 'evidence': evidence}
        if field == 'motivation' or 'claim_type' in claim:
            entry['claim_type'] = kind
            if kind == 'assessment':
                entry['assessment_reason'] = claim.get('assessment_reason')
        validated.append(entry)
    return validated


def _validate_evidence(cid, evidence, source_map):
    if not isinstance(evidence, list) or not evidence or len(evidence) > 10:
        raise EvidenceValidationError(f'{cid}: every claim needs 1–10 evidence references.')
    checked = []
    for item in evidence:
        if (not isinstance(item, dict) or not isinstance(item.get('source_id'), str)
                or item['source_id'] not in source_map):
            raise EvidenceValidationError(f'{cid}: unknown evidence source ID.')
        try:
            quote = require_text(item.get('quote'), 'Evidence quote')
        except ValueError as exc:
            raise EvidenceValidationError(f'{cid}: {exc}') from exc
        sid = item['source_id']
        original_sid = sid
        original_quote = quote
        matched = match_quote(source_map[sid]['body'], quote)
        if matched is None and len(' '.join(quote.split())) >= 80:
            # Recover only long quotations present in exactly one other source.
            # Never fuzzy-match/paraphrase or pick among ambiguous source matches.
            candidates = [(other_id, match_quote(source['body'], quote))
                          for other_id, source in source_map.items()]
            candidates = [(other_id, text) for other_id, text in candidates if text is not None]
            if len(candidates) == 1:
                sid, matched = candidates[0]
        if matched is None:
            raise EvidenceValidationError(
                f"{cid}: quote is not present in source {item['source_id']}; claim excluded.")
        if len(matched) > 3000:
            raise EvidenceValidationError(f'{cid}: original quotation exceeds the evidence length limit.')
        entry = {'source_id': sid, 'quote': matched}
        if sid != original_sid or matched != original_quote:
            entry['citation_correction'] = {'submitted_source_id': original_sid,
                                            'submitted_quote': original_quote,
                                            'method': 'source text match; inline Markdown links/code, typography and whitespace normalization only'}
        checked.append(entry)
    return checked


def match_quote(body, quote):
    """Compatibility wrapper for formatting-only matching with original text offsets."""
    return match_retained_quote(body, quote)


def validate_reviews(payload, claims, sources, rejected=None, *,
                     actor_name=None, require_field_check=False):
    """Quarantine invalid per-claim reviews when an audit list is supplied.

    Invalid or missing reviews become validator exclusions, never model approvals.
    Unknown/duplicate claim IDs still fail the response because identity is ambiguous.
    """
    reviews = payload.get('reviews')
    if not isinstance(reviews, list):
        raise ValueError('Review response must contain a reviews list.')
    claim_map = {c['claim_id']: c for c in claims}
    expected = set(claim_map)
    source_ids = {s['source_id'] for s in sources}
    found = set()
    checked = []

    def exclude(cid, reason, submitted, failure_kind="validation"):
        if rejected is None:
            raise ValueError(reason)
        rejected.append({'claim_id': cid, 'reason': reason,
                         'stage': 'review_validation', 'submitted_review': submitted, 'failure_kind': failure_kind})
        return {'claim_id': cid, 'verdict': 'invalid_review' if failure_kind == 'format' else 'insufficient_evidence',
                'reason': 'Excluded by Python review validation: ' + reason,
                'source_ids': [], 'assessment_origin': 'validator', 'failure_kind': failure_kind}

    for review in reviews:
        if not isinstance(review, dict):
            raise ValueError('Every review must be an object.')
        cid = review.get('claim_id')
        if not isinstance(cid, str) or cid not in expected or cid in found:
            raise ValueError('Review contains an unknown or duplicate claim ID.')
        found.add(cid)
        try:
            validate_review_format(review, claim_map[cid], require_field_check)
            verdict = review.get('verdict')
            if verdict not in ('supported', 'contradicted', 'insufficient_evidence'):
                raise ValueError('Invalid review verdict.')
            reason = require_text(review.get('reason'), 'Review reason')
            refs = review.get('source_ids')
            if (not isinstance(refs, list)
                    or any(not isinstance(sid, str) or sid not in source_ids for sid in refs)):
                raise ValueError('Review source_ids must be a list of existing source IDs.')
            # An abstention need not cite a source that does not exist. Positive or
            # contradictory judgments must still identify their supporting sources.
            if not refs and verdict != 'insufficient_evidence':
                raise ValueError('Supported/contradicted reviews must reference existing sources.')
            evidence_ids = {e['source_id'] for e in claim_map[cid]['evidence']}
            if verdict == 'supported' and not evidence_ids.issubset(set(refs)):
                raise ValueError('Supported reviews must assess all cited extraction sources.')
            if verdict == 'supported':
                issue = category_issue(claim_map[cid], actor_name)
                if issue:
                    raise ValueError(issue)
                if claim_map[cid].get('claim_type') == 'assessment' and review.get('assessment_valid') is not True:
                    raise ValueError('An assessed motivation requires explicit reviewer approval of the inference.')
                if require_field_check:
                    if review.get('field_valid') is not True:
                        raise ValueError('Supported review must explicitly confirm that the analytical field is correct.')
                    require_text(review.get('field_reason'), 'Field classification reason')
            checked_review = {'claim_id': cid, 'verdict': verdict,
                            'reason': reason, 'source_ids': refs,
                            'assessment_origin': 'reviewer'}
            if isinstance(review.get('assessment_valid'), bool):
                checked_review['assessment_valid'] = review['assessment_valid']
            if isinstance(review.get('field_valid'), bool):
                checked_review['field_valid'] = review['field_valid']
            if isinstance(review.get('field_reason'), str):
                checked_review['field_reason'] = review['field_reason']
            checked.append(checked_review)
        except ReviewFormatError as exc:
            checked.append(exclude(cid, str(exc), review, failure_kind='format'))
        except ValueError as exc:
            checked.append(exclude(cid, str(exc), review))
    for cid in claim_map:
        if cid not in found:
            checked.append(exclude(cid, 'Reviewer omitted this claim.', None, failure_kind='format'))
    return checked


def consolidate(claims, reviews, metadata):
    """Only supported claims enter the profile. All verdicts remain available for audit."""
    dossier = {field: [] for field in LIST_FIELDS}
    dossier.update(origin='Unknown', reported_language='Unknown', motivation='Unknown', mitre_ttps=[],
                   recent_activity='No model-reviewed claim extracted.',
                   attack_lifecycle={field: 'No model-reviewed claim extracted.'
                                     for field in LIFECYCLE})
    verdicts = {r['claim_id']: r for r in reviews}
    grouped = {}
    audit = []
    for claim in claims:
        review = verdicts[claim['claim_id']]
        audit.append({**claim, 'review': review})
        if review['verdict'] == 'supported':
            citation = ', '.join(dict.fromkeys(e['source_id'] for e in claim['evidence']))
            value = claim['value'] + (' (assessment)' if claim.get('claim_type') == 'assessment' else '')
            grouped.setdefault(claim['field'], []).append((value, citation))
    for field, values in grouped.items():
        cited = [f'{value} [{refs}]' for value, refs in values]
        if field in LIST_FIELDS:
            dossier[field] = list(dict.fromkeys(cited))
        elif field in LIFECYCLE:
            dossier['attack_lifecycle'][field] = '\n\n'.join(cited)
        else:
            dossier[field] = '\n\n'.join(cited)
    dossier.update(schema_version=2, claims=audit,
                   pipeline={**metadata, 'prompt_version': PROMPT_VERSION,
                             'generated_at': datetime.now(timezone.utc).isoformat(),
                             'evidence_scope': metadata.get('evidence_scope', 'Collected source text; primarily search snippets'),
                             'attack_mapping': 'ATT&CK reference lookup pending'})
    return dossier
