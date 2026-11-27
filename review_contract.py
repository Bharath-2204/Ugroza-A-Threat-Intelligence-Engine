"""One response contract shared by reviewer prompts and local format validation."""
import json


class ReviewFormatError(ValueError):
    """A review is structurally incomplete; this says nothing about evidence quality."""


def review_schema(claim, require_field_check=True):
    assessment = claim.get('claim_type') == 'assessment'
    properties = {
        'claim_id': {'const': claim['claim_id']},
        'verdict': {'enum': ['supported', 'contradicted', 'insufficient_evidence']},
        'reason': {'type': 'string', 'minLength': 1, 'maxLength': 3000},
        'source_ids': {'type': 'array', 'items': {'type': 'string'}},
        'field_valid': {'type': 'boolean'},
        'field_reason': {'type': 'string', 'minLength': 1, 'maxLength': 3000},
        'assessment_valid': {'type': 'boolean' if assessment else ['boolean', 'null']},
    }
    supported_fields = []
    if require_field_check:
        supported_fields += ['field_valid', 'field_reason']
    if assessment:
        supported_fields += ['assessment_valid']
    schema = {'type': 'object', 'properties': properties,
              'required': ['claim_id', 'verdict', 'reason', 'source_ids']}
    if supported_fields:
        schema['allOf'] = [{'if': {'properties': {'verdict': {'const': 'supported'}}, 'required': ['verdict']},
                            'then': {'required': supported_fields}}]
    return schema


def validate_review_format(review, claim, require_field_check=True):
    from jsonschema import Draft202012Validator
    errors = sorted(Draft202012Validator(review_schema(claim, require_field_check)).iter_errors(review),
                    key=lambda error: str(list(error.path)))
    if errors:
        error = errors[0]
        field = '.'.join(str(p) for p in error.path) or 'review'
        # Do not include the full source/model response in diagnostics.
        if error.validator == 'required':
            missing = [key for key in error.validator_value if key not in error.instance]
            detail = 'missing required field(s): ' + ', '.join(missing)
        else:
            detail = f'invalid {field} ({error.validator})'
        raise ReviewFormatError(detail)


def reviewer_contract_text(claims):
    schema = {'type': 'object', 'required': ['reviews'], 'properties': {
        'reviews': {'type': 'array', 'minItems': len(claims), 'maxItems': len(claims),
                    'items': {'oneOf': [review_schema(claim) for claim in claims]}}}}
    examples = []
    for kind in ('reported', 'assessment'):
        claim = next((c for c in claims if c.get('claim_type', 'reported') == kind), None)
        if claim:
            examples.append({'example_for': kind, 'review': {
                'claim_id': claim['claim_id'], 'verdict': 'supported',
                'reason': 'Explain the evidence-based decision; this example does not establish support.',
                'source_ids': list(dict.fromkeys(e['source_id'] for e in claim['evidence'])),
                'field_valid': True, 'field_reason': 'Explain why the evidence fits the requested field.',
                'assessment_valid': True if kind == 'assessment' else None}})
    return ('\nREQUIRED RESPONSE CONTRACT (format only; independently judge the evidence):\n'
            + json.dumps({'schema': schema, 'examples': examples}, ensure_ascii=False)
            + '\nReturn every claim exactly once. For a supported assessment, assessment_valid must be '
            'the JSON boolean true only after approving the inference. Do not omit the field, use a string, '
            'or substitute a positive narrative for this explicit decision. If the inference is not '
            'established, return insufficient_evidence and assessment_valid=false.')
