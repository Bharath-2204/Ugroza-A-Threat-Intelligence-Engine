"""Locate monetary-motive evidence for a bounded model assessment, never autofill it."""
import re

DIRECT_FINANCIAL = re.compile(
    r'\b(?:financially[- ]motivated|financial (?:gain|motivat\w*|motive\w*)|'
    r'profit[- ](?:motivated|driven|seeking)|monetary (?:motivat\w*|gain)|'
    r'for (?:profit|money)|(?:make|making|earn|earning) money|economic gain)\b', re.I)
MONETIZATION = re.compile(
    r'\b(?:monetiz\w*|monetis\w*|extort\w*|cryptocurrenc\w* theft|ransom (?:payments?|demands?)|'
    r'demand\w*[^.\n]{0,60}ransom|(?:steal\w*|stole|theft of)[^.\n]{0,60}(?:cryptocurrenc\w*|money|funds))\b', re.I)
NEGATED_FINANCIAL = re.compile(
    r'\b(?:not|never|neither)\s+(?:primarily\s+)?financially[- ]motivated|'
    r'\bno evidence of (?:a |any )?financial (?:motive|motivation|gain)', re.I)


def is_financial_value(value):
    return bool(re.search(r'\b(?:financial\w*|profit\w*|monetary|money|economic gain)\b', value, re.I))


def motivation_issue(claim):
    kind = claim.get('claim_type', 'reported')
    evidence = ' '.join(e.get('quote', '') for e in claim.get('evidence', []))
    if kind == 'assessment':
        if claim.get('field') != 'motivation':
            return 'Assessed claims are currently supported only for motivation.'
        reason = claim.get('assessment_reason')
        if not isinstance(reason, str) or not reason.strip() or len(reason) > 3000:
            return 'A motivation assessment requires an explicit evidence-to-motive explanation.'
        if not is_financial_value(claim.get('value', '')):
            return 'Behavior-based assessments currently support financial motivation only; other motives require direct reporting.'
    if claim.get('field') != 'motivation' or not is_financial_value(claim.get('value', '')):
        return None
    if NEGATED_FINANCIAL.search(evidence):
        return 'The cited evidence explicitly disputes financial motivation; do not assert it as supported.'
    if kind == 'assessment':
        if not (DIRECT_FINANCIAL.search(evidence) or MONETIZATION.search(evidence)):
            return 'Financial motivation assessment needs cited monetization/extortion evidence; theft or ransomware mentions alone are insufficient.'
    elif not DIRECT_FINANCIAL.search(evidence):
        return 'Financial motivation inferred from behavior must be labeled assessment with an explanation, not directly reported fact.'
    return None


def motivation_context(sources, max_sources=6, max_chars=12000):
    """Find source windows for targeted extraction; keywords alone never approve a claim."""
    ranked = []
    for source in sources:
        body = source['body']
        matches = list(DIRECT_FINANCIAL.finditer(body)) or list(MONETIZATION.finditer(body))
        if not matches:
            continue
        spans = [(0, min(300, len(body)))]
        for match in matches[:2]:
            spans.append((max(0, match.start() - 350), min(len(body), match.end() + 350)))
        merged = []
        for start, end in sorted(spans):
            if merged and start <= merged[-1][1]:
                merged[-1] = (merged[-1][0], max(end, merged[-1][1]))
            else:
                merged.append((start, end))
        text = '\n[... omitted source text ...]\n'.join(body[a:b] for a, b in merged)
        ranked.append((0 if DIRECT_FINANCIAL.search(body) else 1,
                       {**source, 'body': text, 'motivation_excerpt': len(text) < len(body)}))
    output, chars = [], 0
    for _, source in sorted(ranked, key=lambda item: item[0]):
        if len(output) >= max_sources or chars + len(source['body']) > max_chars:
            continue
        output.append(source)
        chars += len(source['body'])
    return output


def motivation_status_message(audit):
    messages = {
        'no_relevant_evidence_windows': 'No direct motive or monetization evidence was identified in the retained text.',
        'no_valid_candidate': 'A targeted motivation check produced no valid evidence-backed finding.',
        'review_format_error': 'The model review was incomplete or malformed. Motivation could not be finalized; this is not a finding that evidence is absent.',
        'not_supported_after_review': 'The targeted motivation finding did not pass independent review.',
        'claim_budget_reached': 'The claim budget prevented the targeted motivation check.',
        'followup_failed': 'The targeted motivation check could not be completed; other validated findings were retained.',
    }
    return messages.get(audit.get('status'), 'No supported motivation finding is available in this analysis.')
