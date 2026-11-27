"""Coordinated collection and model-work budgets for analyst-selected coverage."""
from copy import deepcopy

COVERAGE_VERSION = 'research-coverage-v2'
PRESETS = {
    'Focused': dict(max_results=5, max_sources=12, max_reports=3, per_host=3,
                    report_chars=12000, total_chars=48000, max_claims=60, max_extraction_batches=4),
    'Balanced': dict(max_results=10, max_sources=24, max_reports=6, per_host=5,
                     report_chars=20000, total_chars=120000, max_claims=120, max_extraction_batches=12),
    'Extended': dict(max_results=20, max_sources=40, max_reports=10, per_host=8,
                     report_chars=30000, total_chars=240000, max_claims=240, max_extraction_batches=24),
}


def coverage_plan(name='Focused'):
    if name not in PRESETS:
        raise ValueError('Unknown research coverage preset.')
    return {'name': name, 'version': COVERAGE_VERSION, **deepcopy(PRESETS[name]),
            'report_attempt_budget': min(PRESETS[name]['max_sources'], PRESETS[name]['max_reports'] * 2),
            'claims_per_batch': 20, 'review_batch_size': 12, 'extraction_chars': 24000,
            'fragment_chars': 18000, 'review_chars': 50000}


def split_source(source, limit=18000, overlap=300):
    """Split retained text without rewriting it; preserve global source IDs."""
    body = source['body']
    if len(body) <= limit:
        return [source]
    chunks = []
    start = 0
    while start < len(body):
        end = min(start + limit, len(body))
        if end < len(body):
            boundary = body.rfind(' ', start + limit // 2, end)
            if boundary > start:
                end = boundary
        chunks.append({**source, 'body': body[start:end], 'excerpt_start': start,
                       'excerpt_end': end, 'source_text_chars': len(body)})
        if end == len(body):
            break
        start = end - overlap
    return chunks


def extraction_batches(sources, plan):
    batches, current, chars = [], [], 0
    for source in sources:
        for fragment in split_source(source, plan['fragment_chars']):
            repeated = any(s['source_id'] == fragment['source_id'] for s in current)
            if current and (repeated or chars + len(fragment['body']) > plan['extraction_chars']):
                batches.append(current)
                current, chars = [], 0
            current.append(fragment)
            chars += len(fragment['body'])
    if current:
        batches.append(current)
    return batches


def review_context(claims, sources, limit=50000):
    """Bound review context; keep cited quotes with surrounding text and actor context.

    All retained sources are represented; long text is explicitly excerpted. This
    is not a claim that every complete report was checked for contradictions.
    """
    requested = {}
    for claim in claims:
        for evidence in claim['evidence']:
            requested.setdefault(evidence['source_id'], []).append(evidence['quote'])
    output = []
    # Short contexts can be reviewed whole, preserving compatibility and full coverage.
    if sum(len(s['body']) for s in sources) <= limit:
        return sources
    per_source = max(300, min(600, limit // max(1, len(sources)) // 2))
    for source in sources:
        body = source['body']
        spans = [(0, min(per_source, len(body)))]
        for quote in requested.get(source['source_id'], []):
            start = body.find(quote)
            if start < 0:
                raise ValueError('Reviewed quote must match retained source text exactly.')
            spans.append((max(0, start - 250), min(len(body), start + len(quote) + 250)))
        merged = []
        for start, end in sorted(spans):
            if merged and start <= merged[-1][1]:
                merged[-1] = (merged[-1][0], max(end, merged[-1][1]))
            else:
                merged.append((start, end))
        text = '\n[... omitted source text ...]\n'.join(body[a:b] for a, b in merged)
        output.append({**source, 'body': text, 'review_excerpt': len(text) < len(body),
                       'source_text_chars': len(body)})
    if sum(len(s['body']) for s in output) > limit:
        raise ValueError('Review evidence exceeds the batch budget; reduce the review batch size.')
    return output
