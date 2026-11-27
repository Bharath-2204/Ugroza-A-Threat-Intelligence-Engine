"""Coverage controls must alter actual work, while citations and budgets stay valid."""
from copy import deepcopy
import json
import tempfile
from pathlib import Path
import unittest
from unittest.mock import Mock, patch

from analysis_runs import SnapshotStore, run_research
from dossier_view import alias_entries, list_entries, split_list_value
from llm import generate_intel_profile
from research_coverage import coverage_plan, extraction_batches, review_context, split_source
from source_documents import select_and_enrich


def source(body, index=1):
    return {'source_id': f'S{index}', 'title': 'Example Actor technical report',
            'url': f'https://www.cisa.gov/report/{index}', 'category': 'Gov/Media', 'body': body}


def response(payload):
    return {'stopReason': 'end_turn', 'output': {'message': {'content': [{'text': json.dumps(payload)}]}},
            'usage': {'inputTokens': 100, 'outputTokens': 20}}


def candidate(value, sid='S1', cid='C1'):
    return {'claim_id': cid, 'field': 'known_malware_tools', 'value': value,
            'evidence': [{'source_id': sid, 'quote': f'Example Actor used {value}.'}]}


def reviewer(group):
    return {'reviews': [{'claim_id': c['claim_id'], 'verdict': 'supported',
                        'reason': 'Tool use is explicit.', 'source_ids': sorted({e['source_id'] for e in c['evidence']}),
                        'field_valid': True, 'field_reason': 'The named utility is a tool.'} for c in group]}


class ProfilePresentationTests(unittest.TestCase):
    def test_composite_alias_does_not_count_as_a_fifth_alias(self):
        aliases = ['Roasted 0ktapus', 'Octo Tempest', 'Storm-0875', 'UNC3944']
        profile = {'pipeline': {'canonical_actor': 'Scattered Spider'},
                   'attack_reference': {'source_id': 'S1', 'aliases': aliases},
                   'claims': [{'field': 'aliases', 'value': ', '.join(aliases),
                               'evidence': [{'source_id': 'S1'}],
                               'review': {'verdict': 'supported', 'assessment_origin': 'reviewer'}}]}
        entries = alias_entries(profile)
        self.assertEqual(len(entries), 4)
        self.assertTrue(all(len(e['provenance']) == 2 for e in entries))
        self.assertEqual({e['name'] for e in entries}, set(aliases))

    def test_sector_lists_are_split_and_deduplicated(self):
        profile = {'target_sectors': ['retail, financial, managed service provider (MSP) [S1]',
                                      'Retail, aviation [S2]']}
        entries = list_entries(profile, 'target_sectors')
        self.assertEqual(len(entries), 4)
        self.assertEqual(split_list_value('managed services (MSP, MSSP), retail'),
                         ['managed services (MSP, MSSP)', 'retail'])
        self.assertEqual(len(next(e for e in entries if e['name'].casefold() == 'retail')['provenance']), 2)


class CoverageTests(unittest.TestCase):
    def test_presets_scale_all_work_budgets(self):
        plans = [coverage_plan(name) for name in ['Focused', 'Balanced', 'Extended']]
        for key in ['max_results', 'max_sources', 'max_reports', 'total_chars', 'max_claims']:
            self.assertLess(plans[0][key], plans[1][key])
            self.assertLess(plans[1][key], plans[2][key])

    def test_fragments_preserve_late_document_text_and_global_ids(self):
        original = source('Example Actor ' + ('technical detail ' * 4000) + 'late evidence')
        plan = coverage_plan('Extended')
        fragments = split_source(original, plan['fragment_chars'])
        self.assertTrue(fragments[-1]['body'].endswith('late evidence'))
        for fragment in fragments:
            self.assertEqual(fragment['body'], original['body'][fragment['excerpt_start']:fragment['excerpt_end']])
        batches = extraction_batches([original, source('Example Actor second report.', 2)], plan)
        for batch in batches:
            self.assertEqual(len({s['source_id'] for s in batch}), len(batch))
            self.assertLessEqual(sum(len(s['body']) for s in batch), plan['extraction_chars'])

    def test_review_excerpts_keep_exact_late_quotes_and_all_source_ids(self):
        quote = 'Example Actor used ToolX.'
        sources = [source('context ' * 15000 + quote + ' ending', 1), source('Example Actor ' + 'other ' * 5000, 2)]
        context = review_context([candidate('ToolX')], sources, limit=10000)
        self.assertIn(quote, context[0]['body'])
        self.assertEqual([s['source_id'] for s in context], ['S1', 'S2'])
        self.assertLessEqual(sum(len(s['body']) for s in context), 10000)
        self.assertTrue(context[0]['review_excerpt'])

    def test_coverage_controls_selection_and_reports_skipped_candidates(self):
        hosts = ['www.cisa.gov', 'www.fbi.gov', 'www.crowdstrike.com', 'www.microsoft.com',
                 'www.ncsc.gov.uk', 'www.sentinelone.com', 'www.mandiant.com', 'www.ic3.gov',
                 'www.bleepingcomputer.com', 'www.thehackernews.com', 'www.welivesecurity.com', 'www.darkreading.com']
        sources = [{**source('Example Actor report body.', i), 'url': f'https://{host}/report/{i}'}
                   for i, host in enumerate(hosts * 6, 1)]
        counts = []
        for name in ['Focused', 'Balanced', 'Extended']:
            stats = {}
            with patch('source_documents.fetch_article', side_effect=ValueError('Offline fixture')):
                selected = select_and_enrich('Example Actor', sources, coverage=coverage_plan(name), stats=stats)
            counts.append(len(selected))
            self.assertEqual(stats['report_attempts'], coverage_plan(name)['report_attempt_budget'])
            self.assertEqual(stats['skipped'], len(sources) - len(selected))
            self.assertEqual(stats['retained'], len(selected))
        self.assertEqual(counts, [12, 24, 40])

    def test_multi_batch_claim_ids_are_unique_and_duplicates_merge_before_review(self):
        sources = [source('Example Actor used ToolX. ' * 500, 1),
                   source('Example Actor used ToolX. Example Actor used ToolY. ' * 250, 2)]
        plan = coverage_plan()
        plan.update(extraction_chars=13000, fragment_chars=13000)
        client = Mock()
        responses = [response({'claims': [candidate('ToolX')]}),
                     response({'claims': [candidate('ToolX', 'S2'), candidate('ToolY', 'S2', 'C2')]})]
        def invoke(**kwargs):
            if responses:
                return responses.pop(0)
            payload = json.loads(kwargs['messages'][0]['content'][0]['text'])
            return response(reviewer(payload['claims']))
        client.converse.side_effect = invoke
        with patch('llm.model_configuration', return_value=('extractor', 'reviewer')):
            profile = generate_intel_profile('Example Actor', sources, client=client, coverage=plan)
        self.assertEqual(profile['pipeline']['coverage']['extraction_batches_processed'], 2)
        self.assertEqual(profile['pipeline']['coverage']['duplicate_claims_merged'], 1)
        self.assertEqual(len(profile['claims']), 2)
        toolx = next(c for c in profile['claims'] if c['value'] == 'ToolX')
        self.assertEqual({e['source_id'] for e in toolx['evidence']}, {'S1', 'S2'})
        self.assertEqual(client.converse.call_count, 3)

    def test_batched_analysis_can_review_more_than_old_40_claim_ceiling(self):
        sources, extractions = [], []
        for batch in range(3):
            names = [f'Tool{index}' for index in range(batch * 20, (batch + 1) * 20)]
            body = ' '.join(f'Example Actor used {name}.' for name in names)
            sources.append(source(body, batch + 1))
            extractions.append(response({'claims': [candidate(name, f'S{batch + 1}', f'C{index + 1}')
                                                    for index, name in enumerate(names)]}))
        plan = coverage_plan('Balanced')
        plan.update(extraction_chars=700, fragment_chars=700)
        client = Mock()
        def invoke(**kwargs):
            if extractions:
                return extractions.pop(0)
            payload = json.loads(kwargs['messages'][0]['content'][0]['text'])
            return response(reviewer(payload['claims']))
        client.converse.side_effect = invoke
        with patch('llm.model_configuration', return_value=('extractor', 'reviewer')):
            profile = generate_intel_profile('Example Actor', sources, client=client, coverage=plan)
        self.assertEqual(len(profile['claims']), 60)
        self.assertEqual(len(profile['known_malware_tools']), 60)
        self.assertEqual(profile['pipeline']['coverage']['extraction_batches_processed'], 3)
        self.assertEqual(profile['pipeline']['coverage']['review_batches'], 5)
        self.assertEqual(profile['pipeline']['usage']['extraction']['inputTokens'], 300)
        self.assertEqual(profile['pipeline']['usage']['review']['inputTokens'], 500)
        from cti_exports import build_stix_export
        self.assertEqual(build_stix_export('Example Actor', profile, sources)['claim_count'], 60)

    def test_budget_stops_are_reported_instead_of_implying_full_processing(self):
        sources = [source('Example Actor used ToolX. ' * 500, 1), source('Example Actor later report. ' * 500, 2)]
        plan = coverage_plan()
        plan.update(extraction_chars=13000, fragment_chars=13000, max_claims=1)
        client = Mock()
        client.converse.side_effect = [response({'claims': [candidate('ToolX')]}),
                                       response(reviewer([candidate('ToolX')]))]
        with patch('llm.model_configuration', return_value=('extractor', 'reviewer')):
            profile = generate_intel_profile('Example Actor', sources, client=client, coverage=plan)
        stats = profile['pipeline']['coverage']
        self.assertTrue(stats['claim_budget_reached'])
        self.assertEqual(stats['source_ids_not_processed'], ['S2'])
        self.assertEqual(stats['extraction_batches_skipped'], 2)

    def test_research_passes_preset_to_collection_enrichment_and_analysis(self):
        settings = {'coverage': 'Balanced', 'enable_mitre': True, 'enable_vendors': True, 'enable_gov_media': True}
        collect = Mock(return_value=[source('Example Actor report')])
        def enrich(actor, sources, **kwargs):
            kwargs['stats'].update(discovered=1, retained=1, skipped=0)
            return sources
        analyze = Mock(return_value={'schema_version': 2, 'pipeline': {'source_count': 1, 'coverage': {}}})
        with tempfile.TemporaryDirectory() as directory:
            result = run_research('Example Actor', settings, {'coverage': 'Balanced'}, refresh=False,
                store=SnapshotStore(str(Path(directory) / 'snapshot.db')), collect=collect,
                enrich=enrich, analyze=analyze)
        self.assertEqual(collect.call_args.kwargs['max_results'], 10)
        self.assertNotIn('coverage', collect.call_args.kwargs)
        self.assertEqual(analyze.call_args.kwargs['coverage']['max_reports'], 6)
        self.assertEqual(result['profile']['pipeline']['coverage']['collection']['retained'], 1)


if __name__ == '__main__':
    unittest.main()
