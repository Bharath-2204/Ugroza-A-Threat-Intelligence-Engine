"""Known classification failures and valid nearby cases; all tests run offline."""
import json
from pathlib import Path
import unittest
from unittest.mock import Mock, patch

from claim_policy import (CATEGORY_POLICY_VERSION, category_issue, filter_categories,
                          primary_actor_name)
from intel_pipeline import consolidate, validate_reviews
from llm import generate_intel_profile


FIXTURE = json.loads((Path(__file__).parent / 'fixtures' /
                      'scattered_spider_misclassified_claims.json').read_text())


def claim(field, value, quote):
    return {'claim_id': 'C100', 'field': field, 'value': value,
            'evidence': [{'source_id': 'S1', 'quote': quote}]}


def review(cid, **updates):
    return {'claim_id': cid, 'verdict': 'supported', 'reason': 'The statement is in the source.',
            'source_ids': ['S1'], 'field_valid': True,
            'field_reason': 'The source establishes the assigned category.', **updates}


class CategoryTests(unittest.TestCase):
    def test_all_five_export_failures_are_excluded_with_reasons(self):
        rejected = []
        self.assertEqual(filter_categories(FIXTURE['claims'], FIXTURE['actor'], rejected), [])
        self.assertEqual({c['claim_id'] for c in rejected}, {'C1', 'C6', 'C19', 'C22', 'C24'})
        self.assertTrue(all(r['stage'] == 'field_validation' and r['reason'] for r in rejected))

    def test_reviewer_approval_cannot_override_known_category_failures(self):
        for bad in FIXTURE['claims']:
            with self.subTest(field=bad['field']):
                refs = [e['source_id'] for e in bad['evidence']]
                sources = [{'source_id': sid} for sid in refs]
                rejected = []
                checked = validate_reviews({'reviews': [review(bad['claim_id'], source_ids=refs)]},
                    [bad], sources, rejected=rejected, actor_name=FIXTURE['actor'], require_field_check=True)
                self.assertEqual(checked[0]['verdict'], 'insufficient_evidence')
                self.assertEqual(checked[0]['assessment_origin'], 'validator')
                self.assertEqual(consolidate([bad], checked, {})['claims'][0]['review']['verdict'], 'insufficient_evidence')

    def test_legitimate_adjacent_cases_are_preserved(self):
        valid = [
            claim('aliases', 'UNC3944', 'Scattered Spider is also known as UNC3944.'),
            claim('origin', 'Reportedly based in the United States', 'Operators were reportedly based in the United States.'),
            claim('reported_language', 'native English-speaking', 'A native English-speaking group.'),
            claim('initial_access', 'phishing and SIM swap attacks', 'The group used phishing and SIM swap attacks.'),
            claim('execution', 'Phishing led victims to run PowerShell commands', 'Phishing led victims to run PowerShell commands.'),
            claim('lateral_movement', 'Used management tooling to pivot between hosts', 'Operators used management tooling to pivot between hosts.'),
            claim('command_and_control', 'RaaS affiliate used HTTPS beaconing', 'The RaaS affiliate used HTTPS beaconing for command and control.'),
        ]
        for good in valid:
            with self.subTest(field=good['field']):
                self.assertIsNone(category_issue(good, FIXTURE['actor']))

    def test_primary_alias_check_uses_canonical_name_even_when_query_is_alias(self):
        sources = [{'content_type': 'attack_stix', 'attack_stix_objects': [
            {'type': 'intrusion-set', 'name': 'Scattered Spider'}]}]
        canonical = primary_actor_name('UNC3944', sources)
        self.assertEqual(canonical, 'Scattered Spider')
        self.assertIsNotNone(category_issue(claim('aliases', ' SCATTERED   SPIDER ', 'text'), canonical))
        self.assertIsNone(category_issue(claim('aliases', 'UNC3944', 'text'), canonical))

    def test_supported_reviews_require_explicit_field_assessment(self):
        good = claim('execution', 'Ran PowerShell commands', 'The group ran PowerShell commands.')
        for updates in [{'field_valid': False}, {'field_valid': None}, {'field_reason': ''}]:
            with self.subTest(updates=updates):
                with self.assertRaises(ValueError):
                    validate_reviews({'reviews': [review(good['claim_id'], **updates)]},
                        [good], [{'source_id': 'S1'}], require_field_check=True)

    def test_language_is_preserved_separately_from_origin(self):
        good = claim('reported_language', 'native English-speaking', 'A native English-speaking group.')
        profile = consolidate([good], [review(good['claim_id'])], {})
        self.assertEqual(profile['origin'], 'Unknown')
        self.assertEqual(profile['reported_language'], 'native English-speaking [S1]')

    def test_pipeline_reviews_remaining_valid_claims_without_extra_calls(self):
        bodies = {}
        for bad in FIXTURE['claims']:
            for evidence in bad['evidence']:
                bodies[evidence['source_id']] = bodies.get(evidence['source_id'], '') + '\n' + evidence['quote']
        sources = [{'title': 'Retained report', 'url': 'https://example.org/report',
                    'category': 'Vendor', 'body': bodies.get(f'S{i}', 'Unrelated retained text.')}
                   for i in range(1, 13)]
        sources[11]['body'] = 'Scattered Spider ran PowerShell commands.'
        good = claim('execution', 'Ran PowerShell commands', sources[11]['body'])
        good['evidence'][0]['source_id'] = 'S12'
        def response(payload):
            return {'stopReason': 'end_turn', 'output': {'message': {'content': [{'text': json.dumps(payload)}]}}}
        client = Mock()
        client.converse.side_effect = [response({'claims': [*FIXTURE['claims'], good]}),
            response({'reviews': [review('C6', source_ids=['S12'])]}), response({'claims': []})]
        with patch('llm.model_configuration', return_value=('extractor', 'reviewer')):
            profile = generate_intel_profile('Scattered Spider', sources, client=client)
        self.assertEqual(client.converse.call_count, 3)
        self.assertEqual(len(profile['field_validation_rejections']), 5)
        self.assertEqual(profile['pipeline']['category_policy_version'], CATEGORY_POLICY_VERSION)
        self.assertEqual(profile['origin'], 'Unknown')
        self.assertIn('PowerShell', profile['attack_lifecycle']['execution'])
        self.assertEqual(len(profile['claims']), 1)
        reviewer_input = json.loads(client.converse.call_args_list[1].kwargs['messages'][0]['content'][0]['text'])
        self.assertEqual([c['claim_id'] for c in reviewer_input['claims']], ['C6'])


if __name__ == '__main__':
    unittest.main()
