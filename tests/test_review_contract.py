"""Regressions for person-to-group attribution and omitted reviewer approval fields."""
from copy import deepcopy
import json
import unittest
from unittest.mock import Mock, patch

from claim_policy import category_issue
from cti_exports import ExportError, build_stix_export
from intel_pipeline import consolidate, validate_reviews
from llm import ModelStoppedError, generate_intel_profile, review_claim_batch
from motivation import motivation_status_message
from review_contract import ReviewFormatError, reviewer_contract_text, validate_review_format


ORIGIN_QUOTE = ('A dual United States and Estonian citizen has been extradited to the U.S. '
                'to face charges alleging he was a member of the Scattered Spider hacking collective.')
MONEY_QUOTE = 'The group used ransomware for financial gain.'


def origin_claim(quote=ORIGIN_QUOTE, value='United States and Estonia'):
    return {'claim_id': 'C1', 'field': 'origin', 'value': value,
            'evidence': [{'source_id': 'S1', 'quote': quote}]}


def motive_claim():
    return {'claim_id': 'C1', 'field': 'motivation', 'value': 'Financial gain',
            'claim_type': 'assessment', 'assessment_reason': 'Payment-oriented ransomware use establishes a financial objective.',
            'evidence': [{'source_id': 'S1', 'quote': MONEY_QUOTE}]}


def review(with_flag=False, **updates):
    value = {'claim_id': 'C1', 'verdict': 'supported', 'reason': 'The evidence establishes a financial objective.',
             'source_ids': ['S1'], 'field_valid': True, 'field_reason': 'Actor-linked financial gain supports assessed motivation.'}
    if with_flag:
        value['assessment_valid'] = True
    value.update(updates)
    return value


def source(body=MONEY_QUOTE):
    return {'source_id': 'S1', 'title': 'Scattered Spider report', 'url': 'https://example.org/report',
            'category': 'Vendor', 'body': body}


def response(payload):
    return {'stopReason': 'end_turn', 'output': {'message': {'content': [{'text': json.dumps(payload)}]}},
            'usage': {'inputTokens': 100, 'outputTokens': 20}}


class GroupOriginTests(unittest.TestCase):
    def test_actual_dual_citizenship_case_is_not_group_origin(self):
        self.assertIn('Individual citizenship', category_issue(origin_claim(), 'Scattered Spider'))
        rejected = []
        checked = validate_reviews({'reviews': [review()]}, [origin_claim()], [source(ORIGIN_QUOTE)],
            rejected=rejected, actor_name='Scattered Spider', require_field_check=True)
        self.assertEqual(checked[0]['assessment_origin'], 'validator')
        self.assertNotEqual(checked[0]['verdict'], 'supported')

    def test_arrest_residence_and_extradition_locations_do_not_establish_group_origin(self):
        for quote in ['A suspect was arrested in Spain.', 'One member was a resident of Estonia.',
                      'A 22-year-old was extradited to the United States.',
                      'The nationality of one alleged member was British.']:
            self.assertIsNotNone(category_issue(origin_claim(quote), 'Scattered Spider'))

    def test_explicit_group_base_remains_valid_even_in_an_arrest_report(self):
        for quote in ['A suspect was arrested. The group is based in Estonia.',
                      'A citizen was charged. The collective operates from Estonia.',
                      'A suspect was arrested. Scattered Spider is Estonia-based.',
                      'An Estonia-based group had a member arrested.']:
            with self.subTest(quote=quote):
                self.assertIsNone(category_issue(origin_claim(quote, 'Estonia'), 'Scattered Spider'))
        self.assertIsNone(category_issue(origin_claim('The National Cyber Centre reported that the group is Estonia-based.', 'Estonia')))

    def test_stix_cannot_export_old_supported_citizenship_as_group_origin(self):
        bad = origin_claim()
        approved = {**review(), 'assessment_origin': 'reviewer'}
        profile = consolidate([bad], [approved], {'source_count': 1})
        with self.assertRaises(ExportError):
            build_stix_export('Scattered Spider', profile, [source(ORIGIN_QUOTE)])


class ReviewContractTests(unittest.TestCase):
    def test_prompt_example_and_validator_share_assessment_contract(self):
        text = reviewer_contract_text([motive_claim()])
        contract, _ = json.JSONDecoder().raw_decode(text[text.index('{'):])
        example = contract['examples'][0]['review']
        self.assertIs(example['assessment_valid'], True)
        validate_review_format(example, motive_claim())
        from jsonschema import Draft202012Validator
        Draft202012Validator(contract['schema']).validate({'reviews': [example]})

    def test_missing_flag_is_a_format_error_not_evidence_rejection(self):
        with self.assertRaises(ReviewFormatError):
            validate_review_format(review(), motive_claim())
        checked = validate_reviews({'reviews': [review()]}, [motive_claim()], [source()], rejected=[],
                                   require_field_check=True)
        self.assertEqual(checked[0]['verdict'], 'invalid_review')
        self.assertEqual(checked[0]['failure_kind'], 'format')
        self.assertIn('not a finding that evidence is absent', motivation_status_message({'status': 'review_format_error'}))

    def test_missing_flag_is_repaired_by_reviewer_once_and_audited(self):
        client = Mock()
        client.converse.side_effect = [response({'reviews': [review()]}), response({'reviews': [review(True)]})]
        checked, audit, usage, stats = review_claim_batch(client, 'reviewer', 'Scattered Spider', 'Scattered Spider',
                                                         [motive_claim()], [source()], [source()])
        self.assertEqual(checked[0]['verdict'], 'supported')
        self.assertIs(checked[0]['assessment_valid'], True)
        self.assertTrue(audit[0]['resolved'])
        self.assertEqual(stats['requests'], 2)
        self.assertEqual(usage['inputTokens'], 200)
        self.assertEqual(client.converse.call_count, 2)

    def test_explicit_negative_assessment_is_never_repaired_into_approval(self):
        client = Mock()
        client.converse.return_value = response({'reviews': [review(True, assessment_valid=False)]})
        checked, _, _, stats = review_claim_batch(client, 'reviewer', 'Actor', 'Actor',
                                                 [motive_claim()], [source()], [source()])
        self.assertNotEqual(checked[0]['verdict'], 'supported')
        self.assertEqual(client.converse.call_count, 1)
        self.assertEqual(stats['format_repair_requests'], 0)

    def test_repeated_missing_flag_stays_invalid_and_retry_is_bounded(self):
        client = Mock()
        client.converse.return_value = response({'reviews': [review()]})
        checked, audit, _, stats = review_claim_batch(client, 'reviewer', 'Actor', 'Actor',
                                                     [motive_claim()], [source()], [source()])
        self.assertEqual(checked[0]['verdict'], 'invalid_review')
        self.assertEqual(client.converse.call_count, 2)
        self.assertFalse(any(r.get('resolved') for r in audit))

    def test_pipeline_recovers_the_observed_approved_but_missing_flag_case(self):
        client = Mock()
        client.converse.side_effect = [response({'claims': []}), response({'claims': [motive_claim()]}),
                                       response({'reviews': [review()]}), response({'reviews': [review(True)]})]
        with patch('llm.model_configuration', return_value=('extractor', 'reviewer')):
            profile = generate_intel_profile('Scattered Spider', [source()], client=client)
        self.assertEqual(profile['motivation'], 'Financial gain (assessment) [S1]')
        self.assertEqual(profile['pipeline']['motivation_check']['supported_count'], 1)
        self.assertEqual(profile['pipeline']['review_validation_rejection_count'], 0)
        self.assertEqual(profile['pipeline']['motivation_check']['review_calls'], 2)
        self.assertTrue(profile['pipeline']['review_format_repairs'][0]['repaired_claim_ids'])


class OutputLimitRecoveryTests(unittest.TestCase):
    def stopped(self, reason='max_tokens'):
        result = response({'reviews': [review(True)]})
        result['stopReason'] = reason
        return result

    def run_batch(self, client, claims=None):
        return review_claim_batch(client, 'reviewer', 'Actor', 'Actor',
                                  claims or [motive_claim()], [source()], [source()])

    def test_output_limit_splits_claims_and_counts_discarded_usage(self):
        claims = [motive_claim(), {**motive_claim(), 'claim_id': 'C2'}]
        client = Mock()
        client.converse.side_effect = [self.stopped(), response({'reviews': [review(True)]}),
                                      response({'reviews': [review(True, claim_id='C2')]})]
        checked, _, usage, stats = self.run_batch(client, claims)
        self.assertEqual([r['claim_id'] for r in checked], ['C1', 'C2'])
        self.assertTrue(all(r['verdict'] == 'supported' for r in checked))
        self.assertEqual(usage['outputTokens'], 60)
        self.assertEqual(stats['requests'], 3)
        self.assertEqual(stats['output_limit_recoveries'], 1)
        for call, claim_id in zip(client.converse.call_args_list[1:], ['C1', 'C2']):
            payload = json.loads(call.kwargs['messages'][0]['content'][0]['text'])
            self.assertEqual([c['claim_id'] for c in payload['claims']], [claim_id])
            self.assertEqual(payload['sources'], [source()])

    def test_single_claim_retries_once_and_uses_fresh_negative_verdict(self):
        client = Mock()
        client.converse.side_effect = [self.stopped(), response({'reviews': [
            review(True, verdict='insufficient_evidence', assessment_valid=False)]})]
        checked, _, _, stats = self.run_batch(client)
        self.assertNotEqual(checked[0]['verdict'], 'supported')
        self.assertEqual(stats['requests'], 2)

    def test_repeated_truncation_is_bounded_and_never_salvaged(self):
        client = Mock()
        client.converse.return_value = self.stopped()
        with self.assertRaisesRegex(ModelStoppedError, 'max_tokens'):
            self.run_batch(client)
        self.assertEqual(client.converse.call_count, 2)

    def test_filter_and_other_stop_reasons_are_not_retried(self):
        for reason in ['content_filtered', 'guardrail_intervened', 'tool_use', 'stop_sequence']:
            with self.subTest(reason=reason):
                client = Mock()
                client.converse.return_value = self.stopped(reason)
                with self.assertRaisesRegex(ModelStoppedError, reason):
                    self.run_batch(client)
                self.assertEqual(client.converse.call_count, 1)


if __name__ == '__main__':
    unittest.main()
