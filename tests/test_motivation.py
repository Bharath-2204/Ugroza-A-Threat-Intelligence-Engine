"""Missing-motivation recovery must preserve evidence, inference labels, and review."""
import json
import unittest
from unittest.mock import Mock, patch

from claim_policy import category_issue
from cti_exports import build_stix_export
from intel_pipeline import validate_claims, validate_reviews
from llm import generate_intel_profile
from motivation import motivation_context
from research_coverage import coverage_plan


BODY = 'Example Actor monetized its access to victims through extortion for payment.'


def sources(body=BODY):
    return [{'title': 'Example Actor report', 'url': 'https://example.org/report',
             'category': 'Vendor', 'body': body}]


def assessed(quote=BODY):
    return {'claim_id': 'M1', 'field': 'motivation', 'value': 'Financial gain',
            'claim_type': 'assessment',
            'assessment_reason': 'Monetizing access through payment extortion supports a financial objective.',
            'evidence': [{'source_id': 'S1', 'quote': quote}]}


def response(payload):
    return {'stopReason': 'end_turn', 'output': {'message': {'content': [{'text': json.dumps(payload)}]}},
            'usage': {'inputTokens': 100, 'outputTokens': 20}}


def approved(cid='C1', **changes):
    return {'claim_id': cid, 'verdict': 'supported', 'reason': 'The actor monetized access for payment.',
            'source_ids': ['S1'], 'field_valid': True,
            'field_reason': 'Monetization supports a financial motive, labeled as an assessment.',
            'assessment_valid': True, **changes}


class MotivationTests(unittest.TestCase):
    def run_profile(self, output, body=BODY):
        client = Mock()
        client.converse.side_effect = output
        with patch('llm.model_configuration', return_value=('extractor', 'reviewer')):
            profile = generate_intel_profile('Example Actor', sources(body), client=client)
        return profile, client

    def test_missing_motive_gets_one_targeted_pass_and_independent_review(self):
        profile, client = self.run_profile([
            response({'claims': []}), response({'claims': [assessed()]}),
            response({'reviews': [approved()]})])
        self.assertEqual(client.converse.call_count, 3)
        self.assertEqual(profile['motivation'], 'Financial gain (assessment) [S1]')
        self.assertEqual(profile['origin'], 'Unknown')
        self.assertEqual(profile['claims'][0]['claim_type'], 'assessment')
        self.assertEqual(profile['pipeline']['motivation_check']['status'], 'reviewed')
        self.assertEqual(profile['pipeline']['motivation_check']['supported_count'], 1)
        self.assertEqual(profile['pipeline']['usage']['extraction']['inputTokens'], 200)
        self.assertEqual(profile['pipeline']['usage']['review']['inputTokens'], 100)

    def test_initial_assessment_can_be_supported_without_followup(self):
        profile, client = self.run_profile([response({'claims': [assessed()]}),
                                           response({'reviews': [approved()]})])
        self.assertEqual(client.converse.call_count, 2)
        self.assertEqual(profile['pipeline']['motivation_check']['status'], 'already_supported')
        self.assertIn('(assessment)', profile['motivation'])

    def test_direct_reported_motive_remains_a_reported_finding(self):
        body = 'Example Actor is financially motivated.'
        direct = {**assessed(body), 'claim_type': 'reported'}
        direct.pop('assessment_reason')
        profile, client = self.run_profile([response({'claims': [direct]}),
                                           response({'reviews': [approved()]})], body)
        self.assertEqual(profile['motivation'], 'Financial gain [S1]')
        self.assertEqual(profile['claims'][0]['claim_type'], 'reported')
        self.assertEqual(client.converse.call_count, 2)

    def test_reviewer_must_explicitly_approve_assessment(self):
        for flag in [False, None]:
            output = [response({'claims': []}), response({'claims': [assessed()]}),
                      response({'reviews': [approved(assessment_valid=flag)]})]
            if flag is None:
                output.append(response({'reviews': [approved(assessment_valid=None)]}))
            profile, client = self.run_profile(output)
            self.assertEqual(profile['motivation'], 'Unknown')
            expected = 'not_supported_after_review' if flag is False else 'review_format_error'
            self.assertEqual(profile['pipeline']['motivation_check']['status'], expected)
            self.assertEqual(client.converse.call_count, 3 if flag is False else 4)

    def test_no_relevant_evidence_means_no_followup_or_autofill(self):
        for body in ['Example Actor stole data.', 'Example Actor used ransomware.',
                     'Example Actor targeted cryptocurrency companies in the financial sector.']:
            profile, client = self.run_profile([response({'claims': []})], body)
            self.assertEqual(profile['motivation'], 'Unknown')
            self.assertEqual(profile['pipeline']['motivation_check']['status'], 'no_relevant_evidence_windows')
            self.assertEqual(client.converse.call_count, 1)

    def test_behavior_based_motive_cannot_be_mislabeled_as_reported_fact(self):
        claim = assessed()
        claim['claim_type'] = 'reported'
        self.assertIn('must be labeled assessment', category_issue(claim))

    def test_assessment_without_rationale_or_with_irrelevant_evidence_is_rejected(self):
        for changes in [{'assessment_reason': ''}, {'value': 'Espionage'},
                        {'evidence': [{'source_id': 'S1', 'quote': 'Example Actor used ransomware.'}]}]:
            self.assertIsNotNone(category_issue({**assessed(), **changes}))
        negated = assessed('Example Actor is not financially motivated.')
        self.assertIsNotNone(category_issue(negated))

    def test_fabricated_target_quote_does_not_bypass_validation(self):
        profile, client = self.run_profile([response({'claims': []}),
            response({'claims': [assessed('Example Actor demanded one million dollars.')]})])
        self.assertEqual(profile['motivation'], 'Unknown')
        self.assertEqual(client.converse.call_count, 2)
        self.assertEqual(profile['pipeline']['motivation_check']['status'], 'no_valid_candidate')
        self.assertTrue(profile['validation_rejections'])

    def test_excerpts_find_late_monetization_and_remain_bounded(self):
        prepared = [{**sources()[0], 'source_id': 'S1', 'body': 'Other context. ' * 5000 + BODY}]
        context = motivation_context(prepared)
        self.assertIn(BODY, context[0]['body'])
        self.assertTrue(context[0]['motivation_excerpt'])
        self.assertLessEqual(sum(len(s['body']) for s in context), 12000)

    def test_optional_motivation_failure_preserves_other_reviewed_findings(self):
        body = 'Example Actor used ToolX. ' + BODY
        tool = {'claim_id': 'C1', 'field': 'known_malware_tools', 'value': 'ToolX',
                'evidence': [{'source_id': 'S1', 'quote': 'Example Actor used ToolX.'}]}
        profile, client = self.run_profile([response({'claims': [tool]}),
            response({'reviews': [approved()]}), RuntimeError('private provider diagnostics')], body)
        self.assertEqual(profile['known_malware_tools'], ['ToolX [S1]'])
        self.assertEqual(profile['motivation'], 'Unknown')
        self.assertEqual(profile['pipeline']['motivation_check']['status'], 'followup_failed')
        self.assertNotIn('private provider diagnostics', json.dumps(profile))
        self.assertEqual(client.converse.call_count, 3)

    def test_monetization_evidence_reserves_one_claim_slot_for_missing_motive(self):
        body = 'Example Actor used ToolX. Example Actor used ToolY. ' + BODY
        tools = [{'claim_id': f'C{i}', 'field': 'known_malware_tools', 'value': name,
                  'evidence': [{'source_id': 'S1', 'quote': f'Example Actor used {name}.'}]}
                 for i, name in enumerate(['ToolX', 'ToolY'], 1)]
        client = Mock()
        client.converse.side_effect = [response({'claims': tools}), response({'reviews': [approved()]}),
            response({'claims': [assessed()]}), response({'reviews': [approved('C3')]})]
        plan = coverage_plan()
        plan['max_claims'] = 2
        with patch('llm.model_configuration', return_value=('extractor', 'reviewer')):
            profile = generate_intel_profile('Example Actor', sources(body), client=client, coverage=plan)
        self.assertEqual(len(profile['claims']), 2)
        self.assertIn('Financial gain (assessment)', profile['motivation'])
        self.assertEqual(profile['pipeline']['coverage']['reserved_motivation_slots'], 1)

    def test_stix_preserves_assessment_label_and_reason(self):
        profile, _ = self.run_profile([response({'claims': []}), response({'claims': [assessed()]}),
                                      response({'reviews': [approved()]})])
        bundle = json.loads(build_stix_export('Example Actor', profile, sources())['json'])
        note = next(o for o in bundle['objects'] if o['type'] == 'note')
        self.assertIn('Claim type: assessment', note['content'])
        self.assertIn(assessed()['assessment_reason'], note['content'])
        self.assertFalse(any(o['type'] == 'indicator' for o in bundle['objects']))


if __name__ == '__main__':
    unittest.main()
