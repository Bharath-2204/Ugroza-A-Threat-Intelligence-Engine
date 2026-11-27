"""Offline contract and orchestration tests. No Streamlit server or AWS requests."""
import unittest
from unittest.mock import patch

from intel_pipeline import (consolidate, parse_object, prepare_sources,
                            validate_claims, validate_reviews)
from llm import PipelineError, generate_intel_profile


class EvidenceTests(unittest.TestCase):
    def setUp(self):
        self.sources = prepare_sources([{'title': 'Example report', 'url': 'https://example.org/report',
            'category': 'Vendor', 'body': 'Example Actor used ToolX in January 2025.'}])
        self.claim = {'claim_id': 'C1', 'field': 'known_malware_tools', 'value': 'ToolX',
                      'evidence': [{'source_id': 'S1', 'quote': 'Example Actor used ToolX'}]}
        self.review = {'claim_id': 'C1', 'verdict': 'supported',
                       'reason': 'The source explicitly attributes ToolX use to Example Actor.',
                       'source_ids': ['S1'], 'field_valid': True,
                       'field_reason': 'The cited text establishes this field.'}

    def test_stage_parser_accepts_only_unambiguous_array_envelopes(self):
        import json
        for key, item in [('claims', self.claim), ('reviews', self.review)]:
            for payload in [[item], [{key: [item]}], []]:
                parsed = parse_object(json.dumps(payload), collection_key=key)
                expected = [] if payload == [] else [item]
                self.assertEqual(parsed, {key: expected})
            fenced = '```json\n' + json.dumps([item]) + '\n```'
            self.assertEqual(parse_object(fenced, collection_key=key), {key: [item]})

    def test_stage_parser_rejects_wrong_stage_and_ambiguous_shapes(self):
        import json
        for payload in [[self.review], [[self.claim]], [self.claim, 'text'],
                        [{'claims': [], 'other': []}], None, 'text', 42]:
            with self.subTest(payload=payload):
                with self.assertRaises(ValueError):
                    parse_object(json.dumps(payload), collection_key='claims')
        with self.assertRaises(ValueError):
            parse_object('Here is JSON: {"claims": []}', collection_key='claims')

    def test_array_responses_flow_through_both_stages(self):
        from unittest.mock import Mock
        client = Mock()
        client.converse.side_effect = [self.response([self.claim]), self.response([self.review])]
        with patch('llm.model_configuration', return_value=('extractor', 'reviewer')):
            profile = generate_intel_profile('Example Actor', self.sources, client=client)
        self.assertEqual(profile['known_malware_tools'], ['ToolX [S1]'])
        self.assertEqual(client.converse.call_count, 2)

    def test_parsing_error_identifies_stage_without_returning_profile(self):
        from unittest.mock import Mock
        client = Mock()
        client.converse.return_value = self.response('unexpected scalar')
        with patch('llm.model_configuration', return_value=('extractor', 'reviewer')):
            with self.assertRaisesRegex(PipelineError, 'Claims response parsing failed'):
                generate_intel_profile('Example Actor', self.sources, client=client)
        self.assertEqual(client.converse.call_count, 1)

    def test_fabricated_or_unknown_evidence_is_rejected(self):
        for evidence in [{'source_id': 'S2', 'quote': 'Example Actor'},
                         {'source_id': 'S1', 'quote': 'Example Actor used ToolY'}]:
            claim = {**self.claim, 'evidence': [evidence]}
            with self.assertRaises(ValueError):
                validate_claims({'claims': [claim]}, self.sources)

    def test_bad_quote_is_quarantined_without_discarding_valid_claim(self):
        bad = {**self.claim, 'claim_id': 'C2', 'evidence': [
            {'source_id': 'S1', 'quote': 'Example Actor used ToolY'}]}
        rejected = []
        valid = validate_claims({'claims': [self.claim, bad]}, self.sources, rejected=rejected)
        self.assertEqual(valid, [self.claim])
        self.assertEqual(rejected[0]['claim_id'], 'C2')
        self.assertEqual(rejected[0]['stage'], 'evidence_validation')

    def test_quarantine_does_not_hide_structural_errors(self):
        with self.assertRaises(ValueError):
            validate_claims({'claims': [self.claim, self.claim]}, self.sources, rejected=[])

    def test_whitespace_is_allowed_but_paraphrasing_is_not(self):
        wrapped = {**self.claim, 'evidence': [
            {'source_id': 'S1', 'quote': 'Example Actor\nused ToolX'}]}
        self.assertEqual(len(validate_claims({'claims': [wrapped]}, self.sources)), 1)
        rejected = []
        missing = {**self.claim, 'evidence': [
            {'source_id': 'S1', 'quote': 'Example Actor ... ToolX'}]}
        self.assertEqual(validate_claims({'claims': [missing]}, self.sources, rejected=rejected), [])
        self.assertEqual(len(rejected), 1)

    def test_pipeline_reviews_only_valid_claims_and_retains_rejections(self):
        import json
        from unittest.mock import Mock
        bad = {**self.claim, 'claim_id': 'C2', 'evidence': [
            {'source_id': 'S1', 'quote': 'This quote was invented.'}]}
        client = Mock()
        client.converse.side_effect = [self.response({'claims': [self.claim, bad]}),
                                       self.response({'reviews': [self.review]})]
        with patch('llm.model_configuration', return_value=('extractor', 'reviewer')):
            profile = generate_intel_profile('Example Actor', self.sources, client=client)
        request = json.loads(client.converse.call_args_list[1].kwargs['messages'][0]['content'][0]['text'])
        self.assertEqual(request['claims'], [self.claim])
        self.assertEqual(profile['known_malware_tools'], ['ToolX [S1]'])
        self.assertEqual(profile['validation_rejections'][0]['claim_id'], 'B1:C2')
        self.assertEqual(profile['pipeline']['validation_rejection_count'], 1)

    def test_all_invalid_claims_skip_review_and_produce_empty_profile(self):
        from unittest.mock import Mock
        bad = {**self.claim, 'evidence': [{'source_id': 'S99', 'quote': 'Unknown source'}]}
        client = Mock()
        client.converse.return_value = self.response({'claims': [bad]})
        with patch('llm.model_configuration', return_value=('extractor', 'reviewer')):
            profile = generate_intel_profile('Example Actor', self.sources, client=client)
        self.assertEqual(client.converse.call_count, 1)
        self.assertEqual(profile['known_malware_tools'], [])
        self.assertEqual(profile['claims'], [])
        self.assertEqual(len(profile['validation_rejections']), 1)

    def test_reviews_must_cover_every_claim_exactly_once(self):
        for reviews in [[], [self.review, self.review], [{**self.review, 'claim_id': 'C2'}]]:
            with self.assertRaises(ValueError):
                validate_reviews({'reviews': reviews}, [self.claim], self.sources)

    def test_invalid_review_citation_excludes_only_affected_claim(self):
        second = {**self.claim, 'claim_id': 'C2'}
        rejected = []
        reviews = validate_reviews({'reviews': [self.review,
            {**self.review, 'claim_id': 'C2', 'source_ids': ['S999']}]},
            [self.claim, second], self.sources, rejected=rejected)
        self.assertEqual(reviews[0]['verdict'], 'supported')
        self.assertEqual(reviews[1]['verdict'], 'insufficient_evidence')
        self.assertEqual(reviews[1]['assessment_origin'], 'validator')
        self.assertEqual(rejected[0]['submitted_review']['source_ids'], ['S999'])
        profile = consolidate([self.claim, second], reviews, {})
        self.assertEqual(profile['known_malware_tools'], ['ToolX [S1]'])

    def test_review_abstention_can_have_no_sources(self):
        review = {**self.review, 'verdict': 'insufficient_evidence', 'source_ids': []}
        checked = validate_reviews({'reviews': [review]}, [self.claim], self.sources)
        self.assertEqual(checked[0]['assessment_origin'], 'reviewer')
        for verdict in ('supported', 'contradicted'):
            with self.assertRaises(ValueError):
                validate_reviews({'reviews': [{**review, 'verdict': verdict}]},
                                 [self.claim], self.sources)

    def test_missing_review_is_validator_exclusion(self):
        rejected = []
        reviews = validate_reviews({'reviews': []}, [self.claim], self.sources, rejected=rejected)
        self.assertEqual(reviews[0]['verdict'], 'invalid_review')
        self.assertEqual(reviews[0]['assessment_origin'], 'validator')
        self.assertIsNone(rejected[0]['submitted_review'])

    def test_unknown_or_duplicate_claim_ids_still_abort_in_tolerant_mode(self):
        for reviews in [[{**self.review, 'claim_id': 'C999'}], [self.review, self.review]]:
            with self.assertRaises(ValueError):
                validate_reviews({'reviews': reviews}, [self.claim], self.sources, rejected=[])

    def test_pipeline_retains_invalid_review_audit_without_approving_claim(self):
        from unittest.mock import Mock
        for refs in [[], ['S999'], ['Source #1'], None]:
            client = Mock()
            client.converse.side_effect = [self.response({'claims': [self.claim]}),
                self.response({'reviews': [{**self.review, 'source_ids': refs}]})]
            with patch('llm.model_configuration', return_value=('extractor', 'reviewer')):
                profile = generate_intel_profile('Example Actor', self.sources, client=client)
            self.assertEqual(profile['known_malware_tools'], [])
            self.assertEqual(profile['pipeline']['review_validation_rejection_count'], 1)
            self.assertEqual(len(profile['review_validation_rejections']), 1)
            self.assertEqual(client.converse.call_count, 3 if refs is None else 2)

    def test_only_supported_claims_enter_profile(self):
        for verdict in ('supported', 'contradicted', 'insufficient_evidence'):
            review = {**self.review, 'verdict': verdict}
            profile = consolidate([self.claim], [review], {})
            self.assertEqual(bool(profile['known_malware_tools']), verdict == 'supported')
            self.assertEqual(profile['claims'][0]['review']['verdict'], verdict)
        self.assertEqual(profile['mitre_ttps'], [])

    def test_invalid_types_and_oversized_context_fail_closed(self):
        with self.assertRaises(ValueError):
            parse_object('[]')
        with self.assertRaises(ValueError):
            validate_claims({'claims': [{**self.claim, 'value': 42}]}, self.sources)
        with self.assertRaises(ValueError):
            prepare_sources(self.sources, max_chars=10)

    def response(self, payload, stop='end_turn'):
        import json
        return {'stopReason': stop, 'output': {'message': {'content': [{'text': json.dumps(payload)}]}},
                'usage': {'inputTokens': 100, 'outputTokens': 20}}

    def test_two_models_receive_original_sources(self):
        from unittest.mock import Mock
        client = Mock()
        client.converse.side_effect = [self.response({'claims': [self.claim]}),
                                       self.response({'reviews': [self.review]})]
        with patch('llm.model_configuration', return_value=('extractor', 'reviewer')):
            profile = generate_intel_profile('Example Actor', self.sources, client=client)
        self.assertEqual(profile['known_malware_tools'], ['ToolX [S1]'])
        self.assertEqual([c.kwargs['modelId'] for c in client.converse.call_args_list],
                         ['extractor', 'reviewer'])
        import json
        reviewer_input = json.loads(client.converse.call_args_list[1].kwargs['messages'][0]['content'][0]['text'])
        self.assertEqual(reviewer_input['sources'], self.sources)

    def test_failed_review_does_not_return_partial_profile(self):
        from unittest.mock import Mock
        for second in [self.response({'reviews': 'invalid'}),
                       self.response({'reviews': [self.review]}, stop='max_tokens')]:
            client = Mock()
            client.converse.side_effect = [self.response({'claims': [self.claim]}), second]
            with patch('llm.model_configuration', return_value=('extractor', 'reviewer')):
                with self.assertRaises(PipelineError):
                    generate_intel_profile('Example Actor', self.sources, client=client)

    def test_no_claims_skips_unnecessary_review_call(self):
        from unittest.mock import Mock
        client = Mock()
        client.converse.return_value = self.response({'claims': []})
        with patch('llm.model_configuration', return_value=('extractor', 'reviewer')):
            result = generate_intel_profile('Unknown actor', self.sources, client=client)
        self.assertEqual(client.converse.call_count, 1)
        self.assertEqual(result['pipeline']['review_status'], 'no_claims_to_review')


if __name__ == '__main__':
    unittest.main()
