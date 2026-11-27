"""One malformed extractor record must not discard unrelated evidence-valid claims."""
from copy import deepcopy
import json
import unittest
from unittest.mock import Mock, patch

from intel_pipeline import validate_claims
from llm import generate_intel_profile


SOURCE = {'source_id': 'S1', 'title': 'Example Actor report', 'url': 'https://example.org/report',
          'category': 'Vendor', 'body': 'Example Actor used ToolX.'}
CLAIM = {'claim_id': 'C1', 'field': 'known_malware_tools', 'value': 'ToolX',
         'evidence': [{'source_id': 'S1', 'quote': SOURCE['body']}]}


def response(value):
    return {'stopReason': 'end_turn', 'output': {'message': {'content': [{'text': json.dumps(value)}]}}}


class MalformedClaimTests(unittest.TestCase):
    def test_invalid_values_are_quarantined_individually_and_preserved(self):
        for value in [None, '', '   ', [], ['ToolY'], {}, 42, True, 'x' * 3001]:
            with self.subTest(value_type=type(value).__name__):
                bad = {**CLAIM, 'claim_id': 'C2', 'value': value}
                rejected = []
                checked = validate_claims({'claims': [CLAIM, bad]}, [SOURCE], rejected=rejected)
                self.assertEqual(checked, [CLAIM])
                self.assertEqual(rejected[0]['stage'], 'claim_validation')
                self.assertEqual(rejected[0]['submitted_claim']['value'], value)
                self.assertEqual(rejected[0]['value_type'], type(value).__name__)
                self.assertLessEqual(len(rejected[0]['value']), 301)

    def test_invalid_fields_types_ids_and_records_do_not_discard_valid_siblings(self):
        for bad in [None, 'text', {**CLAIM, 'claim_id': None},
                    {**CLAIM, 'claim_id': 'C2', 'field': []},
                    {**CLAIM, 'claim_id': 'C2', 'claim_type': 'invalid'}]:
            rejected = []
            checked = validate_claims({'claims': [bad, CLAIM]}, [SOURCE], rejected=rejected)
            self.assertEqual(checked, [CLAIM])
            self.assertEqual(len(rejected), 1)
            self.assertEqual(rejected[0]['submitted_claim'], bad)

    def test_strict_export_validation_still_rejects_bad_values(self):
        with self.assertRaises(ValueError):
            validate_claims({'claims': [{**CLAIM, 'value': None}]}, [SOURCE])

    def test_duplicate_id_and_invalid_batch_still_fail_closed(self):
        for payload in [{'claims': [CLAIM, CLAIM]}, {'claims': None}, {'claims': [CLAIM] * 41}]:
            with self.assertRaises(ValueError):
                validate_claims(payload, [SOURCE], rejected=[])

    def test_original_extractor_response_is_not_mutated(self):
        payload = {'claims': [CLAIM, {**CLAIM, 'claim_id': 'C2', 'value': None}]}
        original = deepcopy(payload)
        validate_claims(payload, [SOURCE], rejected=[])
        self.assertEqual(payload, original)

    def test_pipeline_continues_with_valid_claim_without_extra_model_requests(self):
        client = Mock()
        client.converse.side_effect = [response({'claims': [
            CLAIM, {**CLAIM, 'claim_id': 'C2', 'value': None}]}), response({'reviews': [{
                'claim_id': 'C1', 'verdict': 'supported', 'reason': 'Tool use is explicit.',
                'source_ids': ['S1'], 'field_valid': True,
                'field_reason': 'The actor used the named tool.'}]})]
        with patch('llm.model_configuration', return_value=('extractor', 'reviewer')):
            profile = generate_intel_profile('Example Actor', [SOURCE], client=client)
        self.assertEqual(profile['known_malware_tools'], ['ToolX [S1]'])
        self.assertEqual(profile['validation_rejections'][0]['stage'], 'claim_validation')
        self.assertIsNone(profile['validation_rejections'][0]['submitted_claim']['value'])
        self.assertEqual(client.converse.call_count, 2)
        request = json.loads(client.converse.call_args_list[1].kwargs['messages'][0]['content'][0]['text'])
        self.assertEqual(len(request['claims']), 1)
        self.assertEqual(request['claims'][0]['value'], 'ToolX')

    def test_all_malformed_claims_produce_audited_empty_profile_without_review(self):
        client = Mock()
        client.converse.return_value = response({'claims': [{**CLAIM, 'value': []}]})
        with patch('llm.model_configuration', return_value=('extractor', 'reviewer')):
            profile = generate_intel_profile('Example Actor', [SOURCE], client=client)
        self.assertEqual(profile['claims'], [])
        self.assertEqual(profile['known_malware_tools'], [])
        self.assertEqual(profile['validation_rejections'][0]['stage'], 'claim_validation')
        self.assertEqual(client.converse.call_count, 1)


if __name__ == '__main__':
    unittest.main()
