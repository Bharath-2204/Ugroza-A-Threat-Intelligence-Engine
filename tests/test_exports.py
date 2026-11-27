"""Export correctness and fail-closed tests; no server, AWS, or report fetching."""
from copy import deepcopy
import json
import unittest
from unittest.mock import patch

import stix2

from cti_exports import (ExportError, build_navigator_export, build_stix_export,
                         export_filename, validate_navigator_layer)
from intel_pipeline import consolidate
from mitre_reference import apply_attack_reference, build_group_source


def fixture():
    created = '2026-10-01T00:00:00.000Z'
    identity = stix2.Identity(name='Reference publisher', identity_class='organization',
                              created=created, modified=created)
    marking = stix2.MarkingDefinition(definition_type='statement',
                                      definition={'statement': 'Reference attribution retained.'})
    group = stix2.IntrusionSet(name='Example Actor', aliases=['Example Alias'],
        created=created, modified=created, created_by_ref=identity.id,
        object_marking_refs=[marking.id],
        external_references=[{'source_name': 'mitre-attack', 'external_id': 'G9999',
                              'url': 'https://attack.mitre.org/groups/G9999/'}])
    technique = stix2.AttackPattern(name='PowerShell', created=created, modified=created,
        created_by_ref=identity.id, object_marking_refs=[marking.id],
        kill_chain_phases=[{'kill_chain_name': 'mitre-attack', 'phase_name': 'execution'}],
        external_references=[{'source_name': 'mitre-attack', 'external_id': 'T1059.001',
                              'url': 'https://attack.mitre.org/techniques/T1059/001/'}],
        x_mitre_domains=['enterprise-attack'], allow_custom=True)
    relationship = stix2.Relationship(relationship_type='uses', source_ref=group.id,
        target_ref=technique.id, description='Example Actor used PowerShell.',
        created=created, modified=created, created_by_ref=identity.id,
        object_marking_refs=[marking.id])
    objects = [json.loads(o.serialize()) for o in [identity, marking, group, technique, relationship]]
    objects.append({'type': 'x-mitre-collection', 'x_mitre_version': '18.0'})
    source = build_group_source('Example Actor', objects)
    # The body is the retained evidence; this isn't an assertion of real-world activity.
    source['body'] = 'Example Actor used PowerShell.'
    claim = {'claim_id': 'C1', 'field': 'execution', 'value': 'Used PowerShell.',
             'evidence': [{'source_id': 'S1', 'quote': source['body']}]}
    review = {'claim_id': 'C1', 'verdict': 'supported', 'reason': 'Explicitly stated in S1.',
              'source_ids': ['S1'], 'assessment_origin': 'reviewer',
              'field_valid': True, 'field_reason': 'Running PowerShell establishes execution.'}
    profile = consolidate([claim], [review], {'source_count': 1})
    apply_attack_reference(profile, [source])
    return profile, [source], objects


class ExportTests(unittest.TestCase):
    def test_stix_preserves_canonical_objects_and_closed_references(self):
        profile, sources, original = fixture()
        before = deepcopy((profile, sources))
        artifact = build_stix_export('Example Actor', profile, sources)
        bundle = json.loads(artifact['json'])
        index = {o['id']: o for o in bundle['objects']}
        for obj in original:
            if obj['type'] != 'x-mitre-collection':
                self.assertEqual(index[obj['id']], obj)
        self.assertEqual(len([o for o in index.values() if o['type'] == 'intrusion-set']), 1)
        self.assertEqual(len([o for o in index.values() if o['type'] == 'note']), 1)
        self.assertTrue(any(o['type'] == 'grouping' for o in index.values()))
        self.assertFalse(any(o['type'] in ('report', 'indicator', 'sighting', 'observed-data') for o in index.values()))
        self.assertEqual((profile, sources), before)
        self.assertEqual(artifact['claim_count'], 1)

    def test_stix_excludes_rejected_and_validator_claims(self):
        profile, sources, _ = fixture()
        bad = deepcopy(profile['claims'][0])
        bad['claim_id'] = 'C2'
        bad['value'] = 'REJECTED_SENTINEL'
        bad['review']['verdict'] = 'contradicted'
        profile['claims'].append(bad)
        excluded = deepcopy(bad)
        excluded['claim_id'] = 'C3'
        excluded['value'] = 'VALIDATOR_SENTINEL'
        excluded['review'].update(verdict='supported', assessment_origin='validator')
        profile['claims'].append(excluded)
        output = build_stix_export('Example Actor', profile, sources)['json']
        self.assertNotIn('REJECTED_SENTINEL', output)
        self.assertNotIn('VALIDATOR_SENTINEL', output)
        self.assertIn('Retained evidence', output)
        self.assertIn('https://attack.mitre.org/groups/G9999/', output)

    def test_corrupted_supported_evidence_blocks_export(self):
        profile, sources, _ = fixture()
        profile['claims'][0]['evidence'][0]['quote'] = 'Fabricated quote'
        with self.assertRaises(ExportError):
            build_stix_export('Example Actor', profile, sources)

    def test_supported_claim_without_review_provenance_is_blocked(self):
        profile, sources, _ = fixture()
        del profile['claims'][0]['review']['assessment_origin']
        with self.assertRaisesRegex(ExportError, 'provenance'):
            build_stix_export('Example Actor', profile, sources)

    def test_stix_blocks_the_five_known_miscategorizations_even_if_model_approved(self):
        from pathlib import Path
        fixture_path = Path(__file__).parent / 'fixtures' / 'scattered_spider_misclassified_claims.json'
        inputs = json.loads(fixture_path.read_text())
        for bad in inputs['claims']:
            bad = deepcopy(bad)
            for evidence in bad['evidence']:
                evidence['source_id'] = 'S1'
            source = {'title': 'Retained evidence', 'url': 'https://example.org/report',
                      'body': '\n'.join(e['quote'] for e in bad['evidence'])}
            approved = {'claim_id': bad['claim_id'], 'verdict': 'supported',
                        'reason': 'Claim appears in source.', 'source_ids': ['S1'],
                        'assessment_origin': 'reviewer', 'field_valid': True,
                        'field_reason': 'Model incorrectly accepted the field.'}
            profile = consolidate([bad], [approved], {'source_count': 1})
            with self.subTest(claim=bad['claim_id']):
                with self.assertRaisesRegex(ExportError, 'field validation'):
                    build_stix_export('Scattered Spider', profile, [source])

    def test_stix_requires_a_field_assessment_for_otherwise_valid_claim(self):
        profile, sources, _ = fixture()
        del profile['claims'][0]['review']['field_valid']
        with self.assertRaisesRegex(ExportError, 'field_valid'):
            build_stix_export('Example Actor', profile, sources)

    def test_missing_reference_dependency_blocks_both_exports(self):
        profile, sources, _ = fixture()
        snapshot = [o for o in profile['attack_reference']['stix_objects'] if o['type'] != 'identity']
        profile['attack_reference']['stix_objects'] = snapshot
        sources[0]['attack_stix_objects'] = deepcopy(snapshot)
        for builder in (build_stix_export, build_navigator_export):
            with self.assertRaisesRegex(ExportError, 'missing referenced'):
                builder('Example Actor', profile, sources)

    def test_old_dossier_requires_reanalysis_for_canonical_exports(self):
        profile, sources, _ = fixture()
        del profile['attack_reference']['stix_objects']
        for builder in (build_stix_export, build_navigator_export):
            with self.assertRaisesRegex(ExportError, 'Re-analyze'):
                builder('Example Actor', profile, sources)
        with self.assertRaises(ExportError):
            build_stix_export('Example Actor', {'schema_version': 1}, [])

    def test_navigator_uses_raw_relationships_not_generated_mapping_summary(self):
        profile, sources, _ = fixture()
        profile['mitre_ttps'].append({'id': 'T9999', 'name': 'Invented mapping'})
        layer = json.loads(build_navigator_export('Example Actor', profile, sources)['json'])
        self.assertEqual(layer['versions']['attack'], '18.0')
        self.assertEqual([t['techniqueID'] for t in layer['techniques']], ['T1059.001'])
        self.assertNotIn('score', layer['techniques'][0])
        self.assertIn('not detection coverage', layer['legendItems'][0]['label'])
        self.assertTrue(layer['techniques'][0]['links'][0]['url'].endswith('/T1059/001/'))

    def test_navigator_rejects_bad_schema_and_duplicate_entries(self):
        profile, sources, _ = fixture()
        layer = json.loads(build_navigator_export('Example Actor', profile, sources)['json'])
        duplicate = deepcopy(layer)
        duplicate['techniques'].append(deepcopy(duplicate['techniques'][0]))
        with self.assertRaises(ExportError):
            validate_navigator_layer(duplicate)
        layer['techniques'][0]['techniqueID'] = 'bogus'
        with self.assertRaises(ExportError):
            validate_navigator_layer(layer)

    def test_stix_without_mitre_can_export_supported_claims_as_notes(self):
        profile, sources, _ = fixture()
        del profile['attack_reference']
        profile['mitre_ttps'] = []
        bundle = json.loads(build_stix_export('Unmapped Actor', profile, sources)['json'])
        group = next(o for o in bundle['objects'] if o['type'] == 'intrusion-set')
        self.assertEqual(group['name'], 'Unmapped Actor')
        self.assertNotIn('aliases', group)
        with self.assertRaises(ExportError):
            build_navigator_export('Unmapped Actor', profile, sources)

    def test_empty_profile_and_source_mismatch_are_blocked(self):
        with self.assertRaises(ExportError):
            build_stix_export('Example Actor', consolidate([], [], {}), [])
        profile, sources, _ = fixture()
        with self.assertRaises(ExportError):
            build_stix_export('Example Actor', profile, sources * 2)

    def test_exports_make_no_network_requests(self):
        profile, sources, _ = fixture()
        with patch('requests.sessions.Session.request', side_effect=AssertionError('Network forbidden')):
            build_stix_export('Example Actor', profile, sources)
            build_navigator_export('Example Actor', profile, sources)

    def test_filename_is_safe(self):
        self.assertEqual(export_filename('../../Example Actor', 'stix'), 'example-actor-stix.json')


if __name__ == '__main__':
    unittest.main()
