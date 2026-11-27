"""Stable display and research snapshot behavior; no live collection or model calls."""
from contextlib import closing
from copy import deepcopy
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import Mock

from analysis_runs import SnapshotStore, input_fingerprint, request_fingerprint, run_research
from dossier_view import alias_entries
from source_documents import select_and_enrich


class AliasViewTests(unittest.TestCase):
    def test_reference_aliases_are_the_counted_and_displayed_entries(self):
        profile = {'aliases': [], 'claims': [], 'pipeline': {'canonical_actor': 'Scattered Spider'},
                   'attack_reference': {'source_id': 'S1', 'aliases': [
                       'Roasted 0ktapus', 'Octo Tempest', 'Storm-0875', 'UNC3944']}}
        entries = alias_entries(profile, 'Scattered Spider')
        self.assertEqual(len(entries), 4)
        self.assertEqual({a['name'] for a in entries}, set(profile['attack_reference']['aliases']))
        self.assertTrue(all(a['provenance'] == ['MITRE ATT&CK reference [S1]'] for a in entries))

    def test_duplicate_alias_merges_provenance_and_omits_primary_name(self):
        profile = {'pipeline': {'canonical_actor': 'Scattered Spider'},
                   'attack_reference': {'source_id': 'S1', 'aliases': ['UNC3944', 'Scattered Spider']},
                   'claims': [{'field': 'aliases', 'value': 'unc3944',
                               'review': {'verdict': 'supported', 'assessment_origin': 'reviewer'},
                               'evidence': [{'source_id': 'S2', 'quote': 'text'}]}]}
        entries = alias_entries(profile, 'UNC3944')
        self.assertEqual(len(entries), 1)
        self.assertEqual(len(entries[0]['provenance']), 2)
        self.assertIn('Model-reviewed [S2]', entries[0]['provenance'])

    def test_legacy_aliases_and_citations_are_preserved(self):
        entries = alias_entries({'aliases': ['UNC3944 [S1]', 'unc3944 [S2]']}, 'Scattered Spider')
        self.assertEqual(len(entries), 1)
        self.assertEqual(entries[0]['name'], 'UNC3944')
        self.assertEqual(len(entries[0]['provenance']), 2)


class SnapshotTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.path = Path(self.directory.name) / 'research.db'
        self.store = SnapshotStore(str(self.path))
        self.settings = {'enable_mitre': True, 'enable_vendors': True,
                         'enable_gov_media': True, 'max_results': 10}
        self.contract = {'extractor_model': 'model-a', 'reviewer_model': 'model-b',
                         'prompt_hash': 'hash-a', 'selection_version': 'v1'}
        self.sources = [{'title': 'Example Actor report', 'url': 'https://example.org/report',
                         'category': 'Vendor', 'body': 'Example Actor used PowerShell.'}]
        self.collect = Mock(return_value=deepcopy(self.sources))
        self.enrich = Mock(side_effect=lambda actor, sources: deepcopy(sources))
        self.analyze = Mock(side_effect=lambda actor, sources, **kwargs: {
            'schema_version': 2, 'pipeline': {'source_count': len(sources)},
            'claims': [], 'aliases': []})

    def run_research(self, refresh=False, **overrides):
        args = dict(refresh=refresh, store=self.store, collect=self.collect,
                    enrich=self.enrich, analyze=self.analyze)
        args.update(overrides)
        return run_research('Example Actor', self.settings, self.contract, **args)

    def test_default_repeat_loads_identical_snapshot_without_external_work(self):
        first = self.run_research()
        # A new store instance simulates another session/process using the same DB.
        second = self.run_research(store=SnapshotStore(str(self.path)))
        self.assertEqual(first['profile'], second['profile'])
        self.assertEqual(first['sources'], second['sources'])
        self.assertEqual(second['reuse_reason'], 'saved_snapshot')
        self.assertEqual(self.collect.call_count, 1)
        self.assertEqual(self.enrich.call_count, 1)
        self.assertEqual(self.analyze.call_count, 1)

    def test_refresh_of_unchanged_evidence_always_reanalyzes_and_saves_new_snapshot(self):
        first = self.run_research()
        self.collect.return_value[0]['retrieved_at'] = '2026-11-25T00:00:00Z'
        second = self.run_research(refresh=True)
        self.assertEqual(second['reuse_reason'], 'new_snapshot')
        self.assertNotEqual(first['profile']['pipeline']['snapshot']['id'], second['profile']['pipeline']['snapshot']['id'])
        self.assertEqual(first['profile']['pipeline']['snapshot']['input_fingerprint'], second['profile']['pipeline']['snapshot']['input_fingerprint'])
        self.assertEqual(second['profile']['pipeline']['analysis_mode'], 'refresh_and_reanalyze')
        self.assertEqual(self.collect.call_count, 2)
        self.assertEqual(self.analyze.call_count, 2)
        self.assertIn('retrieved_at', second['sources'][0])

    def test_changed_evidence_appends_new_snapshot_and_keeps_old_one(self):
        first = self.run_research()
        self.collect.return_value[0]['body'] = 'Example Actor used new tooling.'
        second = self.run_research(refresh=True)
        self.assertEqual(second['reuse_reason'], 'new_snapshot')
        self.assertNotEqual(first['profile']['pipeline']['snapshot']['id'],
                            second['profile']['pipeline']['snapshot']['id'])
        with closing(sqlite3.connect(self.path)) as conn:
            self.assertEqual(conn.execute('SELECT count(*) FROM analysis_snapshots').fetchone()[0], 2)
        self.assertEqual(self.analyze.call_count, 2)

    def test_refresh_reanalyzes_even_if_evidence_matches_an_older_snapshot(self):
        first = self.run_research()
        self.collect.return_value[0]['body'] = 'Example Actor new report.'
        self.run_research(refresh=True)
        self.collect.return_value = deepcopy(self.sources)
        reverted = self.run_research(refresh=True)
        self.assertEqual(reverted['reuse_reason'], 'new_snapshot')
        self.assertNotEqual(reverted['profile']['pipeline']['snapshot']['id'], first['profile']['pipeline']['snapshot']['id'])
        default = self.run_research()
        self.assertEqual(default['profile'], reverted['profile'])
        self.assertEqual(self.analyze.call_count, 3)

    def test_model_prompt_and_search_changes_invalidate_request_cache(self):
        base = request_fingerprint('Example Actor', self.settings, self.contract)
        self.assertEqual(base, request_fingerprint(' EXAMPLE   actor ', self.settings, self.contract))
        for changes in [{'reviewer_model': 'different'}, {'prompt_hash': 'new'}, {'selection_version': 'v2'}]:
            self.assertNotEqual(base, request_fingerprint('Example Actor', self.settings, {**self.contract, **changes}))
        self.assertNotEqual(base, request_fingerprint('Example Actor', {**self.settings, 'max_results': 20}, self.contract))

    def test_input_hash_includes_reference_snapshot_and_body(self):
        base = input_fingerprint('Example Actor', self.sources, self.contract)
        changed = deepcopy(self.sources)
        changed[0]['attack_stix_objects'] = [{'id': 'example', 'modified': 'new-version'}]
        self.assertNotEqual(base, input_fingerprint('Example Actor', changed, self.contract))

    def test_failed_analysis_is_not_cached(self):
        self.analyze.side_effect = ValueError('Failed model validation')
        with self.assertRaises(ValueError):
            self.run_research()
        key = request_fingerprint('Example Actor', self.settings, self.contract)
        self.assertIsNone(self.store.find(key))

    def test_selection_is_stable_for_identical_candidates_in_different_order(self):
        sources = [{'title': 'Example Actor technical report', 'url': f'https://www.cisa.gov/{i}',
                    'category': 'Gov/Media', 'body': f'Example Actor evidence {i}.'} for i in range(6)]
        first = select_and_enrich('Example Actor', sources, max_reports=0)
        second = select_and_enrich('Example Actor', list(reversed(sources)), max_reports=0)
        self.assertEqual(first, second)


if __name__ == '__main__':
    unittest.main()
