"""Offline regression checks for document selection and authoritative reference use."""
import unittest
from unittest.mock import patch

from intel_pipeline import consolidate, prepare_sources, validate_claims
from mitre_reference import apply_attack_reference, build_group_source
from source_documents import ArticleText, allowed_url, select_and_enrich


class ReferenceTests(unittest.TestCase):
    def objects(self):
        return [
            {'type': 'intrusion-set', 'id': 'intrusion-set--1', 'name': 'Example Actor',
             'aliases': ['Alias One'], 'description': 'Example Actor is financially motivated.',
             'external_references': [{'source_name': 'mitre-attack', 'external_id': 'G9999'}]},
            {'type': 'attack-pattern', 'id': 'attack-pattern--1', 'name': 'Example Execution',
             'kill_chain_phases': [{'kill_chain_name': 'mitre-attack', 'phase_name': 'execution'}],
             'external_references': [{'source_name': 'mitre-attack', 'external_id': 'T1059.001'}]},
            {'type': 'relationship', 'id': 'relationship--1', 'relationship_type': 'uses',
             'source_ref': 'intrusion-set--1', 'target_ref': 'attack-pattern--1',
             'description': 'Example Actor ran PowerShell.'},
        ]

    def test_exact_alias_and_direct_relationship_have_provenance(self):
        source = build_group_source('alias one', self.objects())
        profile = apply_attack_reference(consolidate([], [], {}), [source])
        self.assertEqual(profile['mitre_ttps'][0]['id'], 'T1059.001')
        self.assertEqual(profile['mitre_ttps'][0]['relationship_id'], 'relationship--1')
        self.assertIn('/T1059/001/', profile['mitre_ttps'][0]['url'])
        self.assertEqual(profile['attack_reference']['aliases'], ['Alias One'])
        self.assertTrue(profile['attack_reference']['lifecycle']['execution'])
        self.assertEqual(profile['claims'], [])
        self.assertEqual(profile['attack_lifecycle']['execution'], 'No model-reviewed claim extracted.')

    def test_partial_ambiguous_or_revoked_group_is_not_resolved(self):
        self.assertIsNone(build_group_source('Example', self.objects()))
        objects = self.objects()
        objects[0]['revoked'] = True
        self.assertIsNone(build_group_source('Example Actor', objects))
        objects = self.objects()
        objects.append({**objects[0], 'id': 'intrusion-set--2'})
        self.assertIsNone(build_group_source('Example Actor', objects))

    def test_revoked_technique_and_indirect_relationships_are_excluded(self):
        objects = self.objects()
        objects[1]['x_mitre_deprecated'] = True
        self.assertEqual(build_group_source('Example Actor', objects)['attack_mappings'], [])
        objects = self.objects()
        objects[2]['source_ref'] = 'malware--1'
        self.assertEqual(build_group_source('Example Actor', objects)['attack_mappings'], [])

    def test_typography_and_unique_wrong_source_id_can_be_repaired(self):
        body = "Example Actor’s operators used PowerShell for execution and maintained access with scheduled tasks."
        sources = prepare_sources([
            {'title': 'Other', 'url': 'https://example.org/other', 'body': 'Unrelated report.'},
            {'title': 'Report', 'url': 'https://example.org/report', 'body': body}])
        claim = {'claim_id': 'C1', 'field': 'execution', 'value': 'PowerShell',
                 'evidence': [{'source_id': 'S1', 'quote': body.replace('’', "'")}]}
        checked = validate_claims({'claims': [claim]}, sources)
        self.assertEqual(checked[0]['evidence'][0]['source_id'], 'S2')
        self.assertEqual(checked[0]['evidence'][0]['quote'], body)
        self.assertIn('citation_correction', checked[0]['evidence'][0])
        # Identical text in multiple other sources must not result in a guessed citation.
        sources.append({**sources[1], 'source_id': 'S3'})
        rejected = []
        self.assertEqual(validate_claims({'claims': [claim]}, sources, rejected=rejected), [])


class DocumentTests(unittest.TestCase):
    def test_article_parser_prefers_main_and_drops_navigation(self):
        parser = ArticleText()
        parser.feed('<nav>Menu</nav><main><p>Example Actor &amp; tools</p><script>bad()</script></main><footer>Footer</footer>')
        self.assertEqual(parser.text(), 'Example Actor & tools')

    def test_article_is_preferred_over_broader_main_content(self):
        parser = ArticleText()
        parser.feed('<main><div>Featured unrelated headlines</div>'
                    '<article><h1>Actor report</h1><p>Technical evidence.</p></article>'
                    '<aside>Related products</aside></main>')
        self.assertEqual(parser.text(), 'Actor report Technical evidence.')

    def test_fetch_urls_are_publisher_restricted(self):
        self.assertTrue(allowed_url('https://www.cisa.gov/report'))
        for url in ['http://cisa.gov/report', 'https://cisa.gov.evil.test/report',
                    'https://127.0.0.1/report', 'https://user@cisa.gov/report']:
            self.assertFalse(allowed_url(url))

    def test_enrichment_keeps_snippet_and_document_provenance(self):
        source = {'title': 'Example Actor technical report', 'url': 'https://www.cisa.gov/report',
                  'category': 'Gov/Media', 'body': 'Example Actor snippet.'}
        with patch('source_documents.fetch_article', return_value=('Example Actor full report. ' * 100, source['url'])):
            selected = select_and_enrich('Example Actor', [source])
        self.assertEqual(selected[0]['content_type'], 'article_text')
        self.assertEqual(selected[0]['search_snippet'], source['body'])
        self.assertIn('retrieved_at', selected[0])
        self.assertEqual(source['body'], 'Example Actor snippet.')

    def test_fetch_failure_falls_back_without_erasing_evidence(self):
        source = {'title': 'Example Actor technical report', 'url': 'https://www.cisa.gov/report',
                  'category': 'Gov/Media', 'body': 'Example Actor snippet.'}
        with patch('source_documents.fetch_article', side_effect=ValueError('Not HTML')):
            selected = select_and_enrich('Example Actor', [source])
        self.assertEqual(selected[0]['body'], source['body'])
        self.assertIn('collection_note', selected[0])

    def test_selection_filters_unrelated_sources_and_bounds_context(self):
        relevant = [{'title': 'Example Actor technical report',
                     'url': f'https://www.cisa.gov/report/{i}', 'category': 'Gov/Media',
                     'body': 'Example Actor ' + 'x' * 20000} for i in range(20)]
        unrelated = {'title': 'Other Group', 'url': 'https://www.fbi.gov/other',
                     'category': 'Gov/Media', 'body': 'Another actor entirely.'}
        selected = select_and_enrich('Example Actor', [unrelated, *relevant], max_reports=0)
        self.assertLessEqual(len(selected), 4)
        self.assertNotIn(unrelated, selected)
        self.assertLessEqual(sum(len(s['body']) for s in selected), 44000)
        prepare_sources(selected)


if __name__ == '__main__':
    unittest.main()
