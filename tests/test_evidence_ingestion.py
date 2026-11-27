"""Regressions for real quote-format failures and bounded report retrieval fallbacks."""
from unittest.mock import MagicMock, patch
import unittest

import requests

from claim_policy import category_issue
from evidence_text import match_retained_quote
from intel_pipeline import validate_claims
from research_coverage import coverage_plan
from source_documents import (ArticleFetchError, ArticleText, allowed_url, fetch_article,
                              mentions_actor, non_report_reason, select_and_enrich)


class QuoteFormattingTests(unittest.TestCase):
    def test_plain_actor_name_matches_mitre_link_and_preserves_original_text(self):
        raw = '[Scattered Spider](https://attack.mitre.org/groups/G1015) is a native English-speaking cybercriminal group active since at least 2022.'
        plain = 'Scattered Spider is a native English-speaking cybercriminal group active since at least 2022.'
        self.assertEqual(match_retained_quote(raw, plain), raw)
        record = {'claim_id': 'C1', 'field': 'reported_language', 'value': 'English',
                  'evidence': [{'source_id': 'S1', 'quote': plain}]}
        checked = validate_claims({'claims': [record]}, [{'source_id': 'S1', 'body': raw}])
        self.assertEqual(checked[0]['evidence'][0]['quote'], raw)
        self.assertEqual(checked[0]['evidence'][0]['citation_correction']['submitted_quote'], plain)
        # Revalidation/export sees a true original substring, not synthetic plain text.
        self.assertEqual(validate_claims({'claims': checked}, [{'source_id': 'S1', 'body': raw}])[0]['evidence'][0]['quote'], raw)

    def test_inline_code_and_multiple_links_can_be_matched_without_rewriting_prose(self):
        raw = '[Example Actor](https://example.org/group) stole `NTDS.dit` using [ToolX](https://example.org/tool_(x)).'
        quote = 'Example Actor stole NTDS.dit using ToolX.'
        self.assertEqual(match_retained_quote(raw, quote), raw)
        partial = match_retained_quote(raw, 'NTDS.dit')
        self.assertIn('NTDS.dit', partial)
        self.assertIn(partial, raw)

    def test_format_normalization_does_not_remove_negation_or_accept_fabricated_links(self):
        raw = '[Example Actor](https://example.org/group) did not deploy ransomware.'
        self.assertIsNone(match_retained_quote(raw, 'Example Actor deployed ransomware.'))
        self.assertIsNone(match_retained_quote(raw, '[Example Actor](https://evil.example/group) did not deploy ransomware.'))
        self.assertIsNone(match_retained_quote('Example Actor stole credentials.', 'Example Actor stole cryptocurrency.'))

    def test_literal_destinations_are_not_invented_from_link_labels(self):
        raw = '[ToolX](https://example.org/tool)'
        self.assertIn(match_retained_quote(raw, 'ToolX'), raw)
        self.assertIsNone(match_retained_quote(raw, 'https://different.example/tool'))


class ExecutionSpecificityTests(unittest.TestCase):
    def test_ransomware_use_is_not_an_execution_procedure(self):
        for value in ['ransomware', 'Ransomware deployment', 'BlackCat ransomware']:
            record = {'field': 'execution', 'value': value, 'evidence': [{'quote': 'The group used ransomware for financial gain.'}]}
            self.assertIn('does not identify an execution procedure', category_issue(record))

    def test_actual_invocation_remains_eligible(self):
        quote = 'The group used PsExec to execute ransomware.exe on remote hosts.'
        record = {'field': 'execution', 'value': 'Executed ransomware.exe through PsExec', 'evidence': [{'quote': quote}]}
        self.assertIsNone(category_issue(record))
        record['evidence'] = [{'quote': 'The group used ransomware for financial gain.'}]
        self.assertIsNotNone(category_issue(record))


class RetrievalTests(unittest.TestCase):
    def article(self, host, suffix='report'):
        return {'title': 'Example Actor technical report', 'url': f'https://{host}/{suffix}',
                'body': 'Example Actor snippet.', 'category': 'Vendor'}

    def html_response(self, status=200, body=None, mime='text/html', location=None):
        if body is None:
            body = '<html><head><title>Example Actor technical report</title></head><body><article><header><h1>Example Actor report</h1></header><p>' + 'Example Actor used tools and compromised systems. ' * 30 + '</p></article></body></html>'
        result = MagicMock()
        result.__enter__.return_value = result
        result.__exit__.return_value = False
        result.status_code = status
        result.is_redirect = location is not None
        result.headers = {'Content-Type': mime, **({'Location': location} if location else {})}
        result.encoding = 'utf-8'
        result.iter_content.return_value = [body.encode()]
        return result

    def test_marketing_and_tag_pages_do_not_consume_report_slots(self):
        candidates = [self.article('go.crowdstrike.com', 'demo-showcase-example-actor.html'),
                      self.article('unit42.paloaltonetworks.com', 'tag/example-actor/'),
                      self.article('www.crowdstrike.com', 'en-us/adversaries/example-actor/')]
        stats = {}
        with patch('source_documents.fetch_article', return_value=('Example Actor real technical report. ' * 30, candidates[2]['url'])) as fetch:
            selected = select_and_enrich('Example Actor', candidates, coverage=coverage_plan(), stats=stats)
        self.assertEqual(len(selected), 1)
        self.assertEqual(stats['skipped_nonreport'], 2)
        self.assertEqual(fetch.call_count, 1)
        self.assertEqual(stats['report_successes'], 1)

    def test_failed_reports_do_not_exhaust_three_success_targets_after_three_attempts(self):
        candidates = [self.article(host) for host in ['www.cisa.gov','www.fbi.gov','www.crowdstrike.com',
                                                     'www.microsoft.com','www.ncsc.gov.uk','www.sentinelone.com']]
        calls = []
        def fetch(url):
            calls.append(url)
            if len(calls) <= 3:
                raise ArticleFetchError('timeout', 'Request timed out.')
            return 'Example Actor report. ' * 40, url
        stats = {}
        with patch('source_documents.fetch_article', side_effect=fetch):
            selected = select_and_enrich('Example Actor', candidates, coverage=coverage_plan(), stats=stats)
        self.assertEqual(stats['report_attempts'], 6)
        self.assertEqual(stats['report_successes'], 3)
        self.assertEqual(stats['report_failures'], 3)
        self.assertEqual(stats['failure_reasons'], {'timeout': 3})
        self.assertEqual(sum(s['collection_status'] == 'retrieved' for s in selected), 3)

    def test_blocked_host_is_not_hammered_and_failure_reason_is_preserved(self):
        candidates = [self.article('www.cisa.gov', 'one'), self.article('www.cisa.gov', 'two'),
                      self.article('www.fbi.gov')]
        def fetch(url):
            if 'cisa.gov' in url:
                raise ArticleFetchError('http_403', 'Publisher refused access.', 403)
            return 'Example Actor report. ' * 40, url
        stats = {}
        with patch('source_documents.fetch_article', side_effect=fetch) as fetch_mock:
            selected = select_and_enrich('Example Actor', candidates, coverage=coverage_plan(), stats=stats)
        self.assertEqual(fetch_mock.call_count, 2)
        blocked = next(s for s in selected if s.get('collection_error'))
        self.assertEqual(blocked['body'], 'Example Actor snippet.')
        self.assertEqual(blocked['collection_error'], {'code': 'http_403', 'http_status': 403})
        self.assertEqual(stats['report_successes'], 1)

    def test_fetcher_extracts_html_and_keeps_article_header(self):
        with patch('source_documents.requests.get', return_value=self.html_response()):
            body, final = fetch_article('https://www.cisa.gov/report')
        self.assertIn('Example Actor report', body)
        self.assertEqual(final, 'https://www.cisa.gov/report')

    def test_fetcher_reports_http_timeout_and_non_html_failures(self):
        for response, code in [(self.html_response(status=403), 'http_403'),
                               (self.html_response(mime='application/pdf'), 'unsupported_content')]:
            with patch('source_documents.requests.get', return_value=response):
                with self.assertRaises(ArticleFetchError) as error:
                    fetch_article('https://www.cisa.gov/report')
                self.assertEqual(error.exception.code, code)
        with patch('source_documents.requests.get', side_effect=requests.Timeout()):
            with self.assertRaises(ArticleFetchError) as error:
                fetch_article('https://www.cisa.gov/report')
            self.assertEqual(error.exception.code, 'timeout')

    def test_redirects_outside_publishers_are_not_followed(self):
        redirect = self.html_response(status=302, location='https://127.0.0.1/private')
        with patch('source_documents.requests.get', return_value=redirect) as get:
            with self.assertRaises(ArticleFetchError) as error:
                fetch_article('https://www.cisa.gov/report')
        self.assertEqual(error.exception.code, 'unsafe_url')
        self.assertEqual(get.call_count, 1)
        self.assertFalse(allowed_url('https://www.cisa.gov:invalid/report'))

    def test_established_aliases_are_usable_but_partial_names_do_not_match(self):
        self.assertTrue(mentions_actor('UNC3944 used remote tools.', ['Scattered Spider', 'UNC3944']))
        self.assertFalse(mentions_actor('APT10 used remote tools.', ['APT1']))


if __name__ == '__main__':
    unittest.main()
