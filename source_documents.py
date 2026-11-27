"""Bounded HTML collection from existing publisher sources; snippets remain fallback."""
import re
from datetime import datetime, timezone
from html.parser import HTMLParser
from urllib.parse import urlsplit, unquote, urljoin

import requests

SELECTION_VERSION = 'source-selection-v4'

HOSTS = {'cisa.gov', 'ncsc.gov.uk', 'fbi.gov', 'ic3.gov', 'crowdstrike.com',
         'unit42.paloaltonetworks.com', 'microsoft.com', 'sentinelone.com',
         'blog.talosintelligence.com', 'mandiant.com', 'cloud.google.com',
         'bleepingcomputer.com', 'thehackernews.com', 'darkreading.com', 'welivesecurity.com'}


class ArticleFetchError(ValueError):
    def __init__(self, code, message, status=None):
        super().__init__(message)
        self.code, self.status = code, status


def allowed_url(url):
    try:
        parsed = urlsplit(url)
        host = (parsed.hostname or '').lower()
        return (parsed.scheme == 'https' and not parsed.username and not parsed.password
                and parsed.port in (None, 443)
                and any(host == domain or host == 'www.' + domain for domain in HOSTS))
    except (ValueError, TypeError):
        return False


def non_report_reason(url):
    try:
        parsed = urlsplit(url)
        host = (parsed.hostname or '').casefold()
        path = unquote(parsed.path).casefold()
    except (ValueError, TypeError):
        return 'invalid_url'
    if host.startswith(('go.', 'events.', 'event.', 'learn.')) or re.search(
            r'/(?:demo(?:[-/]|$)|demo-showcase|events?(?:/|$)|webinars?(?:/|$)|'
            r'pricing(?:/|$)|contact(?:/|$)|products?(?:/|$)|solutions?(?:/|$))', path):
        return 'marketing_page'
    if re.search(r'/(?:tags?|category|categories|search)(?:/|$)', path) or path.rstrip('/') in (
            '', '/blog', '/news', '/news-events', '/cybersecurity-advisories'):
        return 'index_page'
    return None


def actor_names(actor, sources):
    names = [actor]
    for source in sources:
        if source.get('content_type') == 'attack_stix':
            names.extend(source.get('attack_aliases', []))
            names.extend(o['name'] for o in source.get('attack_stix_objects', [])
                         if o.get('type') == 'intrusion-set' and o.get('name'))
    return list(dict.fromkeys(name for name in names if isinstance(name, str) and name.strip()))


def mentions_actor(text, names):
    for name in names:
        tokens = re.findall(r'\w+', name.casefold())
        if tokens and re.search(r'(?<!\w)' + r'[\W_]+'.join(re.escape(t) for t in tokens) + r'(?!\w)',
                                text.casefold()):
            return True
    return False


class ArticleText(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.skip = 0
        self.article_depth = 0
        self.article = []
        self.main_depth = 0
        self.main = []
        self.all_text = []
        self.title_parts = []
        self.in_title = False
        self.article_stack = []
        self.article_blocks = []

    def handle_starttag(self, tag, attrs):
        if tag == 'title':
            self.in_title = True
        if tag in ('script', 'style', 'noscript', 'nav', 'footer') or (tag == 'header' and not self.article_depth):
            self.skip += 1
        if tag == 'article':
            self.article_depth += 1
            self.article_stack.append([])
        if tag == 'main':
            self.main_depth += 1

    def handle_endtag(self, tag):
        if tag == 'title':
            self.in_title = False
        if tag in ('script', 'style', 'noscript', 'nav', 'footer') or (tag == 'header' and not self.article_depth):
            self.skip = max(0, self.skip - 1)
        if tag == 'article':
            self.article_depth = max(0, self.article_depth - 1)
            if self.article_stack:
                self.article_blocks.append(self.article_stack.pop())
        if tag == 'main':
            self.main_depth = max(0, self.main_depth - 1)

    def handle_data(self, data):
        if self.in_title and data.strip():
            self.title_parts.append(data.strip())
        if not self.skip and data.strip():
            self.all_text.append(data.strip())
            if self.article_depth:
                self.article.append(data.strip())
                for block in self.article_stack:
                    block.append(data.strip())
            if self.main_depth:
                self.main.append(data.strip())

    def text(self):
        article = max(self.article_blocks, key=lambda b: len(' '.join(b)), default=self.article)
        if self.main and len(' '.join(article)) < len(' '.join(self.main)) * 0.15:
            article = []
        return re.sub(r'\s+', ' ', ' '.join(article or self.main or self.all_text)).strip()


def fetch_article(url):
    """Ordinary bounded HTTPS requests; report access failures instead of bypassing them."""
    try:
        for _ in range(4):
            if not allowed_url(url):
                raise ArticleFetchError('unsafe_url', 'Publisher URL or redirect is not allowed.')
            with requests.get(url, timeout=(5, 12), stream=True, allow_redirects=False,
                              headers={'User-Agent': 'Ugroza-CTI-Portfolio/1.0',
                                       'Accept': 'text/html,application/xhtml+xml',
                                       'Accept-Language': 'en-US,en;q=0.8'}) as response:
                if response.is_redirect:
                    location = response.headers.get('Location')
                    if not location:
                        raise ArticleFetchError('invalid_redirect', 'Redirect has no destination.')
                    url = urljoin(url, location)
                    continue
                status = response.status_code
                if status >= 400:
                    raise ArticleFetchError(f'http_{status}', f'Publisher returned HTTP {status}.', status)
                if not 200 <= status < 300:
                    raise ArticleFetchError('unexpected_status', f'Unexpected HTTP {status}.', status)
                content_type = response.headers.get('Content-Type', '').lower()
                if not any(mime in content_type for mime in ('text/html', 'application/xhtml+xml')):
                    raise ArticleFetchError('unsupported_content', 'Response is not an HTML report.')
                data = bytearray()
                for chunk in response.iter_content(16384):
                    data.extend(chunk)
                    if len(data) > 1500000:
                        raise ArticleFetchError('oversized', 'Report exceeds the download budget.')
                encoding = response.encoding if 'charset=' in content_type else 'utf-8'
                parser = ArticleText()
                try:
                    html_text = data.decode(encoding or 'utf-8', errors='replace')
                except LookupError:
                    html_text = data.decode('utf-8', errors='replace')
                parser.feed(html_text)
                text = parser.text()
                title = ' '.join(parser.title_parts)
                if title and title.casefold() not in text[:len(title) + 50].casefold():
                    text = title + '\n\n' + text
                if re.match(r'\s*(?:just a moment|access denied|request rejected|checking your browser|403 forbidden)\b', text, re.I):
                    raise ArticleFetchError('access_challenge', 'Publisher returned an access/challenge page.')
                if len(text) < 300 or len(text.split()) < 40:
                    raise ArticleFetchError('insufficient_text', 'Insufficient report text after HTML extraction.')
                return text, url
        raise ArticleFetchError('redirect_limit', 'Too many redirects.')
    except requests.Timeout as exc:
        raise ArticleFetchError('timeout', 'Publisher request timed out.') from exc
    except requests.RequestException as exc:
        raise ArticleFetchError('network_error', 'Publisher request could not be completed.') from exc


def select_and_enrich(actor, sources, max_sources=24, max_reports=3, *,
                      per_host_limit=4, report_chars=10000, total_chars=44000, coverage=None, stats=None, on_progress=None):
    """Prioritize actor-specific references, preserve diverse publishers, bound context."""
    if coverage is not None:
        max_sources, max_reports = coverage['max_sources'], coverage['max_reports']
        per_host_limit, report_chars = coverage['per_host'], coverage['report_chars']
        total_chars = coverage['total_chars']
    attempt_budget = min(max_sources, max_reports * 2)
    if coverage is not None:
        attempt_budget = coverage['report_attempt_budget']
    stats = stats if stats is not None else {}
    stats.update(discovered=len(sources), skipped_irrelevant=0, skipped_host_limit=0,
                 skipped_source_limit=0, report_attempts=0, report_successes=0,
                 report_failures=0, unsupported_documents=0, skipped_nonreport=0,
                 report_target=max_reports, report_attempt_budget=attempt_budget, fetch_outcomes=[], failure_reasons={})
    names = actor_names(actor, sources)
    def score(source):
        title, body = source.get('title', '').casefold(), source.get('body', '').casefold()
        return (100 if source.get('content_type') == 'attack_stix' else 0) + (
            20 if mentions_actor(title, names) else 0) + (
            5 if mentions_actor(body, names) else 0) + (
            4 if '/cybersecurity-advisories/' in source.get('url', '') else 0)
    ranked = sorted(enumerate(sources), key=lambda pair: (
        -score(pair[1]), pair[1].get('url', ''), pair[1].get('title', ''), pair[1].get('body', '')))
    selected = []
    per_host = {}
    candidates = []
    for rank, (_, source) in enumerate(ranked):
        if source.get('content_type') != 'attack_stix' and non_report_reason(source.get('url', '')):
            stats['skipped_nonreport'] += 1
            continue
        if score(source) < 5:
            stats['skipped_irrelevant'] += 1
            continue
        host = urlsplit(source.get('url', '')).hostname
        position = per_host.get(host, 0)
        per_host[host] = position + 1
        if position >= per_host_limit:
            stats['skipped_host_limit'] += 1
            continue
        candidates.append((position, rank, source))
    # First take one report per publisher, then a second, etc. A high-ranked
    # publisher cannot consume the entire source budget before others are considered.
    for _, _, source in sorted(candidates, key=lambda item: (item[0], item[1])):
        if len(selected) >= max_sources:
            stats['skipped_source_limit'] += 1
            continue
        selected.append(dict(source))
    attempts = 0
    successful_hosts, blocked_hosts, host_attempts = set(), set(), {}
    for index, source in enumerate(selected, 1):
        source.setdefault('content_type', 'search_snippet')
        if source['content_type'] == 'attack_stix':
            source['collection_status'] = 'reference'
            continue
        source['collection_status'] = 'snippet_only'
        url = source.get('url', '')
        host = urlsplit(url).hostname
        if stats['report_successes'] >= max_reports or attempts >= attempt_budget:
            continue
        if host in successful_hosts or host in blocked_hosts or host_attempts.get(host, 0) >= 2:
            continue
        if not allowed_url(url) or urlsplit(url).path.lower().endswith(('.pdf', '.docx')):
            stats['unsupported_documents'] += 1
            source['collection_note'] = 'No supported HTML report URL; retained search snippet.'
            continue
        attempts += 1
        stats['report_attempts'] += 1
        host_attempts[host] = host_attempts.get(host, 0) + 1
        if on_progress:
            on_progress(f"HTML retrieval {attempts}/{attempt_budget}: {host}")
        outcome = {'source_id': f'S{index}', 'url': url}
        try:
            text, final_url = fetch_article(url)
            if non_report_reason(final_url):
                raise ArticleFetchError('non_report_redirect', 'Report redirected to an index or marketing page.')
            if not mentions_actor(text, names):
                raise ArticleFetchError('actor_not_found', 'Actor name or established alias not found in retrieved text.')
            source['search_snippet'] = source['body']
            source['body'] = text[:report_chars]
            source['original_text_chars'] = len(text)
            source['content_type'] = 'article_excerpt' if len(text) > report_chars else 'article_text'
            source['content_truncated'] = len(text) > report_chars
            stats['report_successes'] += 1
            successful_hosts.add(host)
            source['retrieved_at'] = datetime.now(timezone.utc).isoformat()
            source['fetched_url'] = final_url
            source['collection_status'] = 'retrieved'
            outcome.update(status='retrieved', fetched_url=final_url)
        except (ArticleFetchError, requests.RequestException, ValueError, KeyError) as exc:
            code = exc.code if isinstance(exc, ArticleFetchError) else 'timeout' if isinstance(exc, requests.Timeout) else 'network_error' if isinstance(exc, requests.RequestException) else 'unusable_text'
            status = exc.status if isinstance(exc, ArticleFetchError) else None
            stats['report_failures'] += 1
            stats['failure_reasons'][code] = stats['failure_reasons'].get(code, 0) + 1
            source['collection_status'] = 'snippet_fallback'
            source['collection_error'] = {'code': code, 'http_status': status}
            source['collection_note'] = f'HTML retrieval failed ({code}); retained search snippet.'
            outcome.update(status='snippet_fallback', reason=code, http_status=status)
            if status in (401, 403, 429) or code == 'access_challenge':
                blocked_hosts.add(host)
            if on_progress:
                on_progress(f'{host}: {code}; keeping search snippet and considering another report.')
        stats['fetch_outcomes'].append(outcome)
    # Reserve an initial excerpt for every selected source before allocating extra text.
    allocations = [min(len(s['body']), 600) for s in selected]
    remaining = max(0, total_chars - sum(allocations))
    for index, source in enumerate(selected):
        extra = min(max(0, min(len(source['body']), report_chars) - allocations[index]), remaining)
        allocations[index] += extra
        remaining -= extra
    for source, limit in zip(selected, allocations):
        source.setdefault('original_text_chars', len(source['body']))
        if len(source['body']) > limit:
            source['content_truncated'] = True
        source['body'] = source['body'][:limit]
    selected = [s for s in selected if s['body'].strip()]
    stats.update(retained=len(selected), skipped=len(sources) - len(selected),
                 truncated=sum(bool(s.get('content_truncated')) for s in selected),
                 retained_chars=sum(len(s['body']) for s in selected))
    return selected
