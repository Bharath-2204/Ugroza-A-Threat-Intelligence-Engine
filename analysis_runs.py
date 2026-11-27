"""Immutable local research snapshots and explicit refresh; no UI/network imports."""
from copy import deepcopy
from datetime import datetime, timezone
import hashlib
import json
import sqlite3
from uuid import uuid4

from research_coverage import coverage_plan


class AnalysisRunError(RuntimeError):
    pass


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, ensure_ascii=False,
                                     separators=(',', ':')).encode()).hexdigest()


def request_fingerprint(actor, settings, contract):
    return digest({'actor': ' '.join(actor.casefold().split()),
                   'settings': settings, 'contract': contract})


def input_fingerprint(actor, sources, contract):
    # Timestamps and download diagnostics do not change the evidence supplied to models.
    keys = ('title', 'url', 'category', 'body', 'content_type', 'attack_group_id',
            'attack_aliases', 'attack_mappings', 'attack_modified', 'attack_version',
            'attack_stix_objects')
    material = [{key: source[key] for key in keys if key in source} for source in sources]
    return digest({'actor': ' '.join(actor.casefold().split()), 'sources': material, 'contract': contract})


class SnapshotStore:
    def __init__(self, path='vanguard_intel.db'):
        self.path = path

    def _connect(self):
        conn = sqlite3.connect(self.path)
        conn.execute('''CREATE TABLE IF NOT EXISTS analysis_snapshots (
            sequence INTEGER PRIMARY KEY AUTOINCREMENT,
            snapshot_id TEXT UNIQUE NOT NULL,
            request_key TEXT NOT NULL,
            input_key TEXT NOT NULL,
            actor_name TEXT NOT NULL,
            saved_at TEXT NOT NULL,
            profile_json TEXT NOT NULL,
            sources_json TEXT NOT NULL
        )''')
        conn.execute('''CREATE TABLE IF NOT EXISTS analysis_snapshot_heads (
            request_key TEXT PRIMARY KEY, snapshot_id TEXT NOT NULL
        )''')
        conn.execute('CREATE INDEX IF NOT EXISTS snapshots_request ON analysis_snapshots(request_key, sequence)')
        conn.execute('CREATE INDEX IF NOT EXISTS snapshots_input ON analysis_snapshots(request_key, input_key)')
        return conn

    def find(self, request_key, input_key=None):
        conn = self._connect()
        try:
            if input_key is None:
                head = conn.execute("""SELECT s.profile_json, s.sources_json FROM analysis_snapshots s
                    JOIN analysis_snapshot_heads h ON h.snapshot_id = s.snapshot_id
                    WHERE h.request_key = ? AND s.request_key = ?""", (request_key, request_key)).fetchone()
                if head:
                    return {'profile': json.loads(head[0]), 'sources': json.loads(head[1])}
            query = 'SELECT profile_json, sources_json FROM analysis_snapshots WHERE request_key = ?' 
            params = [request_key]
            if input_key is not None:
                query += ' AND input_key = ?'
                params.append(input_key)
            row = conn.execute(query + ' ORDER BY sequence DESC LIMIT 1', params).fetchone()
            return {'profile': json.loads(row[0]), 'sources': json.loads(row[1])} if row else None
        finally:
            conn.close()

    def activate(self, request_key, snapshot_id):
        conn = self._connect()
        try:
            with conn:
                exists = conn.execute('SELECT 1 FROM analysis_snapshots WHERE request_key = ? AND snapshot_id = ?',
                                      (request_key, snapshot_id)).fetchone()
                if not exists:
                    raise AnalysisRunError('Cannot activate a snapshot from a different research request.')
                conn.execute('INSERT INTO analysis_snapshot_heads (request_key, snapshot_id) VALUES (?, ?) '
                             'ON CONFLICT(request_key) DO UPDATE SET snapshot_id = excluded.snapshot_id',
                             (request_key, snapshot_id))
        finally:
            conn.close()

    def save(self, actor, request_key, input_key, profile, sources):
        result = deepcopy(profile)
        saved_at = datetime.now(timezone.utc).isoformat()
        result['pipeline']['snapshot'] = {'id': str(uuid4()), 'saved_at': saved_at,
                                          'request_fingerprint': request_key,
                                          'input_fingerprint': input_key}
        conn = self._connect()
        try:
            with conn:
                conn.execute('''INSERT INTO analysis_snapshots
                    (snapshot_id, request_key, input_key, actor_name, saved_at, profile_json, sources_json)
                    VALUES (?, ?, ?, ?, ?, ?, ?)''',
                    (result['pipeline']['snapshot']['id'], request_key, input_key,
                     actor, saved_at, json.dumps(result), json.dumps(sources)))
                conn.execute('INSERT INTO analysis_snapshot_heads (request_key, snapshot_id) VALUES (?, ?) '
                             'ON CONFLICT(request_key) DO UPDATE SET snapshot_id = excluded.snapshot_id',
                             (request_key, result['pipeline']['snapshot']['id']))
        finally:
            conn.close()
        return {'profile': result, 'sources': deepcopy(sources)}


def run_research(actor, settings, contract, *, refresh, store, collect, enrich, analyze, on_stage=None):
    """Load a saved result by default; explicit refresh always re-collects and re-analyzes."""
    request_key = request_fingerprint(actor, settings, contract)
    try:
        if not refresh:
            cached = store.find(request_key)
            if cached:
                return {**cached, 'reuse_reason': 'saved_snapshot'}
        if on_stage:
            on_stage('Collecting public sources...')
        plan = coverage_plan(settings['coverage']) if 'coverage' in settings else None
        collection_settings = {k: v for k, v in settings.items() if k != 'coverage'}
        if plan:
            collection_settings['max_results'] = plan['max_results']
        discovered = collect(actor, **collection_settings)
        if not discovered:
            raise AnalysisRunError('No source texts were collected.')
        collection_stats = {}
        if on_stage:
            on_stage(f"Discovered {len(discovered)} sources. Selecting reports for {plan['name'] if plan else 'standard'} coverage...")
        sources = enrich(actor, discovered, coverage=plan, stats=collection_stats, on_progress=on_stage) if plan else enrich(actor, discovered)
        if not sources:
            raise AnalysisRunError('No usable sources remained after selection.')
        input_key = input_fingerprint(actor, sources, contract)
        profile = analyze(actor, sources, on_stage=on_stage, coverage=plan) if plan else analyze(actor, sources, on_stage=on_stage)
        if collection_stats:
            profile['pipeline'].setdefault('coverage', {})['collection'] = collection_stats
        profile['pipeline'].update(
            discovered_source_count=len(discovered), article_count=sum(
                s.get('content_type', '').startswith('article_') for s in sources),
            evidence_scope='Selected public sources: ATT&CK reference, article texts/excerpts, and search snippets',
            collection_settings=deepcopy(settings), analysis_contract=deepcopy(contract),
            analysis_mode='refresh_and_reanalyze' if refresh else 'initial_analysis')
        saved = store.save(actor, request_key, input_key, profile, sources)
        return {**saved, 'reuse_reason': 'new_snapshot'}
    except sqlite3.Error as exc:
        raise AnalysisRunError('Local research snapshot storage failed; check database access.') from exc
