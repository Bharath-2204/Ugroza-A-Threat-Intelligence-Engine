# Technical notes

A Streamlit prototype for actor research using public search results, MITRE ATT&CK
group references, selected HTML reports, and two distinct Amazon Bedrock text models.

[Back to the project overview](../README.md). Commands below assume the repository root.

## Extraction and review

1. Collection retains the source text, title, URL, and category. Source IDs S1, S2,
   etc. correspond to the order of the retained source list. The selected research
   coverage preset controls source selection, publisher diversity, report downloads,
   and text budgets. Failed downloads
   retain their snippets and a collection note; PDFs/DOCX are not downloaded.
2. The extraction model returns atomic claims with verbatim evidence excerpts in
   document batches. Long retained texts are split into overlapping fragments with
   stable global source IDs. Repeated field/value claims are merged before review;
   up to ten distinct supporting quotations are retained per merged claim. Omitted
   evidence beyond that limit is counted in the duplicate audit metadata.
3. Python validates field types, source IDs, unique claim IDs, and quote presence.
   Whitespace, typographic quote/dash variants, inline Markdown links and paired
   inline-code delimiters can be normalized for matching. Matched evidence is
   always an unchanged substring of the retained original, including full markup
   when needed; the model's submitted quote is retained in the correction audit.
   No words or negation are removed. A model-supplied link destination absent from
   the source is not normalized away. A long quotation
   (at least 80 characters) assigned to the wrong known source can be repaired only
   when it matches exactly one retained source after that normalization. The actual
   source text and original model citation are retained for audit. No fuzzy or
   semantic matching is used.
   Claims with unverifiable evidence are quarantined individually and displayed in
   a separate audit panel. They never enter the profile or the review request.
   Malformed per-claim values (empty, null, non-string, or over 3,000 characters),
   invalid fields/types, missing IDs and non-object records are also quarantined
   independently. Their submitted records and type information remain auditable;
   no value is silently coerced or truncated into an asserted claim. Invalid batch
   envelopes, oversized batches, and duplicate claim IDs still abort the operation.
   Standalone/export validation remains strict, so malformed saved claims cannot
   enter STIX exports.
4. A separate model reviews up to twelve claims per request. Small contexts include
   all retained text. Larger contexts include the beginning of every retained source
   plus windows around the cited quotes, explicitly labeled as excerpts. These
   windows preserve supporting context but do not guarantee an exhaustive search for
   contradictions throughout every report. Oversized review groups are split before
   sending requests. Each claim is marked supported, contradicted, or insufficient_evidence.
5. Python requires a valid review before a claim can be supported. Invalid or
   missing per-claim reviews become explicitly labeled validator exclusions and
   remain available in a separate audit panel. Unknown or duplicate claim IDs still
   abort the operation. An insufficient-evidence review may have no source IDs;
   supported/contradicted reviews require valid citations. Only supported claims
   populate the dossier. All claims and verdicts are retained for manual inspection.
   Consolidation is deterministic; there is no third model or majority vote.
6. MITRE reference data is resolved separately from an exact, unambiguous group name
   or alias match in the downloaded Enterprise ATT&CK STIX bundle. Only direct,
   active group-to-technique uses relationships are displayed. Reference aliases,
   technique IDs, procedure descriptions, relationship IDs, and source provenance
   are retained. Reference lifecycle behaviors are shown separately from model-reviewed
   claims; they do not imply one chronological campaign or independent corroboration.

Field classification is checked separately from factual support. Shared definitions
cover geographic origin versus operator language, initial access versus execution,
platform targeting versus lateral movement, and ransomware partnerships versus C2.
A narrow deterministic policy rejects the known failure patterns before model review
and checks again before accepting supported reviews. The reviewer must return
`field_valid: true` and a nonempty `field_reason` for every supported claim. A true
statement assigned to the wrong field is excluded as insufficient evidence for that
field, not labeled a factual contradiction. Rejections remain visible for inspection.

Group origin cannot be inferred from a member/suspect's citizenship, nationality,
residence, arrest location, extradition destination, or birthplace. The extraction
and review instructions explicitly require a statement about the group's geographic
base or attribution. A deterministic guard rejects individual-context quotations
without explicit group-level evidence, including the observed dual-US/Estonian
citizenship error. An arrest report can still support origin if it separately states
the group's base; the presence of an arrest alone does not disqualify the source.
These are narrow regression guards, not a complete geopolitical attribution engine.

Generic ransomware use is also excluded from the execution field unless both the
claim and its evidence identify a concrete invocation mechanism (for example,
PowerShell, PsExec, an executable command or a script). Ransomware use can still
support an appropriate tool/outcome/motive claim. It is not promoted into an
execution procedure simply because malware necessarily executes code.

Reviewer response examples and local validation now share `review_contract.py`.
The per-claim schema requires `assessment_valid` for supported assessed motivation;
examples show the actual field instead of relying on narrative approval. The reviewer
must still independently judge the evidence and inference. An explicit false approval
is not retried into a positive decision.

A missing required field or other per-claim format failure is represented locally
as `invalid_review` with `failure_kind=format`, not as an evidence judgment. One
bounded reviewer request can repair the malformed records in a batch using the same
evidence and the required schema. No Python code infers an approval from a positive
narrative or fills in an omitted true flag. If repair remains malformed or fails,
those claims stay excluded. The original response and repair history remain auditable;
recovered format failures are labeled resolved and are not counted as current exclusions.
Unknown/duplicate claim identities still fail because they cannot be matched safely.
STIX exports exclude invalid reviews and recheck the group-origin guard on saved claims.

Operator language is retained in `reported_language`, separately from `origin`.
Alternative alias extraction excludes the canonical actor name; when the search uses
an alias, the matched ATT&CK object's name identifies the canonical name. Reference
STIX objects themselves remain unchanged. The current prompt is extraction-review-v11
and the field policy is field-policy-v4. These checks target demonstrated mistakes;
they do not constitute a complete semantic validator or eliminate model errors.

Model responses may use the requested object envelope, a direct array of stage
records, or a singleton array containing that envelope. These unambiguous packaging
variants are normalized locally before the same schema/evidence checks. No extra
model calls are made for this normalization. Mixed arrays, wrong-stage records,
scalars, prose, and malformed JSON remain errors. Parsing failures identify whether
claims extraction or review failed.

An empty extraction, or one with no evidence-valid claims, skips the review request and produces an explicitly empty
model-reviewed profile (MITRE references may still be available). An unrecovered failed, malformed, or truncated primary-stage response aborts the operation; partial
results are never committed to session state. Bounded reviewer recovery is described below. Existing database records still load
and are labeled as legacy dossiers. New metadata is saved inside the existing JSON
column, so no database migration is required.

## Research coverage, readable profiles, and repeatable research

**Identified Aliases** and the attribution profile now use one shared, deduplicated
alias list. Comma/semicolon lists from model output are split for presentation,
while commas inside parentheses are preserved. Sectors, regions, and tools are
also split and deduplicated. Compact tags show each unique value once; the collapsed
**Attribution sources** table retains provenance without repeating a caption after
every tag. This presentation cleanup does not rewrite the original audited claims.
A name present in both reference and reviewed claims is shown once with both provenances. The canonical actor name is omitted from this
alternative-name list.

The default **Load saved analysis** mode returns the exact stored dossier
and retained sources for the same actor, feed choices, coverage preset, model IDs,
region, inference settings, prompts, field policy, and selection version. A first
matching request collects and analyzes normally, then saves its output automatically
in the local SQLite database. Repeating it does not repeat collection or model calls.
This mode does not check whether newer public reporting exists. Snapshot timestamps
are visible in the dossier.

Choose **Refresh and re-analyze** to collect current public sources (including
clearing the MITRE download cache), always run fresh extraction/review, and save a
new snapshot. Identical retained text does not suppress model calls in this mode.
A refresh may produce different findings even when its input fingerprint is unchanged;
that is the explicit purpose of re-analysis. Failed collection/primary analysis does
not replace the previous saved result. Every completed fresh analysis appends a new
record, with a new snapshot ID, rather than overwriting earlier snapshots.

Old versions are kept in `analysis_snapshots`; a separate active-snapshot pointer
remembers the last saved version for each request. No automatic cleanup or full
version-history browser is included yet. The actor list represents explicitly
bookmarked dossiers; bookmarks can be replaced without deleting snapshots.

Identical candidate sets are selected in a stable order using relevance and URL/text
keys instead of search arrival order, keeping source IDs stable for identical input.
Live search results, website content, retrieval success, ATT&CK releases, and fresh
model responses can still change. Saved snapshots provide reproducibility rather
than a claim that fresh model inference is perfectly deterministic.

The former depth/search-hit slider is replaced by coordinated presets:

| Preset | Search hits/query | Sources | HTML report target | Download attempt cap | Unique claims for review | Per-report text | Total retained text |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Focused (default, lowest cost) | 5 | 12 | 3 | 6 | 60 | 12,000 chars | 48,000 chars |
| Balanced | 10 | 24 | 6 | 12 | 120 | 20,000 chars | 120,000 chars |
| Extended | 20 | 40 | 10 | 20 | 240 | 30,000 chars | 240,000 chars |

Values are upper budgets, not promises of complete reporting or findings. Publisher
selection first takes one candidate per host, then a second, and so on, with per-host
caps of 3/5/8. Every retained source gets an initial text allowance before extra
report text is allocated. An HTML failure consumes an attempt and retains its snippet, but a failed request
no longer consumes one of the successful-report targets. Failed attempts can be
replaced by another selected report, within the fixed attempt cap. At most two
requests per publisher host are made, with only one successful report per host;
401/403/429 and access-challenge responses stop further requests to that host.
PDFs/DOCX remain snippets.

Demo/event/marketing landing pages, tag/category/search indexes and generic section
roots are excluded before source slots are assigned. Report retrieval accepts HTML
and XHTML, preserves report headings, prefers the main article over short sidebar
cards, and recognizes established MITRE aliases when checking report relevance.
Original snapshots are unchanged by these selection improvements.

Retrieval uses ordinary HTTPS requests without bypassing authentication, paywalls,
CAPTCHAs or publisher blocking. Every attempted report records a specific outcome
such as HTTP 403, timeout, unsupported content, insufficient text, unsafe redirect,
or missing actor/alias. The audit retains the snippet on failure and shows the
attempt list. A run with no retrieved HTML reports explicitly states that it relied
on snippets/reference text. Mocked tests establish these behaviors, not live access
to every publisher.

Extraction uses at most 4/12/24 batches for Focused/Balanced/Extended, respectively,
with up to 24,000 source-body characters and 20 claims per batch. Long sources are
split into up-to-18,000-character fragments with overlap. The total unique-claim
budget may stop extraction before every fragment is processed. Duplicate claims
are merged using exact field and normalized value; this is not semantic deduplication.

Review batches contain up to twelve claims and at most 50,000 source-body characters.
The same two model roles are used across all batches, so broader coverage makes more
requests and usually costs more. The old single-request 40-claim ceiling is no longer
the dossier limit. Each individual extraction response still has a structural ceiling
of forty records; the requested per-batch budget is twenty and excess records are
excluded with an explicit coverage-budget reason.

**Research coverage details** shows discovered, retained, skipped and shortened
sources, report successes/failures, processed text per source, extraction/review
batch counts, duplicate claims, and budget exclusions. A source is fully processed
only when all its retained text was included in extraction requests. This does not
mean its complete fetched document was retained or every fact was extracted.
Changing the preset invalidates the matching research cache. Old dossiers still
render with the cleaned profile presentation but need a new analysis to obtain the
new coverage statistics and batched results.

## Motivation reporting and assessments

The motivation field distinguishes directly reported motives (`claim_type=reported`)
from evidence-based financial-motive assessments (`claim_type=assessment`, with an
`assessment_reason`). Monetizing stolen access, extortion for payment, and stealing
cryptocurrency for gain can support an assessed financial objective. Generic data
theft, a ransomware name, financial-sector targets, nationality, and language alone
are insufficient. A financial objective is not automatically a sole or primary motive.

Both the normal extractor and reviewer receive these rules. Assessments require
an explicit evidence-to-motive explanation, exact citations, and the reviewer's
`assessment_valid=true` as well as valid factual/field checks. They appear as, for
example, **Financial gain (assessment)**. The STIX note preserves the assessment
label and rationale; MITRE's canonical objects are not modified.

If no motivation survives initial review, one bounded targeted pass examines up
to six retained-source windows containing motive or monetization evidence (12,000
characters maximum). Keyword matching only selects context; it never fills the
field. The extractor may propose up to three motivation claims, within the remaining
coverage claim budget, followed by at most one reviewer request. When relevant
windows exist, one claim slot is reserved during the ordinary pass so the follow-up
is not crowded out by other findings. The follow-up is skipped when a supported
motivation already exists or relevant windows are unavailable.

The motivation extraction/review follow-up ordinarily adds up to two requests.
Review batches, including a targeted motivation review, may add one further reviewer
request when required response fields are missing or malformed. There is at most
one format-repair attempt per review batch; negative evidence decisions do not trigger
format repair. A missing assessment flag that stays unresolved is shown as a review
format error rather than a claim that motivation evidence is absent. All successful response
usage is included in token totals. The motivation audit records request attempts,
source IDs, candidates, supported findings, and the reason motivation remains unknown.
If the optional follow-up fails, already validated findings are retained; unreviewed
candidates never become supported facts. A failure message is shown without provider
request details. Ordinary extraction/review failures still abort the new analysis.

The **Motivation assessment details** expander and claim audit explain the result.
Old saved dossiers and downloaded files are not rewritten. Use **Refresh and
re-analyze** to regenerate them under the updated rules. No actor-specific motivation
is hardcoded, and offline tests do not establish live model accuracy.

## Analyst exports

Open a completed dossier and click **Prepare and validate exports** under **Analyst
exports**. Preparation is local and makes no model, search, or enrichment calls.
The two download buttons appear independently when each format passes validation.
Prepared files are retained for the current dossier in session state; changing the
actor, dossier, or sources invalidates the previous downloads.

### STIX 2.1 bundle

The download is a draft `grouping`, not a published `report`. Supported claims are
exported as `note` objects with their quoted evidence, source URLs, automated review
reason, and model/prompt provenance. Rejected claims and validator exclusions are
omitted. Saved supported claims are revalidated against their retained source text and the
current classification rules. A supported claim must also retain an explicit model
field assessment; older notes lacking it require re-analysis. Prepared downloads are
invalidated when the field-policy version changes. Field assessment explanations are
included in exported notes.

For MITRE matches, the collector now uses MITRE's STIX 2.1 `attack-stix-data` feed.
It retains the original group, attack patterns, direct `uses` relationships, and
referenced identities/markings. The exporter preserves these objects, including IDs,
versions, timestamps, authorship, custom MITRE properties, and existing markings.
It does not turn extracted strings into new malware/tool entities or indicators,
assign confidence percentages, create sightings, or infer observations in your network.
If no MITRE group matches, a local research-subject intrusion set and supported
claim notes can still be exported. The local subject contains only its supplied name.

Validation uses python-stix2 parsing, stix2-validator's STIX 2.1 schema checks, and
an explicit check that all included references resolve inside the bundle. Validation
warnings are displayed separately; passing validates structure, not factual accuracy.
Known STIX types with MITRE custom properties are allowed; arbitrary custom object
types are rejected. Imported snapshots are not rewritten to make them pass validation.

### ATT&CK Navigator layer

The Enterprise ATT&CK layer uses format 4.5 (Navigator 5.2.0 compatibility target).
It highlights direct group-technique relationships from the retained original STIX
snapshot and includes procedure descriptions and source links. Blue means reported
use in ATT&CK; it does not represent detection coverage, severity, or a confidence score.
Technique summaries generated by models are not used to construct the layer.

The file is checked against a local JSON Schema for Ugroza's emitted subset of the
[Navigator layer specification](https://github.com/mitre-attack/attack-navigator/blob/main/layers/spec/v4.5/layerformat.md)
and checked for duplicate techniques. This is not an interactive Navigator import test.
When the retained collection supplies its ATT&CK release, that release is included;
otherwise a warning explains that Navigator will use its current release.

To inspect it manually, open [ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/),
choose **Open Existing Layer**, and load the downloaded JSON from your computer.
Use the ATT&CK release recorded in the file when available. For STIX, import the JSON
through your chosen CTI platform's STIX import workflow; platform support for grouping,
note, and custom MITRE properties varies. No external platform import or TAXII publishing
is performed by Ugroza.

Older saved dossiers lack original STIX snapshots. Re-analyze the actor with MITRE
enabled to create the reference exports; the UI explains this instead of inventing
replacement MITRE IDs. Missing model-review provenance also requires re-analysis.

## Configuration

Use Python 3.13 and install `requirements.txt` in a virtual environment. These
versions reflect the existing development environment, not a tested clean install.
Copy the settings in `.streamlit/secrets.example.toml` into your private secrets
file, merging them with existing settings. Environment variables take precedence.

The selected pair is Amazon Nova Micro for extraction and Mistral Large 3 for review:

```toml
BEDROCK_EXTRACTOR_MODEL_ID = "amazon.nova-micro-v1:0"
BEDROCK_REVIEWER_MODEL_ID = "mistral.mistral-large-3-675b-instruct"
```

Set `BEDROCK_EXTRACTOR_MODEL_ID` and `BEDROCK_REVIEWER_MODEL_ID` to two distinct
model or inference-profile IDs enabled in your account and chosen region. Different
model families are recommended, but distinct IDs alone do not prove independent
training or independent errors. Model access is not verified until you run an analysis. Both models
must support Converse, system messages, temperature=0, and maxTokens=6000.

AWS authentication uses the standard boto3 credential chain unless access keys are
explicitly supplied through environment variables or Streamlit secrets. Temporary
credentials may also specify AWS_SESSION_TOKEN. Never commit actual secrets.
The AWS principal requires permission to invoke both chosen models/inference profiles.

Launch from the repository root with:

```sh
streamlit run app.py
```

Offline tests (no server, search, or Bedrock requests):

```sh
python -m unittest discover -s tests -v
```

## Limits and manual review

- Collection combines snippets and HTML report text according to the selected
  coverage preset; truncated sources are labeled. JavaScript-only, blocked, PDF,
  or DOCX reports may remain snippets. This is not exhaustive collection.
- HTML collection validates every redirect against a publisher allowlist, limits
  download size and time, and records retrieval time. Text extraction is heuristic.
- Empty model fields mean no reviewed claim was extracted, not that the actor has no such behavior.
- Quote matching checks text presence, not truth. Model review can make mistakes;
  verdicts are automated assessments, not calibrated probabilities or human approval.
- Conflicting supported claims are retained with their citations, not resolved by vote.
- ATT&CK references require a working bundle download/cache and an exact group match.
  Indirect campaign/software relationships and deprecated/revoked objects are not
  included. An unknown group can still have model-reviewed behaviors but no reference mappings.
- Preset-specific document, text, extraction-batch and claim budgets bound work.
  Review excerpts are explicitly labeled. Character budgets do not guarantee
  compatibility with every model's token window. Coverage does not guarantee accuracy.
- Each analysis uses two model roles across multiple sequential batch requests. Token usage, model IDs,
  UTC generation time, and prompt version are retained. There are no automatic
  re-extraction loops; bounded SDK retries can still increase request cost.
- Prompt instructions and validation reduce some risks from untrusted source content;
  they do not guarantee resistance to prompt injection.
- Bookmarks replace the bookmarked actor dossier. Automatically saved research snapshots retain earlier analyses; a version-history browsing interface is future work.

Bedrock API reference:
https://docs.aws.amazon.com/bedrock/latest/userguide/conversation-inference.html


Reviewer output-limit recovery: a Bedrock `max_tokens` stop discards the entire
incomplete response and triggers one recovery round, splitting the claim group
in half (a singleton is retried once). Each fresh response still passes all
review and evidence validators. Source context is unchanged. At most two recovery
requests are made per original group, plus the existing bounded format repair per
response. Token usage includes the discarded response on successful recovery.
Other stop reasons, including filtering and guardrail interventions, fail closed
without this retry. The error displays the stop code; old generic errors do not
establish why a historical request stopped. Recovery can incur extra model cost.
