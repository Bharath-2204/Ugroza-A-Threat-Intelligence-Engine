import html
import json
import re
import time
import streamlit as st
from database import init_db, save_dossier_to_db, get_saved_actors, load_dossier_from_db
from scrapers import gather_osint_data, load_mitre_attack_bundle
from source_documents import select_and_enrich
from llm import generate_intel_profile, model_configuration, analysis_contract, PipelineError
from export_ui import render_export_controls
from claim_policy import CATEGORY_POLICY_VERSION
from dossier_view import alias_entries, list_entries, display_text
from research_coverage import PRESETS, coverage_plan
from motivation import motivation_status_message
from analysis_runs import AnalysisRunError, SnapshotStore, run_research

# Initialize SQLite database structures
init_db()

# --- STREAMLIT UI CONFIGURATION ---
st.set_page_config(page_title="Ugroza CTI", page_icon="", layout="wide")

# Sophisticated, minimalist enterprise dark theme styles
st.markdown("""
<style>
    /* Global Background and Typography */
    .stApp { background-color: #0b0f19; color: #adbac7; font-family: 'Inter', -apple-system, sans-serif; }
    
    /* Input Elements */
    .stTextInput>div>div>input { background-color: #121824; color: #adbac7; border: 1px solid #222e47; border-radius: 4px; }
    .stTextInput>div>div>input:focus { border-color: #4b7bec; box-shadow: none; }
    
    /* Headers */
    h1, h2, h3, h4 { color: #f0f6fc; font-weight: 600; letter-spacing: -0.5px; }
    
    /* Custom Metric Cards */
    .metric-card {
        background-color: #121824;
        border: 1px solid #222e47;
        border-radius: 6px;
        padding: 1rem;
        text-align: left;
    }
    .metric-label { font-size: 0.8rem; color: #768390; text-transform: uppercase; letter-spacing: 0.5px; margin-bottom: 0.25rem; }
    .metric-value { font-size: 1.4rem; font-weight: 700; color: #cdd9e5; }
    
    .profile-tags { display: flex; flex-wrap: wrap; gap: 6px; margin: 0 0 18px; }
    .profile-tag { display: inline-block; padding: 4px 9px; border: 1px solid #29364a;
                   border-radius: 5px; background: #151e2b; color: #cdd9e5;
                   font-size: 0.85rem; line-height: 1.5; }
    /* Tab adjustments */
    button[data-baseweb="tab"] { color: #768390 !important; font-size: 0.95rem; }
    button[data-baseweb="tab"][aria-selected="true"] { color: #4b7bec !important; border-bottom-color: #4b7bec !important; }
</style>
""", unsafe_allow_html=True)

# State tracking management configuration
if 'current_intel' not in st.session_state:
    st.session_state.current_intel = None
if 'current_sources' not in st.session_state:
    st.session_state.current_sources = []
if 'active_actor' not in st.session_state:
    st.session_state.active_actor = ""

def reset_session():
    st.session_state.current_intel = None
    st.session_state.current_sources = []
    st.session_state.active_actor = ""
    st.session_state.actor_query = ""
    st.session_state.history_actor = "-- Select Target Group --"


st.session_state.setdefault("actor_query", st.session_state.active_actor)

# --- SIDEBAR CONTROLS ---
with st.sidebar:
    st.markdown("### Platform Configuration")
    st.markdown("##### Intelligence Feeds")
    st.caption("Two-model workflow: extraction → evidence review")
    try:
        extractor_id, reviewer_id = model_configuration()
        st.caption(f"Extractor: {extractor_id}")
        st.caption(f"Reviewer: {reviewer_id}")
    except PipelineError as config_error:
        st.info(str(config_error))
    enable_mitre = st.checkbox("MITRE ATT&CK Framework", value=True)
    enable_vendors = st.checkbox("Commercial CTI Vendor Feeds", value=True)
    enable_gov_media = st.checkbox("Government Advisories & Technical Media", value=True)
    
    st.markdown("---")
    st.markdown("##### Research coverage")
    coverage_name = st.selectbox("Coverage preset", list(PRESETS), index=0,
                                 help="Coordinates search breadth, retained documents, HTML downloads, and extraction/review batches.")
    selected_coverage = coverage_plan(coverage_name)
    st.caption(f"Up to {selected_coverage['max_sources']} retained sources · "
               f"{selected_coverage['max_reports']} HTML reports targeted · "
               f"{selected_coverage['max_claims']} unique claims for review.")
    st.caption(f"Long documents are processed in batches. At most {selected_coverage['report_attempt_budget']} download attempts. Broader coverage increases collection time and model usage; Focused is the lowest-cost option.")
    analysis_mode = st.radio("Analysis mode", ["Load saved analysis", "Refresh and re-analyze"],
                             help="Load uses the saved result for matching settings. Refresh fetches current sources, always runs extraction and review again, and saves a new snapshot—even if source text is unchanged.")
    st.caption("Load: no model usage when a matching snapshot exists. Refresh: new model usage every run. If no saved match exists, an initial analysis is created.")
    
    # Historical Repositories Cache Dropdown
    st.markdown("---")
    st.markdown("##### Bookmarked dossiers")
    saved_intel_list = get_saved_actors()
    
    if saved_intel_list:
        selected_history = st.selectbox(
            "Load bookmarked dossier:",
            ["-- Select Target Group --"] + saved_intel_list,
            label_visibility="collapsed",
            key="history_actor"
        )
        if st.button("Load bookmarked dossier", width="stretch") and selected_history != "-- Select Target Group --":
            intel_json, sources_json = load_dossier_from_db(selected_history)
            if intel_json:
                st.session_state.current_intel = json.loads(intel_json)
                st.session_state.current_sources = json.loads(sources_json) if sources_json else []
                st.session_state.active_actor = selected_history
                st.session_state.actor_query = selected_history
    else:
        st.caption("No bookmarked dossiers yet. Completed research snapshots are saved automatically.")
        
    st.markdown("---")
    

# --- MAIN ENGINE LAYOUT ---
st.title("Ugroza: A Threat Intelligence Engine")
st.markdown("<p style='color: #768390; margin-top: -15px;'>Evidence-Reviewed Adversary Profiling from Public Sources</p>", unsafe_allow_html=True)

# Unified Search/Action row
search_col, btn_gen, btn_clr = st.columns([3, 0.8, 0.8])

with search_col:
    actor_input = st.text_input(
        "Search Threat Actor / APT Group:",
        placeholder="e.g., Scattered Spider, Volt Typhoon, Lazarus Group",
        label_visibility="collapsed",
        key="actor_query"
    )

with btn_gen:
    # Margins aligned to simulate uniform toolbar behavior
    st.markdown("<div style='margin-top: 0px;'></div>", unsafe_allow_html=True)
    run_button = st.button("Analyze Target", width="stretch", type="primary")

with btn_clr:
    st.markdown("<div style='margin-top: 0px;'></div>", unsafe_allow_html=True)
    st.button("Reset Session", width="stretch", on_click=reset_session)

if run_button:
    if not (enable_mitre or enable_vendors or enable_gov_media):
        st.error("Operation halted: Select at least one active intelligence feed in the configuration pane.")
    elif not actor_input.strip():
        st.error("Operation halted: A valid threat actor designation or alias is required.")
    else:
        try:
            contract = analysis_contract(selected_coverage)
        except PipelineError as config_error:
            st.error(str(config_error))
            st.stop()
        settings = {"enable_mitre": enable_mitre, "enable_vendors": enable_vendors,
                    "enable_gov_media": enable_gov_media, "coverage": coverage_name}
        refresh = analysis_mode == "Refresh and re-analyze"
        if refresh and enable_mitre:
            load_mitre_attack_bundle.clear()
        with st.status("Loading or preparing actor research...", expanded=True) as status:
            try:
                result = run_research(
                    actor_input.strip(), settings, contract, refresh=refresh, store=SnapshotStore(),
                    collect=gather_osint_data, enrich=select_and_enrich,
                    analyze=generate_intel_profile, on_stage=st.write)
            except (PipelineError, AnalysisRunError) as run_error:
                status.update(label="Research could not be completed", state="error")
                st.error(str(run_error))
                st.info("No new dossier was committed. Any previously displayed dossier is unchanged.")
                st.stop()
            st.session_state.current_intel = result["profile"]
            st.session_state.current_sources = result["sources"]
            st.session_state.active_actor = actor_input.strip()
            reason = result["reuse_reason"]
            if reason == "saved_snapshot":
                st.write("Loaded the exact saved analysis. No searches, report downloads, or model calls were needed.")
            else:
                st.write("Fresh model analysis saved as a new local snapshot.")
            status.update(label="Saved research loaded" if reason != "new_snapshot" else "Evidence review complete",
                          state="complete", expanded=True)

# --- INTEL PRESENTATION LAYER ---
if st.session_state.current_intel:
    intel = st.session_state.current_intel
    
    if "error" in intel:
        st.error(f"Upstream Error: {intel['error']}")
    else:
        st.markdown("---")
        
        # Dossier Header Area
        header_col, save_col = st.columns([4, 1])
        with header_col:
            st.subheader(f"Threat Dossier: {st.session_state.active_actor.upper()}")
        with save_col:
            if st.button("Bookmark dossier", width="stretch"):
                intel_str = json.dumps(intel)
                sources_str = json.dumps(st.session_state.current_sources)
                if save_dossier_to_db(st.session_state.active_actor, intel_str, sources_str):
                    st.toast(f"Dossier bookmarked for {st.session_state.active_actor.upper()}", icon="💾")
                    time.sleep(0.5)
                    st.rerun()

        if intel.get("schema_version") == 2:
            pipeline = intel["pipeline"]
            st.caption(f"Evidence scope: {pipeline['evidence_scope']}. Model review is not human verification.")
            st.caption(f"Generated (UTC): {pipeline['generated_at']}")
            snapshot = pipeline.get("snapshot")
            if snapshot:
                st.caption(f"Snapshot: {snapshot['id']} · saved {snapshot['saved_at']}. Use Refresh and re-analyze to collect current sources and run a fresh assessment.")
                with st.expander("Research reproducibility details", expanded=False):
                    st.json({"snapshot": snapshot, "collection_settings": pipeline.get("collection_settings"),
                             "analysis_contract": pipeline.get("analysis_contract")})
            st.info(pipeline["attack_mapping"])
            if pipeline.get("category_policy_version") != CATEGORY_POLICY_VERSION:
                st.warning("This saved dossier uses earlier classification checks. Re-analyze to update field assignments before exporting supported STIX claims.")
            coverage = pipeline.get("coverage")
            if coverage:
                collection = coverage.get("collection", {})
                st.caption(f"{coverage.get('preset', 'Saved')} coverage · "
                           f"{collection.get('discovered', pipeline.get('discovered_source_count', '?'))} discovered · "
                           f"{coverage.get('retained_sources', '?')} retained · "
                           f"{coverage.get('sources_fully_processed', '?')} processed in full · "
                           f"{collection.get('report_successes', 0)} HTML reports retrieved")
                if collection.get("report_attempts", 0) and not collection.get("report_successes", 0):
                    st.warning("No HTML reports were retrieved in this run. Findings rely on retained search snippets and ATT&CK reference text; check retrieval details below.")
                if collection.get("truncated") or coverage.get("extraction_batches_skipped") or coverage.get("claim_budget_reached"):
                    st.info("Coverage limits were reached. Open coverage details to see omitted or shortened material.")
                with st.expander("Research coverage details", expanded=False):
                    if coverage.get("source_processing"):
                        st.dataframe(coverage["source_processing"], hide_index=True, width="stretch")
                        st.caption("Processing status refers to retained text; fetched reports may also have been shortened during collection.")
                    if collection.get("fetch_outcomes"):
                        st.markdown("**Report retrieval attempts**")
                        st.dataframe(collection["fetch_outcomes"], hide_index=True, width="stretch")
                    elif collection.get("report_attempts"):
                        st.caption("This saved run predates detailed retrieval diagnostics. Refresh and re-analyze to record failure reasons.")
                    summary = {k: v for k, v in coverage.items() if k != "source_processing"}
                    if "collection" in summary:
                        summary["collection"] = {k: v for k, v in collection.items() if k != "fetch_outcomes"}
                    st.json(summary)
                    if intel.get("coverage_rejections"):
                        st.json(intel["coverage_rejections"])
            claims = intel.get("claims", [])
            supported_count = sum(c["review"]["verdict"] == "supported" for c in claims)
            st.write(f"{supported_count} supported claims · {len(claims) - supported_count} excluded claims")
            if not supported_count:
                st.warning("No claims passed model review. ATT&CK reference data may still be available below.")
            rejections = intel.get("validation_rejections", [])
            if rejections:
                st.warning(f"{len(rejections)} claims were excluded before model review because their structure or evidence was invalid.")
                with st.expander("Claims rejected by extraction validation", expanded=False):
                    for rejected in rejections:
                        st.text(f"{rejected['claim_id']} · {rejected['field']}")
                        st.text(rejected["value"])
                        st.text(rejected["reason"])
                        if rejected.get("stage") == "claim_validation":
                            st.caption(f"Value type: {rejected.get('value_type', 'unknown')}; the submitted value was not coerced or shortened into a claim.")
                            st.json(rejected.get("submitted_claim"))
                        else:
                            st.json(rejected.get("submitted_evidence"))
            field_rejections = intel.get("field_validation_rejections", [])
            if field_rejections:
                st.warning(f"{len(field_rejections)} claims were excluded because their facts did not establish the assigned analytical field.")
                with st.expander("Claims rejected by field validation", expanded=False):
                    for rejected in field_rejections:
                        st.text(f"{rejected['claim_id']} · {rejected['field']}: {rejected['value']}")
                        st.text(rejected["reason"])
                        st.json(rejected["submitted_evidence"])
            review_rejections = intel.get("review_validation_rejections", [])
            if review_rejections:
                unresolved = {r["claim_id"] for r in review_rejections if not r.get("resolved")}
                if unresolved:
                    st.warning(f"{len(unresolved)} claims have invalid or missing reviews. Format failures are not evidence judgments.")
                with st.expander("Review validation and format-repair history", expanded=False):
                    for rejected in review_rejections:
                        label = "Recovered" if rejected.get("resolved") else "Excluded"
                        st.text(f"{rejected['claim_id']} · {label}: {rejected['reason']}")
                        st.json(rejected.get("submitted_review"))
            with st.expander("Claim evidence and model review", expanded=False):
                for claim in claims:
                    with st.container(border=True):
                        verdict = "Review format error" if claim["review"]["verdict"] == "invalid_review" else claim["review"]["verdict"]
                        st.text(f"{claim['claim_id']} · {claim['field']} · {verdict}")
                        st.write(claim["value"])
                        if claim.get("claim_type") == "assessment":
                            st.text("Assessed finding: " + claim.get("assessment_reason", ""))
                        origin = claim["review"].get("assessment_origin", "reviewer")
                        st.text(f"Assessment ({origin}): " + claim["review"]["reason"])
                        if claim["review"].get("field_reason"):
                            st.text("Field assessment: " + claim["review"]["field_reason"])
                        st.text("Review sources: " + ", ".join(claim["review"]["source_ids"]))
                        for evidence in claim["evidence"]:
                            st.text(f"[{evidence['source_id']}] {evidence['quote']}")
                            if evidence.get("citation_correction"):
                                st.caption("Citation matched to retained source text; original submission:")
                                st.json(evidence["citation_correction"])
                st.json(pipeline)
            if pipeline.get("motivation_check"):
                with st.expander("Motivation assessment details", expanded=False):
                    st.json(pipeline["motivation_check"])
            render_export_controls(st.session_state.active_actor, intel, st.session_state.current_sources)
        else:
            st.warning("Legacy dossier: this record has not passed the two-model evidence review.")

        displayed_aliases = alias_entries(intel, st.session_state.active_actor)
        # Clean, Custom Metric Grid Layout
        m1, m2, m3, m4 = st.columns(4)
        with m1:
            st.markdown(f"<div class='metric-card'><div class='metric-label'>Suspected Origin</div><div class='metric-value'>{html.escape(display_text(intel.get('origin', 'Unknown')))}</div></div>", unsafe_allow_html=True)
        with m2:
            st.markdown(f"<div class='metric-card'><div class='metric-label'>Motivation</div><div class='metric-value'>{html.escape(display_text(intel.get('motivation', 'Unknown')))}</div></div>", unsafe_allow_html=True)
            if intel.get("motivation", "Unknown") == "Unknown" and intel.get("pipeline", {}).get("motivation_check"):
                st.caption(motivation_status_message(intel["pipeline"]["motivation_check"]))
        with m3:
            st.markdown(f"<div class='metric-card'><div class='metric-label'>Identified Aliases</div><div class='metric-value'>{len(displayed_aliases)}</div></div>", unsafe_allow_html=True)
        with m4:
            st.markdown(f"<div class='metric-card'><div class='metric-label'>Mapped MITRE TTPs</div><div class='metric-value'>{len(intel.get('mitre_ttps', [])) if intel.get('mitre_ttps') else 0}</div></div>", unsafe_allow_html=True)

        st.markdown("<br>", unsafe_allow_html=True)

        # Main Body Splitting Matrix
        col1, col2 = st.columns([1, 1.6])
        with col1:
            with st.container(border=True):
                st.markdown("#### Attribution Profile")
                
                st.caption("Reported actor characteristics and targeting. Sources are available below.")
                st.markdown("**Operator language**")
                language = display_text(intel.get("reported_language", "Unknown"))
                st.write(language if language != "Unknown" else "Not established in reviewed reporting")

                profile_rows = []
                for claim in intel.get("claims", []):
                    if (claim.get("field") in ("origin", "motivation", "reported_language")
                            and claim.get("review", {}).get("verdict") == "supported"):
                        refs = ", ".join(dict.fromkeys(e["source_id"] for e in claim.get("evidence", [])))
                        profile_rows.append({"Field": {"origin": "Origin", "motivation": "Motivation", "reported_language": "Operator language"}[claim["field"]],
                                             "Value": claim["value"] + (" (assessment)" if claim.get("claim_type") == "assessment" else ""), "Sources": f"Model-reviewed [{refs}]"})
                sections = [("Aliases", displayed_aliases),
                            ("Target sectors", list_entries(intel, "target_sectors")),
                            ("Target regions", list_entries(intel, "target_geographies")),
                            ("Tools & malware", list_entries(intel, "known_malware_tools"))]
                for label, entries in sections:
                    st.markdown(f"**{label}**" + (f" · {len(entries)}" if entries else ""))
                    if entries:
                        chips = "".join(f"<span class='profile-tag'>{html.escape(entry['name'])}</span>" for entry in entries)
                        st.markdown(f"<div class='profile-tags'>{chips}</div>", unsafe_allow_html=True)
                        for entry in entries:
                            profile_rows.append({"Field": label, "Value": entry["name"],
                                                 "Sources": " · ".join(entry["provenance"])})
                    else:
                        st.caption("Not established in this dossier")
                with st.expander("Attribution sources", expanded=False):
                    if profile_rows:
                        st.dataframe(profile_rows, hide_index=True, width="stretch")
                    st.caption("Model-reviewed entries and MITRE reference entries retain distinct provenance. Full quotations are in the claim audit trail.")
                
        with col2:
            with st.container(border=True):
                st.markdown("#### MITRE ATT&CK Technical Framework")
                mitre_list = intel.get("mitre_ttps", [])
                if mitre_list:
                    table_md = "| Technical ID | Tactic Category | Technique | Operational Behavior Context |\n|:---|:---|:---|:---|\n"
                    for ttp in mitre_list:
                        tid = ttp.get("id", "N/A")
                        technique_path = tid.replace(".", "/")
                        formatted_id = f"[`{tid}`](https://attack.mitre.org/techniques/{technique_path}/)" if re.fullmatch(r"T\d{4}(?:\.\d{3})?", tid) else f"`{tid}`"
                        table_md += f"| {formatted_id} | *{ttp.get('tactic')}* | **{ttp.get('name')}** | {ttp.get('description')} |\n"
                    st.markdown(table_md)
                else:
                    st.caption("No exact ATT&CK group reference mappings available.")

        # Kill Chain Lifecycle Architecture (Clean Tabs instead of crowded expanders)
        st.markdown("<br>", unsafe_allow_html=True)
        st.markdown("#### Adversary Kill Chain & Attack Lifecycle")
        
        lifecycle = intel.get("attack_lifecycle", {})
        
        lc_tabs = st.tabs([
            "Initial Access", "Execution", "Persistence", "Credential Access", 
            "Lateral Movement", "Defense Evasion", "Command & Control", "Strategic Goal"
        ])
        
        mapping = [
            ("initial_access", lc_tabs[0]), ("execution", lc_tabs[1]),
            ("persistence", lc_tabs[2]), ("credential_access", lc_tabs[3]),
            ("lateral_movement", lc_tabs[4]), ("defense_evasion", lc_tabs[5]),
            ("command_and_control", lc_tabs[6]), ("final_goal", lc_tabs[7])
        ]
        
        for key, tab_obj in mapping:
            with tab_obj:
                st.markdown("<div style='margin-top: 10px;'></div>", unsafe_allow_html=True)
                st.write(lifecycle.get(key, "No model-reviewed claim extracted for this phase."))
                reference_behaviors = intel.get("attack_reference", {}).get("lifecycle", {}).get(key, [])
                if reference_behaviors:
                    st.markdown("**MITRE ATT&CK reference behaviors**")
                    st.caption("Group-level reported behavior; not a single campaign sequence or a model-reviewed assessment.")
                    for behavior in reference_behaviors:
                        st.write(behavior)

        # Campaign Summary Detail Box
        st.markdown("<br>", unsafe_allow_html=True)
        with st.container(border=True):
            st.markdown("#### Recent Campaign Analysis")
            st.write(intel.get("recent_activity", "No context tracked."))
        
        # Ground-Truth Audit Trail Verification
        if st.session_state.current_sources:
            st.markdown("<br>", unsafe_allow_html=True)
            with st.expander("Source Verification Audit Trail", expanded=False):
                source_categories = {
                    "Frameworks (MITRE)": [s for s in st.session_state.current_sources if s['category'] == "MITRE"],
                    "Vendor Intel": [s for s in st.session_state.current_sources if s['category'] == "Vendor"],
                    "Government/Media Advisories": [s for s in st.session_state.current_sources if s['category'] == "Gov/Media"]
                }
                
                audit_tabs = st.tabs(list(source_categories.keys()))
                for tab, (cat_name, sources) in zip(audit_tabs, source_categories.items()):
                    with tab:
                        st.markdown("<div style='margin-top: 10px;'></div>", unsafe_allow_html=True)
                        if sources:
                            for s_idx, src in enumerate(sources):
                                with st.container(border=True):
                                    source_id = src.get("source_id", f"S{st.session_state.current_sources.index(src) + 1}")
                                    st.text(f"[{source_id}] {src['title']}")
                                    st.caption(f"Target Reference: {src['url']}")
                                    st.caption(f"Content: {src.get('content_type', 'search_snippet')}")
                                    if src.get("content_truncated"):
                                        st.caption("Source text is an excerpt; remaining document content was not supplied to the models.")
                                    if src.get("collection_error"):
                                        st.caption(f"Retrieval status: {src['collection_error']['code']}")
                                    if src.get("collection_note"):
                                        st.caption(src["collection_note"])
                                    body = src["body"]
                                    preview = body[:350]
                                    st.text(preview + ("…" if len(body) > 350 else ""))
                                    if len(body) > 350:
                                        st.caption(f"Preview: 350 of {len(body):,} retained characters.")
                                        if st.checkbox("Show full retained source text", key=f"source_text_{source_id}"):
                                            st.text_area(
                                                "Retained source text", value=body, height=260,
                                                disabled=True, key=f"source_body_{source_id}")
                        else:
                            st.caption("No diagnostic materials registered in this data tier.")
