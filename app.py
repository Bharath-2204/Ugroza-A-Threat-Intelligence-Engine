import json
import re
import time
import streamlit as st
from database import init_db, save_dossier_to_db, get_saved_actors, load_dossier_from_db
from scrapers import gather_osint_data
from llm import generate_intel_profile, clean_and_parse_json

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

# --- SIDEBAR CONTROLS ---
with st.sidebar:
    st.markdown("### Platform Configuration")
    st.markdown("##### Intelligence Feeds")
    enable_mitre = st.checkbox("MITRE ATT&CK Framework", value=True)
    enable_vendors = st.checkbox("Commercial CTI Vendor Feeds", value=True)
    enable_gov_media = st.checkbox("Government Advisories & Technical Media", value=True)
    
    st.markdown("---")
    st.markdown("##### Search Controls")
    max_results_per_query = st.slider("Depth (Results per engine query)", min_value=5, max_value=20, value=10)
    
    # Historical Repositories Cache Dropdown
    st.markdown("---")
    st.markdown("##### Historical Repositories")
    saved_intel_list = get_saved_actors()
    
    if saved_intel_list:
        selected_history = st.selectbox(
            "Load cached dossier:",
            ["-- Select Target Group --"] + saved_intel_list,
            label_visibility="collapsed"
        )
        if selected_history != "-- Select Target Group --":
            intel_json, sources_json = load_dossier_from_db(selected_history)
            if intel_json:
                st.session_state.current_intel = json.loads(intel_json)
                st.session_state.current_sources = json.loads(sources_json) if sources_json else []
                st.session_state.active_actor = selected_history
    else:
        st.caption("No localized database cache tracked yet.")
        
    st.markdown("---")
    

# --- MAIN ENGINE LAYOUT ---
st.title("Ugroza: A Threat Intelligence Engine")
st.markdown("<p style='color: #768390; margin-top: -15px;'>OSINT-Driven Adversary Profiling from Vetted Intelligence Sources</p>", unsafe_allow_html=True)

# Unified Search/Action row
search_col, btn_gen, btn_clr = st.columns([3, 0.8, 0.8])

with search_col:
    actor_input = st.text_input(
        "Search Threat Actor / APT Group:",
        value=st.session_state.active_actor,
        placeholder="e.g., Scattered Spider, Volt Typhoon, Lazarus Group",
        label_visibility="collapsed"
    )

with btn_gen:
    # Margins aligned to simulate uniform toolbar behavior
    st.markdown("<div style='margin-top: 0px;'></div>", unsafe_allow_html=True)
    run_button = st.button("Analyze Target", use_container_width=True, type="primary")

with btn_clr:
    st.markdown("<div style='margin-top: 0px;'></div>", unsafe_allow_html=True)
    clear_button = st.button("Reset Session", use_container_width=True)

if clear_button:
    st.session_state.current_intel = None
    st.session_state.current_sources = []
    st.session_state.active_actor = ""
    st.rerun()

if run_button:
    if not (enable_mitre or enable_vendors or enable_gov_media):
        st.error("Operation halted: Select at least one active intelligence feed in the configuration pane.")
    elif not actor_input.strip():
        st.error("Operation halted: A valid threat actor designation or alias is required.")
    else:
        st.session_state.active_actor = actor_input
        
        with st.status("Querying external data repositories...", expanded=True) as status:
            scraped_sources = gather_osint_data(
                actor_input,
                enable_mitre=enable_mitre,
                enable_vendors=enable_vendors,
                enable_gov_media=enable_gov_media,
                max_results=max_results_per_query
            )
            
            if not scraped_sources:
                status.update(label="No actionable data harvested from sources", state="error")
                st.stop()
            
            st.write(f"Vetted {len(scraped_sources)} diagnostic source contexts.")
            st.write("Executing extraction matrix via Amazon Bedrock...")
            
            ai_raw_json = generate_intel_profile(actor_input, scraped_sources)
            
            try:
                st.session_state.current_intel = clean_and_parse_json(ai_raw_json)
                st.session_state.current_sources = scraped_sources
                status.update(label="Intelligence synthesis complete", state="complete", expanded=False)
            except Exception as parse_err:
                status.update(label="JSON Payload parsing anomaly encountered", state="error")
                st.code(ai_raw_json, language="json")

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
            if st.button("Commit to Local Database", use_container_width=True):
                intel_str = json.dumps(intel)
                sources_str = json.dumps(st.session_state.current_sources)
                if save_dossier_to_db(st.session_state.active_actor, intel_str, sources_str):
                    st.toast(f"Record finalized for {st.session_state.active_actor.upper()}", icon="💾")
                    time.sleep(0.5)
                    st.rerun()

        # Clean, Custom Metric Grid Layout
        m1, m2, m3, m4 = st.columns(4)
        with m1:
            st.markdown(f"<div class='metric-card'><div class='metric-label'>Suspected Origin</div><div class='metric-value'>{intel.get('origin', 'Unknown')}</div></div>", unsafe_allow_html=True)
        with m2:
            st.markdown(f"<div class='metric-card'><div class='metric-label'>Primary Motivation</div><div class='metric-value'>{intel.get('motivation', 'Unknown')}</div></div>", unsafe_allow_html=True)
        with m3:
            st.markdown(f"<div class='metric-card'><div class='metric-label'>Identified Aliases</div><div class='metric-value'>{len(intel.get('aliases', [])) if intel.get('aliases') else 0}</div></div>", unsafe_allow_html=True)
        with m4:
            st.markdown(f"<div class='metric-card'><div class='metric-label'>Mapped MITRE TTPs</div><div class='metric-value'>{len(intel.get('mitre_ttps', [])) if intel.get('mitre_ttps') else 0}</div></div>", unsafe_allow_html=True)

        st.markdown("<br>", unsafe_allow_html=True)

        # Main Body Splitting Matrix
        col1, col2 = st.columns([1, 1.6])
        with col1:
            with st.container(border=True):
                st.markdown("#### Attribution Profile")
                
                aliases = intel.get("aliases", [])
                st.markdown("**Tracked Code Designations / Aliases**")
                if aliases:
                    st.markdown(" ".join([f"`{a}`" for a in aliases]))
                else:
                    st.caption("No validated alternative designations parsed.")
                    
                st.markdown("**Targeted Industries**")
                st.markdown(", ".join(intel.get("target_sectors", ["Unknown Sector Focus"])))
                
                st.markdown("**Geographic Scope**")
                st.markdown(", ".join(intel.get("target_geographies", ["Global / Non-Specific"])))
                
                st.markdown("**Weaponization Toolkit & Malware**")
                tools = intel.get("known_malware_tools", [])
                if tools:
                    st.markdown(" ".join([f"`{t}`" for t in tools]))
                else:
                    st.caption("No specific tool frameworks declared in source texts.")
                
        with col2:
            with st.container(border=True):
                st.markdown("#### MITRE ATT&CK Technical Framework")
                mitre_list = intel.get("mitre_ttps", [])
                if mitre_list:
                    table_md = "| Technical ID | Tactic Category | Technique | Operational Behavior Context |\n|:---|:---|:---|:---|\n"
                    for ttp in mitre_list:
                        tid = ttp.get("id", "N/A")
                        base_id = tid.split(".")[0]
                        formatted_id = f"[`{tid}`](https://attack.mitre.org/techniques/{base_id})" if tid.startswith("T") else f"`{tid}`"
                        table_md += f"| {formatted_id} | *{ttp.get('tactic')}* | **{ttp.get('name')}** | {ttp.get('description')} |\n"
                    st.markdown(table_md)
                else:
                    st.caption("No direct MITRE mappings explicitly derived from context text stream.")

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
                st.write(lifecycle.get(key, "Tactical data unavailable in baseline feed context."))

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
                                    st.markdown(f"**{src['title']}**")
                                    st.caption(f"Target Reference: {src['url']}")
                                    st.markdown(f"<p style='font-size: 0.9rem; color: #8b949e;'>{src['body']}</p>", unsafe_allow_html=True)
                        else:
                            st.caption("No diagnostic materials registered in this data tier.")
