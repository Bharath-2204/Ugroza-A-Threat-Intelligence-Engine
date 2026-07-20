import re
import time
import requests
import streamlit as st

# --- ROBUST SEARCH ENGINE IMPORT FALLBACK ---
try:
    from duckduckgo_search import DDGS
except ImportError:
    try:
        from ddgs import DDGS
    except ImportError:
        st.error("Missing dependency: Please run `pip install duckduckgo-search` in your environment.")

SCRAPE_HEADERS = {
    "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.5",
}

def sanitize_text(text):
    if not text:
        return ""
    text = re.sub(r'See full list on \S+', '', text)
    text = re.sub(r'See full details on \S+', '', text)
    text = re.sub(r'Subscribe to.*?newsletter', '', text, flags=re.IGNORECASE)
    text = re.sub(r'Click here to.*?\.', '', text, flags=re.IGNORECASE)
    text = re.sub(r'\s+', ' ', text).strip()
    return text

def clean_title(title):
    if not title:
        return "Untitled Threat Report"
    parts = title.split(" ... ")
    if len(parts) > 1:
        title = parts[0]
    return (title
        .replace("| MITRE ATT&CK", "")
        .replace("- CrowdStrike", "")
        .replace("| Mandiant", "")
        .replace("| Microsoft Security", "")
        .strip())

@st.cache_data(ttl=86400)
def load_mitre_attack_bundle():
    MITRE_API_URL = "https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json"
    try:
        resp = requests.get(MITRE_API_URL, timeout=30)
        if resp.status_code == 200:
            return resp.json().get("objects", [])
    except Exception:
        return []
    return []

def fetch_mitre_direct(actor_name):
    mitre_sources = []
    objects = load_mitre_attack_bundle()
    if not objects:
        return mitre_sources
        
    actor_lower = actor_name.lower()
    for obj in objects:
        if obj.get("type") != "intrusion-set":
            continue
        name = obj.get("name", "").lower()
        aliases = [a.lower() for a in obj.get("aliases", [])]
        
        if actor_lower in name or any(actor_lower in a for a in aliases):
            description = obj.get("description", "No description available.")
            full_name = obj.get("name", actor_name)
            all_aliases = obj.get("aliases", [])
            external_refs = obj.get("external_references", [])
            
            mitre_url = "#"
            for ref in external_refs:
                if ref.get("source_name") == "mitre-attack":
                    ext_id = ref.get("external_id", "")
                    mitre_url = f"https://attack.mitre.org/groups/{ext_id}"
                    break
            
            alias_text = f"Also known as: {', '.join(all_aliases)}" if all_aliases else ""
            mitre_sources.append({
                "category": "MITRE",
                "title": f"MITRE ATT&CK — {full_name} (Direct API)",
                "body": sanitize_text(f"{description} {alias_text}"),
                "url": mitre_url
            })
            break
    return mitre_sources

def fetch_crowdstrike(ddgs, actor_name, max_results):
    sources = []
    search_url = f"https://www.crowdstrike.com/blog/?s={requests.utils.quote(actor_name)}"
    try:
        results = list(ddgs.text(f'site:crowdstrike.com "{actor_name}" threat intelligence report', max_results=max_results))
        for r in results:
            sources.append({"category": "Vendor", "title": f"CrowdStrike — {clean_title(r.get('title', ''))}", "body": sanitize_text(r.get("body", "")), "url": r.get("href", search_url)})
    except Exception: pass
    return sources

def fetch_unit42(ddgs, actor_name, max_results):
    sources = []
    try:
        results = list(ddgs.text(f'site:unit42.paloaltonetworks.com "{actor_name}"', max_results=max_results))
        for r in results:
            sources.append({"category": "Vendor", "title": f"Unit 42 — {clean_title(r.get('title', ''))}", "body": sanitize_text(r.get("body", "")), "url": r.get("href", "https://unit42.paloaltonetworks.com")})
    except Exception: pass
    return sources

def fetch_mstic(ddgs, actor_name, max_results):
    sources = []
    try:
        results = list(ddgs.text(f'site:microsoft.com/en-us/security/blog "{actor_name}" threat actor', max_results=max_results))
        for r in results:
            sources.append({"category": "Vendor", "title": f"Microsoft MSTIC — {clean_title(r.get('title', ''))}", "body": sanitize_text(r.get("body", "")), "url": r.get("href", "https://microsoft.com/security/blog")})
    except Exception: pass
    return sources

def fetch_sentinellabs(ddgs, actor_name, max_results):
    sources = []
    try:
        results = list(ddgs.text(f'site:sentinelone.com/labs "{actor_name}"', max_results=max_results))
        for r in results:
            sources.append({"category": "Vendor", "title": f"SentinelLabs — {clean_title(r.get('title', ''))}", "body": sanitize_text(r.get("body", "")), "url": r.get("href", "https://sentinelone.com/labs")})
    except Exception: pass
    return sources

def fetch_cisco_talos(ddgs, actor_name, max_results):
    sources = []
    try:
        results = list(ddgs.text(f'site:blog.talosintelligence.com "{actor_name}"', max_results=max_results))
        for r in results:
            sources.append({"category": "Vendor", "title": f"Cisco Talos — {clean_title(r.get('title', ''))}", "body": sanitize_text(r.get("body", "")), "url": r.get("href", "https://blog.talosintelligence.com")})
    except Exception: pass
    return sources

def fetch_mandiant_google(ddgs, actor_name, max_results):
    sources = []
    queries = [f'site:mandiant.com "{actor_name}" threat intelligence', f'site:cloud.google.com/blog "{actor_name}" threat intelligence']
    try:
        for q in queries:
            results = list(ddgs.text(q, max_results=max_results))
            for r in results:
                label = "Mandiant" if "mandiant" in r.get("href", "") else "Google Threat Intel"
                sources.append({"category": "Vendor", "title": f"{label} — {clean_title(r.get('title', ''))}", "body": sanitize_text(r.get("body", "")), "url": r.get("href", "https://mandiant.com")})
    except Exception: pass
    return sources

def fetch_cisa(ddgs, actor_name, max_results):
    sources = []
    try:
        results = list(ddgs.text(f'site:cisa.gov "{actor_name}" advisory', max_results=max_results))
        for r in results:
            sources.append({"category": "Gov/Media", "title": f"CISA — {clean_title(r.get('title', ''))}", "body": sanitize_text(r.get("body", "")), "url": r.get("href", "https://cisa.gov")})
    except Exception: pass
    return sources

def fetch_ncsc(ddgs, actor_name, max_results):
    sources = []
    try:
        results = list(ddgs.text(f'site:ncsc.gov.uk "{actor_name}"', max_results=max_results))
        for r in results:
            sources.append({"category": "Gov/Media", "title": f"NCSC UK — {clean_title(r.get('title', ''))}", "body": sanitize_text(r.get("body", "")), "url": r.get("href", "https://ncsc.gov.uk")})
    except Exception: pass
    return sources

def fetch_fbi(ddgs, actor_name, max_results):
    sources = []
    try:
        results = list(ddgs.text(f'site:ic3.gov OR site:fbi.gov "{actor_name}" cyber', max_results=max_results))
        for r in results:
            sources.append({"category": "Gov/Media", "title": f"FBI/IC3 — {clean_title(r.get('title', ''))}", "body": sanitize_text(r.get("body", "")), "url": r.get("href", "https://ic3.gov")})
    except Exception: pass
    return sources

def fetch_bleepingcomputer(ddgs, actor_name, max_results):
    sources = []
    try:
        results = list(ddgs.text(f'site:bleepingcomputer.com "{actor_name}"', max_results=max_results))
        for r in results:
            sources.append({"category": "Gov/Media", "title": f"BleepingComputer — {clean_title(r.get('title', ''))}", "body": sanitize_text(r.get("body", "")), "url": r.get("href", "https://bleepingcomputer.com")})
    except Exception: pass
    return sources

def fetch_thehackernews(ddgs, actor_name, max_results):
    sources = []
    try:
        results = list(ddgs.text(f'site:thehackernews.com "{actor_name}"', max_results=max_results))
        for r in results:
            sources.append({"category": "Gov/Media", "title": f"The Hacker News — {clean_title(r.get('title', ''))}", "body": sanitize_text(r.get("body", "")), "url": r.get("href", "https://thehackernews.com")})
    except Exception: pass
    return sources

def fetch_darkreading(ddgs, actor_name, max_results):
    sources = []
    try:
        results = list(ddgs.text(f'site:darkreading.com "{actor_name}"', max_results=max_results))
        for r in results:
            sources.append({"category": "Gov/Media", "title": f"Dark Reading — {clean_title(r.get('title', ''))}", "body": sanitize_text(r.get("body", "")), "url": r.get("href", "https://darkreading.com")})
    except Exception: pass
    return sources

def fetch_welivesecurity(ddgs, actor_name, max_results):
    sources = []
    try:
        results = list(ddgs.text(f'site:welivesecurity.com "{actor_name}"', max_results=max_results))
        for r in results:
            sources.append({"category": "Gov/Media", "title": f"WeLiveSecurity (ESET) — {clean_title(r.get('title', ''))}", "body": sanitize_text(r.get("body", "")), "url": r.get("href", "https://welivesecurity.com")})
    except Exception: pass
    return sources

def gather_osint_data(actor_name, enable_mitre=True, enable_vendors=True, enable_gov_media=True, max_results=10):
    all_sources = []
    if enable_mitre:
        all_sources.extend(fetch_mitre_direct(actor_name))

    if enable_vendors or enable_gov_media:
        try:
            with DDGS() as ddgs:
                if enable_vendors:
                    all_sources.extend(fetch_mandiant_google(ddgs, actor_name, max_results=max_results))
                    time.sleep(0.2)
                    all_sources.extend(fetch_crowdstrike(ddgs, actor_name, max_results=max_results))
                    time.sleep(0.2)
                    all_sources.extend(fetch_unit42(ddgs, actor_name, max_results=max_results))
                    time.sleep(0.2)
                    all_sources.extend(fetch_mstic(ddgs, actor_name, max_results=max_results))
                    time.sleep(0.2)
                    all_sources.extend(fetch_sentinellabs(ddgs, actor_name, max_results=max_results))
                    time.sleep(0.2)
                    all_sources.extend(fetch_cisco_talos(ddgs, actor_name, max_results=max_results))
                    time.sleep(0.2)

                if enable_gov_media:
                    all_sources.extend(fetch_cisa(ddgs, actor_name, max_results=max_results))
                    time.sleep(0.2)
                    all_sources.extend(fetch_ncsc(ddgs, actor_name, max_results=max_results))
                    time.sleep(0.2)
                    all_sources.extend(fetch_fbi(ddgs, actor_name, max_results=max_results))
                    time.sleep(0.2)
                    all_sources.extend(fetch_bleepingcomputer(ddgs, actor_name, max_results=max_results))
                    time.sleep(0.2)
                    all_sources.extend(fetch_thehackernews(ddgs, actor_name, max_results=max_results))
                    time.sleep(0.2)
                    all_sources.extend(fetch_darkreading(ddgs, actor_name, max_results=max_results))
                    time.sleep(0.2)
                    all_sources.extend(fetch_welivesecurity(ddgs, actor_name, max_results=max_results))
        except Exception as e:
            st.sidebar.error(f"Search API Throttled: {str(e)}")

    seen_urls = set()
    deduped = []
    for s in all_sources:
        url = s.get("url", "")
        if url and url not in seen_urls and s.get("body", "").strip():
            seen_urls.add(url)
            deduped.append(s)
    return deduped
