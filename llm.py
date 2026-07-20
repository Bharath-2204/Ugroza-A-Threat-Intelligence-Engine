import json
import re
import boto3
import streamlit as st

def generate_intel_profile(actor_name, scraped_sources):
    ai_context = ""
    for i, item in enumerate(scraped_sources):
        ai_context += f"Source #{i+1} [{item['category']}]: {item['title']}\nSnippet: {item['body']}\n\n"

    system_instruction = (
        f"You are an expert Cyber Threat Intelligence analyst profiling the threat actor '{actor_name}'.\n"
        "Extract ONLY details explicitly present within the provided source snippets.\n"
        "CRITICAL EXTRACTION DIRECTIVES:\n"
        "1. ALIASES: List ALL alternative designations mentioned.\n"
        "2. MALWARE/TOOLS: List every specific utility, script, backdoor, or ransomware string found.\n"
        "3. LATERAL MOVEMENT: Trace network traversal approaches (e.g., RDP, WMI, PsExec, AD manipulation).\n"
        "4. CREDENTIAL ACCESS: Document identity-compromise variations (e.g., SIM swapping, help desk social engineering, MFA bypass).\n"
        "5. C2 INFRASTRUCTURE: Detail command-and-control payloads or interaction platforms (e.g., Telegram channels, Discord, custom vectors).\n"
        "6. DEFENSE EVASION: Highlight evasion mechanics (e.g., malicious driver installations, vulnerability exploits, LOLBins).\n"
        "7. SPECIFICITY MANDATE: Avoid general phrases. Match techniques cleanly to the exact evidence in the source text.\n"
        "8. NARRATIVE LIFECYCLE MANDATE: For the 'attack_lifecycle' keys, you must write a highly detailed narrative paragraph "
        "(4 to 6 exhaustive, deeply technical analytical sentences) per lifecycle phase. Do not use basic descriptions, lists, or truncated phrases. "
        "Construct a complete chronological breakdown of how the adversary utilizes these techniques based entirely on the attached context. "
        "If a specific stage contains no explicit source data, generate a comprehensive 4-6 sentence diagnostic paragraph detailing "
        "exactly what telemetry gaps and visibility constraints prevent a full intelligence assessment for this phase."
    )
    
    prompt = f"""
    CONTEXT SECURED FROM VETTED OSINT FEEDS:
    ---
    {ai_context}
    ---
    
    Output ONLY a raw JSON block matching this exact schema. Do not add markdown code fences, commentary, or preamble:
    {{
      "aliases": [],
      "origin": "Unknown",
      "motivation": "Unknown (Financial / Espionage / Hacktivism / Destructive)",
      "target_sectors": [],
      "target_geographies": [],
      "known_malware_tools": [],
      "mitre_ttps": [
        {{
          "id": "Txxxx",
          "name": "Technique Name",
          "tactic": "Tactic Name",
          "description": "Precise description of how this actor used this technique based on source context"
        }}
      ],
      "recent_activity": "Detailed campaign summary with specific targets, dates, and methods if available",
      "attack_lifecycle": {{
        "initial_access": "Write an exhaustive, 4-6 sentence tactical paragraph outlining the exact mechanisms used by this group to compromise the boundary, focusing on specific vulnerabilities, manipulation of edge devices, or corporate social engineering vectors.",
        "execution": "Write an exhaustive, 4-6 sentence tactical paragraph documenting how code execution is achieved, including the drop of primary agents, exploitation of shell frameworks, deployment of malicious installers, or use of system utilities.",
        "persistence": "Write an exhaustive, 4-6 sentence tactical paragraph establishing how the adversary maintains access, noting specific registry modifications, scheduled tasks, account creation, or subverted continuous background services.",
        "credential_access": "Write an exhaustive, 4-6 sentence tactical paragraph highlighting identity-compromise operations, tracking exact techniques like LSASS dumping, token duplication, active directory database extraction, or phishing for secondary authentication bypass.",
        "lateral_movement": "Write an exhaustive, 4-6 sentence tactical paragraph details how internal pivoting occurs, detailing network reconnaissance, mapping of directory structures, utilization of native binaries, or domain administrative access usage.",
        "defense_evasion": "Write an exhaustive, 4-6 sentence tactical paragraph breaking down operational security actions, explicitly tracing how they bypass endpoint protection agents, uninstall monitoring frameworks, mask process names, or clear artifact logs.",
        "command_and_control": "Write an exhaustive, 4-6 sentence tactical paragraph analyzing the command infrastructure, specific protocols utilized, proxy setups, fallback relays, or commercial channels integrated into their beaconing stream.",
        "final_goal": "Write an exhaustive, 4-6 sentence tactical paragraph identifying the ultimate technical and strategic objectives, detailing data staging setups, explicit exfiltration tools, ransomware detonation routines, or destruction mechanisms."
      }}
    }}
    Provide raw JSON only. No markdown code blocks. No introduction. No post-script.
    """

    try:
        bedrock = boto3.client(
            service_name="bedrock-runtime", 
            region_name=st.secrets.get("AWS_DEFAULT_REGION", "us-east-1"),
            aws_access_key_id=st.secrets["AWS_ACCESS_KEY_ID"],
            aws_secret_access_key=st.secrets["AWS_SECRET_ACCESS_KEY"]
        )
        
        model_id = "us.meta.llama3-1-8b-instruct-v1:0"
        
        response = bedrock.converse(
            modelId=model_id,
            messages=[{"role": "user", "content": [{"text": prompt}]}],
            system=[{"text": system_instruction}],
            inferenceConfig={
                "temperature": 0.0,
                "maxTokens": 4096
            }
        )
        
        return response['output']['message']['content'][0]['text']
        
    except Exception as e:
        return json.dumps({"error": f"Amazon Bedrock API Error: {str(e)}"})

def clean_and_parse_json(raw_text):
    cleaned = raw_text.strip()
    cleaned = re.sub(r'^```(?:json)?\s*', '', cleaned, flags=re.MULTILINE)
    cleaned = re.sub(r'\s*```$', '', cleaned, flags=re.MULTILINE)
    match = re.search(r'(\{.*\})', cleaned, re.DOTALL)
    if match:
        cleaned = match.group(1)
    cleaned = re.sub(r'("[\w_-]+")\s*:\s*"([^"]*)"\s*\(([^)]*)\)', r'\1: "\2 (\3)"', cleaned)
    return json.loads(cleaned)
