"""Field definitions and narrow regression guards; these do not prove factual truth."""
import re

from motivation import motivation_issue

CATEGORY_POLICY_VERSION = 'field-policy-v4'

FIELD_GUIDANCE = (
    'FIELD SEMANTICS (a true statement in the wrong field must NOT be supported): '
    'aliases: alternative actor designations only; omit the canonical actor name. '
    'origin: explicitly reported geographic base or attribution, retaining uncertainty. '
    'The subject is the group/activity cluster. An individual member or suspect nationality, dual '
    'citizenship, residence, arrest, extradition destination or birthplace does not establish group origin. '
    'Require an explicit group-level geographic base or attribution statement. Do not generalize from '
    'one member or merge personal citizenship countries into the group origin. '
    'Language alone never establishes country, geographic origin, or state sponsorship. '
    'reported_language: explicitly reported operator language (e.g. native English-speaking). '
    'initial_access: entry into a victim environment; phishing and social engineering may belong here. '
    'execution: actual execution of commands/code, such as running a script, interpreter, payload, '
    'or malicious installer. A ransomware/malware name or generic use alone does not identify '
    'an execution procedure; do not infer a method merely because malware must have run. '
    'Describe and cite the actual invocation mechanism, interpreter, command, executable, '
    'or user-execution step. Phishing, push bombing and SIM swapping alone are not execution. '
    'persistence: a mechanism for maintaining or regaining access. '
    'credential_access: obtaining credentials, tokens or authentication material. '
    'lateral_movement: movement from one internal host/account/workload to another, with an '
    'explicit traversal action or described lateral use of a mechanism. Targeting EDR, management '
    'platforms, hypervisors or cloud consoles alone does not establish lateral movement. '
    'defense_evasion: avoiding, disabling or subverting defenses. '
    'command_and_control: communications used to control compromised systems, such as '
    'beaconing, remote commands, control servers or operational control tunnels. Ransomware-as-a-service '
    'affiliation, partnerships, extortion and ransomware deployment alone do not establish C2. '
    'final_goal: outcomes such as data theft, extortion, encryption or destruction. '
    'motivation: distinguish a directly reported strategic motive (claim_type=reported) '
    'from a financial-motive assessment (claim_type=assessment, with assessment_reason). '
    'Reported monetization of stolen access, extortion for payment, or stealing cryptocurrency for '
    'gain can support an assessed financial motive even when the source does not say financially motivated. '
    'Require actor-linked evidence and an explanation of the inference. Do not treat a financial '
    'objective as the sole or primary motive without direct reporting. Data theft, ransomware '
    'names, financial-sector targets, language or nationality alone do not establish financial motivation. '
    'target_sectors and target_geographies: victim industries and victim places respectively; '
    'neither operator language nor operator location establishes victim geography. '
    'Do not fill every field merely for completeness. Preserve a fact only in the fields '
    'for which the cited evidence establishes the relevant behavior.'
)


def primary_actor_name(actor_name, sources):
    """Prefer the matched canonical STIX name when the search used an alias."""
    for source in sources:
        if source.get('content_type') != 'attack_stix':
            continue
        for obj in source.get('attack_stix_objects', []):
            if obj.get('type') == 'intrusion-set' and obj.get('name'):
                return obj['name']
    return actor_name


def _normalized_name(value):
    return re.sub(r'\s+', ' ', value).strip().casefold()


def category_issue(claim, actor_name=None):
    """Return a specific known classification failure, otherwise None.

    Guards deliberately target demonstrated mistakes, rather than pretending that
    keywords can establish every ATT&CK tactic. The independent reviewer still
    checks field fit and factual support against original sources.
    """
    motive_issue = motivation_issue(claim)
    if motive_issue:
        return motive_issue
    field, value = claim.get('field'), claim.get('value', '')
    quote = ' '.join(e.get('quote', '') for e in claim.get('evidence', []))
    if field == 'aliases' and actor_name and _normalized_name(value) == _normalized_name(actor_name):
        return 'Alias repeats the canonical actor name; it is not an alternative designation.'
    if field == 'origin':
        individual = re.compile(
            r'\b(?:citizen(?:ship)?|nationality|suspect|extradit\w*|arrest\w*|'
            r'resident|residence|birthplace|born in|one member|a member|an alleged member|'
            r'\d+[- ]year[- ]old)\b', re.I)
        subjects = r'(?:group|collective|organization|intrusion set|operators|members)'
        if actor_name:
            subjects = '(?:' + subjects + '|' + re.escape(actor_name) + ')'
        group_base = re.compile(subjects + r'\b[^.!?]{0,100}\b(?:based (?:in|out of)|'
            r'operat(?:es?|ed|ing) (?:from|out of)|attributed to|[\w -]{1,50}[-–—‑]based)\b', re.I)
        reverse_base = re.compile(r'\b[\w –—‑-]{2,60}[- –—‑]based (?:cybercriminal |threat |hacking )?(?:group|collective)\b', re.I)
        if individual.search(quote) and not (group_base.search(quote) or reverse_base.search(quote)):
            return 'Individual citizenship, residence, arrest or extradition does not establish the group origin; explicit group-level attribution is required.'
        language_only = re.fullmatch(
            r'(?:native\s+)?(?:[a-z]+[- ]speaking(?:\s+(?:cybercriminal|criminal|threat)\s+group)?'
            r'|english|russian|mandarin|chinese|spanish|arabic|korean|french|german)',
            value.strip(), re.IGNORECASE)
        if language_only:
            return 'Language-only description is not geographic origin. Extract it as reported_language instead.'
    if field == 'execution':
        social = re.search(r'\b(?:phishing|smishing|vishing|push[- ]bombing|sim[- ]swap\w*|social engineering)\b', value, re.I)
        mechanism = re.search(
            r'\b(?:powershell|cmd\.exe|wscript|cscript|rundll32|mshta|shell|script|payload|'
            r'code execution|commands?|install\w*|launch\w*|binar(?:y|ies))\b', value, re.I)
        if re.search(r'\bransomware\b', value, re.I):
            specific = re.compile(
                r'\b(?:powershell|cmd\.exe|wscript|cscript|rundll32|mshta|psexec|wmic|winrm|wmi|'
                r'bash|python|javascript|vbscript|scheduled tasks?|service execution|malicious installers?)\b|'
                r'\b[\w.-]+\.(?:exe|ps1|bat|cmd|vbs|js|sh)\b', re.I)
            if not (specific.search(value) and specific.search(quote)):
                return 'Generic ransomware use does not identify an execution procedure; cite the actual command, executable, interpreter or invocation mechanism.'
        if social and not mechanism:
            return 'Social-engineering methods alone do not describe code/command execution.'
    if field == 'lateral_movement':
        platform_target = re.search(r'\b(?:target\w*|edr|management|hypervisors?)\b', value, re.I)
        traversal = re.search(
            r'\b(?:lateral(?:ly| movement)?|pivot\w*|remote (?:hosts?|systems?|machines?|computers?)|'
            r'(?:between|across|another|other) (?:internal |compromised )?(?:hosts?|systems?|machines?|workloads?)|'
            r'rdp|psexec|smb|winrm|ssh)\b', quote, re.I)
        if platform_target and not traversal:
            return 'Platform targeting alone does not establish traversal between internal systems.'
    if field == 'command_and_control':
        partnership = re.search(r'\b(?:raas|ransomware.as.a.service|partner\w*|affiliate\w*)\b', value, re.I)
        control = re.search(
            r'\b(?:c2|c&c|command.and.control|beacon\w*|callback\w*|remote commands?|'
            r'control servers?|control channels?|control tunnels?)\b', quote, re.I)
        if partnership and not control:
            return 'Ransomware affiliation/partnership does not establish command-and-control communications.'
    return None


def filter_categories(claims, actor_name, rejected):
    valid = []
    for claim in claims:
        issue = category_issue(claim, actor_name)
        if issue:
            rejected.append({'claim_id': claim['claim_id'], 'field': claim['field'],
                             'value': claim['value'], 'reason': issue,
                             'submitted_evidence': claim['evidence'],
                             'stage': 'field_validation'})
        else:
            valid.append(claim)
    return valid
