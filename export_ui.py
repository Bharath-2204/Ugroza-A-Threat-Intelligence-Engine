"""Streamlit export controls. Export generation runs only on explicit request."""
import hashlib
import json

import streamlit as st

from claim_policy import CATEGORY_POLICY_VERSION
from cti_exports import ExportError, build_navigator_export, build_stix_export


def render_export_controls(actor, profile, sources):
    st.markdown('#### Analyst exports')
    st.caption('Download draft STIX research or an ATT&CK Navigator reference layer. '
               'Exports retain attribution and do not represent human approval or detection coverage.')
    fingerprint = hashlib.sha256(json.dumps(
        [CATEGORY_POLICY_VERSION, actor, profile, sources], sort_keys=True, ensure_ascii=False).encode()).hexdigest()
    if st.button('Prepare and validate exports', key='prepare_analyst_exports'):
        prepared = {'fingerprint': fingerprint, 'artifacts': {}, 'errors': {}}
        with st.spinner('Building and validating export files locally...'):
            for name, builder in [('STIX', build_stix_export), ('Navigator', build_navigator_export)]:
                try:
                    prepared['artifacts'][name] = builder(actor, profile, sources)
                except ExportError as exc:
                    prepared['errors'][name] = str(exc)
                except Exception:
                    prepared['errors'][name] = 'Export could not be validated. Check the saved dossier and installed dependencies.'
        st.session_state.analyst_exports = prepared
    prepared = st.session_state.get('analyst_exports', {})
    if prepared.get('fingerprint') != fingerprint:
        return
    for name, reason in prepared['errors'].items():
        st.info(f'{name}: {reason}')
    columns = st.columns(2)
    for index, name in enumerate(('STIX', 'Navigator')):
        artifact = prepared['artifacts'].get(name)
        if not artifact:
            continue
        with columns[index]:
            st.download_button(
                f'Download {name} JSON', data=artifact['json'], file_name=artifact['filename'],
                mime='application/json', key=f'download_{name.lower()}')
            if name == 'STIX':
                st.caption(f"{artifact['object_count']} objects · {artifact['claim_count']} supported claim notes. "
                           'STIX 2.1 schema and reference checks passed.')
            else:
                st.caption(f"{artifact['technique_count']} techniques · Navigator 4.5 export checks passed.")
    warnings = [f'{name}: {warning}' for name, artifact in prepared['artifacts'].items()
                for warning in artifact.get('warnings', [])]
    if warnings:
        with st.expander('Export validation notes', expanded=False):
            for warning in warnings:
                st.text(warning)
