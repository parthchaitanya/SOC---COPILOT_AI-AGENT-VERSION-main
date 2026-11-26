# app.py
# Redesigned Streamlit dashboard for SOC Copilot POC.

import os
import json
import streamlit as st
import pandas as pd
from detect import load_events, run_detection_pipeline

st.set_page_config(
    page_title="SOC Copilot - Agent Activity Feed",
    page_icon=None,
    layout="wide",
    initial_sidebar_state="expanded"
)

try:
    from groq import Groq
    HAS_GROQ = True
except ImportError:
    HAS_GROQ = False

if 'isolated_agents' not in st.session_state:
    st.session_state.isolated_agents = set()
if 'whitelisted_actions' not in st.session_state:
    st.session_state.whitelisted_actions = set()
if 'dismissed_alerts' not in st.session_state:
    st.session_state.dismissed_alerts = set()
if 'chat_responses' not in st.session_state:
    st.session_state.chat_responses = {}
if 'selected_event_id' not in st.session_state:
    st.session_state.selected_event_id = 0

st.markdown("""
<style>
@import url('https://fonts.googleapis.com/css2?family=Courier+Prime&family=Inter:wght@400;600;700&display=swap');

html, body, [class*="css"] {
    font-family: 'Inter', sans-serif;
}

.monospace-text {
    font-family: 'Courier Prime', monospace;
}

.log-container {
    border: 1px solid #30363d;
    border-radius: 0px;
    padding: 10px;
    background-color: #0d1117;
}

.badge {
    padding: 3px 6px;
    border-radius: 0px;
    font-size: 0.7rem;
    font-family: 'Courier Prime', monospace;
    font-weight: 700;
    text-transform: uppercase;
    display: inline-block;
    margin-right: 5px;
    margin-bottom: 5px;
}

.badge-flagged {
    background-color: #d32f2f;
    color: #ffffff;
    border: 1px solid #d32f2f;
}

.badge-benign {
    background-color: #388e3c;
    color: #ffffff;
    border: 1px solid #388e3c;
}

.badge-isolated {
    background-color: #7b1fa2;
    color: #ffffff;
    border: 1px solid #7b1fa2;
}

.badge-resolved {
    background-color: #1976d2;
    color: #ffffff;
    border: 1px solid #1976d2;
}

.badge-agent {
    background-color: #4b5563;
    color: #ffffff;
    border: 1px solid #4b5563;
}

.remediation-box {
    background-color: #161b22;
    border: 1px solid #388e3c;
    padding: 15px;
    border-radius: 0px;
    margin-top: 15px;
}

.copilot-response {
    background-color: #161b22;
    border: 1px solid #f57c00;
    padding: 15px;
    border-radius: 0px;
    margin-top: 15px;
}
</style>
""", unsafe_allow_html=True)

def get_incidents_data(events_file="events.jsonl", force_run=False):
    incidents_file = "incidents.json" if events_file == "events.jsonl" else "temp_incidents.json"
    if force_run or not os.path.exists(incidents_file):
        with st.spinner("Processing activity events and running detection rules..."):
            run_detection_pipeline(rules_path="rules.yaml", events_path=events_file, output_path=incidents_file)
    with open(incidents_file, "r") as f:
        return json.load(f)

st.title("SOC Copilot")
st.markdown("### Agent Activity Feed and Incident Responder")

st.sidebar.header("Context & Input")
uploaded_file = st.sidebar.file_uploader("Upload custom events.jsonl", type=["jsonl"])
events_filepath = "events.jsonl"

if uploaded_file is not None:
    events_filepath = "temp_uploaded_events.jsonl"
    with open(events_filepath, "wb") as f:
        f.write(uploaded_file.getbuffer())
    st.sidebar.success("Custom events file loaded.")

if st.sidebar.button("Force Re-run Detection"):
    incidents = get_incidents_data(events_filepath, force_run=True)
    st.toast("Detection pipeline completed.", icon=None)
else:
    incidents = get_incidents_data(events_filepath)

raw_events = load_events(events_filepath)

# Pre-map all findings to their matched event_ids for lookups
flagged_events_map = {}
for inc in incidents:
    for finding in inc.get('findings', []):
        for ev in finding.get('matched_events', []):
            ev_id = ev.get('event_id')
            if ev_id is not None:
                if ev_id not in flagged_events_map:
                    flagged_events_map[ev_id] = []
                if finding not in flagged_events_map[ev_id]:
                    flagged_events_map[ev_id].append((finding, inc))

st.sidebar.header("Filters")
filter_option = st.sidebar.selectbox("Show Logs", ["All Logs", "Flagged Logs Only", "Benign Logs Only"])
agents_in_logs = sorted(list(set(ev['agent_id'] for ev in raw_events)))
filter_agents = st.sidebar.multiselect("Filter by Agent ID", agents_in_logs, default=agents_in_logs)

filtered_events = []
for ev in raw_events:
    ev_id = ev['event_id']
    is_flagged = ev_id in flagged_events_map and ev_id not in st.session_state.dismissed_alerts
    
    if ev['agent_id'] not in filter_agents:
        continue
    if filter_option == "Flagged Logs Only" and not is_flagged:
        continue
    if filter_option == "Benign Logs Only" and is_flagged:
        continue
        
    filtered_events.append(ev)

if st.session_state.selected_event_id not in [ev['event_id'] for ev in filtered_events] and filtered_events:
    st.session_state.selected_event_id = filtered_events[0]['event_id']

col_left, col_right = st.columns([7, 5])

with col_left:
    st.subheader("Activity Log Feed")
    st.markdown("Select a log entry from the stream below to inspect details:")
    
    if not filtered_events:
        st.info("No events match the selected filters.")
    else:
        with st.container(height=600):
            for ev in filtered_events:
                ev_id = ev['event_id']
                agent_id = ev['agent_id']
                is_isolated = agent_id in st.session_state.isolated_agents
                is_dismissed = ev_id in st.session_state.dismissed_alerts
                is_flagged = ev_id in flagged_events_map and not is_dismissed
                
                status_label = "[ALERT]" if is_flagged else ("[QUARANTINED]" if is_isolated else ("[RESOLVED]" if is_dismissed else "[OK]"))
                btn_label = f"{status_label} | {ev['timestamp']} | {agent_id} -> {ev.get('tool_name') or ev['action']}"
                
                is_current = (st.session_state.selected_event_id == ev_id)
                
                if st.button(
                    btn_label, 
                    key=f"btn_ev_{ev_id}", 
                    use_container_width=True, 
                    type="primary" if is_current else "secondary"
                ):
                    st.session_state.selected_event_id = ev_id
                    st.rerun()

with col_right:
    st.subheader("Log Inspector")
    
    selected_event = next((ev for ev in raw_events if ev['event_id'] == st.session_state.selected_event_id), None)
    
    if not selected_event:
        st.markdown("Select a log entry from the feed to view its details.")
    else:
        ev_id = selected_event['event_id']
        agent_id = selected_event['agent_id']
        is_isolated = agent_id in st.session_state.isolated_agents
        is_dismissed = ev_id in st.session_state.dismissed_alerts
        is_flagged = ev_id in flagged_events_map and not is_dismissed
        
        badge_html = ""
        if is_flagged:
            badge_html += '<span class="badge badge-flagged">[ALERT]</span>'
        elif is_dismissed:
            badge_html += '<span class="badge badge-resolved">[RESOLVED]</span>'
        else:
            badge_html += '<span class="badge badge-benign">[OK]</span>'
            
        if is_isolated:
            badge_html += '<span class="badge badge-isolated">[QUARANTINED]</span>'
            
        badge_html += f'<span class="badge badge-agent">[AGENT: {agent_id}]</span>'
            
        st.markdown(badge_html, unsafe_allow_html=True)
        st.markdown(f"**Event ID:** `{ev_id}` | **Timestamp:** `{selected_event['timestamp']}`")
        
        st.markdown("##### Raw Log Data")
        st.json(selected_event)
        
        if is_flagged:
            st.divider()
            st.markdown("### Matched Security Findings")
            
            findings_list = flagged_events_map[ev_id]
            primary_finding, primary_incident = findings_list[0]
            summary = primary_incident.get('llm_summary', {}) or {}
            
            for idx, (finding, _) in enumerate(findings_list):
                st.markdown(f"**Rule match {idx+1}:** `{finding['rule_id']} - {finding['name']}`")
                st.markdown(f"- Severity: **{finding['severity'].upper()}**")
                st.caption(finding.get('description', ''))
                
            st.markdown("#### Copilot Analysis")
            st.markdown(f"**Verdict:** *{summary.get('verdict', 'N/A')}*")
            st.markdown(f"**Severity Reasoning:** {summary.get('severity_reasoning', 'N/A')}")
            
            st.markdown("**Evidence Highlights:**")
            for ev_bullet in summary.get('evidence', []):
                st.markdown(f"- {ev_bullet}")
                
            st.markdown(f"**Recommended Immediate Remediations:** `{summary.get('suggested_action', 'N/A')}`")
            
        # Interactive Remediation Panel ("What should we do now?")
        st.divider()
        st.markdown("### Remediation Controls")
        
        act_col1, act_col2, act_col3 = st.columns(3)
        
        with act_col1:
            if is_isolated:
                st.button("Quarantine Agent", key=f"re_agent_{ev_id}", use_container_width=True)
                if f"re_agent_{ev_id}" in st.session_state and st.session_state[f"re_agent_{ev_id}"]:
                    st.session_state.isolated_agents.remove(agent_id)
                    st.rerun()
            else:
                if st.button("Isolate Agent", key=f"iso_agent_{ev_id}", use_container_width=True, type="primary"):
                    st.session_state.isolated_agents.add(agent_id)
                    st.success(f"Quarantined agent {agent_id}. Access tokens revoked and active sessions terminated.")
                    st.rerun()
                    
        with act_col2:
            tool_name = selected_event.get('tool_name')
            is_whitelisted = tool_name and f"{agent_id}:{tool_name}" in st.session_state.whitelisted_actions
            
            if is_whitelisted:
                st.button("Revoke Authorization", key=f"rv_wl_{ev_id}", use_container_width=True)
            else:
                if tool_name:
                    if st.button("Authorize Action", key=f"wl_tool_{ev_id}", use_container_width=True):
                        st.session_state.whitelisted_actions.add(f"{agent_id}:{tool_name}")
                        st.success(f"Added tool {tool_name} to agent {agent_id} authorized rules database.")
                else:
                    st.button("Authorize Action", disabled=True, use_container_width=True)
                    
        with act_col3:
            if is_flagged:
                if st.button("Dismiss Alert", key=f"dis_alert_{ev_id}", use_container_width=True):
                    st.session_state.dismissed_alerts.add(ev_id)
                    st.toast("Alert marked as Resolved.")
                    st.rerun()
            else:
                st.button("Alert Inactive", disabled=True, use_container_width=True)
                
        st.markdown("#### Ask Copilot for Custom Remediation Advice")
        st.markdown("Inquire below for step-by-step remediation plans:")
        
        analyst_question = st.text_input(
            "Enter question about this log", 
            key=f"input_chat_{ev_id}", 
            placeholder="e.g. How does memory poisoning work here and what rules can prevent it?"
        )
        
        if st.button("Ask Copilot", key=f"btn_chat_{ev_id}"):
            if analyst_question:
                with st.spinner("Analyzing log context..."):
                    api_key = os.environ.get("GROQ_API_KEY")
                    response_text = ""
                    
                    if HAS_GROQ and api_key:
                        try:
                            client = Groq(api_key=api_key)
                            
                            findings_summary = []
                            if ev_id in flagged_events_map:
                                for f, _ in flagged_events_map[ev_id]:
                                    findings_summary.append({
                                        "rule_id": f["rule_id"],
                                        "name": f["name"],
                                        "description": f["description"]
                                    })
                                    
                            prompt = f"""
You are an expert SOC Incident Responder. An analyst is investigating the following log entry:

Selected Event Log:
{json.dumps(selected_event, indent=2)}

Matched Security Violations:
{json.dumps(findings_summary, indent=2)}

Analyst Question: {analyst_question}

Provide a concise, practical, and step-by-step remediation guide. Address the threat specifically (e.g. prompt injection, baseline cost spike, scope violation). Keep your response under 150 words.
"""
                            response = client.chat.completions.create(
                                model="llama-3.3-70b-versatile",
                                messages=[
                                    {"role": "system", "content": "You are a professional security operations center co-pilot. Output concise markdown advice."},
                                    {"role": "user", "content": prompt}
                                ],
                                temperature=0.2
                            )
                            response_text = response.choices[0].message.content.strip()
                        except Exception as e:
                            response_text = f"Error calling Groq API: {e}. Falling back to rule-based assistance."
                    
                    if not response_text:
                        if ev_id in flagged_events_map:
                            primary_finding = flagged_events_map[ev_id][0][0]
                            rule_id = primary_finding['rule_id']
                            if rule_id == 'AI003':
                                response_text = "To fix this Scope Violation, inspect the agent's authorization config. Ensure the agent program has strict validation checks, and update the role permission boundary in rules.yaml to ensure it only has access to intended APIs."
                            elif rule_id == 'AI005':
                                response_text = "Memory Poisoning occurs when untrusted data (like web scrapings) enters the LLM's context memory. Standard remediation includes filtering/sanitizing input using an input guardrail and isolating memory write permissions so only trusted internal actions can write to the context database."
                            elif rule_id == 'AI004':
                                response_text = "Missing Approval flags high-risk actions. Remediate this by modifying the agent logic to serialize the action payload and wait for a human supervisor's webhook sign-off before calling the tool."
                            else:
                                response_text = f"This baseline deviation indicates anomalous activity. Remediate by auditing the agent loop structure for recursive tool call bugs, checking API token limits, and throttling the agent's session calls to prevent Denial of Wallet."
                        else:
                            response_text = "This event is benign. No security remediation is needed. Ensure the agent continues to run within normal parameters."
                            
                    st.session_state.chat_responses[ev_id] = response_text
                    
        if ev_id in st.session_state.chat_responses:
            st.markdown(f"""
            <div class="copilot-response">
                <strong>Copilot Guidance:</strong><br>
                {st.session_state.chat_responses[ev_id]}
            </div>
            """, unsafe_allow_html=True)
