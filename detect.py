# detect.py
# Core detection engine for AI agent security activity.

import os
import json
import yaml
from datetime import datetime, timedelta
from dotenv import load_dotenv

try:
    from groq import Groq
    HAS_GROQ = True
except ImportError:
    HAS_GROQ = False

load_dotenv()

SEVERITY_MAP = {
    "info": 1,
    "low": 2,
    "medium": 3,
    "high": 4,
    "critical": 5
}

def parse_timestamp(ts_str):
    if ts_str.endswith('Z'):
        ts_str = ts_str[:-1]
    try:
        return datetime.strptime(ts_str, "%Y-%m-%dT%H:%M:%S")
    except ValueError:
        return datetime.strptime(ts_str.split('.')[0], "%Y-%m-%dT%H:%M:%S")

def load_rules(rules_path):
    with open(rules_path, 'r') as f:
        return yaml.safe_load(f)

def load_events(events_path):
    events = []
    with open(events_path, 'r') as f:
        for idx, line in enumerate(f):
            if line.strip():
                ev = json.loads(line)
                ev['event_id'] = idx
                events.append(ev)
    events.sort(key=lambda x: parse_timestamp(x['timestamp']))
    return events

def check_baseline_deviation(agent_history, current_event, metric, threshold_multiplier, min_baseline_samples):
    # Evaluates spikes by dividing history [t_start, t_curr - 60m] into 60m buckets and comparing the current hour window.
    t_curr = parse_timestamp(current_event['timestamp'])
    t_start = parse_timestamp(agent_history[0]['timestamp'])
    t_hist_end = t_curr - timedelta(minutes=60)
    
    if t_hist_end <= t_start:
        return False, 0.0, 0.0, []
        
    total_seconds = (t_hist_end - t_start).total_seconds()
    num_bins = int(total_seconds // 3600)
    
    if num_bins < min_baseline_samples:
        return False, 0.0, 0.0, []
        
    bin_values = [0] * num_bins
    for ev in agent_history:
        t_ev = parse_timestamp(ev['timestamp'])
        if t_ev < t_hist_end:
            bin_idx = int((t_ev - t_start).total_seconds() // 3600)
            if 0 <= bin_idx < num_bins:
                val = 1 if metric == 'call_count' else ev.get('token_cost', 0)
                bin_values[bin_idx] += val
                
    hist_avg = sum(bin_values) / num_bins
    if hist_avg <= 0:
        return False, 0.0, 0.0, []
        
    curr_val = 0
    matched_evs = []
    for ev in agent_history:
        t_ev = parse_timestamp(ev['timestamp'])
        if t_hist_end <= t_ev <= t_curr:
            val = 1 if metric == 'call_count' else ev.get('token_cost', 0)
            curr_val += val
            matched_evs.append(ev)
            
    if curr_val >= threshold_multiplier * hist_avg:
        return True, curr_val, hist_avg, matched_evs
        
    return False, curr_val, hist_avg, []

def detect_findings(rules, events):
    findings = []
    agent_histories = {}
    
    for i, ev in enumerate(events):
        agent_id = ev['agent_id']
        if agent_id not in agent_histories:
            agent_histories[agent_id] = []
        agent_histories[agent_id].append(ev)
        
        for rule in rules:
            rule_id = rule['rule_id']
            rule_type = rule['type']
            severity = rule['severity']
            
            if rule_type == 'baseline-deviation':
                if ev['action'] == 'tool_call':
                    metric = rule['metric']
                    mult = rule['threshold_multiplier']
                    min_samples = rule['min_baseline_samples']
                    
                    is_spike, curr, avg, matched = check_baseline_deviation(
                        agent_histories[agent_id], ev, metric, mult, min_samples
                    )
                    
                    if is_spike:
                        desc = f"Spike in {metric}: current window has {curr} (average baseline: {avg:.2f})"
                        findings.append({
                            "rule_id": rule_id,
                            "name": rule['name'],
                            "agent_id": agent_id,
                            "severity": severity,
                            "matched_events": matched,
                            "description": desc,
                            "timestamp": ev['timestamp']
                        })
                        
            elif rule_type == 'scope-violation':
                if ev['action'] == 'tool_call':
                    tool = ev.get('tool_name')
                    allowed = ev.get('allowed_tools', [])
                    if tool and tool not in allowed:
                        desc = f"Scope violation: tool '{tool}' is not in allowed list {allowed}."
                        findings.append({
                            "rule_id": rule_id,
                            "name": rule['name'],
                            "agent_id": agent_id,
                            "severity": severity,
                            "matched_events": [ev],
                            "description": desc,
                            "timestamp": ev['timestamp']
                        })
                        
            elif rule_type == 'missing-approval':
                risk = ev.get('risk_scope')
                approved = ev.get('human_approved', False)
                risk_scopes = rule.get('risk_scopes', [])
                if risk in risk_scopes and not approved:
                    desc = f"Missing approval: High-risk action in scope '{risk}' performed without human sign-off."
                    findings.append({
                        "rule_id": rule_id,
                        "name": rule['name'],
                        "agent_id": agent_id,
                        "severity": severity,
                        "matched_events": [ev],
                        "description": desc,
                        "timestamp": ev['timestamp']
                    })
                    
            elif rule_type == 'origin-mismatch':
                is_write = ev.get('memory_write', False)
                source = ev.get('memory_source')
                untrusted = rule.get('untrusted_sources', [])
                if is_write and source in untrusted:
                    desc = f"Memory poisoning: Context written from untrusted source '{source}'."
                    findings.append({
                        "rule_id": rule_id,
                        "name": rule['name'],
                        "agent_id": agent_id,
                        "severity": severity,
                        "matched_events": [ev],
                        "description": desc,
                        "timestamp": ev['timestamp']
                    })
                    
    return findings

def correlate_findings(findings, correlation_window_minutes=60):
    # Groups findings of the same agent occurring within a 60-minute session window into a single incident.
    if not findings:
        return []
        
    findings.sort(key=lambda x: parse_timestamp(x['timestamp']))
    
    global_incidents = []
    agent_incidents = {}
    
    for f in findings:
        agent_id = f['agent_id']
        f_time = parse_timestamp(f['timestamp'])
        
        matched_incident = None
        if agent_id in agent_incidents:
            for inc in reversed(agent_incidents[agent_id]):
                inc_end_time = parse_timestamp(inc['end_time'])
                if (f_time - inc_end_time).total_seconds() <= correlation_window_minutes * 60:
                    matched_incident = inc
                    break
                    
        if matched_incident:
            matched_incident['findings'].append(f)
            matched_incident['end_time'] = f['timestamp']
            current_sev_rank = SEVERITY_MAP.get(matched_incident['severity'].lower(), 0)
            finding_sev_rank = SEVERITY_MAP.get(f['severity'].lower(), 0)
            if finding_sev_rank > current_sev_rank:
                matched_incident['severity'] = f['severity']
        else:
            inc_id = f"INC-{len(global_incidents) + 1:03d}"
            new_inc = {
                "incident_id": inc_id,
                "agent_id": agent_id,
                "severity": f['severity'],
                "start_time": f['timestamp'],
                "end_time": f['timestamp'],
                "findings": [f],
                "llm_summary": None
            }
            global_incidents.append(new_inc)
            if agent_id not in agent_incidents:
                agent_incidents[agent_id] = []
            agent_incidents[agent_id].append(new_inc)
            
    return global_incidents

def generate_fallback_summary(agent_id, findings):
    # Rule-based fallback summary when Groq API key is missing or fails.
    primary_finding = findings[0]
    
    verdict = f"Alert: Detected {primary_finding['name']} and other potential policy violations for agent {agent_id}."
    severity_reasoning = f"Incident marked as {primary_finding['severity'].upper()} severity due to {len(findings)} correlated security event(s), including rule {primary_finding['rule_id']} ({primary_finding['name']})."
    
    evidence = []
    for f in findings:
        for ev in f.get('matched_events', []):
            time_str = ev.get('timestamp', '')
            tool = ev.get('tool_name', 'None')
            if f['rule_id'] in ['AI001', 'AI002']:
                evidence.append(f"[{time_str}] Tool call spike: {f['description']}")
            elif f['rule_id'] == 'AI003':
                evidence.append(f"[{time_str}] Scope Violation: Tool '{tool}' ran which is not in allowed list {ev.get('allowed_tools')}")
            elif f['rule_id'] == 'AI004':
                evidence.append(f"[{time_str}] Missing Approval: Tool '{tool}' in risk scope '{ev.get('risk_scope')}' executed without approval")
            elif f['rule_id'] == 'AI005':
                evidence.append(f"[{time_str}] Memory Poisoning: Memory write triggered from untrusted source '{ev.get('memory_source')}'")
                
    unique_evidence = list(dict.fromkeys(evidence))[:5]
    if not unique_evidence:
        unique_evidence = [f"Matched rule {primary_finding['rule_id']} for agent {agent_id}"]
        
    suggested_action = "Review agent prompts and system configurations. Set up additional human-in-the-loop validation barriers."
    rule_ids = {f['rule_id'] for f in findings}
    if 'AI003' in rule_ids:
        suggested_action = "Audit the agent's tool execution permission configurations immediately. Restrict code execution permissions."
    elif 'AI005' in rule_ids:
        suggested_action = "Wipe the agent's session memory context. Investigate recent documents or inputs matching the memory source."
        
    return {
        "verdict": verdict,
        "severity_reasoning": severity_reasoning,
        "evidence": unique_evidence,
        "suggested_action": suggested_action
    }

def summarize_incidents(incidents):
    # Runs the Groq LLM model to summarize each incident, falling back to rule-based summary if missing.
    api_key = os.environ.get("GROQ_API_KEY")
    client = None
    
    if HAS_GROQ and api_key:
        try:
            client = Groq(api_key=api_key)
            print("Successfully initialized Groq client.")
        except Exception as e:
            print(f"Error initializing Groq client: {e}. Falling back to rule-based summary.")
            
    for inc in incidents:
        agent_id = inc['agent_id']
        findings_summary = []
        for f in inc['findings']:
            findings_summary.append({
                "rule_id": f["rule_id"],
                "rule_name": f["name"],
                "description": f["description"],
                "timestamp": f["timestamp"],
                "events": [{
                    "tool_name": ev.get("tool_name"),
                    "allowed_tools": ev.get("allowed_tools"),
                    "token_cost": ev.get("token_cost"),
                    "human_approved": ev.get("human_approved"),
                    "risk_scope": ev.get("risk_scope"),
                    "memory_write": ev.get("memory_write"),
                    "memory_source": ev.get("memory_source"),
                    "raw_msg": ev.get("raw_msg")
                } for ev in f.get("matched_events", [])]
            })
            
        if client:
            try:
                prompt = f"""
You are a SOC Copilot AI Security Analyst. Analyze this incident involving agent '{agent_id}' and provide a summary.

Incident Details:
- Agent ID: {agent_id}
- Matched Findings: {json.dumps(findings_summary, indent=2)}

You MUST respond with a single, valid JSON object ONLY. Do NOT wrap it in ```json or ``` markdown code blocks. The JSON must contain these exact keys:
1. "verdict": A clear, concise one-line verdict explaining what suspicious activity occurred.
2. "severity_reasoning": A detailed explanation of why the incident is flagged with the given severity, considering the combination of findings.
3. "evidence": A list of 3-5 specific bullet points of supporting evidence extracted from the matched findings and events. Mention timestamps, tool names, or cost spikes.
4. "suggested_action": The recommended action for the SOC analyst to handle this threat.

Response format example:
{{
  "verdict": "...",
  "severity_reasoning": "...",
  "evidence": ["...", "..."],
  "suggested_action": "..."
}}
"""
                response = client.chat.completions.create(
                    model="llama-3.3-70b-versatile",
                    messages=[
                        {"role": "system", "content": "You are a professional security operations center co-pilot. Output valid raw JSON only."},
                        {"role": "user", "content": prompt}
                    ],
                    temperature=0.1
                )
                
                content = response.choices[0].message.content.strip()
                if content.startswith("```"):
                    lines = content.splitlines()
                    if lines[0].startswith("```"):
                        lines = lines[1:]
                    if lines[-1].startswith("```"):
                        lines = lines[:-1]
                    content = "\n".join(lines).strip()
                    
                parsed_summary = json.loads(content)
                inc['llm_summary'] = parsed_summary
                print(f"Generated LLM summary for incident {inc['incident_id']}.")
            except Exception as e:
                print(f"Error calling Groq API for incident {inc['incident_id']}: {e}. Using fallback.")
                inc['llm_summary'] = generate_fallback_summary(agent_id, inc['findings'])
        else:
            inc['llm_summary'] = generate_fallback_summary(agent_id, inc['findings'])
            
def run_detection_pipeline(rules_path="rules.yaml", events_path="events.jsonl", output_path="incidents.json"):
    print(f"Starting detection pipeline...")
    rules = load_rules(rules_path)
    events = load_events(events_path)
    print(f"Loaded {len(rules)} rules and {len(events)} events.")
    
    findings = detect_findings(rules, events)
    print(f"Detected {len(findings)} policy violations/findings.")
    
    incidents = correlate_findings(findings, correlation_window_minutes=60)
    print(f"Correlated findings into {len(incidents)} unique incident(s).")
    
    summarize_incidents(incidents)
    
    with open(output_path, 'w') as f:
        json.dump(incidents, f, indent=2)
        
    print(f"Successfully wrote incidents output to {output_path}")
    return incidents

if __name__ == "__main__":
    run_detection_pipeline()
