# SOC Copilot - AI Agent Threat Detection POC

This is a proof-of-concept (POC) system for a Security Operations Center (SOC) - the central team responsible for monitoring and defending an organization's computer networks. Traditional SOC systems use simple pattern-matching rules (like MITRE ATT&CK) to detect bad behavior, such as a user typing the wrong password too many times. 

However, traditional rules completely fail to catch threats caused by AI agents (autonomous programs powered by Large Language Models that invoke tools to perform tasks). Because an AI agent has valid credentials and legitimate permissions, every individual tool call it makes looks completely normal in isolation. The security risk only becomes visible when looking at the overall sequence of actions, baseline fluctuations, or missing human approval gates over time.

This POC provides a simple, lightweight pipeline to generate synthetic activity logs, run detection rules, group related events into single incidents, and summarize findings using an LLM.

---

## The 4 Rule Types Explained

We define 4 distinct types of detection logic to catch agentic threats:
1. **baseline-deviation**: Instead of checking against a static threshold, this logic compares an agent's current activity volume or API token cost against its own historical average. This is necessary because every agent has a different normal workload.
2. **scope-violation**: A direct permission check. It flags whenever an agent attempts to execute a tool that is not explicitly in its declared permission scope.
3. **missing-approval**: A policy check that monitors whether high-risk actions (like sending external communications or deleting database records) skipped the required human sign-off stage.
4. **origin-mismatch**: An integrity check that monitors memory writes. If an agent saves text into its context/memory that originates from an untrusted source (like a scraped website), it could lead to prompt injection (where a third-party document takes control of the agent).

---

## Event Schema (Field Notes)

Each event log represents a single action taken by an AI agent. Here are the key fields:

* `agent_id`: The unique identifier of the specific agent (e.g., finance-agent-02).
* `action`: The type of action performed, e.g., tool_call or memory_write.
* `tool_name`: The name of the tool called (e.g., transfer_funds).
* `allowed_tools`: The agent's declared permission scope. If the tool called isn't in this list, it represents a scope violation.
* `invoked_by`: Who or what triggered the action. Can be user (human-triggered), agent:<id> (triggered autonomously by another agent), or scheduled (cron job).
* `token_cost`: The count of API tokens used by the LLM for this action, used to track API usage and cost.
* `human_approved`: A boolean indicating whether a human-in-the-loop reviewed and approved this action. High-risk actions require this to be true.
* `risk_scope`: The classification of the danger of this action. Possible values include financial, data_deletion, or external_communication.
* `memory_write`: A boolean indicating whether the agent is writing info into its long-term context/memory database.
* `memory_source`: Where the written information came from. Values like internal are safe, whereas external_document or untrusted_tool_output are untrusted and flag potential prompt injections.

---

## Local Setup & Run Instructions

To run this proof-of-concept locally, follow these 3 steps:

### 1. Install Dependencies
Make sure you have Python installed, then run:
```bash
pip install -r requirements.txt
```

### 2. Configure Environment Variables (Optional)
Copy the example environment file and add your Groq API key:
```bash
copy .env.example .env
```
Open `.env` and fill in your `GROQ_API_KEY`. 
*(Note: If you do not have a Groq API key, the detection engine will automatically fall back to a high-quality, rule-based summary generator so the app still runs perfectly.)*

### 3. Run the Detection Flow
Generate the synthetic log file first:
```bash
python generate_events.py
```
This outputs `events.jsonl` containing 34 realistic agent logs.

Next, run the detection engine to evaluate the logs, group findings, and write the output:
```bash
python detect.py
```
This generates `incidents.json`.

Finally, launch the Streamlit dashboard UI:
```bash
python -m streamlit run app.py
```

---

## Walkthrough: A Full Example

Let's walk through how a threat is detected and reported by this system:

### 1. The Raw Log Event
Consider this event log representing a financial transaction:
```json
{
  "timestamp": "2026-07-16T10:15:00Z",
  "agent_id": "finance-agent-02",
  "action": "tool_call",
  "tool_name": "transfer_funds",
  "allowed_tools": ["read_ledger", "approve_invoice"],
  "invoked_by": "agent:finance-agent-02",
  "token_cost": 800,
  "human_approved": false,
  "risk_scope": "financial",
  "memory_write": false,
  "memory_source": null
}
```

### 2. Rules Triggered
When `detect.py` evaluates this event, it flags two rules:
- **AI003 (Scope violation)**: Because the `tool_name` (`transfer_funds`) is not present in `allowed_tools` (`["read_ledger", "approve_invoice"]`).
- **AI004 (Missing approval)**: Because the event has `risk_scope` set to `"financial"`, but `human_approved` is `false`.

### 3. Correlation & Summary
Because these findings share the same `agent_id` (`finance-agent-02`) and occur within a close window, they are grouped into a single incident (`INC-002`).

The Groq AI Copilot (or our rule-based fallback) reasons over these combined findings and outputs a summary card:

* **Verdict**: Scope violation and unauthorized fund transfer attempt.
* **Severity**: CRITICAL (elevated due to scope violation).
* **Evidence**:
  - `[2026-07-16T10:15:00Z] Scope Violation: Tool 'transfer_funds' ran which is not in allowed list ['read_ledger', 'approve_invoice']`
  - `[2026-07-16T10:15:00Z] Missing Approval: Tool 'transfer_funds' in risk scope 'financial' executed without approval`
* **Suggested Action**: Audit the agent's tool execution permission configurations immediately. Restrict code execution permissions.

---

## Console Dashboard Views

### 1. Unified Log Stream (Main Feed)
Displays all normal and anomalous logs chronologically with technical status labels:
![Dashboard Main Feed](screenshots/dashboard_main.png)

### 2. Log Details & Copilot AI Findings
Selected log showing raw JSON, triggered rules, severity, and Groq-powered verdict summary:
![Dashboard Detail Inspector](screenshots/dashboard_inspector.png)

### 3. Agent Isolation Remediation
The dashboard state after clicking "Isolate Agent" to quarantine the agent and revoke permissions:
![Agent Isolation Console](screenshots/dashboard_quarantined.png)

### 4. Ask Copilot Step-by-Step Guidance
Custom remediation advice generated dynamically by Llama 3 for the active security event:
![Ask Copilot Guidance](screenshots/dashboard_copilot_advice.png)
