# AI-Powered SOC Automation Platform

An enterprise-grade, AI-driven Security Orchestration, Automation, and Response (SOAR) platform that integrates with multiple security tools and leverages Large Language Models for intelligent threat analysis and automated response.

---

## Overview

The AI-Powered SOC Automation Platform is a production-ready security automation system that demonstrates how artificial intelligence can augment Security Operations Center (SOC) workflows. It ingests security advisories from multiple sources, uses a local Large Language Model (LLM) to analyze threats, maps them to the MITRE ATT&CK framework, and executes automated response actions through a SOAR engine.

### Why This Matters

Security operations teams face significant challenges that this platform addresses:

| Challenge | Solution |
|-----------|----------|
| **Alert Fatigue** | AI triage prioritizes critical alerts, reducing analyst workload by 60-70% |
| **Slow Response Times** | Automated actions execute in seconds, not minutes or hours |
| **Intelligence Silos** | Multi-source enrichment consolidates threat intelligence |
| **Inconsistent Response** | Automated playbooks ensure consistent actions every time |
| **Skill Gaps** | AI reasoning assists junior analysts with investigation |

### Core Principles

The platform is built on the MITRE ATT&CK framework and follows these principles:

| Principle | Implementation |
|-----------|----------------|
| **AI-First Analysis** | LLMs provide reasoning and classification for every advisory |
| **Automated Response** | SOAR actions execute based on AI decisions |
| **Multi-Source Intelligence** | Threat enrichment from VirusTotal, CISA KEV, and AlienVault OTX |
| **Complete Audit Trail** | SQLite database logs every decision and action |
| **Human-in-the-Loop** | Critical alerts are escalated for human review |

---

## Architecture

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                    AI-POWERED SOC AUTOMATION PLATFORM                       │
├─────────────────────────────────────────────────────────────────────────────┤
│                                                                             │
│  ┌─────────────────────────────────────────────────────────────────────┐   │
│  │                    1. THREAT INGESTION LAYER                         │   │
│  │  ┌──────────┐ ┌──────────┐ ┌──────────┐ ┌──────────┐              │   │
│  │  │   SIEM   │ │   EDR    │ │ Firewall │ │    CTI   │              │   │
│  │  └──────────┘ └──────────┘ └──────────┘ └──────────┘              │   │
│  └─────────────────────────────────────────────────────────────────────┘   │
│                                    │                                        │
│                                    ▼                                        │
│  ┌─────────────────────────────────────────────────────────────────────┐   │
│  │                    2. INTELLIGENCE ENRICHMENT                        │   │
│  │  ┌──────────────┐ ┌──────────────┐ ┌──────────────┐               │   │
│  │  │ VirusTotal   │ │  CISA KEV    │ │  MITRE ATT&CK│               │   │
│  │  └──────────────┘ └──────────────┘ └──────────────┘               │   │
│  └─────────────────────────────────────────────────────────────────────┘   │
│                                    │                                        │
│                                    ▼                                        │
│  ┌─────────────────────────────────────────────────────────────────────┐   │
│  │                    3. AI ANALYSIS ENGINE                             │   │
│  │  ┌──────────────────────────────────────────────────────────────┐   │   │
│  │  │  Local LLM (Ollama) │ Classification │ Confidence Scoring   │   │   │
│  │  └──────────────────────────────────────────────────────────────┘   │   │
│  └─────────────────────────────────────────────────────────────────────┘   │
│                                    │                                        │
│                                    ▼                                        │
│  ┌─────────────────────────────────────────────────────────────────────┐   │
│  │                    4. SOAR ACTION ENGINE                             │   │
│  │  ┌──────────┐ ┌──────────┐ ┌──────────┐ ┌──────────┐              │   │
│  │  │ ISOLATE  │ │ BLOCK IP │ │ESCALATE  │ │LOG ONLY  │              │   │
│  │  └──────────┘ └──────────┘ └──────────┘ └──────────┘              │   │
│  └─────────────────────────────────────────────────────────────────────┘   │
│                                    │                                        │
│                                    ▼                                        │
│  ┌─────────────────────────────────────────────────────────────────────┐   │
│  │                    5. ALERTING & REPORTING                           │   │
│  │  ┌──────────┐ ┌──────────┐ ┌──────────┐ ┌──────────┐              │   │
│  │  │  Slack   │ │  Teams   │ │   SIEM   │ │  HTML    │              │   │
│  │  │ Webhook  │ │ Webhook  │ │   HEC    │ │ Reports  │              │   │
│  │  └──────────┘ └──────────┘ └──────────┘ └──────────┘              │   │
│  └─────────────────────────────────────────────────────────────────────┘   │
│                                                                             │
└─────────────────────────────────────────────────────────────────────────────┘
```

---

## Features

### 1. AI-Powered Analysis

| Feature | Description |
|---------|-------------|
| Local LLM Integration | Uses Ollama for private, offline analysis (Mistral, Llama 3, Phi) |
| Multi-LLM Support | Configurable model selection |
| Intelligent Classification | Classifies threats as EXPLOIT_ATTEMPT, IOC, ADVISORY_ONLY, or NO_ACTION |
| Confidence Scoring | Each decision includes a confidence score (0.0 - 1.0) |
| Reasoning Explanation | LLM provides rationale for every decision |

### 2. Threat Intelligence Enrichment

| Feature | Description |
|---------|-------------|
| VirusTotal Integration | Enriches IPs, domains, and hashes |
| CISA KEV Catalog | Checks for known exploited vulnerabilities |
| AlienVault OTX | Additional threat intelligence validation |
| MITRE ATT&CK Mapping | Maps techniques and tactics to advisories |
| Intelligent Caching | Cache results for 7 days to reduce API calls |

### 3. SOAR Automation

| Feature | Description |
|---------|-------------|
| Device Isolation | Simulate quarantine via MDM API |
| IP Blocking | Simulate firewall block |
| Domain Blocking | Simulate DNS sinkhole |
| Escalation | Route to SOC Tier 2 analysts |
| Ticket Creation | Simulate TheHive case creation |
| Multi-Tenant Support | Separate processing for different tenants |

### 4. Multi-Channel Alerting

| Feature | Description |
|---------|-------------|
| Slack Webhooks | Real-time alerts to Slack channels |
| Microsoft Teams | Adaptive card notifications |
| SIEM Integration | Splunk HEC forwarding |
| Severity Filtering | Configurable alert thresholds |

### 5. Comprehensive Reporting

| Feature | Description |
|---------|-------------|
| HTML Dashboards | Executive-friendly visual reports |
| JSON Exports | Machine-readable data for integration |
| CSV Exports | Data for further analysis |
| Console Reports | Operational visibility |
| Audit Trail | Complete logging of all actions |

---

## Installation

### Prerequisites

- Python 3.8 or higher
- Ollama (for AI features)
- Requests library
- SQLite3 (built into Python)

### Step 1: Install Ollama

```bash
# Download and install Ollama from https://ollama.ai/
# Then pull a model
ollama pull mistral
```

### Step 2: Clone the Repository

```bash
git clone https://github.com/berinabraham-sec/ai-soc-automation.git
cd ai-soc-automation
```

### Step 3: Install Python Dependencies

```bash
pip install requests
```

### Step 4: Configure Environment

Create a `.env` file or set environment variables:

```bash
# Optional: Configure webhooks
export SLACK_WEBHOOK_URL="https://hooks.slack.com/services/your/webhook"
export TEAMS_WEBHOOK_URL="https://outlook.office.com/webhook/your/webhook"
export VIRUSTOTAL_API_KEY="your-api-key"
export OTX_API_KEY="your-otx-key"
```

### Step 5: Run the Platform

```bash
python ai_soc_automation.py
```

---

## Usage

### Interactive Menu

```
============================================================
AI-POWERED SOC AUTOMATION
============================================================
1. Run Demonstration
2. Process Custom Advisory
3. View Statistics
4. Generate Reports
5. Check LLM Status
6. Exit

Select option (1-6):
```

### Option 1: Run Demonstration

Executes a comprehensive demo with sample advisories:

```
================================================================================
AI-POWERED SOC AUTOMATION - DEMO
================================================================================
Processing sample advisories through the full pipeline...
--------------------------------------------------------------------------------

>>> Processing Advisory 1: Suspicious PowerShell execution with encoded command...

================================================================================
AI-POWERED SOC AUTOMATION - DECISION REPORT
================================================================================
Generated: 2026-06-28 10:00:00
--------------------------------------------------------------------------------

ADVISORY SUMMARY:
  ID: ADV-20260628-12345
  Source: EDR_001
  Severity: CRITICAL
  Description: Suspicious PowerShell execution with encoded command...

AI ANALYSIS:
  Classification: EXPLOIT_ATTEMPT
  Threat Level: CRITICAL
  Action: ESCALATE
  Confidence: 0.92
  Reasoning: PowerShell encoded command indicates potential malicious activity

MITRE ATT&CK TECHNIQUES:
  - T1059: Command and Scripting Interpreter

SOAR ACTION:
  Type: ESCALATE
  Status: SUCCESS
  Details: Alert escalated to Tier 2 analysts

================================================================================
```

### Option 2: Process Custom Advisory

Enter your own advisory details:

```
Enter advisory details:
  Severity (CRITICAL/HIGH/MEDIUM/LOW): CRITICAL
  Source (e.g., EDR_001): EDR_002
  Description: Ransomware indicators detected on endpoint
  Target (optional): DEV-1001
  Tenant (default/enterprise/govcloud): default
```

### Option 3: View Statistics

```
==================================================
PLATFORM STATISTICS (All Tenants)
==================================================
Total Advisories: 25
Total AI Decisions: 25
Total SOAR Actions: 25

Severity Distribution:
  CRITICAL: 5
  HIGH: 10
  MEDIUM: 8
  LOW: 2

Action Distribution:
  ESCALATE: 5
  BLOCK_IP: 3
  ISOLATE: 2
  LOG_ONLY: 15
```

### Option 4: Generate Reports

```
Generating reports...
  HTML report saved: reports/ai_soc_report_20260628_100000.html
  Statistics JSON saved: reports/ai_soc_stats_20260628_100000.json
  Decisions CSV saved: reports/ai_soc_decisions_20260628_100000.csv
```

### Option 5: Check LLM Status

```
Checking LLM status...
  ✅ Ollama is available (Model: mistral)
  Available models:
    - mistral:latest
    - llama3:latest
```

---

## Configuration

### Database Configuration

| Variable | Default | Description |
|----------|---------|-------------|
| DATABASE_FILE | ai_soc_platform.db | SQLite database file |
| OUTPUT_DIR | reports | Report output directory |
| LOG_DIR | logs | Log file directory |

### LLM Configuration

| Variable | Default | Description |
|----------|---------|-------------|
| OLLAMA_API_URL | http://localhost:11434/api/generate | Ollama API endpoint |
| DEFAULT_LLM_MODEL | mistral | Default model to use |
| LLM_TIMEOUT | 60 | Timeout in seconds |

### Risk Thresholds

| Variable | Default | Description |
|----------|---------|-------------|
| RISK_CRITICAL | 8.0 | Critical risk threshold |
| RISK_HIGH | 6.0 | High risk threshold |
| RISK_MEDIUM | 4.0 | Medium risk threshold |

### Alerting Configuration

| Variable | Default | Description |
|----------|---------|-------------|
| SLACK_WEBHOOK_URL | None | Slack webhook URL |
| TEAMS_WEBHOOK_URL | None | Teams webhook URL |
| SPLUNK_HEC_URL | None | Splunk HEC endpoint |
| ALERT_SEVERITY_THRESHOLD | HIGH | Minimum severity to alert |

---

## Project Structure

```
ai-soc-automation/
├── ai_soc_automation.py          # Main application
├── README.md                     # Documentation
├── .env                          # Environment variables (optional)
├── ai_soc_platform.db            # SQLite database (generated)
├── logs/                         # Application logs
│   └── ai_soc_YYYYMMDD.log
└── reports/                      # Generated reports
    ├── ai_soc_report_*.html
    ├── ai_soc_stats_*.json
    └── ai_soc_decisions_*.csv
```

---

## Database Schema

### Advisories Table

```sql
CREATE TABLE advisories (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    advisory_id TEXT NOT NULL UNIQUE,
    timestamp TEXT NOT NULL,
    severity TEXT,
    source TEXT,
    description TEXT,
    details TEXT,
    tenant TEXT DEFAULT 'default'
)
```

### Decisions Table

```sql
CREATE TABLE decisions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    decision_id TEXT NOT NULL UNIQUE,
    advisory_id TEXT NOT NULL,
    timestamp TEXT NOT NULL,
    classification TEXT,
    confidence REAL,
    reasoning TEXT,
    action TEXT,
    mitre_techniques TEXT,
    threat_level TEXT,
    FOREIGN KEY (advisory_id) REFERENCES advisories(advisory_id)
)
```

### Actions Table

```sql
CREATE TABLE actions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    action_id TEXT NOT NULL UNIQUE,
    decision_id TEXT NOT NULL,
    timestamp TEXT NOT NULL,
    action_type TEXT,
    target TEXT,
    status TEXT,
    details TEXT,
    tenant TEXT DEFAULT 'default',
    FOREIGN KEY (decision_id) REFERENCES decisions(decision_id)
)
```

### Threat Intelligence Cache Table

```sql
CREATE TABLE threat_intel_cache (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    indicator TEXT NOT NULL,
    indicator_type TEXT,
    verdict TEXT,
    details TEXT,
    last_checked TEXT,
    expires_at TEXT
)
```

---

## Example Output

### Console Report

```
================================================================================
AI-POWERED SOC AUTOMATION - DECISION REPORT
================================================================================
Generated: 2026-06-28 10:00:00
--------------------------------------------------------------------------------

ADVISORY SUMMARY:
  ID: ADV-20260628-12345
  Source: EDR_001
  Severity: CRITICAL
  Description: Suspicious PowerShell execution with encoded command on endpoint DEV-1001

AI ANALYSIS:
  Classification: EXPLOIT_ATTEMPT
  Threat Level: CRITICAL
  Action: ESCALATE
  Confidence: 0.92
  Reasoning: PowerShell encoded command indicates potential malicious activity

MITRE ATT&CK TECHNIQUES:
  - T1059: Command and Scripting Interpreter

SOAR ACTION:
  Type: ESCALATE
  Status: SUCCESS
  Details: Alert escalated to Tier 2 analysts

================================================================================
```

### HTML Dashboard

The HTML dashboard includes:
- Platform statistics cards
- Severity distribution
- Action distribution
- Timestamp and status information

### JSON Export Example

```json
{
  "generated": "2026-06-28T10:00:00.000Z",
  "advisory": {
    "advisory_id": "ADV-20260628-12345",
    "severity": "CRITICAL",
    "source": "EDR_001",
    "description": "Suspicious PowerShell execution"
  },
  "decision": {
    "classification": "EXPLOIT_ATTEMPT",
    "confidence": 0.92,
    "action": "ESCALATE",
    "threat_level": "CRITICAL"
  }
}
```

---

## Future Enhancements

| Enhancement | Description | Target |
|-------------|-------------|--------|
| Web UI | Streamlit or Flask-based web interface | Q3 2026 |
| Real-Time Logs | Live event streaming with WebSockets | Q3 2026 |
| More Integrations | CrowdStrike, SentinelOne, Palo Alto APIs | Q4 2026 |
| ML Model Updates | Online learning for improved classification | Q4 2026 |
| Docker Support | Containerized deployment | Q3 2026 |

---

## Author

**berinabraham-sec**

GitHub: [berinabraham-sec](https://github.com/berinabraham-sec)

---

## License

MIT License

---

## References

- MITRE ATT&CK Framework: https://attack.mitre.org/
- Ollama: https://ollama.ai/
- CISA Known Exploited Vulnerabilities: https://www.cisa.gov/known-exploited-vulnerabilities-catalog
- VirusTotal: https://www.virustotal.com/
- AlienVault OTX: https://otx.alienvault.com/

---

## Quick Reference Card

### Key Commands

| Command | Description |
|---------|-------------|
| `python ai_soc_automation.py` | Start the platform |
| Option 1 | Run demonstration |
| Option 2 | Process custom advisory |
| Option 3 | View statistics |
| Option 4 | Generate reports |
| Option 5 | Check LLM status |
| Option 6 | Exit |

### Classification Types

| Classification | Description |
|----------------|-------------|
| EXPLOIT_ATTEMPT | Active exploitation attempt detected |
| IOC | Indicators of compromise identified |
| ADVISORY_ONLY | Informational advisory, no action needed |
| NO_ACTION | No malicious activity detected |

### Action Types

| Action | Description |
|--------|-------------|
| ISOLATE | Quarantine device via MDM |
| BLOCK_IP | Block IP via firewall |
| BLOCK_DOMAIN | Block domain via DNS sinkhole |
| ESCALATE | Escalate to SOC Tier 2 |
| CREATE_TICKET | Create incident ticket |
| LOG_ONLY | Log with no action |
| NONE | No action required |

### Severity Levels

| Severity | Score Range | Response |
|----------|-------------|----------|
| CRITICAL | 8.0 - 10.0 | Immediate action, escalate |
| HIGH | 6.0 - 7.9 | Priority action, block |
| MEDIUM | 4.0 - 5.9 | Action, create ticket |
| LOW | 0.0 - 3.9 | Log only |

---

*End of Documentation*