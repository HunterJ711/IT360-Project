# EviTriage

EviTriage is a Python command-line tool that performs evidence-preserving triage of structured Windows security events. It hashes the source evidence, normalizes CSV or JSON records, detects suspicious event patterns, builds a chronological timeline, and produces a readable forensic incident report.

This project was created by Hunter Jackson and Will Puls for IT 360. It is intended only for authorized or synthetic evidence.

## Final project documents

- [Final report (PDF)](docs/final_report.pdf)
- [In-class presentation slides (PDF)](docs/presentation_slides.pdf)

## Current features

- Read-only CSV and JSON evidence ingestion
- SHA-256 source-file hashing
- Normalized event records with source-row references
- Detection of repeated failed logins
- Detection of a successful login following repeated failures
- Detection of new account creation
- Detection of special privileges assigned to a new logon
- Chronological incident timeline
- Markdown report with evidence, deterministic findings, limitations, and AI status
- Optional, labeled AI interpretation through ISU Sushi with local Ollama fallback
- Automated tests and synthetic demonstration evidence

## Setup

EviTriage requires Python 3.10 or newer and uses the Python standard library at runtime.

Clone the repository:

```bash
git clone https://github.com/HunterJ711/IT360-Project.git
cd IT360-Project
```

On Linux or macOS:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e .
```

On Windows PowerShell:

```powershell
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e .
```

In PowerShell, use `.\.venv\Scripts\evitriage.exe` in place of `evitriage` in the examples below. Use `.\.venv\Scripts\python.exe` to run the tests.

## Run the demonstration

```bash
evitriage analyze data/sample_incident.csv --output reports/demo_report.md
```

The sample produces nine events and four findings (one High and three Medium). Open `reports/demo_report.md` to review the evidence hash, timeline, findings, and investigative recommendations. Choose a report output path separate from the evidence file.

## Run the tests

```bash
python -m unittest discover -s tests -v
```

## Supported evidence schema

CSV headers and JSON object keys use:

`timestamp,event_id,computer,user,source_ip,outcome,action,details`

JSON input is an array of event objects. Each CSV or JSON record requires an ISO 8601 `timestamp` and a numeric `event_id`. Use timestamps with a consistent time zone. Optional fields may be blank.

## Detection thresholds

The repeated-failure rule flags at least five failed logons for the same user and source within ten minutes. The High-severity rule flags a successful logon for that user and source with at least five qualifying failures in the preceding ten minutes. Account creation and special-privilege events produce separate Medium findings. An investigator reviews the supporting records to determine whether any of the activity was unauthorized.

## Limitations

- Current input is normalized CSV or JSON, not native EVTX.
- Rules support a small set of Windows Security event patterns.
- Findings require review by an authorized investigator.
- Source logs may be incomplete or inaccurate.
- Model-generated advice requires investigator review.

## Optional AI Integration — Sushi and Ollama

EviTriage supports AI-assisted interpretation of security findings using ISU's Sushi server or a locally hosted Ollama model.

The AI generates:
- A concise incident summary
- Plain-language explanations for each finding
- Suggested investigative next steps

AI interpretation is advisory only. It does not modify the original evidence, severity ratings, detection rules, or chronological timeline.

### Supported AI Providers

| Provider | Model | API Endpoint |
|---|---|---|
| Sushi (Primary) | `llama3.1:latest` | `http://sushi.it.ilstu.edu:8080/api/chat/completions` |
| Ollama (Fallback) | `llama3.2:3b` | `http://localhost:11434/v1/chat/completions` |

The Sushi endpoint is currently unverified and requires authorized API access. Ollama has been tested locally on Windows.

### Option 1: Sushi Setup

1. Obtain Sushi access and an API key from ISU.
2. Connect to the ISU network or VPN.
3. Set the API key as an environment variable.

PowerShell:

```powershell
$env:SUSHI_API_KEY = "your-api-key"
```

Linux:

```bash
export SUSHI_API_KEY="your-api-key"
```

Keep API keys in your local environment and out of source control.

### Option 2: Ollama Setup (Local AI)

1. Download and install Ollama from https://ollama.com/download.
2. Open a terminal and download the model:

```bash
ollama pull llama3.2:3b
```

3. Verify that the model is installed:

```bash
ollama list
```

4. Make sure Ollama is running.

Ollama provides a local API on port 11434 and does not require an API key for local requests.

The model runs on your computer rather than an external AI service. Once downloaded, the model can run without an internet connection.

### Automatic AI Fallback

When AI analysis is enabled, EviTriage:

1. Analyzes the security evidence using deterministic Python detection rules.
2. Converts the findings and supporting events into JSON.
3. Attempts AI interpretation using Sushi.
4. Falls back to local Ollama if Sushi is unavailable or its response is invalid.
5. Validates the AI response before including it in the report.
6. Generates the original rule-based report if both AI providers fail.

The generated report identifies which AI provider was used when analysis succeeds.

### Running EviTriage With AI

```bash
evitriage analyze data/sample_incident.csv --ai --output reports/demo_ai.md
```

The `--ai` flag enables the Sushi-to-Ollama fallback process.

The automated AI tests use mocked responses and can run offline. See [Run the tests](#run-the-tests).

### AI Limitations

- AI-generated explanations can contain inaccurate or unsupported conclusions.
- Smaller models may occasionally return invalid or incomplete JSON.
- The AI only receives detected findings and their supporting events, not the complete original evidence file.
- AI output requires human review before drawing forensic conclusions.
- The rule-based detection engine remains functional when AI is unavailable.
- Only synthetic or authorized security evidence should be submitted to an AI service.

