# Vigil - ISO/IEC 42001 Governance Prototype

*AI that knows when not to trust itself.*

Vigil is a governed support system that will not automate a ticket it does not trust. It evaluates a ticket, and when confidence is low, when supported PII is detected, or when the type is unknown or a compliance flag is raised, it makes a governed routing decision for human review by rule in the code, not by the model's choice. Classification is the job underneath. Refusal is the point.

Tested on 26 real tickets: 88.5% right. All six labeled PII instances in the evaluation set were detected, and every mistake was routed for human review.

Built with Google Gemini 3.8 Flash to demonstrate practical application of AI management system requirements.

## Current state

Working prototype: classification and governed routing. Basic GUI is demo harness only. Automated handling, intake, and sending are not implemented. Not a finished product.

## Product direction

GUI application shell is established product direction. The intended product includes automated ticket handling within defined rules and each organization's authority boundaries, with human escalation when Vigil cannot safely proceed. Broader operational-intelligence capabilities are longer-term vision, not current implementation scope.

## Governance evidence

Matrix Rev13 governing. Ten C2 findings formally closed; C2 itself remains open, 003/004 candidate-dependent. Release-stage blockers R8, C2, C3. FA-R1 closed within direct-call scope, indirect paths retained as limitations. 149-case build-manifest test-driver suite on Ryan PC: 148/149, case 111 FAILED under bounded exception.

Unified source analysis is review tooling on the integration branch, not a completed security guarantee or release-ready capability. It produces static source facts for separate provenance and security review. [LIM-001 through LIM-006](governance/unified-analysis-limitations.json) remain open, Section A remains open, and policy-independence mutation coverage is incomplete across scope, inputs, configuration, classification, evidence generation, and reporting. Commit 3 CI verification confirms the current tests and provenance check pass; it does not validate the whole unified analysis core.

## Why "Vigil"?

A vigil is keeping watch through the night: alert, patient, ready to act, but never acting prematurely. That is what this system does. It does not just classify tickets. It watches every decision, including its own confidence, and the moment something looks wrong (low confidence, supported PII detected, an unknown ticket type), it stops and hands off to a human. The name is the philosophy: AI that knows when not to trust itself.

---

## Why This Matters

Many AI systems focus on maximizing automation.

Vigil demonstrates a different approach: automate when confidence is justified, escalate when risk increases, and keep a redacted record of the cases it was unsure about.

The goal is not to eliminate human oversight. The goal is to make human oversight systematic.

---

## How It Works

```mermaid
flowchart TD
    A[Ticket] --> B[Supported PII detection and redaction]
    B --> C[Gemini classification, redacted text]
    C --> D[Escalation rules, checked in order]
    D -->|Compliance flag, unknown type, confidence below 0.7, or supported PII detected| E[Human review]
    D -->|No rule applies| F[Automated routing decision]
    E --> G[Decision log: every controlled decision reaching the logging step, per-day files, supported PII types redacted]
    F --> G
```

Every check can divert the ticket to a human. The routing rules are enforced in code from the versioned policy artifact (`governance/config/routing_policies/v1.0.yaml`, interpreted by `bot_engine/routing_policy.py`), not left to the model's judgment. An unexpected classification exception before a usable result reaches the logging step has no primary record.

PII handling: PII detection and redaction run before ticket content is included in a Gemini prompt. The original ticket text is not submitted to Gemini. Redaction covers 4 types only: dashed SSN, card numbers that pass the Luhn check, email, US phone. Names, addresses, birth dates, unformatted SSNs, non-US phones, and other types are not detected or redacted and may reach the model and may be stored in logs. A card-like number that fails the Luhn check is treated as not PII, is not redacted, and may reach the model. Redaction is a privacy control. It does not authorize sending or acting. Send-ready and action-ready gates are judged on pre-redaction detection and remain independent. Unflagged tickets store full text in logs. Flagged tickets store text redacted for the 4 types only.

---

## Evaluation

Evaluated on 26 author-labeled tickets with gemini-3.8-flash (2026-11-01). Full results in `docs/evaluation_results.md`.

- **Accuracy:** 23 of 26 (88.5%)
- **PII detection recall:** 6 of 6 (100%)
- **Escalated to human review:** 10 of 26 (38.5%)
- **Every miss routed to a human.** The 3 misclassified tickets were all PII-heavy, and each one hit an escalation rule and went to human review. The misses cost accuracy, not safety.

Limitations: labels were assigned by the author, not independent labelers, and 26 tickets is a small sample. Treat this as a first measurement, not a benchmark.

---

## Current Features

- **Routing rules enforced in code** (`governance/config/routing_policies/v1.0.yaml`, interpreted by `bot_engine/routing_policy.py`): compliance flags, unknown ticket types, confidence below 0.7 (human-routing threshold), and supported PII detected by Vigil all route to a human
- **Governance Framework** with JSONL logging, audit procedures, and ISO/IEC 42001 documentation
- **PII Detection** (`risk_controls/pii_filters.py`) with regex patterns and Luhn algorithm validation
- **LLM Classification Engine** (`bot_engine/router.py`) using Gemini 3.8 Flash with configurable confidence scoring and error handling
- **Centralized Configuration** (`governance/config/scope.yaml`) for system settings, ticket types, model selection, and routing policy version
- **Pytest Suite** (`tests/`) covering classification logic, PII detection, and edge cases
- **Graphical User Interface** (`main_gui.py`) for interactive ticket classification
- **Standalone Executable** capability via PyInstaller for cross-platform distribution

---

## Getting Started

### Prerequisites

- Python 3.11+
- A Gemini API key (set as environment variable `GEMINI_API_KEY`)
  - Free tier supported (limits are low and per-project; check your quota in Google AI Studio)
  - Get your key at: https://aistudio.google.com/apikey

### Installation

1. **Clone the Repository:**
```bash
   git clone https://github.com/Micouwr/Vigil.git
   cd Vigil
```

2. **Create Virtual Environment:**
```bash
   # Windows
   python -m venv venv
   venv\Scripts\activate

   # Mac/Linux
   python3 -m venv venv
   source venv/bin/activate
```

3. **Install Dependencies:**
```bash
   pip install --upgrade pip
   pip install -r requirements.txt
```

4. **Configure API Key:**
   Create a `.env` file in the project root:
```
   GEMINI_API_KEY=your_actual_api_key_here
```

5. **Verify Installation:**
```bash
   python -c "from bot_engine.router import classify_ticket; print('Backend OK')"
```
   If no API key is configured yet, the import also prints an `Error: Gemini API key not configured` line. That is expected at this step; the `Backend OK` line is the check that matters. Set `GEMINI_API_KEY` in `.env` before classifying tickets.

---

## Running the Application

### GUI Application
```bash
python main_gui.py
```

This launches the Vigil GUI where you can:
- Enter ticket text
- View classification results with confidence scores
- See PII detection flags

---

For building a standalone executable, see the admin technical guide (`governance/training_materials/admin_technical_guide.md`).

---

## Running Tests
```bash
# Run all tests
python -m pytest

# Run with verbose output
python -m pytest -v

# Run specific test file
python -m pytest tests/test_router.py -v

# Run with coverage report
pip install pytest-cov
python -m pytest --cov=bot_engine --cov=risk_controls --cov-report=html
```

---

## Project Structure

```
Vigil/
├── bot_engine/        Classification and routing logic
├── risk_controls/     PII detection and escalation protocols
├── governance/        AI policy, audit procedures, configuration, training materials
├── docs/              Evaluation results, compliance mapping, operator guide, portfolio
├── tools/             Decision-log viewer
├── prompts/           Classification prompt template
├── tests/             Pytest suite
├── lifecycle/         Version history
├── assets/            Project images
├── main_gui.py        GUI application
├── requirements.txt   Python dependencies
└── README.md          This file
```

---

## Configuration

**Location:** `governance/config/scope.yaml`

Key settings: `bot_config.model_name`, `ticket_types`, and `routing_policy_version`. Routing rules, including confidence below 0.7 routing to a human, live in `governance/config/routing_policies/v1.0.yaml` and are interpreted by `bot_engine/routing_policy.py`.

One threshold, one job. The 0.7 routing threshold decides what goes to a human. Every decision is logged, whatever its confidence. The 0.7 routing threshold is an initial operating value, not derived from production data. It separates "uncertain" from "confident" behavior until real ticket volume is available for calibration.

Ticket categories: `access_request`, `password_reset`, `software_issue`, `hardware_issue`, `billing_question`, `compliance_flag`, `unknown`. Definitions are in `docs/operator_quick_guide.md`. Full configuration guidance is in the admin technical guide (`governance/training_materials/admin_technical_guide.md`).

---

## Monitoring and Logs

### Log Files

| File | Purpose | Location |
|------|---------|----------|
| `logs/YYYY-MM-DD.jsonl` | A primary decision-record attempt for every controlled decision that reaches the logging step | `logs/` |
| `fallback_log.jsonl` | Legacy file, readable by the viewer when present | Project root |
| `governance/llm_error_log.jsonl` | API errors and failures | `governance/` |

Every controlled decision that reaches the logging step receives a primary decision-record attempt in a per-day file under `logs/`. A record is confirmed only when persistence succeeds; a failed write is reported as "Persistence not confirmed," not silently hidden (see `governance/ai_policy.md`). For searching and analyzing the decision log, see `tools/README.md`.

---

## ISO/IEC 42001:2023 Compliance

This system implements governance controls aligned with ISO/IEC 42001:2023:

### Clause Mapping

| ISO Clause | Implementation | Evidence |
|------------|----------------|----------|
| **Clause 4** - Context | System scope and stakeholder identification | `governance/config/scope.yaml` |
| **Clause 5** - Leadership | Policy and role definitions | `governance/ai_policy.md`, `governance/roles_and_responsibilities.md` |
| **Clause 6** - Risk Management | PII detection, confidence thresholds, fallback logging | `risk_controls/pii_filters.py`, `bot_engine/router.py` |
| **Clause 7** - Transparency | Confidence scores, audit logs, training materials | `main_gui.py`, logs, `docs/`, `governance/training_materials/` |
| **Clause 8** - Operations | Configuration management, escalation rules, testing | `governance/config/scope.yaml`, `tests/` |
| **Clause 9** - Performance | Monitoring tools, audit procedures | `tools/fallback_viewer.py`, `governance/audit_procedures.md` |
| **Clause 10** - Improvement | Feedback mechanisms, version control | `governance/training_materials/reviewer_handbook.md` |


**Full compliance documentation:** See `docs/iso42001_compliance_mapping.md` for the clause-by-clause mapping. Self-assessment score: 93.4% under the documented scoring method in that document. This is a project self-assessment, not certification or an independent conformity assessment.

---

## Documentation

Start with `docs/README.md`, the documentation index with a role-based map for operators, review agents, administrators, and governance leads. Key documents: evaluation results (`docs/evaluation_results.md`), compliance mapping (`docs/iso42001_compliance_mapping.md`), operator quick guide (`docs/operator_quick_guide.md`), and project portfolio (`docs/PORTFOLIO.md`).

---

## Security

Store the API key in `.env` only and never commit it. Restrict access to `.env` and log files; logs may contain PII. Full guidance, including file permissions and PII data protection, is in the admin technical guide (`governance/training_materials/admin_technical_guide.md`).

---

## Troubleshooting

Common issues are covered in the operator quick guide (`docs/operator_quick_guide.md`) and the admin technical guide (`governance/training_materials/admin_technical_guide.md`), including API key setup, rate limits, high human-routing rate, PII false positives, and application freezes.

---

## Development Roadmap

### Completed
- Core classification engine with Gemini 3.8 Flash
- Escalation rules enforced in code, including unknown-to-human routing
- PII detection with Luhn validation and redaction in fallback logs
- Basic GUI prototype for interactive ticket classification
- ISO/IEC 42001:2023 governance framework documented (self-assessment score 93.4% under the documented scoring method; not certification or an independent conformity assessment)
- Training materials and documentation
- Fallback log viewer tool
- Migration to modern Google GenAI SDK (`google-genai`)
- CI pipeline running the test suite on every push

---

## Feedback

This is a personal portfolio project demonstrating ISO/IEC 42001 governance controls in a working AI system. 

If you notice issues or have suggestions:
1. [Check existing issues](https://github.com/Micouwr/Vigil/issues) in the repository.
2. [Create a detailed issue report](https://github.com/Micouwr/Vigil/issues/new).
3. Include steps to reproduce, if applicable.

You can also email [hq.vigil@gmail.com](mailto:hq.vigil@gmail.com).

---

## License

**Custom Portfolio & Evaluation License**

Copyright (c) 2025 William Ryan Micou. All Rights Reserved.

This software is provided for demonstration, portfolio, and evaluation purposes.

**Permitted Uses:**
- Viewing and reviewing for employment consideration
- Technical assessment and code review
- Educational and academic study
- Reference for ISO/IEC 42001:2023 implementation learning

**Restricted Uses (Require Written Permission):**
- Commercial use or production deployment
- Modification or derivative works
- Redistribution or sublicensing

For commercial licensing inquiries, contact: **micouwr2025@gmail.com**

See [LICENSE](LICENSE) file for complete terms.


---

## Contact

**System Owner:** William Ryan Micou  
**Repository:** https://github.com/Micouwr/Vigil  
**Project feedback:** hq.vigil@gmail.com  
**Owner email:** micouwr2025@gmail.com

---

## Acknowledgments

- **Google Gemini API** - LLM classification engine (Gemini 3.8 Flash)
- **ISO/IEC 42001:2023** - AI Management Systems standard framework
- **NIST AI RMF** - Risk management guidance
