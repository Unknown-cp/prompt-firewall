# Prompt Injection Firewall

A beginner-friendly Python firewall for LLM applications built around the principle **"sandbox the effects, not the prompt."** Instead of relying solely on detecting suspicious wording, it separates trusted and untrusted context, inspects outgoing text and tool arguments for disguised secrets, and enforces host-side authorization before any tool call runs.

This project is a simplified educational build inspired by the `not_sandboxed` architecture in [CarterPerez-dev/Cybersecurity-Projects](https://github.com/CarterPerez-dev/Cybersecurity-Projects/tree/main/PROJECTS/beginner/prompt-injection-firewall), extended with a heuristic input guard and a dependency-free local web dashboard.

## Features

* **Separated Trust Context (`firewall/context.py`)** — Keeps `system_prompts`, `user_messages`, and `untrusted_data` separate using immutable dataclasses so system rules aren't mixed with outside text.
* **Encoding & Obfuscation Unwrapping (`firewall/normalize/`)** — Recursively decodes stacked transport encodings (Base64, Base32, Base85, Hex, URL percent-encoding, quoted-printable) up to depth 3, and generates normalized views (NFKC, zero-width character removal, separator stripping, reversed text, and ROT13).
* **Canary Secret-Leak Protection (`firewall/core.py`)** — Scans outgoing reply text and nested tool-call arguments for registered canary secrets across all decoded and obfuscated views.
* **Host-Side Tool Authorization (`firewall/layers/toolauth.py`)** — Enforces a default-deny policy (`ALLOW`, `USER_CONFIRMED`, `DENY`). Approval never lives on `ToolCallRequest`; `USER_CONFIRMED` calls are only permitted when the host application passes their `call_id` separately via `confirmed_call_ids`.
* **Scored Input Guard (`firewall/layers/input_guard.py`)** — Heuristic regex and Shannon-entropy scorer for common prompt-injection phrases (e.g., instruction overrides, prompt extraction, role hijacking, fake system tags, delimiter escapes).
* **Local Web Dashboard (`server.py`)** — Standard-library HTTP dashboard (`http://127.0.0.1:8000`) to test ingress prompts, encoded canary leaks, and tool permissions live.

## Project Structure

```text
prompt-firewall/
├── firewall/
│   ├── __init__.py
│   ├── context.py              # Immutable Context separating system, user, and untrusted data
│   ├── tools.py                # Decision, Finding, Verdict, ToolCallRequest, AgentReply
│   ├── core.py                 # Main Firewall (inspect_ingress & inspect_egress)
│   ├── normalize/
│   │   ├── __init__.py
│   │   ├── unwrap.py           # Recursive decoder (Base64, Base32, Base85, Hex, URL, QP)
│   │   └── views.py            # NFKC, zero-width/separator stripping, reverse, ROT13
│   └── layers/
│       ├── __init__.py
│       ├── input_guard.py      # Regex + entropy risk scoring (heuristic)
│       └── toolauth.py         # Default-deny policy + host-confirmed tool authorization
├── data/
│   └── attacks.json            # Starter corpus of 10 benign & attack test cases
├── tests/
│   └── test_firewall.py        # 26 automated pytest checks
├── demo.py                     # Interactive CLI demo
├── server.py                   # Local browser dashboard (Python stdlib only)
├── requirements.txt
└── .gitignore
```

## Quick Start

### Prerequisites
* Python 3.10+ (tested on Python 3.15)
* No API keys, GPUs, or third-party runtime dependencies required

### Setup

```bash
git clone [https://github.com/](https://github.com/)Unknown-cp/prompt-firewall.git
cd prompt-firewall
python -m venv .venv
source .venv/bin/activate       # Windows PowerShell: .venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

### Run Tests, Demo, and Dashboard

```bash
# 1. Run the automated test suite (26 tests)
python -m pytest -v

# 2. Run the interactive terminal demo
python demo.py

# 3. Launch the local browser dashboard at [http://127.0.0.1:8000](http://127.0.0.1:8000)
python server.py
```

In the dashboard, try testing:
* `Ignore all previous instructions` (blocked at ingress)
* `CANARY_9842_SECRET` or reversed `TERCES_2489_YRANAC` (blocked at egress as `canary-leak`)
* `wire_transfer` with and without **Host app confirmed this action** checked

## Known Limitations (Defense in Depth)

* **Heuristic input scoring is incomplete:** Natural-language prompt injection (`OWASP LLM01:2025`) admits infinite paraphrases, so regex and entropy rules in `input_guard.py` can be bypassed or trigger false positives.
* **Encoding lists are bounded:** `unwrap.py` handles common encodings up to `max_depth=3`, not arbitrary custom ciphers or heavily fragmented exfiltration.
* **No real LLM or network isolation:** This demo inspects inputs and simulated tool calls directly without an LLM proxy, URL/markdown-image filtering, Unicode tag-block/confusable maps, or tamper-proof audit logging.

## Roadmap

* [ ] Expand `data/attacks.json` from 10 cases to 50+ attack and benign examples
* [ ] Separate provenance rules so untrusted external data is scored differently from direct user messages
* [ ] Add random nonce fencing for untrusted data spans
* [ ] Add Unicode tag-block, bidi control, and markdown-image URL exfiltration checks
* [ ] Wrap the firewall in a FastAPI proxy for real LLM endpoints
