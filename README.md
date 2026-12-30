# Sellable AI Suite

Four offline, zero-dependency Python tools (standard library only), each with CLI and JSON output.

- `01_contract_gap_auditor/` -- contract, estimate, and specification gap auditor: HTML report, old/new diff, revision-request draft
- `02_dryrun_safety_brake/` -- pre-execution dry-run and safety brake: compound command decomposition, Base64/eval obfuscation detection, secret leakage detection, filesystem preview
- `03_refund_and_llm_guard/` -- LLM control plane: HTTP gateway, HMAC-signed approvals, cumulative risk budget, repair hints, what-if replay, persistent SHA-256 audit
- `04_incident_checklist_ai/` -- incident history to recurrence-prevention checklist: Japanese TF-IDF similarity search, JSON persistence, Markdown output

## Quick start

```bash
python3 01_contract_gap_auditor/contract_gap_auditor.py
python3 04_incident_checklist_ai/incident_checklist_ai.py
python3 03_refund_and_llm_guard/llm_control_plane_server.py --self-test
```

## License

Apache-2.0. See `LICENSE`, `NOTICE`, and `DISCLAIMER`.

## Maintenance Status & Disclaimer

This repository is published as-is for archival and reference purposes only. It is not actively maintained and no future updates are planned. Issues and Pull Requests are not accepted; bug reports, feature requests, and pull requests will not be reviewed or merged. The code and documentation include AI-generated content, and real-world behavior and safety constraints have not been verified. No warranty is provided. Use, modification, and redistribution are at your own risk; you are welcome to fork and continue development independently. Licensed under the Apache License 2.0.
