# incident-report-kit

![tests](https://github.com/Premlawand/incident-report-kit/actions/workflows/tests.yml/badge.svg)
![python](https://img.shields.io/badge/python-3.10%2B-blue)
![deps](https://img.shields.io/badge/dependencies-none-brightgreen)
![license](https://img.shields.io/badge/license-MIT-green)

Writing the incident report is the part of incident response everyone puts off. **incident-report-kit** lets you keep the facts in one small JSON file while you work the case, then renders a clean, consistent report for management and the ticket, in Markdown or a single printable HTML page.

It works out the parts people usually get wrong by hand:

- **Priority P1 to P4** from an impact × urgency matrix, with the response SLA
- **Metrics**: time to detect, time to contain, time to resolve and dwell time, from timeline milestones
- **ATT&CK kill chain**: technique IDs mapped to tactics, ordered, and linked to attack.mitre.org
- **Defanged IOCs** that are safe to paste into email or chat
- **NIST SP 800-61 playbook** for the incident type (phishing, malware, ransomware, account compromise, data exfiltration, DDoS) as a checklist, with the actions you already did ticked off
- Input validation with clear errors, and HTML-escaped output

![HTML report](docs/report-html.png)

## Usage

```bash
git clone https://github.com/Premlawand/incident-report-kit.git && cd incident-report-kit
python -m incident_report_kit init --type ransomware > IR-2026-020.json   # start from a template
python -m incident_report_kit validate IR-2026-020.json
python -m incident_report_kit render IR-2026-020.json -o report.md
python -m incident_report_kit render IR-2026-020.json -f html -o report.html   # open in a browser, Ctrl+P for PDF
```

Example input and output: [samples/IR-2026-014.json](samples/IR-2026-014.json) → [Markdown](samples/IR-2026-014.md) / [HTML](samples/IR-2026-014.html).

## Incident file

```json
{
  "id": "IR-2026-014", "title": "RDP brute force leading to credential theft", "type": "malware",
  "status": "resolved", "impact": "high", "urgency": "critical", "handler": "SOC L2",
  "summary": "2-3 sentences for management",
  "assets": ["WS-FIN-07.corp.local"],
  "timeline": [
    {"time": "2026-11-20T02:10:00Z", "event": "Password spray over RDP", "source": "Security 4625", "milestone": "start"},
    {"time": "2026-11-20T02:19:40Z", "event": "SIEM alert", "milestone": "detected"},
    {"time": "2026-11-20T02:51:00Z", "event": "Host isolated", "milestone": "contained"},
    {"time": "2026-11-20T09:30:00Z", "event": "Host re-imaged", "milestone": "resolved"}
  ],
  "iocs": [{"type": "ipv4", "value": "185.220.101.45", "note": "spray source"}],
  "mitre": [{"id": "T1110.003", "evidence": "12 accounts in 4 minutes"}, "T1059.001"],
  "root_cause": "...", "actions_done": ["Isolate affected hosts from the network via EDR"], "lessons_learned": ["..."]
}
```

`impact` / `urgency`: `low | medium | high | critical`. Milestones: `start`, `detected`, `contained`, `resolved`.

Pairs well with [win-event-triage](https://github.com/Premlawand/win-event-triage) and [ioc-extractor](https://github.com/Premlawand/ioc-extractor) for building the timeline and IOC list.

## Tests

```bash
python -m unittest discover -s tests -v
```

## License

MIT © Prem Lawand
