"""Static knowledge: priority matrix, ATT&CK technique -> tactic lookup, playbooks per incident type."""

LEVELS = ["low", "medium", "high", "critical"]

# impact x urgency -> priority (ITIL-style matrix)
PRIORITY = {
    ("critical", "critical"): "P1", ("critical", "high"): "P1", ("high", "critical"): "P1",
    ("critical", "medium"): "P2", ("high", "high"): "P2", ("medium", "critical"): "P2",
    ("critical", "low"): "P3", ("high", "medium"): "P3", ("medium", "high"): "P3", ("low", "critical"): "P3",
}
PRIORITY_SLA = {"P1": "respond in 15 min, update every 1 h", "P2": "respond in 1 h, update every 4 h",
                "P3": "respond in 4 h, update daily", "P4": "respond next business day"}

TECHNIQUES = {
    "T1566": ("Initial Access", "Phishing"), "T1566.001": ("Initial Access", "Spearphishing Attachment"),
    "T1566.002": ("Initial Access", "Spearphishing Link"), "T1190": ("Initial Access", "Exploit Public-Facing Application"),
    "T1133": ("Initial Access", "External Remote Services"), "T1078": ("Initial Access", "Valid Accounts"),
    "T1195": ("Initial Access", "Supply Chain Compromise"),
    "T1059": ("Execution", "Command and Scripting Interpreter"), "T1059.001": ("Execution", "PowerShell"),
    "T1059.003": ("Execution", "Windows Command Shell"), "T1204": ("Execution", "User Execution"),
    "T1204.002": ("Execution", "Malicious File"), "T1047": ("Execution", "Windows Management Instrumentation"),
    "T1053.005": ("Persistence", "Scheduled Task"), "T1547.001": ("Persistence", "Registry Run Keys / Startup Folder"),
    "T1136": ("Persistence", "Create Account"), "T1543.003": ("Persistence", "Windows Service"),
    "T1098": ("Persistence", "Account Manipulation"), "T1505.003": ("Persistence", "Web Shell"),
    "T1068": ("Privilege Escalation", "Exploitation for Privilege Escalation"),
    "T1548.002": ("Privilege Escalation", "Bypass User Account Control"),
    "T1070.001": ("Defense Evasion", "Clear Windows Event Logs"), "T1562.001": ("Defense Evasion", "Disable or Modify Tools"),
    "T1027": ("Defense Evasion", "Obfuscated Files or Information"), "T1218": ("Defense Evasion", "System Binary Proxy Execution"),
    "T1003": ("Credential Access", "OS Credential Dumping"), "T1003.001": ("Credential Access", "LSASS Memory"),
    "T1110": ("Credential Access", "Brute Force"), "T1110.003": ("Credential Access", "Password Spraying"),
    "T1555": ("Credential Access", "Credentials from Password Stores"), "T1557": ("Credential Access", "Adversary-in-the-Middle"),
    "T1087": ("Discovery", "Account Discovery"), "T1046": ("Discovery", "Network Service Discovery"),
    "T1082": ("Discovery", "System Information Discovery"), "T1018": ("Discovery", "Remote System Discovery"),
    "T1021.001": ("Lateral Movement", "Remote Desktop Protocol"), "T1021.002": ("Lateral Movement", "SMB/Windows Admin Shares"),
    "T1570": ("Lateral Movement", "Lateral Tool Transfer"),
    "T1114": ("Collection", "Email Collection"), "T1560": ("Collection", "Archive Collected Data"),
    "T1005": ("Collection", "Data from Local System"),
    "T1071": ("Command and Control", "Application Layer Protocol"), "T1071.001": ("Command and Control", "Web Protocols"),
    "T1071.004": ("Command and Control", "DNS"), "T1105": ("Command and Control", "Ingress Tool Transfer"),
    "T1572": ("Command and Control", "Protocol Tunneling"), "T1219": ("Command and Control", "Remote Access Software"),
    "T1041": ("Exfiltration", "Exfiltration Over C2 Channel"), "T1567.002": ("Exfiltration", "Exfiltration to Cloud Storage"),
    "T1048": ("Exfiltration", "Exfiltration Over Alternative Protocol"),
    "T1486": ("Impact", "Data Encrypted for Impact"), "T1490": ("Impact", "Inhibit System Recovery"),
    "T1498": ("Impact", "Network Denial of Service"), "T1485": ("Impact", "Data Destruction"),
    "T1657": ("Impact", "Financial Theft"),
}
TACTIC_ORDER = ["Reconnaissance", "Resource Development", "Initial Access", "Execution", "Persistence",
                "Privilege Escalation", "Defense Evasion", "Credential Access", "Discovery", "Lateral Movement",
                "Collection", "Command and Control", "Exfiltration", "Impact"]

PLAYBOOKS = {
    "phishing": {
        "Containment": ["Search the mail gateway for the same sender, subject and URLs; purge all copies",
                        "Block sender domain, URLs and attachment hashes at gateway, proxy and EDR",
                        "Identify users who clicked or opened the attachment (proxy + EDR telemetry)"],
        "Eradication": ["Reset passwords and revoke sessions/tokens for users who entered credentials",
                        "Isolate and re-image hosts where the attachment executed"],
        "Recovery": ["Re-enable accounts with MFA enforced", "Monitor affected accounts for 14 days for unusual sign-ins"],
        "Lessons learned": ["Run a targeted awareness session using this example", "Review attachment and link-rewriting policies"],
    },
    "malware": {
        "Containment": ["Isolate affected hosts from the network via EDR", "Block C2 domains/IPs at firewall, proxy and DNS",
                        "Collect memory and triage image before re-imaging"],
        "Eradication": ["Remove persistence (services, tasks, run keys) on every affected host",
                        "Hunt for the hashes and C2 indicators across the estate", "Re-image hosts that cannot be fully cleaned"],
        "Recovery": ["Restore data from known-good backups", "Return hosts to the network under heightened monitoring"],
        "Lessons learned": ["Check why EDR/AV did not block the initial execution", "Add detections for the observed TTPs"],
    },
    "ransomware": {
        "Containment": ["Disconnect affected segments; disable VPN and RDP from the internet",
                        "Disable compromised accounts, especially privileged and service accounts",
                        "Protect backups: take them offline and verify they are untouched",
                        "Notify legal / management; preserve the ransom note and samples"],
        "Eradication": ["Identify patient zero and the initial access vector", "Reset KRBTGT twice and all privileged passwords",
                        "Remove attacker tooling (RMM, Cobalt Strike, scheduled tasks) everywhere"],
        "Recovery": ["Rebuild domain controllers / critical servers from clean media", "Restore from offline backups in priority order",
                     "Check for data exfiltration (double extortion) and plan regulatory notifications"],
        "Lessons learned": ["Review backup isolation and restore times", "Enforce MFA on all remote access", "Tabletop the scenario"],
    },
    "account-compromise": {
        "Containment": ["Disable the account or force sign-out of all sessions", "Revoke refresh tokens, app passwords and OAuth grants",
                        "Check and remove malicious inbox rules / forwarding"],
        "Eradication": ["Reset password and re-register MFA", "Review audit logs for actions taken with the account"],
        "Recovery": ["Restore any changed data or settings", "Alert on new sign-ins from unfamiliar locations for 30 days"],
        "Lessons learned": ["Enforce phishing-resistant MFA", "Enable impossible-travel and risky sign-in policies"],
    },
    "data-exfiltration": {
        "Containment": ["Block destination IPs/domains and cloud storage accounts used", "Disable the accounts and keys involved"],
        "Eradication": ["Identify all data accessed and transferred (DLP, proxy, cloud audit logs)", "Remove attacker access paths"],
        "Recovery": ["Rotate exposed secrets and credentials", "Engage legal / privacy team for notification obligations"],
        "Lessons learned": ["Tighten egress filtering and DLP rules", "Review least-privilege on the data store"],
    },
    "ddos": {
        "Containment": ["Engage ISP / scrubbing provider; enable CDN or WAF rate limiting", "Geo-block or filter attacking ranges where safe"],
        "Eradication": ["Fix the application or protocol weakness that amplified impact"],
        "Recovery": ["Gradually remove emergency filters while monitoring", "Confirm service levels are back to normal"],
        "Lessons learned": ["Document provider contacts and runbook", "Load-test capacity and autoscaling"],
    },
}
GENERIC_PLAYBOOK = {
    "Containment": ["Limit the spread: isolate hosts, disable accounts, block indicators"],
    "Eradication": ["Remove the root cause and all attacker artefacts"],
    "Recovery": ["Restore normal operations and monitor closely"],
    "Lessons learned": ["Hold a blameless review within 2 weeks and track actions"],
}
