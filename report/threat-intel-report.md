# Cobalt Strike — Threat Intelligence Report

**Date:** 2026-06-23  
**Author:** Ignacio Solano  
**TLP:** WHITE (public information only)

---

## Table of Contents

1. [Executive Summary](#1-executive-summary)
2. [Threat Actor Context](#2-threat-actor-context)
3. [TTPs — Tactics, Techniques, and Procedures](#3-ttps--tactics-techniques-and-procedures)
4. [SIGMA Rule Mapping](#4-sigma-rule-mapping)
5. [Indicators of Compromise (IOCs)](#5-indicators-of-compromise-iocs)
6. [Detection and Threat Hunting](#6-detection-and-threat-hunting)
7. [Remediation Recommendations](#7-remediation-recommendations)
8. [References](#8-references)

---

## 1. Executive Summary

Cobalt Strike is one of the most used C2 frameworks, it's for post-exploitation which means it is used after the attacker gains access to the target computer. It was designed for penetration testers to simulate real-world attacks, but cracked versions have been adopted by real threat actors. According to MITRE ATT&CK, over 30 APT groups have been observed using it, and Proofpoint reported a 161% increase in its use between 2019 and 2020.

Cobalt Strike is relevant to SOC analysts because it has been used in a significant portion of real-world incidents. According to Proofpoint, ransomware operators used it in 66% of cases. It has been linked to major ransomware families including Conti, LockBit, Ryuk, and BlackBasta. Although its usage has declined from 60% in 2021 to 2% in 2025, it remains one of the most documented and widely deployed C2 frameworks.

This report covers Cobalt Strike's TTPs mapped to the MITRE ATT&CK framework, known indicators of compromise, detection strategies for SOC teams, and remediation recommendations.

This analysis is part of a three-project cybersecurity portfolio. The techniques used by Cobalt Strike — including LSASS credential dumping (T1003.001), PowerShell execution (T1059.001), Registry Run Keys persistence (T1547.001), and lateral movement via RDP (T1021.001) — are directly detected by the SIGMA rules developed in the [first project](https://github.com/IgnacioSol/sigma-detection-rules) and investigated in the [second](https://github.com/IgnacioSol/home-soc-investigation).

## 2. Threat Actor Context

### State-Sponsored APT Groups

Cobalt Strike has been widely adopted by state-sponsored threat actors. APT29, also known as Cozy Bear (Russia), has used it for espionage campaigns against Western governments. APT41 (China) has leveraged it for both espionage and financial cybercrime, including a breach of a Taiwanese government-affiliated research institute. RedNovember (China) has conducted campaigns targeting government, defense, and aerospace sectors since 2024.

### Ransomware Operators

Conti standardized Cobalt Strike as their primary post-exploitation framework — when their internal playbooks were leaked, they included detailed instructions on how to deploy and operate Cobalt Strike. LockBit uses it to maintain persistence and move laterally across the network before deploying ransomware.

### Why Threat Actors Prefer Cobalt Strike

- **In-memory execution:** Cobalt Strike runs in memory without writing files to disk, making it harder for antivirus software to detect.
- **Malleable C2 profiles:** It can disguise its network traffic to look like normal web browsing (such as visits to Google or Microsoft), making it difficult for network monitoring tools to flag it as malicious.
- **Availability:** Cracked versions are widely available, making it accessible to any threat actor regardless of budget.

## 3. TTPs — Tactics, Techniques, and Procedures

### Execution — T1059.001: PowerShell

Cobalt Strike uses PowerShell to execute its Beacon and run post-exploitation commands. This is known as "living off the land" — using tools that are already installed on Windows so the activity blends in with normal system administration work, making it harder for security tools to distinguish malicious activity from legitimate use.

### Credential Access — T1003.001: LSASS Memory Dump

Cobalt Strike has Mimikatz built in, allowing attackers to dump credentials directly from LSASS memory without writing any files to disk. This makes it difficult to detect because the operation happens entirely in RAM — once the system is powered off, the evidence disappears.

### Persistence — T1547.001: Registry Run Keys

To survive system reboots, Cobalt Strike can write entries to Windows Registry Run Keys — these are configurations that tell Windows to automatically execute a program every time the system starts. This ensures the Beacon re-establishes its connection to the C2 server even after the computer is restarted.

### Lateral Movement — T1021.001: Remote Desktop Protocol (RDP)

Once credentials have been stolen from LSASS, attackers use RDP — Windows' built-in remote desktop tool — to connect to other machines on the network. Since RDP is a legitimate Windows feature, this activity can easily go unnoticed if not properly monitored.

### Attack Chain

These four techniques form a logical sequence in a typical Cobalt Strike intrusion:

1. **PowerShell** (T1059.001) — executes the Beacon on the compromised system
2. **LSASS Dump** (T1003.001) — steals credentials from memory
3. **Registry Run Keys** (T1547.001) — ensures persistence across reboots
4. **RDP** (T1021.001) — uses stolen credentials to move to other machines

## 4. SIGMA Rule Mapping

The four MITRE ATT&CK techniques described above are directly detected by the SIGMA rules developed in [sigma-detection-rules](https://github.com/IgnacioSol/sigma-detection-rules):

| Cobalt Strike Capability | MITRE ATT&CK | SIGMA Rule | What It Detects |
|---|---|---|---|
| Mimikatz credential dump | T1003.001 | LSASS Memory Access | Processes attempting to read LSASS memory |
| PowerShell Beacon execution | T1059.001 | Suspicious PowerShell Execution | Encoded or obfuscated PowerShell commands |
| Registry persistence | T1547.001 | Registry Run Key Modification | New entries in Run/RunOnce registry keys |
| Lateral movement via RDP | T1021.001 | Suspicious RDP Connection | RDP connections from unusual sources |

These rules were tested in a simulated SOC environment using Splunk, as documented in [home-soc-investigation](https://github.com/IgnacioSol/home-soc-investigation).

## 5. Indicators of Compromise (IOCs)

The following IOCs are sourced from public threat intelligence reports. A structured CSV file is available at [`iocs/cobalt-strike-iocs.csv`](../iocs/cobalt-strike-iocs.csv).

### File Hashes (SHA256)

| Hash | Description | Source |
|---|---|---|
| `c268156fdb9d27a85c1296b821b76551651583032f55620618c5c9a6facfb7c5` | Cobalt Strike Beacon | MalwareBazaar |
| `50ea11254f184450a7351d407fbb53c54686ce1e62e99c0a41ee7ee3e505d60c` | Cobalt Strike Beacon sample | VirusTotal |
| `29dd2916c20e18b713a8ecb72d3df632961e818cf35484ec6bafedc2ff415680` | MSI-based Cobalt Strike loader | Unit 42 |
| `7af9c759ac78da920395debb443b9007fdf51fa66a48f0fbdaafb30b00a8a858` | Java archive Beacon | Unit 42 |

### Network Indicators

| Type | Indicator | Description |
|---|---|---|
| IP | `47.103.218[.]35` | Confirmed C2 server, active on port 8080 (2023–2025) |
| IP | `47.243.175[.]24` | Confirmed C2 server, active since September 2023 |
| Ports | `8443, 8444, 11112, 4434` | Commonly used by Cobalt Strike Team Servers |

### Named Pipes

| Named Pipe Pattern | Description |
|---|---|
| `\\.\pipe\MSSE-###-server` | Default Artifact Kit binaries |
| `\\.\pipe\status_##` | Payload staging for lateral movement |
| `\\.\pipe\msagent_##` | SMB Beacon communication |
| `\\.\pipe\postex_####` | Post-exploitation modules |
| `\\.\pipe\postex_ssh_####` | SSH sessions |

### Beacon HTTP Indicators

| Indicator | Description |
|---|---|
| Callback URIs: `/api/poll`, `/api/event` | Common Beacon check-in paths |
| Predictable polling intervals with jitter | Beacon "phones home" at regular intervals with slight random variation |
| Generic or unusual User-Agent strings | Beacon may use User-Agents that don't match real browsers |

> **Note:** IOCs have a limited lifespan — attackers rotate infrastructure frequently. Always cross-reference with up-to-date threat intelligence feeds.

## 6. Detection and Threat Hunting

### SIEM Detection Queries

**Splunk — Hunt for connections to known C2 servers:**

```spl
index=proxy OR index=firewall
| lookup cobaltstrike_iocs ip AS dest_ip OUTPUT description
| where isnotnull(description)
| table _time, src_ip, dest_ip, dest_port, description
```

**Splunk — Hunt for default Cobalt Strike named pipes (requires Sysmon):**

```spl
index=windows sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=17 OR EventCode=18
| regex PipeName="\\\\(MSSE-\d+-server|status_\d+|msagent_\d+|postex_\d+|postex_ssh_\d+)"
| table _time, Computer, PipeName, Image
```

**KQL (Microsoft Sentinel / Elastic) — Hunt for Cobalt Strike Beacon activity:**

```kql
event.category:(malware or intrusion_detection) and rule.name:(Windows.Trojan.CobaltStrike or Windows.Trojan.Cobaltstrike)
```

### Behavioral Patterns to Monitor

| What to Look For | Why It Matters |
|---|---|
| Regular outbound HTTP/HTTPS connections at fixed intervals | Beacon "phones home" on a schedule (sleep + jitter) |
| PowerShell executing encoded or Base64 commands | Common Beacon execution method |
| Processes accessing LSASS memory | Credential dumping attempt |
| New entries in Registry Run Keys from unusual processes | Persistence mechanism |
| RDP connections from workstations to servers at unusual hours | Lateral movement using stolen credentials |
| Outbound traffic on ports 8443, 8444, 11112, 4434 | Common Cobalt Strike Team Server ports |
| DNS requests with unusually long subdomain strings | Possible DNS tunneling for C2 communication |

### Threat Hunting Recommendations

1. **Baseline your network** — know what normal outbound traffic looks like so you can spot anomalies
2. **Enable Sysmon** — Windows event logs alone are not enough; Sysmon provides the visibility needed to detect named pipes, process injection, and LSASS access
3. **Monitor for beaconing patterns** — look for connections that repeat at regular intervals with slight variation (jitter)
4. **Cross-reference IOCs** — regularly update your SIEM with fresh Cobalt Strike IOCs from feeds like MalwareBazaar, Abuse.ch, and PrecisionSec

## 7. Remediation Recommendations

If Cobalt Strike activity is detected in your environment:

### Immediate Response

1. **Isolate affected systems** — disconnect compromised machines from the network to prevent lateral movement
2. **Preserve evidence** — capture memory dumps before shutting down systems, since Cobalt Strike operates in RAM and evidence is lost on reboot
3. **Reset credentials** — assume all credentials on compromised systems are stolen; force password resets for affected accounts, prioritizing privileged accounts (Domain Admins, service accounts)
4. **Block known IOCs** — add confirmed C2 IPs, domains, and hashes to your firewall, proxy, and EDR blocklists

### Investigation

5. **Identify the initial access vector** — determine how the attacker got in (phishing email, exploited vulnerability, compromised credentials)
6. **Map the scope** — use RDP logs, authentication events, and named pipe artifacts to identify all systems the attacker accessed
7. **Check for persistence** — inspect Registry Run Keys, scheduled tasks, and services on all affected machines

### Long-Term Hardening

8. **Restrict PowerShell** — enable Constrained Language Mode and script block logging on endpoints
9. **Protect LSASS** — enable Credential Guard and configure LSASS as a Protected Process Light (PPL) on Windows systems
10. **Limit RDP access** — restrict RDP to jump servers only, require MFA for remote access, and monitor for anomalous RDP sessions
11. **Deploy Sysmon** — ensure Sysmon is configured to log process creation, named pipes, and LSASS access across all endpoints
12. **Update detection rules** — deploy the SIGMA rules from [sigma-detection-rules](https://github.com/IgnacioSol/sigma-detection-rules) in your SIEM to detect the TTPs described in this report

## 8. References

- [MITRE ATT&CK — Cobalt Strike S0154](https://attack.mitre.org/software/S0154/)
- [Proofpoint — Cobalt Strike: Favorite Tool from APT to Crimeware](https://www.proofpoint.com/us/blog/threat-insight/cobalt-strike-favorite-tool-apt-crimeware)
- [CrowdStrike 2026 Global Threat Report](https://www.crowdstrike.com/en-us/global-threat-report/)
- [Mandiant M-Trends 2026](https://cloud.google.com/security/resources/m-trends-executive-edition)
- [Google Cloud — Defining Cobalt Strike Components](https://cloud.google.com/blog/topics/threat-intelligence/defining-cobalt-strike-components)
- [Unit 42 — Malleable C2 Profiles Analysis](https://unit42.paloaltonetworks.com/cobalt-strike-malleable-c2-profile/)
- [SentinelOne — LockBit Side-loads Cobalt Strike](https://www.sentinelone.com/labs/lockbit-ransomware-side-loads-cobalt-strike-beacon-with-legitimate-vmware-utility/)
- [The DFIR Report — Cobalt Strike and LockBit Ransomware](https://thedfirreport.com/2025/01/27/cobalt-strike-and-a-pair-of-socks-lead-to-lockbit-ransomware/)
- [Microsoft — Hunting for Cobalt Strike](https://www.microsoft.com/en-us/msrc/blog/2022/10/hunting-for-cobalt-strike-mining-and-plotting-for-fun-and-profit)
- [Microsoft Sentinel — Hunting for Default Pipe Names](https://techcommunity.microsoft.com/t5/microsoft-sentinel/hunting-for-default-pipe-names-used-by-cobalt-strike/td-p/2169679)
- [WithSecure — Detecting Cobalt Strike via Named Pipe Analysis](https://labs.withsecure.com/publications/detecting-cobalt-strike-default-modules-via-named-pipe-analysis)
- [Red Canary — Cobalt Strike Threat Detection Report](https://redcanary.com/threat-detection-report/threats/cobalt-strike/)
- [Dark Reading — Cobalt Strike Use Plummets 80% After Operation Morpheus](https://www.darkreading.com/threat-intelligence/cybercrime-cobalt-strike-use-plummets-worldwide)
- [MalwareBazaar — Cobalt Strike Samples](https://bazaar.abuse.ch/browse/tag/CobaltStrike/)
- [Hunt.io — Complete Guide to Hunting Cobalt Strike](https://hunt.io/blog/guide-hunting-cobalt-strike-part-1-open-directories)
