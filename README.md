# Cobalt Strike — Threat Intelligence Report

## Overview

A threat intelligence report analyzing Cobalt Strike, the most prevalent Command and Control (C2) framework used in real-world cyber attacks. This report covers TTPs, detection strategies, IOCs, and remediation guidance for SOC analysts.

## Project Context

This is the third project in a cybersecurity portfolio series:

| # | Project | Focus |
|---|---------|-------|
| 1 | [sigma-detection-rules](https://github.com/IgnacioSol/sigma-detection-rules) | SIGMA detection rules for 4 MITRE ATT&CK techniques |
| 2 | [home-soc-investigation](https://github.com/IgnacioSol/home-soc-investigation) | SOC investigation using those rules in Splunk |
| 3 | **cobalt-strike-threat-intel** (this repo) | Threat intelligence report on the tool that uses those exact techniques |

## Why Cobalt Strike?

Cobalt Strike's post-exploitation capabilities map directly to the MITRE ATT&CK techniques detected by the SIGMA rules in Project 1:

- **T1003.001** — LSASS Credential Dumping
- **T1059.001** — PowerShell Execution
- **T1547.001** — Registry Run Keys Persistence
- **T1021.001** — Remote Desktop Protocol (RDP)

This report closes the loop: **understand the threat → detect the techniques → investigate the incident**.

## Repository Structure

```
cobalt-strike-threat-intel/
├── README.md
├── report/
│   └── threat-intel-report.md      # Full threat intelligence report
├── iocs/
│   └── cobalt-strike-iocs.csv      # IOCs in structured format
├── detection/
│   └── sigma-rule-mapping.md       # Mapping to existing SIGMA rules
└── references/
    └── sources.md                  # All sources used
```

## Author

**Ignacio Solano** — Aspiring SOC Analyst  
[GitHub](https://github.com/IgnacioSol)
