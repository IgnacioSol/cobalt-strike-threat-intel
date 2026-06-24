# SIGMA Rule Mapping — Cobalt Strike TTPs

Mapping between Cobalt Strike capabilities and existing SIGMA detection rules from [sigma-detection-rules](https://github.com/IgnacioSol/sigma-detection-rules).

## Mapping Table

| Cobalt Strike Capability | MITRE ATT&CK ID | Tactic | SIGMA Rule | Detection Logic |
|---|---|---|---|---|
| Executes Beacon via PowerShell with encoded commands | T1059.001 | Execution | Suspicious PowerShell Execution | Detects encoded/obfuscated PowerShell command-line arguments |
| Runs Mimikatz in memory to dump LSASS credentials | T1003.001 | Credential Access | LSASS Memory Access | Detects processes attempting to open a handle to LSASS |
| Writes to Registry Run Keys for persistence | T1547.001 | Persistence | Registry Run Key Modification | Detects new or modified entries in Run/RunOnce keys |
| Uses stolen credentials to RDP into other machines | T1021.001 | Lateral Movement | Suspicious RDP Connection | Detects RDP sessions from unusual source hosts |

## How They Connect

```
┌─────────────────────────────────────────────────────────────────┐
│                    COBALT STRIKE ATTACK CHAIN                   │
├─────────────────────────────────────────────────────────────────┤
│                                                                 │
│  1. PowerShell (T1059.001)     ──►  SIGMA: PowerShell Rule      │
│     Beacon is executed                                          │
│            │                                                    │
│            ▼                                                    │
│  2. LSASS Dump (T1003.001)     ──►  SIGMA: LSASS Rule           │
│     Credentials are stolen                                      │
│            │                                                    │
│            ▼                                                    │
│  3. Registry Keys (T1547.001)  ──►  SIGMA: Registry Rule        │
│     Persistence is set                                          │
│            │                                                    │
│            ▼                                                    │
│  4. RDP (T1021.001)            ──►  SIGMA: RDP Rule             │
│     Lateral movement begins                                     │
│                                                                 │
└─────────────────────────────────────────────────────────────────┘
```

Each stage of the Cobalt Strike attack chain triggers a corresponding SIGMA detection rule, providing full coverage from initial Beacon execution through lateral movement.
