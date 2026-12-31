# The Harbourline breach: a Defender for Endpoint investigation

A guided blue-team lab for Microsoft SC-200, by Shamain Bhengesa.

An attacker used a fake invoice to get into an invented freight company. I followed the attack through the logs with KQL, from one laptop to the file server. The attack worked because a security rule was only recording threats on the Finance laptop, not blocking them.

**[Read the incident report](incident-report.md)**

## How the attack worked

```mermaid
flowchart LR
  A[Fake invoice email] --> B[Priya opens a<br/>disguised shortcut]
  B --> C[PowerShell saves<br/>the malware]
  C --> D[Malware reads<br/>LSASS memory]
  D --> E[Admin account used<br/>on the file server]
  E --> F[Hidden admin account,<br/>Finance data packed]
```

## Key findings

- **The root cause was a setting.** The same attack surface reduction (ASR) rule was in Block mode on one PC and Audit mode on another. It stopped the attack on the first and only recorded it on the second.

  ![The same ASR rule: Audited on one device, Blocked on the other](evidence/07-asr-events.png)

- **The most hidden clue had no alert.** The attacker created an administrator account called `svc_backup2`. Resetting the stolen password alone would have left them a way back in.
- **Two of the 8 alerts were normal IT work.** I checked what started each one, from which computer and at what time, before closing it.
- **The attack was still live.** Both infected devices were calling the attacker within the last five minutes, so the first action was to isolate them.

## What is in this repo

| Folder | What it holds |
| --- | --- |
| [`kql/`](kql/) | 14 investigation queries and 1 detection rule, each with its question and result |
| [`evidence/`](evidence/) | Screenshots of my results |
| [`data/`](data/) | The practice logs: 11 tables with Microsoft Defender names and columns |
| [`scripts/`](scripts/) | A harmless simulation for a test virtual machine, which I have not run yet |

## Run it yourself

1. Create a free [Azure Data Explorer cluster](https://dataexplorer.azure.com/freecluster) with an empty database.
2. Paste [`data/load-data.kql`](data/load-data.kql) into the query window, select everything and run it.
3. Run the queries in [`kql/`](kql/) in order.

## Skills practised

KQL, threat hunting, alert triage, incident scoping, incident response, MITRE ATT&CK mapping, Microsoft Defender tables and ASR rules.

## About this lab

This was a guided lab. The company, its people and the logs are invented, and the queries, detection rule and simulation scripts came with the lab. I worked through the findings step by step in my own cluster, and the screenshots show the queries I ran and their results.
