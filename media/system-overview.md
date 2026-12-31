# Briefing Document: bulletproof-codehardener 0.3.0

This document describes bulletproof-codehardener 0.3.0, released 2026-12-29, public at github.com/BulletproofSoftwareAI/bulletproof-codehardener, open for anyone to install.

## What it is

A platform that scans code repositories for security and quality problems. It runs in Docker on your own computer. It has 69 analyzers behind one interface: most wrap one open-source tool, a few are built in. People use the dashboard, the API or the command line. AI agents use 21 MCP tools.

## How a scan runs

1. You or your agent ask for a scan of a project with a profile.
2. The scan waits in a queue. One scan runs at a time.
3. The scanner checks out the repository and runs the analyzers of the profile, several in parallel.
4. The findings of all tools are brought into one form, duplicates are merged, and the project gets a score from 0 to 1000.
5. The result has a signed attestation: a record of what was scanned and what was left out.

## Profiles

| Profile | Analyzers |
|---|---|
| `quick` | Trivy and Gitleaks, about 30 seconds |
| `standard` | 12, about 2 to 5 minutes |
| `comprehensive` | 59, about 10 to 15 minutes |
| `security` | 22, for vulnerabilities |
| `api` | 7, for APIs |
| `full` | all 69 |
| `deep` | comprehensive plus an AI threat model and an AI vulnerability scan |

The API accepts more, such as `auto`, `performance`, `frontend`, `supply-chain` and `ai-security`.

The tools include Opengrep, Bandit, Gosec and PMD for code; Trivy for dependencies; Gitleaks for secrets; Nuclei and OWASP ZAP for running apps; Pact and Schemathesis for APIs; Syft and Cosign for the supply chain. Some tools, such as Grype and Checkov, are only in the optional `scanner-extended` image.

## It says what it did not check

- Results list what the default rules left out: which rule, why, and how many files or results. Known gaps are in the README.
- A tool that is not installed counts as a gap in the score. It is never shown as a clean result.
- A finding that a default rule sets aside is kept as dismissed, with the reason.
- The signed attestation carries the list of what was left out.

## AI stages are optional and off

Some stages can send code to an AI model: threat model, vulnerability scan, triage and patches. They run only if you choose a connection for the installation **and** allow them for the project. Both are off on a fresh install. They work with Docker Compose only.

## What is new in 0.3.0

- **Opengrep works without internet.** Its rules are built into the scanner image (425 files of GitLab's sast-rules v2.10.2) and checked before every scan. The set has fewer rules than the online registry, with other ids: findings and dismissals made for registry rules do not carry over.
- **An unreadable Playwright report is an error**, not a clean pass.
- **The API accepts every pipeline profile.** Eight were refused before.
- **Helm:** the backend and the scanner share one signing key, so attestations signed by the scanner can be verified on the API.

## Install

Docker with Compose v2 and git are needed. Clone the repository, copy the example environment file and set the values that the [README](../README.md#quick-start) names. Then:

```
docker compose up -d
./scripts/verify-e2e.sh
```

This downloads the published backend and scanner images (the scanner is about 12 GB) and builds the dashboard on your computer. The dashboard is at http://localhost:3001 and the API at http://localhost:4000/api/v1. There is no default account: create one at the first visit. Ports are open only on your own computer by default.

n8n comes with the stack for optional workflows; scans run without it. DefectDojo is optional.

## Known limits

- Scans run one after another.
- The dashboard image is not published, because the address of the API is fixed when it is built.
- The Helm chart was tested on one small single-node cluster only.
- A dismissal counts for the whole project, not for one branch.
- More are listed in the README under "Known issues in this release".
