# Security policy

## Supported versions

| Version | Supported |
|---------|-----------|
| 2.x     | Yes       |
| < 2.0   | No        |

## Reporting a vulnerability

Please report vulnerabilities **privately** through GitHub's private vulnerability reporting for
this repository (*Security* tab, then *Report a vulnerability*). Do not open a public issue,
pull request or discussion for a suspected vulnerability.

Include the affected version, your platform, steps to reproduce, and the impact you observed.
Please remove any customer data, hostnames or credentials from logs and findings you attach.

What to expect:

- acknowledgement within **3 business days**;
- an initial assessment and severity within **10 business days**;
- a fix or mitigation plan for confirmed issues, coordinated with you before public disclosure.
  We aim to release fixes for high-severity issues within 30 days.

We credit reporters in the release notes unless you ask us not to.

## Scope

In scope: the `pqdisco` package in this repository — the CLI, collectors, agent scripts, rule
handling, evidence ingest and report generation. Examples include secret leakage into findings or
reports, path traversal in ingest or report output, bypass of the authorization gate or agent pack
verification, and command injection in collectors.

Out of scope: vulnerabilities in optional third-party tools that pqdisco invokes (acdi, sslyze,
testssl.sh, OpenSSL, pywinrm, paramiko, pysnmp, Azure SDKs) — please report those upstream — and
findings that require an attacker who already controls the operator's machine.

## Safe harbor

We will not pursue legal action against good-faith research that follows this policy, avoids
privacy violations and service disruption, and only tests systems you own or are authorized to
test.
