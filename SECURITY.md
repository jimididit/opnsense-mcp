# Security policy

## Reporting a vulnerability

Please report vulnerabilities privately, not in a public issue: on this repository's **Security** tab, choose
**Report a vulnerability**
([direct link](https://github.com/jimididit/opnsense-mcp/security/advisories/new)).

Include the version, what an attacker could do, and the steps to reproduce it. Never include real API keys, a
`config.xml`, or logs from a production firewall: replace addresses and names with examples.

This is a small project, so there is no guaranteed response time.

## Supported versions

Only the latest release gets security fixes.

## What counts

Reports about these are especially useful:

- A way around the endpoint registry, the blocklist, the write gate, the probe gate or the approval step.
- Passwords, keys or other secrets from the firewall configuration, or the API key itself, appearing in tool
  output, errors or logs.
- Text from the firewall (log lines, host names, rule descriptions) that causes a change without a person's
  approval.

OPNsense privileges are per page, not read-only, so an API key can do more than this server allows. That is a
property of OPNsense; the README explains how to limit the key. Report vulnerabilities in OPNsense itself to the
[OPNsense project](https://opnsense.org/).
