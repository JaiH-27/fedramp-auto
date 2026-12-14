# Security policy

## Reporting a vulnerability

Please report security issues privately. On the repository page, use **Security → Advisories → Report a vulnerability** to contact the maintainers without publishing details. If private vulnerability reporting is unavailable, contact the repository owner through their GitHub profile and ask for a private channel. Do not open a public issue or pull request with an exploitable vulnerability.

Include the affected commit or release, the impact, steps to reproduce, and any relevant environment details. Remove credentials, customer information, and other sensitive data from the report. The maintainers will acknowledge and coordinate a response, but no response or remediation time is guaranteed.

## Supported versions

There are no stable releases yet. Until a release is published, report issues against the latest commit on `main`. Once releases exist, the latest release is the supported version unless a release note says otherwise.

FedRAMP-Auto is free and open source under the MIT license. Maintenance and security response are
volunteer, best-effort work; there is no support SLA.

## Data handling

FedRAMP-Auto scans infrastructure templates and produces reports that may reveal system design and security gaps. Protect input files and generated results accordingly. The CLI and dashboard run locally by default. Ollama runs locally when used; the optional signed summary webhook sends findings to the URL the operator configures. See the [privacy model in the README](README.md#privacy-model) for the fields sent.

When using GitHub Actions, scans run on the configured runner and the action sends its PR comment or job summary to GitHub. Pin third-party actions and this action to reviewed commit SHAs in production, and grant only the workflow permissions it needs.

The optional self-hosted GitHub App integration is still under development. Its intended Checks API output includes repository paths, resource identifiers, line numbers, control IDs, and rationales. It is designed not to upload source files or code snippets. Review that output and your GitHub App permissions before enabling it.
