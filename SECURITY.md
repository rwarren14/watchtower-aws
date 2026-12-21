# Reporting a security concern

Keep potential vulnerabilities, credentials and private deployment information out of public issues, pull requests and discussions.

If GitHub displays **Report a vulnerability** under the repository’s **Security** tab, use that private channel. Otherwise ask the maintainer for a private contact method without describing the issue publicly. Include the affected commit, impact and a minimal reproduction using synthetic data in an isolated environment.

Never test against someone else’s deployment or the indicators Watchtower displays. If a deployment secret is exposed, the operator should revoke it with the issuing service and review affected access logs promptly.

## Safe validation

Use [local checks](CONTRIBUTING.md#local-checks) with synthetic accounts and fixtures for reproduction. Keep cloud credentials and operational data out of development shells, previews and pull requests. For self-hosting, require [isolated staging](docs/operations.md#when-to-use-aws) before a first production install or a high-risk change. Never reuse production credentials, customer records, backups or notification destinations there.

## Maintainer controls

Require pull requests and the unique Watchtower tests check on the protected default branch. Protect release tags against mutation and deletion. Reject force pushes. Review the final commit, dismiss stale approvals and require an independent code owner when one exists. With a sole maintainer, record a separate review of the final diff and checks. Do not count self-review as independent approval. Hold releases that require a second reviewer until one is available.

Enable private reporting, dependency alerts, secret scanning, push protection and code scanning where available. Inspect the repository's actual plan and organization rules before relying on a control. See [protected branches](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-protected-branches/about-protected-branches), [security features](https://docs.github.com/en/code-security/getting-started/github-security-features) and [Actions security](https://docs.github.com/en/actions/reference/security/secure-use). Repository settings require separate operator action.

Public jobs may read source only. Keep untrusted changes away from trusted build environments, release credentials and identity tokens. Review workflow changes before running them. The local guard checks selected secret, dependency, workflow and code patterns. Review full history, binaries and disclosures separately. The maintainer triages security reports promptly, checks advisories weekly and rescreens active artifacts before release and rollback. Quarantine unsafe versions and builder identities, invalidate approvals, remove affected deployment eligibility and issue verified replacements. Never waive a critical finding.
