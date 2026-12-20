# Reporting a security concern

Keep potential vulnerabilities, credentials and private deployment information out of public issues, pull requests and discussions.

If GitHub displays **Report a vulnerability** under the repository’s **Security** tab, use that private channel. Otherwise ask the maintainer for a private contact method without describing the issue publicly. Include the affected commit, impact and a minimal reproduction using synthetic data in an isolated environment.

Never test against someone else’s deployment or the indicators Watchtower displays. If a deployment secret is exposed, the operator should revoke it with the issuing service and review affected access logs promptly.
