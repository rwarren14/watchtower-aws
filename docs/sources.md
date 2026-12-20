# Watchtower collection and review

The monitor runs on a schedule in AWS. It reads a fixed list of public HTTPS feeds. No ChatGPT account, commercial feed subscription or local network telemetry is involved.

## Public inputs

| Publisher | Feed | Use |
| --- | --- | --- |
| CISA | [KEV JSON](https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json) or [official mirror](https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json) | Exploited vulnerabilities affecting DNS components |
| Microsoft | [Security Blog](https://www.microsoft.com/en-us/security/blog/feed/) | Structured IOC tables and research leads |
| Google Threat Intelligence | [Publisher feed](https://feeds.feedburner.com/threatintelligence/pvexyqv7v0v) | Research leads |
| Huntress | [Blog](https://www.huntress.com/blog/rss.xml) | Research leads |
| Cisco Talos | [Intelligence blog](https://blog.talosintelligence.com/rss/) | Research leads |
| Palo Alto Networks | [Unit 42](https://unit42.paloaltonetworks.com/feed/) | Research leads |
| Cloudflare | [Blog](https://blog.cloudflare.com/rss/) | Research leads |
| CERT/CC | [Vulnerability notes](https://www.kb.cert.org/vuls/atomfeed/) | Research leads |

The collector checks the catalog version format, count, required fields and unique CVEs. An invalid or unavailable catalog triggers the mirror. Each research feed is checked independently. A valid mirror counts as KEV coverage. Unavailable research feeds or failure of both KEV endpoints produce a **Partial** run. Inspect **Monitor history** after deployment. During development, the mirror, Microsoft, Google, Talos, Unit 42 and CERT/CC returned usable data. The direct CISA, Huntress and Cloudflare feeds returned HTTP 403 in the development environment. Verify those endpoints from your deployment region.

## What triggers a finding

- **DNS exploitation.** The full KEV catalog is checked each run, including older entries that may have changed. Product names and specific protocol terms select likely DNS targets. The date is the KEV addition date. Confirm affected versions and exploitation details against vendor guidance before acting.
- **Malicious host.** Only exact, defanged names paired with an explicit role in a recognized Microsoft IOC table qualify automatically. The supported headers are *Indicator / Role* and *Indicator / Type / Description*. The latter must identify a domain, FQDN or hostname. Ambiguous roles, IPs, URLs, wildcards and a limited list of shared services are excluded. The result is a moderate-confidence historical association. Analysts must check for tenant sharing, remediation and reassignment.
- **Research leads.** Relevant feed items are linked in Monitor history for manual assessment. Each run shows up to 20 distinct URLs, most recent first. A title or keyword alone never creates a finding. The same article may recur during the 48-hour overlap.

The first run establishes a baseline. Subsequent runs compare findings by stable report or CVE ID and content revision. Indicators within each report are normalized and deduplicated. Distinct reports can describe the same host. The monitor records quiet runs, alerts on changes and flags entry into partial coverage. SNS publishes a summary and dashboard link. Operators must configure and confirm any subscriptions.

## Limits and verification

This is a bounded feed parser. It does not crawl articles, execute scripts, fetch enclosures or follow redirects. It never attempts to resolve or contact reported indicators. Download limits are 6 MB for each catalog and 4 MB per research feed, with a 10-second timeout per request. A valid feed can be stale or omit an article or changed IOC table. Review original reports for corrections. Feed-only coverage cannot reproduce an analyst's full investigation.

Use the last complete check minus 48 hours as the lead window. During an outage this extends back to the last complete run, or the first run if none completed. Publishers can rotate items out of a feed before recovery. A missing item does not automatically retract an earlier finding.

Separate DNS exploitation from later infrastructure use. Check exact DNS names, timestamps, actions, answers and policy reasons. Then correlate with network, proxy and endpoint evidence. A DNS lookup or allowed answer cannot establish a successful connection, code execution or compromise. Watchtower does not change DNS policy.

For a new feed, update the fixed endpoint and allowed publisher hosts in `src/collector.ts`, add offline fixtures and inspect the first run. Run `node --import tsx --test tests/collector.test.ts` to exercise the parser without network requests.
