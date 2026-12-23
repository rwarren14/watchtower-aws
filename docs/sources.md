# Watchtower collection and review

When enabled, the hourly monitor checks nine public sources over HTTPS by default. **Monitor history → Source health** shows what the most recent check covered. Expand **Source details** on an older run to see what was available then. **Sync** refreshes the dashboard from saved data. It does not initiate a new collection.

## Public inputs

| Publisher and stable ID | Input | Use | Stale after |
| --- | --- | --- | --- |
| CISA · `kev` | [KEV JSON](https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json) or [official mirror](https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json) | Exploitation of DNS components | 30 days |
| Microsoft · `microsoft` | [Security Blog](https://www.microsoft.com/en-us/security/blog/feed/) | Structured IOC tables and research leads | 45 days |
| Google Threat Intelligence · `google` | [Publisher feed](https://feeds.feedburner.com/threatintelligence/pvexyqv7v0v) | Research leads | 45 days |
| Huntress · `huntress` | [Blog](https://www.huntress.com/blog/rss.xml) | Research leads | 45 days |
| Cisco Talos · `talos` | [Intelligence blog](https://blog.talosintelligence.com/rss/) | Research leads | 45 days |
| Palo Alto Networks · `unit42` | [Unit 42](https://unit42.paloaltonetworks.com/feed/) | Research leads | 45 days |
| Cloudflare · `cloudflare` | [Blog](https://blog.cloudflare.com/rss/) | Research leads | 45 days |
| CERT/CC · `certcc` | [Vulnerability notes](https://www.kb.cert.org/vuls/atomfeed/) | Research leads | 120 days |
| Infoblox Threat Intel · `infoblox` | [Combined indicator CSV](https://github.com/infobloxopen/threat-intelligence/blob/main/indicators/combined.csv) | Exact domain matches and separate domain review | 180 days |

Freshness thresholds are Watchtower heuristics. A publisher may legitimately be quiet. The monitor measures the age of the newest KEV addition, valid research publication or update, or accepted Infoblox detection. It uses UTC calendar dates for KEV and research and measures elapsed time from midnight UTC on the Infoblox detection date. Record counts cover all catalog entries, trusted feed entries or unique accepted Infoblox domains. Only qualifying evidence creates findings.

### Reading source health

| State | Interpretation |
| --- | --- |
| Healthy | Watchtower accepted the source for the first time or its contents changed. |
| Unchanged | A successful check found the same content. A valid Infoblox conditional response also qualifies. |
| Stale | A valid read succeeded, but the newest item exceeded the threshold. Review the dates before use. |
| Unavailable | A request failed. For KEV the monitor tries the mirror before reporting loss of coverage. |
| Invalid format | A source failed validation or had no usable entries. |
| Incomplete | A processing limit was reached or snapshot staging was interrupted. |
| Quarantined | A valid candidate needs operator review. Watchtower retains the accepted checkpoint. |
| Paused | An operator paused collection or pinned a historical Infoblox version. |
| Unknown | The run predates source tracking or no corresponding time is available. |

Watchtower records the attempt time separately from the last successful read. A failed, invalid or incomplete read retains prior counts, newest date and last success where available. An accepted stale read advances the read time while leaving coverage **Partial**. A regressing KEV response is rejected and leaves the last accepted read time intact. A single degraded source makes a run partial. Only a fully covered run advances the overall last complete check. If both KEV endpoints fail, the previous verified catalog summary remains visible.

Each RSS or Atom feed uses its own last successful read minus 48 hours as the inclusive cutoff for leads. Without that history it uses the last complete check, first run or current check, in that order, minus 48 hours. An outage at one publisher does not hold back the other publishers. Feed rotation can still remove articles before recovery. Publishers can change formats, deny requests or restrict access by region. Check availability from the deployment region. In earlier development checks the direct CISA, Huntress and Cloudflare endpoints returned HTTP 403.

## What triggers a finding

- **DNS exploitation.** The collector validates catalog version, count, required fields and unique CVEs. A failed, invalid, stale or regressing primary triggers the mirror. Both endpoints count as one source. Watchtower rejects a lower catalog version, including a lower same-day revision, or an earlier newest addition date than the last verified one. If the primary is stale, the freshest eligible response wins by newest addition date, then by catalog version. If neither qualifies, prior findings and verified catalog details remain intact. Watchtower checks the whole catalog, including older revisions, for DNS products and protocol terms. The date represents addition to KEV. Confirm affected versions and remediation with the vendor.
- **Malicious host.** Only exact, already defanged names paired with an explicit role in a recognized Microsoft IOC table qualify automatically. Supported headers are *Indicator / Role* and *Indicator / Type / Description*. The latter must identify a domain, FQDN or hostname. Ambiguous roles, IPs, URLs, wildcards and a limited list of shared services are excluded. This is a moderate-confidence historical association. Check tenant sharing, remediation and reassignment.
- **Research leads.** Monitor history shows up to 20 distinct recent URLs across all publishers per run, with the total and limit when leads are present. The preview favors recent publication dates. Valid reads still advance their checkpoints. Additional leads can drop out of the overlap without appearing in the preview, so review the original feeds when the total exceeds 20. A title or keyword alone never creates a finding. Articles may recur during the overlap. Leads stay out of host exports.

## Infoblox domain evidence

The collector reads the [fixed CSV endpoint](https://raw.githubusercontent.com/infobloxopen/threat-intelligence/main/indicators/combined.csv) documented by [Infoblox Threat Intel](https://github.com/infobloxopen/threat-intelligence#indicators). The dataset is available under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Watchtower selects, normalizes, groups and defangs domains. Keep the publisher credit, source link, license and description of changes when redistributing the results.

The UTF-8 header must be `type,indicator,classification,detected_date`. Watchtower parses quoted fields and accepts only `domain` records with an exact ASCII hostname, a `malicious` or `suspicious` classification and a real, nonfuture UTC date in `YYYY-MM-DD` form. It ignores other types, unsupported classifications, invalid dates, IPs, URLs and wildcards. It deduplicates identical observations and preserves distinct classifications and dates. An invalid header, malformed CSV, empty set of accepted domains or exceeded limit prevents snapshot replacement.

Use **Infoblox** in the source filter to see matching hosts with independent report evidence. Use **Monitor history → Review Infoblox domains** as an Analyst or admin to inspect the current dataset, including unmatched domains, 25 at a time. If the dataset changes during review, sync and reopen the list. Match by exact host only. A classification alone cannot establish an infrastructure role, current control or local compromise. It never creates a finding, raises confidence or reopens a review. If an entry disappears from a new snapshot, its additional evidence disappears while the underlying report remains.

## Source integrity and recovery

In **Monitor history → Manage source integrity**, administrators enter a change-ticket reference, confirm their identity when required and review sanitized changes. The security ledger records decisions independently of the findings table. Try these controls in a local fixture environment first.

- **Baseline.** Strict schema, size, URL and date checks always apply. Set `ReviewFirstImport=true` on new installations to require explicit baseline approval per source. Otherwise a valid baseline passing anomaly checks is accepted automatically. Invalid input cannot be approved.
- **Change detection.** `FeedChangePercent` defaults to 50. The collector compares valid totals with the accepted count for baselines of at least 20 records. It checks rejection rates from at least 20 attempted records and flags regressing newest dates. KEV regression remains a hard failure after trying the mirror. For Infoblox it compares the malicious classification share and checks a bounded sample of at most 128 prior domain/classification pairs against the new set. This is a heuristic and can miss smaller or targeted changes. A quiet publisher or ordinary rotation does not automatically withdraw evidence.
- **Quarantine.** A suspect response cannot advance the accepted checkpoint or replace verified evidence. Other sources continue. Review counts, timestamps, rejected records, fingerprints and the publisher's correction notices. Approve only after independent verification. Approval applies on recollection of the same normalized candidate against the same baseline. Reject keeps the candidate out. Decisions expire with the review window. An alert fires on degradation and recovery, not on every repeated failed poll.
- **Pause and recovery.** Pause a source to skip future requests. To recover Infoblox, select a previously verified snapshot and choose **Restore and pin**. The worker validates the retained version before switching on its next run. Review history after processing. A pinned source stays degraded until **Resume live collection**. Resume explicitly after checking the upstream feed. Legacy snapshots without stored verification metadata are unavailable for restoration.
- **Retention.** `HistoryDays` and `SnapshotDays` default to 90. `QuarantineDays` defaults to 30. Quarantine stores sanitized candidate metadata instead of rejected raw payloads. Expiration of history and quarantine rows uses DynamoDB TTL. The active checkpoint holds current status. Snapshot cleanup skips current, pending and pinned work and removes up to two eligible versions per poll. Incomplete, abandoned staging may be discarded after one day. Deletion can lag during outages or pauses.
- **Evidence decisions.** Use the report ID to dispute, archive, clear a dispute or archive, approve stale evidence for 24 hours or record a confirmed permanent retraction. Review is tied to the exact revision. To withdraw a single observation, enter the report ID and its defanged domain. This decision applies to that exact pair across revisions. Other domains on the same report and the same domain on other reports remain independently eligible. A separate permanent withdrawal suppresses Infoblox enrichment for a defanged domain across snapshot restores. These actions do not remove independent report evidence, overwrite review state or change confidence. A retracted report cannot be cleared through the dashboard. Maintain the protected ledger through data recovery.
- **Access.** `RestrictedFeeds` lists comma-separated stable IDs withheld from self-registered analysts, including their exports. Leave registration closed until the redistribution terms of every enabled publisher are reviewed. Unknown legacy leads are hidden from those analysts when any publisher restriction is active.

## Grouping and export scope

Review status and bookmarks belong to reports. Watchtower filters the signed-in user's reports and indicators before grouping. Exact searches accept normal or defanged dots, ignore case and strip one terminal root dot. Parent and child names stay distinct. Expand a host under **Indicators** to inspect each supporting report. Two reports with two hosts each and one shared name yield three unique hosts and four pieces of evidence.

Actionable exports include active or aging reports. Evidence ages after 90 days from publication or detection, becomes stale at 180 days and expires at 365 days. Stale report use requires explicit administrator review. Disputed, archived, retracted and expired reports stay out of actionable exports. Historical records may remain visible to authorized analysts. Fresh API authorization and evidence checks apply throughout export. Data already shared cannot be recalled.

The export preview covers the entire filtered result, including rows beyond the visible page. If the monitor changes a checkpoint during pagination, the dashboard retains the prior result and asks for another sync. During a staged finding import the dashboard flags incomplete results and pauses new exports until a successful sync after completion. Check the counts and scope before sharing.

| Choice | Output |
| --- | --- |
| **Matching hosts** | One defanged name per row in CSV or per record in JSON. Host JSON includes a supporting evidence array. The CSV keeps report fields in corresponding order and protects spreadsheet cells from formulas. Email drafts use the same grouped hosts and require manual sending. |
| **Complete findings** | A JSON array of whole matched reports with defanged indicator names and ISO update times. This can include other names from the same report and KEVs with no hosts. |

For a single-host search, use **Matching hosts** to avoid exporting unrelated names. Infoblox observations carry attribution in exported data. Only Analysts and admins can use export actions. Review every draft and recipient before sending.

## Limits and verification

Each request has a 10-second timeout. The limits are 6 MB per KEV endpoint, 4 MB and 3,000 entries per research feed, and 6 MB and 80,000 data rows for Infoblox. Infoblox limits fields to 8,192 characters and each hostname to 32 distinct observations. Microsoft reports accept at most 120 distinct qualifying hostnames. Oversized or unsupported inputs can leave gaps. Review original publisher reports for corrections. A missing report does not automatically retract a finding.

The monitor uses fixed HTTPS endpoints, rejects redirects, and never follows links from feed rows, executes content, or resolves or contacts reported hosts. Separate attacks on DNS from later use of DNS infrastructure. Correlate exact names, timestamps, answers and policy decisions with network, proxy and endpoint evidence. A DNS lookup or allowed answer alone cannot establish connection, execution or compromise. Watchtower does not change DNS policy.

For offline verification, run the following command from the repository root after installing dependencies.

```sh
node --import tsx --test tests/integrity.test.ts tests/collector.test.ts tests/infoblox.test.ts tests/monitor.test.ts tests/results.test.ts tests/ioc-mail.test.mjs
```

See [operations](operations.md#upgrade-to-120) for deployment checks, storage and rollback.
