# Watchtower changes

## Unreleased

- Synced the hosted reference with version 8. After initial setup, the owner can use the Watchtower email and password in a new browser. The offline copy keeps its simulated identity boundary.
- Both dashboards and their exports omit private monitor notes, including notes on older findings. Stored review decisions and bookmarks are unchanged.

## 1.3.0 — 2026-12-21

- Added Apache 2.0 project licensing, a locked dependency inventory, reproducible web and worker packages and a public hosting contract.
- Added account security, evidence review, operational controls, isolated security state and checked exports.
- Added conditional dashboard refresh, bounded reads, failure queues and recovery settings. See the [upgrade guide](docs/operations.md#upgrade-to-130) for migration and recovery requirements.

## 1.2.0 — Host evidence and source health

- **Exports** use one filtered snapshot across all pages. Download matching hosts as CSV or JSON, prepare an email draft, or explicitly choose full findings as JSON. Counts show when full reports include other hosts.
- **Indicators** group exact hostnames and preserve each report's evidence, review state and bookmarks. Parent domains and subdomains remain distinct.
- **Small screens** retain source labels and export formats. Long hostnames wrap and drawer controls remain reachable. Run `npm run demo` for populated synthetic data.
- **Monitor history** tracks the status, freshness and successful read of each publisher. The monitor reports independent outages and recoveries and resumes staged imports across retries.
- **Infoblox** provides attributed domain classifications and detection dates. Analysts and admins can inspect unmatched records separately. Matches alone never create findings.

Use the [1.2.0 upgrade and rollback instructions](docs/operations.md#upgrade-to-120) to update the SAM template and functions together. Existing data remains in place. See [source and export details](docs/sources.md) for limits and attribution.

## 1.1.0 — Public Analyst registration

- Visitors can create a username and password and sign in immediately. The server assigns Analyst access and rejects role requests. Admins can disable and restore self-registered accounts.
- Public Analysts can review and bookmark findings without changing the invited team’s queue. An updated finding reopens for review and retains its bookmark.
- Self-registered Analysts can export indicators and supply a sender address for a local draft. No invitation is generated during signup.
- The [hosted source](original-site/README.md) tracks version 6 and includes the personal reviews migration and hosted access and export tests.

### Upgrading on AWS

The API uses the existing DynamoDB table and a new per-account partition for reviews. Deploy the updated template with the code so the API has the matching permissions. Public registration is off by default on AWS. Set [`AllowPublicSignup=true`](docs/operations.md#public-analyst-registration) only if the feed and history can be shared with anyone who signs up. Closing signup leaves existing accounts active.

The local preview enables signup automatically. Invited users continue to sign in with email. See the [rollback guide](docs/operations.md#rollback-recovery-and-shutdown) before downgrading an installation with public accounts.
