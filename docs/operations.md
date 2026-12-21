# Operate Watchtower on AWS

This guide covers the standalone Watchtower 1.3.0 reference stack. For an existing installation, read [Upgrade to 1.3.0](#upgrade-to-130) before changing anything. A new stack starts empty. It imports no previous accounts, credentials, invitations, monitoring history or indicators. Keep deployments independent during evaluation. Keep user data out of the repository and artifact bucket.

The [application contract](contracts.md) describes the supported artifacts and interfaces. Review [account security and recovery](account-security.md) and [source coverage, evidence and licensing](sources.md) before admitting users.

```mermaid
flowchart LR
  Browser --> HTTP[HTTP API] --> API[Web function]
  Rules[Optional schedules] --> Monitor
  Rules --> Delivery
  Monitor --> SNS[Alerts topic]
  Delivery --> SES[Verified sender]
  API --> Records
  API --> Ledger
  Monitor --> Records
  Monitor --> Ledger
  Delivery --> Records
  Delivery --> Ledger
  Operator[Separately authorized operators] --> Setup[Bootstrap or Recovery]
  Setup --> Records
  Setup --> Ledger
```

## When to use AWS

Develop locally with [synthetic previews](../README.md#run-in-vs-code) and [local checks](../CONTRIBUTING.md#local-checks). No AWS credentials or standing development stack are needed. For self-hosting, keep only the live service running continuously. Retain reviewed settings privately so an isolated test stack can be recreated on demand.

| Change | Validation before deployment |
| --- | --- |
| Low risk, such as documentation, text, visual polish or offline tests | Local checks usually cover the change because service behavior stays the same. |
| Moderate risk, such as compatible features, export formatting, dependencies or capacity adjustments | Record whether local checks cover the effect. Use temporary staging for unresolved service behavior, including actual performance and resource limits. |
| First production installation or high risk, including sign-in, recovery, IAM, networking, persistent data, ingestion, integrity, release verification, runtime or architecture | Require successful temporary AWS staging. Local fixtures cannot establish deployed trust boundaries or recovery behavior. |

Use the highest applicable risk. Keep all mandatory compatibility, security, staging, backup, recovery and approval checks. If repeated service integration work ever warrants dedicated development resources, review isolation, cost and lifetime separately.

## Prepare the operator environment

**AWS access requires separate authorization.** The AWS CLI examples below are for self-hosters after approval. They can change resources and incur charges. They use Bash, Python 3, AWS CLI v2 and short-lived credentials. No local SAM CLI is required. Check regional support for the resources in [template.yaml](../template.yaml), including Node.js 24 Lambda, HTTP APIs and SES. Verify regulated deployment requirements independently.

- Limit deployment permissions to this stack, its resources, its upload prefix and the required role passing. The web, monitor, delivery, bootstrap and recovery functions have separate execution roles. Reserve direct bootstrap invocation for initial setup. Protect recovery with a separate, independently authenticated operator role outside normal deployment and application access.
- Prepare a private, encrypted, versioned S3 bucket in the same account and Region. Block public access. Retain known-good artifacts and the corresponding approved configuration outside the stack.
- Verify the exact lowercase sender **email identity** in the target Region. The SES policy references that identity. [Sandbox restrictions](https://docs.aws.amazon.com/ses/latest/dg/request-production-access.html) apply to recipients. Use an isolated test mailbox in staging. Check delivery to the established owner mailbox before relying on security notifications in a live installation. Watchtower uses SES for invitations and account security notifications. Users send indicator drafts separately.
- Owner and sender addresses appear in configuration. Keep credentials, recovery links, tokens, incident details and production identifiers out of templates, examples and logs. Restrict access to stack configuration, logs, storage, backups and failure queues.

## Build and stage

Run the [contributor checks](../CONTRIBUTING.md#local-checks) locally. Stop on a failed check. The build creates four code directories under `dist/`. The API includes the frontend. Bootstrap and Recovery share a bundle with separate invocation rights and configuration. The build also creates `dist/release/` with five ZIPs, the reference template, a CycloneDX inventory and checksums. Local output is unsigned. For release adoption verify the approved source, checksums, provenance, licenses, compatibility and revocation status through the [contract](contracts.md). Preserve the verified ZIP bytes and bind each function to its approved, immutable object version. Keep the frontend and API from the same release.

For temporary staging, record the test objective, approved cost, expiry and cleanup owner. Use an isolated account, permissions, storage and synthetic identities. Keep external delivery and live collection off. Test registration only behind isolated access controls. Never import production credentials, backups or operational data. The local demo seed is unavailable in Lambda. Arrange isolated fixtures for the required checks. Block deployment if a required behavior cannot be verified safely.

For the following **AWS-only** examples, substitute the separately approved staging inputs. Verify the target account, Region and bucket before uploading.

```bash
export AWS_PROFILE=example-staging AWS_REGION=us-east-1 AWS_PAGER=""
STACK=example-staging-unique
BUCKET=replace-with-private-artifact-bucket
OWNER=owner@example.test
SENDER=invites@example.test
aws sts get-caller-identity
aws s3api get-bucket-location --bucket "$BUCKET"
```

After upload approval, store the verified ZIPs unchanged in the private bucket and check each object's version and digest. In a deployment copy of the verified template at `dist/packaged.yaml`, replace each local `CodeUri` with the corresponding S3 `Bucket`, `Key` and `Version`. Use `api.zip`, `monitor.zip` and `delivery.zip` for their matching functions and `bootstrap.zip` for both Bootstrap and Recovery. Compare every substitution with the reviewed artifacts. The project does not automate this mapping. [CloudFormation package](https://docs.aws.amazon.com/cli/latest/reference/cloudformation/package.html) rearchives local directories and cannot preserve verified ZIP digests.

```bash
aws cloudformation validate-template --template-body file://dist/packaged.yaml
```

## Reference parameters

| SAM parameter | Fresh install and tuning |
| --- | --- |
| `OwnerEmail`, `SenderEmail` | Both required. Keep the lowercase owner identity stable. |
| `Production` | `true` requires administrator passkeys and the current browser API version. Keep enabled for real accounts. |
| `AllowPublicSignup`, `EnableMonitoring`, `EnableDelivery` | All default to `false`. Schedules can be enabled separately. No SNS subscriptions are created. |
| `ApplicationOrigin`, `PasskeyDomain` | Empty uses the API HTTPS URL and its hostname. Choose a stable HTTPS origin and compatible relying party ID before enrollment. Set the origin as `https://watchtower.example.test` without a port, path or trailing slash. |
| `OriginSecretArn` | Empty uses direct API Gateway requests. An optional trusted proxy must replace both client-supplied headers with its own `X-Watch-Origin` secret and verified `X-Watch-Client-Ip`. Configure the secret by ARN only. |
| `TableOverride` | Empty uses the stack's Records table. For recovery, bind to the reviewed restored table name. The separate Ledger remains in place. |
| `ScheduleMinutes`, `RefreshSeconds`, `MailBatch` | Both schedules use 60 minutes by default. Choose 15, 30, 60 or 120. Dashboard refresh defaults to 60 seconds. Delivery limits dispatches to 50 per run by default. |
| `ReviewFirstImport`, `FeedChangePercent`, `RestrictedFeeds` | Defaults are `false`, 50 and empty. Consider first-import review before enabling collection. Use comma-separated stable source IDs to withhold specified sources from self-registered Analysts. |
| `HistoryDays`, `SnapshotDays`, `QuarantineDays` | 90 days of history, 90 days for retained snapshots and 30 days of sanitized quarantine metadata. |
| `RetentionDays`, `AuditDays` | 30 days for CloudWatch logs and 365 days for security journal events. Preserve independent audit receipts before logs expire. |
| `Architecture` | `x86_64` by default. Validate runtime and artifact compatibility before choosing `arm64`. |
| `Api`, `Bootstrap`, `Monitor`, `Delivery`, `Recovery` with suffixes `Memory`, `Timeout`, `Concurrency` | Each defaults to 1,024 MB and no reserved concurrency. Default timeouts are 25, 15, 150, 180 and 15 seconds respectively. For example, `MonitorTimeout` controls the monitor. A concurrency value of zero omits the reservation. |
| `DefaultRate`, `AccountRate`, `FeedRate`, `AdminRate` | Default route, account POST, feed GET and export POST, and users POST limits default to 20, 5, 15 and 3 requests per second respectively. |
| `AlarmThreshold` | Function error alarm threshold defaults to 1. Check worker completion and partial coverage separately. |

## Review and apply a change set

This AWS [change set example](https://docs.aws.amazon.com/cli/latest/reference/cloudformation/deploy.html) creates a reviewable change set for a fresh test installation. It leaves signup and both schedules off. On updates, review the actual deployed values and preserve every unrelated setting. Never reuse example parameters blindly.

```bash
MONITORING=false
DELIVERY=false
PUBLIC_SIGNUP=false
aws cloudformation deploy --template-file dist/packaged.yaml \
  --stack-name "$STACK" --capabilities CAPABILITY_IAM \
  --parameter-overrides OwnerEmail="$OWNER" SenderEmail="$SENDER" \
    EnableMonitoring="$MONITORING" EnableDelivery="$DELIVERY" \
    AllowPublicSignup="$PUBLIC_SIGNUP" \
  --no-execute-changeset
```

In CloudFormation, verify the account, Region, current state and exact change set. Review the transformed resources, IAM grants, public HTTPS endpoint, scheduled targets, table retention and any replacements. Confirm backup and rollback eligibility. **Execute only after explicit approval for this environment.** Wait for `CREATE_COMPLETE` or `UPDATE_COMPLETE`. Keep the packaged template and corresponding Git commit plus parameter choices for each release. Environment-specific files belong outside Git.

```bash
aws cloudformation describe-stacks --stack-name "$STACK" \
  --query 'Stacks[0].Outputs' --output table
output_value() {
  aws cloudformation describe-stacks --stack-name "$STACK" \
    --query "Stacks[0].Outputs[?OutputKey=='$1'].OutputValue | [0]" --output text
}
APP=$(output_value AppUrl)
BOOTSTRAP=$(output_value BootstrapFunction)
```

The remaining outputs are `HttpApiId`, `ApiFunction`, `MonitorFunction`, `DeliveryFunction`, `RecoveryFunction`, `TableName`, `SecurityTable` and `AlertTopicArn`. Verify the HTTPS `AppUrl`, function roles and both table bindings. A signed-out browser should see the login page. With the current `X-Watch-Api: 1` header, anonymous GETs should return 401 on `/api/feed`, 403 on `/api/users` and 404 on `/api/monitor` and `/api/invitations`. In production a stale client calling a supported API gets 409 and should reload. For an edge deployment verify direct origin access is denied and the intended browser hostname works.

For staging, verify the affected features, denied operations and recovery behavior with synthetic data. Record test results, approved artifact hashes and any limitations. Stop on unresolved checks. A staging approval grants no authority over the live service. For a live installation, verify the same artifacts against fresh target state and obtain separate approval. Repeat the relevant health checks after rollout.

When testing ends, preserve the evidence, stop workers and follow [shutdown](#rollback-recovery-and-shutdown) for the temporary stack only. Verify isolation, check for retained resources and residual charges, and record cleanup. Preserve approved configuration for reuse.

## Upgrade to 1.2.0

For installations originally upgraded from 1.1.0, retain the existing Records table, personal reviews, subscriptions and Infoblox `B` partition. Earlier history can lack source health. Review [Infoblox licensing](sources.md#infoblox-domain-evidence) before enabling collection. The following steps cover the move from 1.2.0. Rehearse any older starting point with representative synthetic data before choosing a migration path.

## Upgrade to 1.3.0

1. Record the current application release, configuration, active table, signup and schedule settings, recovery point and pending work. Verify point-in-time recovery. Restrict public access, stop new registrations and mail, and quiesce writes. Finish pending `M/state` import pages and reconcile unsent notices with the compatible worker before replacing it. Stop schedules and wait for in-flight work. Investigate interrupted sends individually.
2. Rehearse migration and recovery in isolation. Verify a compatible, approved release and the exact origin and RP ID. Review a change set that retains Records and adds a separate Ledger. Reject unexpected replacements, broad IAM grants or changed owner identity. Keep public access restricted and schedules off throughout cutover. An existing stack can retain enabled parameters on update.
3. With the new tables available, verify `TableName` and `SecurityTable`. Run the [account migration inventory](account-security.md#upgrading-12-accounts) using a temporary migration role, `TABLE_NAME` and `SECURITY_TABLE`. The inventory command, `node --import tsx scripts/migrate-accounts.ts`, reads those tables. Resolve ambiguous ownership, retired IDs and interrupted dispatches before approval. Only for the approved table, set `CONFIRM_MIGRATION` to its exact Records name and rerun with `--apply`. Repeat inventory after completion or interruption. Require zero blocked, legacy and unclaimed records. Remove temporary migration privileges.
4. Existing owners keep their identity. Skip bootstrap. Verify one owner, administrator passkey enrollment, denial of old sessions and disabled accounts, private review isolation, team review state and queued dispatches. Keep unenrolled administrators isolated until enrolled or disabled. Check denial of a stale client and reload cached tabs. Validate history, viewer permissions and export counts with safe fixtures.
5. Restore the approved signup, monitoring and delivery settings in stages. Check the first cycle against all nine sources, including KEV freshness and the Infoblox count. Verify that an Infoblox import alone creates no finding alert. Keep the access restrictions in place until security checks pass. For a failed cutover follow [recovery](#rollback-recovery-and-shutdown).

## Create the first owner

This command invokes AWS and requires separate bootstrap permission. Run it once in a **private, trusted local terminal** with tracing, recording and screen sharing disabled. Never run it in CI. The [synchronous invocation](https://docs.aws.amazon.com/cli/latest/reference/lambda/invoke.html) returns a sensitive, single-use URL. The script checks its origin, removes its restricted temporary file, then displays the link only in this terminal.

```bash
(
  set +x
  set -eu
  umask 077
  response=$(mktemp)
  trap 'rm -f "$response"' EXIT
  status=$(aws lambda invoke --function-name "$BOOTSTRAP" \
    --invocation-type RequestResponse --query FunctionError --output text "$response")
  test "$status" = None || { echo "Owner setup failed" >&2; exit 1; }
  python3 - "$response" "$APP" <<'PY'
import json, pathlib, re, sys
path = pathlib.Path(sys.argv[1])
url = json.loads(path.read_text()).get("url", "")
path.unlink()
if not re.fullmatch(re.escape(sys.argv[2]) + r"/#invite=[0-9a-f]{64}", url):
    raise SystemExit("Unexpected setup response")
print(url)
PY
)
```

Open the link privately within 15 minutes. Set a unique password of 15–256 characters and complete passkey enrollment. Store recovery codes offline away from the device. Clear terminal scrollback and the clipboard. Confirm a fresh sign-in requires the passkey. Revoke the temporary bootstrap permission. An unused expired link can be replaced through bootstrap. An active owner cannot be initialized again.

For sensitive changes, use **Account security → Confirm identity** within ten minutes. Review active sessions and revoke unused ones. Protect the established mailbox and rehearse [owner recovery](account-security.md#owner-lockout-and-recovery) independently. A password plus an unused recovery code allows reenrollment. If all factors are lost, the dedicated recovery authority can issue a short-lived grant to the existing owner only. Verify new credentials, invalidated sessions, the audit receipt and the separate security notification. If delivery is disabled or paused, the notification waits. Escalate missed notices independently. Never log grant URLs or recovery codes.

## Public Analyst registration

The local preview enables signup independently. To allow registration on AWS, review all publishers' redistribution rights, test `RestrictedFeeds` against the intended audience and set `AllowPublicSignup=true` in a reviewed change set. Anyone can then register and read permitted research, monitor history and eligible exports. Keep private telemetry out of the feed. Monitor account growth, throttles, read volume and costs.

- A username starts with an ASCII letter and contains 4–32 letters, digits, underscores or hyphens. It is case-insensitive. Use a unique 15–256 character password. Registration signs the user in immediately and requires no invitation or mailbox. There is no email password reset for username accounts.
- Self-registered users remain Analysts. Administrators can disable or restore them in **Users**. Closing registration leaves existing logins and sessions active. Review dormant accounts and establish a support contact.
- Personal status and bookmarks use immutable account IDs. Invited members share team reviews. Updated reports return to **New** and retain bookmarks. Account security supports personal export and non-owner deletion. Reapply deletions before restoring data. See [privacy and retention](account-security.md#privacy-audit-and-recovery-data).
- In separate browser profiles with synthetic users, verify one Analyst's review is invisible to the other Analyst and the owner. Check that Analysts cannot manage users, that restricted sources are excluded from their data and exports, and that disabling an account invalidates its session. Restoring access requires fresh sign-in. Close signup again and confirm existing users can still log in.

## Enable and verify routine operation

1. Optionally create an [SNS subscription](https://docs.aws.amazon.com/sns/latest/dg/sns-email-notifications.html) on `AlertTopicArn` for an authorized recipient. Confirm any email subscription. Without subscribers the dashboard still updates but nobody receives topic notices. Deduplicate monitor messages by run ID.
2. Enable `EnableMonitoring` after reviewing the feed policy. When SES and the owner mailbox are ready, enable `EnableDelivery` independently. Review each change set. Disabling a schedule stops future scheduled invocations. In-flight work and separate IAM invocation rights remain.
3. Check **Monitor history** after the first cycle. The first baseline sends no finding alert. Each slot records a run, including quiet checks. An individual source entering degraded coverage or recovering can trigger a notice. Repeated failures of the same source stay quiet. A fresh KEV mirror can preserve coverage. A stable run ID allows retries of a pending SNS notice. Notices carry counts, source names and a dashboard link. Inspect evidence only in the authenticated dashboard.
4. Check delivery heartbeat and queue state in **Users**. With separate authorization, test one invitation to a controlled mailbox. **Send invite** queues a dispatch. Verify role, expiry and acceptance. Investigate uncertain sends before considering a fresh invitation. Never automatically replay a possibly successful handoff.
5. Validate **Matching hosts** and **Complete findings** counts against the full filtered set. Confirm viewers cannot export or browse the full Infoblox dataset. Verify defanging, grouping, attribution and exclusion of expired or withdrawn evidence. A concurrent revision or pending import can invalidate an export. Resync before retrying. Previously downloaded data cannot be recalled.

### Monitoring and interruptions

Review Lambda errors, throttles and duration, API Gateway 5xx responses, DynamoDB throttles, SES bounces and SNS delivery failures. The reference stack routes five function error alarms, worker completion alarms and failure queue alarms to SNS. Completion alarm actions follow the corresponding schedule setting. Check `Watchtower` metrics by `Worker` and, for source health, by `Source`.

- **Monitor** emits `Completed`, `Partial`, `Failed`, `SourceHealthy` and Infoblox `SnapshotAge` in seconds when available. A completed partial run can leave stale coverage. Check each source's newest item, last success, catalog or snapshot ID and last complete run.
- **Delivery** reports `Completed`, `Pending` and `Failed`. A successful invocation can leave pending jobs. Check aged jobs and verify receipt separately from submission.
- For missing work, inspect schedule state, suspension controls, target permissions and throttling. Each worker has separate SQS queues for target delivery failure and asynchronous execution failure. Inspect them before the 14-day queue retention expires. Reconcile the slot, outbox or dispatch against committed state and downstream evidence before any authorized retry. Delivery disables automatic Lambda execution retries. A suspended monitor can intentionally miss a completion heartbeat.

Use **Operational controls** as a recently authenticated administrator. Provide a change or incident reference of 8–64 letters, digits, underscores or hyphens. Pause registration, collection, outbound email, exports or application writes individually. Revoke all sessions only when required, including your own. A write pause still allows security operations. Pause outbound email separately. Verify in-flight work, queues and journal receipts before resuming each control. An emergency pause does not change the underlying schedule configuration.

Never log request bodies, cookies, credentials, grant links or raw indicators. Protect logs and independent audit receipts. Budget for API calls, compute, table reads and writes, retained data, backups, S3, queues, logs, custom metrics, messaging and transfer using the [AWS Pricing Calculator](https://calculator.aws/) before enabling routine work.

### Data volume, interrupted imports and cleanup

- **History** uses a bounded dashboard view. `M/state` holds per-source checkpoints, fingerprints and the active Infoblox pointer. The dashboard displays up to 50 `H` runs. History and sanitized quarantine records expire through TTL. Cleanup can lag. Changing retention does not rewrite existing expiration timestamps.
- Larger changes to **findings** stage under `M/work#…` in bounded transactions. A pending cursor attaches the staged pages. The next run resumes those pages before new collection. Partial changes can be visible during import. Final checks and the notice are committed with completion. Unattached staging can be cleaned after 24 hours. Never delete pages referenced by a pending cursor.
- To reduce **read volume**, the dashboard checks revisions at the configured refresh interval. Quiet checks can update history without reloading findings. Matching evidence uses the index and relevant pages. Dataset review loads up to 25 domains per request. Resync after a snapshot change.
- For **Infoblox**, `B` stores markers, an index and pages of up to 100 domains. A failed or quarantined candidate leaves the prior verified snapshot available. Unchanged content avoids replacing pages. A changed dataset adds transactional writes and overlaps prior versions. Successful checks can prune up to two eligible inactive versions per run after the configured retention period. Active, pinned and pending data stay protected. Incomplete abandoned staging can expire after one day. Pauses and persistent failures can leave stored, billable versions.

### Source review and restoration

In **Monitor history**, use **Manage source integrity** to pause one publisher and inspect a suspect change. Compare provenance, counts, validation failures and fingerprints against independent publisher evidence. Approve only the exact candidate and baseline for a matching future collection, or reject it. Consult [source coverage](sources.md) before changing thresholds, disputing evidence or recording a permanent withdrawal.

For Infoblox, choose **Restore and pin** on a retained verified version. The worker validates the version on its next run. Confirm the active snapshot ID and count. Legacy snapshots without verification metadata are unavailable for restoration. A pinned feed stays degraded. After checking upstream integrity, choose **Resume live collection** and verify the next cycle. Preserve withdrawals and access restrictions across restores.

## Rollback, recovery and shutdown

- After a **failed release**, keep ingress restricted and schedules stopped during any automatic rollback. Review stack events and the actual resulting code, policy, table bindings and data versions. Adopt only a trusted, unrevoked combination that supports the current security decisions, immutable account IDs, pending work and stored schema. After the 1.3.0 migration, do not return to 1.2.0 or earlier. If compatibility is uncertain, stay isolated and repair forward. Never restore older credentials to make older code run.
- For **data recovery**, quiesce writes and retain both originals. For Records corruption, [restore a healthy point to a new table](https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/PointInTimeRecovery.Tutorial.html). Validate schema, encryption, deletion protection, TTL on `ttl`, backups and permissions in isolation. Keep the current Ledger and independent receipts. Stop if security decisions cannot be reconciled. Reapply deletions and revocations, invalidate restored sessions and activation grants, and check owner identity, MFA, feed withdrawals, restrictions, pending imports, SNS notices and mail dispatches.
- Before **rebinding**, review a change set with `TableOverride` set to the validated Records table name. Verify every function and policy uses the intended table, `TableName` reflects the new binding and `SecurityTable` is unchanged. Preserve the override on later updates. Verify old session denial, private reviews, account access, history, pinned versions and export boundaries before restoring traffic and schedules. Manage protection and backups for the external table independently.
- For **shutdown**, stop schedules and access, wait for in-flight work and reconcile queues. Preserve required audit receipts, logs, backups, release artifacts and both table identifiers. After separate approval, delete the stack. Records and Ledger are retained on deletion or replacement. A new stack creates new tables. Review retained and external tables, backups, uploaded code, subscriptions and the preexisting bucket separately for protection, retention and ongoing cost.
