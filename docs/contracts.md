# Watchtower hosting contract 1

Applies to Watchtower AWS 1.3.0. The version in package.json controls the release. This is the first versioned hosting interface. Older internal protocols lacked version negotiation. See [installation and migration](operations.md#upgrade-to-130) before using the new account model.

```mermaid
flowchart LR
    Browser --> HTTP[HTTP API]
    HTTP --> API[Web Lambda]
    Schedule --> Monitor
    Schedule --> Delivery
    Operator --> Bootstrap
    Operator --> Recovery
    API --> Data[Records]
    Monitor --> Data
    Delivery --> Data
    Bootstrap --> Data
    Recovery --> Data
    API --> Ledger[Separate security table]
    Recovery --> Ledger
    Bootstrap --> Ledger
    Monitor --> Ledger
    Delivery --> Ledger
    Monitor --> SNS
    Delivery --> SES
```

## Version matrix

| Interface | Read | Write and rollback |
|---|---|---|
| Application contract 1 | Five archives, template and inventory below | Deploy matching artifacts only. Keep the owner and security table stable. |
| Browser API 1 | The client supplies X-Watch-Api with value 1. Production returns 409 for a missing or unknown version. Development accepts missing versions. | Reload the matched frontend. Reauthenticate after migration. Never use a cached 1.2 client for export. |
| Data 1 | Missing recordVersion is legacy. A 1.3 reader accepts legacy and 1. An unknown explicit version blocks reading and writing. | New writes include recordVersion 1. Migrate old principals with workers stopped. No older writers or rollback to 1.2 after identity conversion. |
| Evidence 1 | Missing evidenceVersion is legacy. Verify old sources again. Only snapshots with a verified marker qualify for recovery. | A, B and M writes include evidenceVersion 1. Readers reject other explicit versions. Preserve dispositions across restoration. |
| Manifest 1 | A release verifier needs exact inputs, source, commit, builder, workflow, approval, contract versions and artifact hashes | Reject changed objects, unsupported combinations, unknown signers, revoked versions, stale reviews and missing signatures. |

### Host configuration and compatibility

Application versions, hosting software and environment settings can change independently. Keeping a configuration ready does not require a running stack. A compatible host or settings change can reuse the same approved application digests. Check the matrix against the target runtime, architecture and stored versions on every change. A combined migration requires a compatible reader and an explicit recovery path.

## Build and verify

Use the reviewed Node.js 24 installation and locked dependencies. CI pins its Node patch. Follow the [local checks and registry audit](../CONTRIBUTING.md#local-checks). Application tests and local demos require no AWS connection. Build twice from clean isolated directories and compare every file in dist/release. Use the same operating system, package manager, tool versions and lock. Review any differences before approval.

| dist/release object | Consumer |
|---|---|
| frontend.zip | Static UI with asset paths relative to index.html. Serve the index uncached, keep hashed assets through the rollback window and send API requests to the same origin. |
| api.zip | Node.js 24 index.handler. Includes the same UI under public/ for direct hosting. |
| monitor.zip | Scheduled index.handler, explicit source allowlist, scoped SNS publish, conditional checkpoints and failure destination. |
| delivery.zip | Scheduled index.handler with the approved SES sender. Do not retry ambiguous submissions. |
| bootstrap.zip | IAM-only index.handler. Only the separate emergency function sets RECOVERY_ENABLED to true. The functions have distinct roles. |
| template.yaml | SAM stack. Map local CodeUri entries to the corresponding verified immutable ZIPs when consuming an approved build. |
| sbom.cdx.json and checksums.json | CycloneDX 1.5 component inventory and SHA-256 index. The inventory records the build inputs digest, lock digest and Node version. Recompute the index independently. |

Each archive contains the license and notices. The checksum list is a convenience, never a trust anchor. A release signer must verify inputs independently and bind the seven objects and build input digest to an immutable reviewed commit, authorized workflow, builder and version in signed provenance. Check against current independent signer and release decisions at adoption and immediately before execution or reversal. Block critical findings unconditionally. Other exceptions require a named owner, finding, mitigation and expiration. A local build has no release authority.

When [temporary staging](operations.md#when-to-use-aws) is required, test the same verified bytes selected for deployment. Record the object versions and digests for each isolated destination. Recheck the digest after transfer. A rebuild or changed release candidate needs fresh verification and applicable staging tests.

## Runtime and permissions

All functions use Node.js 24, the selected architecture, an execution role dedicated to that function, TABLE_NAME, SECURITY_TABLE, APP_ORIGIN, AUDIT_DAYS and SCHEDULE_MINUTES. The two tables must differ. Both use string pk and sk, a conditional rev and optional epoch-second ttl. Keep the security table independent of any application restore. The application has no need to list tables, change policies, read arbitrary secrets or assume deployment roles. [template.yaml](../template.yaml) and [permission tests](../tests/template.test.ts) specify the action and partition boundaries.

* The API owns session and roster operations, conditional reviews, export authorization and administration. Configure OWNER_EMAIL and SENDER_EMAIL, ALLOW_PUBLIC_SIGNUP, REFRESH_SECONDS, REQUIRE_ADMIN_MFA, WEBAUTHN_RP_ID and optional ORIGIN_SECRET_ARN. When using an authenticated proxy, replace the viewer IP header at the edge, supply the private origin header, forward API version and request headers and disable private caching. Never trust a client-supplied forwarding chain.
* Feed and policy settings include HISTORY_DAYS, SNAPSHOT_DAYS, QUARANTINE_DAYS, FEED_CHANGE_PERCENT, FEED_REVIEW_BASELINE and RESTRICTED_FEEDS. The monitor reads existing findings in bounded batches. Delivery consumes a sparse pending-work partition. Keep security notifications and invitation reconciliation under operator control.
* Records contains identity, expiring grants and sessions, review partitions P#id# followed by an immutable ID, findings A, snapshots B, history H, monitor state M, pending delivery Q and review revisions V. The security table holds decisions and controls L, source policies F and journal J. Restrict receipt logs separately. See [account security](account-security.md) and [source handling](sources.md).
* Bind monitoring to the returned API, selected table and physical function identifiers. Keep the hourly schedules, signup and email delivery disabled on fresh installations until separately authorized. See [reference parameters](operations.md#reference-parameters) for defaults and quotas.

## Requests and compatibility

Authenticate with the secure host-only session cookie. Use same-origin JSON for POST with X-Watch set to browser. GET and POST /api/account handle session state and authentication. /api/users controls membership. /api/controls and /api/feed-admin require administrator access and fresh verification for changes. No public bootstrap or recovery invocation exists.

GET /api/feed returns up to 100 findings, a revision, contentVersion, optional next cursor and initial history. Send since and content to avoid unchanged pages. Discard partial results on revision change. Sort and group globally once all pages arrive. POST /api/feed uses a finding ID and revision for conditional edits. POST /api/export binds the current version, filters and scope. Repeat the returned seal with every cursor and the final release request specifying download or draft. A conflict requires a new sync and preview. Emergency restrictions cannot recall previously disclosed data.

## Support and testing

Use [Semantic Versioning](https://semver.org/spec/v2.0.0.html). Incompatible published interfaces require a major release, compatible additions a minor release and compatible fixes a patch. Version the API, data, evidence, application binding and manifest individually. The 1.2 internal browser and worker write window ends at coordinated cutover. Retain legacy readers until migration counts, deletions, recovery drills and every supported fallback agree. No future interface retirement date is set. Announce a dated removal at least 90 days before a planned retirement. Isolate an unsafe interface immediately and document the security exception.

The maintainer checks dependencies and advisories weekly and [runtime support](https://docs.aws.amazon.com/lambda/latest/dg/lambda-runtimes.html) monthly and before release. Support the current stable minor on its latest secure patch. Rehearse changes before runtime deprecation. Keep an approved fallback or use forward repair under isolation. The operator checks active combinations and updates quarterly and after urgent advisories.

Run `npm run benchmark` for synthetic in-memory workloads. Repeat on identical Node 24 ARM64 and x86_64 hosts with the same memory limit. In separately authorized temporary staging, collect at least 30 cold and 100 warm samples at each planned Lambda memory size. Compare sign-in including the configured password derivation, 60,000-domain import, initial page, full sync and unchanged probes. Record p50, p95, peak memory, billed duration, throttling and failures. Keep password and parser limits fixed. Changing architecture requires a newly tested compatible combination.
