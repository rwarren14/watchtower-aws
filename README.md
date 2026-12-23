# Watchtower on AWS

[![License Apache 2.0](https://img.shields.io/badge/license-Apache%202.0-blue)](LICENSE)

Watchtower is a DNS threat intelligence dashboard. Review known exploited vulnerabilities, inspect exact defanged hostnames and distinguish attacks on DNS from campaigns that use DNS for later infrastructure. Analysts can triage findings, save cases and prepare IOC exports for review.

**Start here** · [Changes](CHANGELOG.md) · [Contribute](CONTRIBUTING.md) · [Hosting contract](docs/contracts.md) · [AWS template](template.yaml) · [Deployment and recovery](docs/operations.md) · [Source coverage](docs/sources.md)

Public source contributions are welcome through pull requests. This project is independent of the publishers whose feeds it reads.

**Start locally.** Use the [local preview](#run-in-vs-code) for accounts and authentication or the [synthetic demo](#try-the-populated-dashboard) for populated dashboards. Routine development and testing need no AWS credentials, running stack or live threat feeds.

## Who can sign in

Version 1.3.0 retains public Analyst registration. The local preview and hosted reference enable it. The AWS template defaults to `AllowPublicSignup=false` to preserve existing access. Set [`AllowPublicSignup=true`](docs/operations.md#public-analyst-registration) to offer **Sign in** and **Create account** on AWS. Registered Analysts receive only permitted sources and can export eligible indicators when policy allows. Review publisher rights before enabling registration.

| Account | Sign-in | Review access |
| --- | --- | --- |
| Self-registered Analyst | Username and password, no email or invitation | Personal review status and bookmarks. The role is fixed and has no admin request option. |
| Invited member | Invited email and password | Viewers can read. Analysts and admins share the team review queue. |
| AWS owner | Owner activation, password and mandatory production passkey | Team review queue and protected admin account |

Production administrators must enroll a passkey. Only admins manage users and invitations. They can disable or restore a self-registered Analyst. Turning off signup stops new registrations while existing users retain access.

## Source code

| Directory | What to edit |
| --- | --- |
| [web/](web/) | React interface, sign-in, invitations, reviews, CSV and email drafts |
| [src/](src/) | HTTP API, authentication, storage, research collection and scheduled Lambda workers |
| [original-site/](original-site/) | Hosted Watchtower v8 UI, API routes, authentication, D1 schema and SQL migrations for comparison |
| [template.yaml](template.yaml) | AWS infrastructure, schedules, IAM, alarms and retention |
| [tests/](tests/) | Offline fixtures and integration tests |

Use the root AWS project for development and deployment. The [source comparison](original-site/README.md) links each hosted component to its AWS equivalent.

## Run in VS Code

Open this folder and use a Node.js 24 terminal (24.13 or later in that release line). From the repository root, run

```sh
npm ci --ignore-scripts --no-audit --no-fund
npm run check
npm run dev
```

Open [the local preview](http://127.0.0.1:5173/) and choose **Create account** to try the Analyst experience. Choose a username and a test password of at least 15 characters. To test admin controls, open the one-time owner link printed in the terminal within 15 minutes in a separate browser profile. The local owner is `owner@example.test`.

Use disposable identities and a browser that supports secure cookies on loopback. The preview listens only on `127.0.0.1:5173`. Its in-memory database disappears on exit. It runs no schedules, sends no email and needs no cloud credentials. For passkeys use `npm run dev -- --localhost` and open the printed localhost URL. This mode requires admin MFA. Stop it with Control-C.

### Try the populated dashboard

Run `npm run demo` and open the [local Analyst demo](http://127.0.0.1:5174/). This separate, loopback-only preview uses a disposable in-memory session, sample reports and a synthetic domain list. Account changes are disabled. No live collection or AWS account is needed. Stop it with Control-C. The fixture is excluded from production bundles.

1. Open **Indicators**. The sample reports share one hostname. Expand it to see two reports, two roles and a separate Infoblox classification.
2. Search for `alpha[.]example[.]test` in **Threat inbox**. **Export CSV / JSON** shows one matching host. **Complete findings** includes both hosts from the report. CSV, host JSON and email drafts include only the matching host. Nothing is sent automatically.
3. Check **Saved** and open the long hostname's report. At 320, 390, 800 and 1280 px, check filters, publisher names, keyboard navigation, wrapping and access to the drawer actions.
4. Open **Monitor history** for the nine source statuses. **Review Infoblox domains** displays 25 of 27 sample domains on the first page. Unmatched domains stay outside the inbox and exports.

## Architecture

| Component | Responsibility |
| --- | --- |
| API Gateway HTTP API and web Lambda | Serve the React client and handle account, roster and finding requests. Require a valid session to return private data. |
| Bootstrap Lambda | Generate one expiring owner activation link for a trusted IAM operator. No public route. |
| Recovery Lambda | Reenroll a locked-out sole owner using separately authorized emergency invocation. |
| DynamoDB | Store account verifiers, expiring sessions, invitation digests, rate limits, findings, personal reviews, run history and notification state. A separate ledger protects security decisions. Use conditional transactions and point-in-time recovery. |
| Optional monitor Lambda schedule | Check KEV with mirror fallback, seven research feeds and Infoblox. Record each source's health and route changes, outages and recoveries to SNS. |
| Optional delivery Lambda schedule | Deliver admin-approved invitations and owner security notices through an exact verified SES sender. An ambiguous handoff requires manual review. |
| CloudWatch and SNS | Retain function logs for 30 days and route function error alarms to the alert topic. Subscribers are opt-in. |

The web interface checks for changes every minute by default while visible and shows the 50 most recent runs. Revised findings reopen for review and keep existing bookmarks. Analysts can download CSV files and prepare email drafts. Username-only users provide a sender address for the draft. A person must send it. The monitor never changes DNS policy or contacts indicators.

## AWS release

Read the [operator guide](docs/operations.md) before uploading anything to AWS. The AWS SAM template uses five Node.js 24 functions and four code packages. Bootstrap and Recovery share a handler with separate roles and environment settings. Signup and both schedules default to off. Self-hosters [choose when to stage](docs/operations.md#when-to-use-aws) based on risk. Use temporary isolated staging for a first production install and high-risk changes. Reuse verified artifacts and obtain explicit approval before deployment. No GitHub push deploys a stack.

The deployment has its own accounts and data. No previous users, findings, tokens or passwords are included. Username accounts have no email password reset. Configure access recovery and review MFA requirements before production use. This project has no asserted government authorization or GovCloud validation.

## What the monitor can verify

The collector matches DNS-related KEVs and extracts exact role-bearing hosts from supported Microsoft IOC tables. Other relevant research is listed for human verification. [Infoblox Threat Intel](https://github.com/infobloxopen/threat-intelligence#indicators) supplies additional classifications under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Watchtower selects, normalizes, groups and defangs domains. A match alone never creates a finding or changes its confidence. Feed rotation or a new format may omit evidence. Read [source coverage](docs/sources.md) and the [1.3.0 upgrade guide](docs/operations.md#upgrade-to-130) before rollout.

## Validation

- `npm test` runs offline tests for the browser API, authentication, authorization, conditional updates, delivery, collection, deduplication, notification retries, exports and infrastructure.
- `npm run build` type-checks the project and builds all four Lambda directories in `dist/`.
- `npm run test:original` runs 29 hosted reference tests for sign-in, access control, feed privacy and IOC exports.
- `npm run check` runs the local guard, both test suites, the build and a smoke check of the deployable handlers and web assets. See [contributor checks](CONTRIBUTING.md#local-checks) for the separate dependency audit and template lint.
- `cfn-lint template.yaml` checks the SAM transform and AWS resource schemas. A real account is required for IAM, SES, SNS and live deployment acceptance testing.

Keep private configuration outside the source tree. Never commit a packaged template containing release bucket paths, environment files, setup links, live telemetry, credentials or generated build directories.


## License and distribution

The [Apache License 2.0](LICENSE) covers project-owned application code, tests, reusable infrastructure and the original Watchtower source in [original-site/](original-site/README.md). Contributors can use that reference for comparison and regression tests. The application bundles exclude it.

Third-party components, publisher content and feed data retain their own terms. Keep attribution with exports. See the [third-party notices](THIRD_PARTY_NOTICES), [contribution terms](CONTRIBUTING.md) and [version 1.3.0 contracts](docs/contracts.md).
