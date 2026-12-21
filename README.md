# Watchtower on AWS

Watchtower is a DNS threat intelligence dashboard. Review known exploited vulnerabilities, inspect exact defanged hostnames and distinguish attacks on DNS from campaigns that use DNS for later infrastructure. Analysts can triage findings, save cases and prepare IOC exports for review.

**Start here** · [Changes](CHANGELOG.md) · [Contribute](CONTRIBUTING.md) · [Build and GitHub prompt](Watchtower_AWS_IaC_GitHub_Prompt.md) · [AWS template](template.yaml) · [Deployment and recovery](docs/operations.md) · [Source coverage](docs/sources.md)

Public source contributions are welcome through pull requests. This project is independent of the publishers whose feeds it reads.

## Who can sign in

Version 1.2.0 retains public Analyst registration. The local preview and hosted reference enable it. The AWS template defaults to `AllowPublicSignup=false` to preserve existing access. Set [`AllowPublicSignup=true`](docs/operations.md#public-analyst-registration) to offer **Sign in** and **Create account** on AWS. Anyone who registers can read the findings and monitor history, review Infoblox domains and export indicators.

| Account | Sign-in | Review access |
| --- | --- | --- |
| Self-registered Analyst | Username and password, no email or invitation | Personal review status and bookmarks. The role is fixed and has no admin request option. |
| Invited member | Invited email and password | Viewers can read. Analysts and admins share the team review queue. |
| AWS owner | Owner email and password after operator setup | Team review queue and protected admin account |

Only admins manage users and invitations. They can disable or restore a self-registered Analyst. Turning off signup stops new registrations while existing users retain access.

## Source code

| Directory | What to edit |
| --- | --- |
| [web/](web/) | React interface, sign-in, invitations, reviews, CSV and email drafts |
| [src/](src/) | HTTP API, authentication, storage, research collection and scheduled Lambda workers |
| [original-site/](original-site/) | Original Watchtower UI, hosted API routes, authentication, D1 schema and SQL migrations for comparison |
| [template.yaml](template.yaml) | AWS infrastructure, schedules, IAM, alarms and retention |
| [tests/](tests/) | Offline fixtures and integration tests |

Use the root AWS project for development and deployment. The [source comparison](original-site/README.md) links each hosted component to its AWS equivalent.

## Run in VS Code

Open this folder and use a Node.js 24 terminal (24.13 or later in that release line). From the repository root, run

```sh
npm ci
npm run check
npm run dev
```

Open [the local preview](http://127.0.0.1:5173/) and choose **Create account** to try the Analyst experience. Choose a username and a test password of at least 15 characters. To test admin controls, open the one-time owner link printed in the terminal within 15 minutes in a separate browser profile. The local owner is `owner@example.test`.

Use a browser that supports secure cookies on loopback. The preview listens only on `127.0.0.1:5173`. Its in-memory database disappears on exit. It runs no schedules, sends no email and needs no cloud credentials. Stop it with Control-C.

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
| DynamoDB | Store account verifiers, expiring sessions, invitation digests, rate limits, findings, personal reviews, run history and notification state. Use conditional transactions and point-in-time recovery. |
| Hourly monitor Lambda | Check KEV with mirror fallback, seven research feeds and Infoblox. Record each source's health and route changes, outages and recoveries to SNS. |
| Hourly invitation Lambda | Deliver admin-approved invitations through an exact verified SES sender. An ambiguous handoff requires manual review. |
| CloudWatch and SNS | Retain function logs for 30 days and route function error alarms to the alert topic. Subscribers are opt-in. |

The web interface refreshes every minute while open and shows the 50 most recent runs. Revised findings reopen for review and keep existing bookmarks. Analysts can download CSV files and prepare email drafts. Username-only users provide a sender address for the draft. A person must send it. The monitor never changes DNS policy or contacts indicators.

## AWS release

Read the [operator guide](docs/operations.md) before uploading anything to AWS. The AWS SAM template uses four bundled Node.js 24 functions. Build locally, package with AWS CLI v2 into a private regional S3 bucket, then review the CloudFormation change set. Set separate parameters for owner, SES sender and schedules. No GitHub push deploys a stack.

The deployment has its own accounts and data. No previous users, findings, tokens or passwords are included. Username accounts have no email password reset. Configure access recovery and review MFA requirements before production use. This project has no asserted government authorization or GovCloud validation.

## What the monitor can verify

The collector matches DNS-related KEVs and extracts exact role-bearing hosts from supported Microsoft IOC tables. Other relevant research is listed for human verification. [Infoblox Threat Intel](https://github.com/infobloxopen/threat-intelligence#indicators) supplies additional classifications under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Watchtower selects, normalizes, groups and defangs domains. A match alone never creates a finding or changes its confidence. Feed rotation or a new format may omit evidence. Read [source coverage](docs/sources.md) and the [1.2.0 upgrade guide](docs/operations.md#upgrade-to-120) before rollout.

## Validation

- `npm test` runs offline tests for the browser API, authentication, authorization, conditional updates, delivery, collection, deduplication, notification retries, exports and infrastructure.
- `npm run build` type-checks the project and builds all four Lambda directories in `dist/`.
- `npm run test:original` runs the 24 hosted reference tests for access control and IOC exports.
- `npm run check` runs both test suites, the build and a smoke check of the deployable handlers and web assets.
- `cfn-lint template.yaml` checks the SAM transform and AWS resource schemas. A real account is required for IAM, SES, SNS and live deployment acceptance testing.

Keep private configuration outside the source tree. Never commit a packaged template containing release bucket paths, environment files, setup links, live telemetry, credentials or generated build directories.
