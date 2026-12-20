# Watchtower on AWS

An invite-only dashboard for DNS threat intelligence. Review known exploited vulnerabilities, inspect exact defanged hostnames and distinguish attacks on DNS from campaigns that use DNS for later infrastructure. Analysts can triage findings, save cases and prepare IOC exports for review.

**Start here** · [Contribute](CONTRIBUTING.md) · [Build and GitHub prompt](Watchtower_AWS_IaC_GitHub_Prompt.md) · [AWS template](template.yaml) · [Deployment and recovery](docs/operations.md) · [Source coverage](docs/sources.md)

Public source contributions are welcome through pull requests. Deployed dashboards remain invite-only. This project is independent of the publishers whose feeds it reads.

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

Open the one-time local link in the terminal within 15 minutes. Choose a test password with at least 15 characters. The local owner is `owner@example.test`. Use a browser that supports secure cookies on loopback. The preview only listens on `127.0.0.1:5173`. Its empty in-memory database disappears on exit. It runs no schedules, sends no email and needs no cloud credentials. Stop it with Control-C. Use `npm run check` to test invitations, monitoring, alert delivery behavior and role restrictions with synthetic inputs.

## Architecture

| Component | Responsibility |
| --- | --- |
| API Gateway HTTP API and web Lambda | Serve the React client and handle account, roster and finding requests. Require a valid session to return private data. |
| Bootstrap Lambda | Generate one expiring owner activation link for a trusted IAM operator. No public route. |
| DynamoDB | Store account verifiers, expiring sessions, invitation digests, rate limits, findings, run history and notification state. Use conditional transactions and point-in-time recovery. |
| Hourly monitor Lambda | Check CISA KEV with official mirror fallback, read original research feeds, record quiet checks and route changes or new coverage interruptions to SNS. |
| Hourly invitation Lambda | Deliver admin-approved invitations through an exact verified SES sender. An ambiguous handoff requires manual review. |
| CloudWatch and SNS | Retain function logs for 30 days and route function error alarms to the alert topic. Subscribers are opt-in. |

The web interface refreshes every minute while open and shows the 50 most recent runs. A viewer can read. An analyst can also review, bookmark, download CSV and prepare an email draft. Only an admin can manage users or queue invitations. Email drafts require a person to send them. The monitor never changes DNS policy or contacts indicators.

## AWS release

Read the [operator guide](docs/operations.md) before uploading anything to AWS. The AWS SAM template uses four bundled Node.js 24 functions. Build locally, package with AWS CLI v2 into a private regional S3 bucket, then review the CloudFormation change set. Set separate parameters for owner, SES sender and schedules. No GitHub push deploys a stack.

The deployment has its own accounts and data. No previous users, findings, tokens or passwords are included. The AWS app uses email and password for all users, including the owner. Configure access recovery and review MFA requirements before production use. This project has no asserted government authorization or GovCloud validation.

## What the monitor can verify

The collector matches DNS-related KEVs and extracts exact role-bearing hosts from supported Microsoft IOC tables. Other relevant research is listed for human verification. A partial check names unavailable sources and preserves the last good checkpoint. Feed rotation or a new report format may omit evidence. Read [source coverage](docs/sources.md) before relying on the results.

## Validation

- `npm test` runs offline tests for the browser API, authentication, authorization, conditional updates, delivery, collection, deduplication, notification retries, exports and infrastructure.
- `npm run build` type-checks the project and builds all four Lambda directories in `dist/`.
- `npm run check` runs the tests, build and a smoke check of the deployable handlers and web assets.
- `cfn-lint template.yaml` checks the SAM transform and AWS resource schemas. A real account is required for IAM, SES, SNS and live deployment acceptance testing.

Keep private configuration outside the source tree. Never commit a packaged template containing release bucket paths, environment files, setup links, live telemetry, credentials or generated build directories.
