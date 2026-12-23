# Original Watchtower source

This directory preserves hosted Watchtower version 8 for source comparison and offline regression tests. The [root Apache License 2.0](../LICENSE) covers project-owned code here. See the [third-party notices](../THIRD_PARTY_NOTICES).

The hosted app uses a trusted identity proxy for first-time owner setup and legacy sessions. Once set up, the owner can sign in with the Watchtower email and password from a new browser. This offline reference omits the proxy adapter. Its identity function always returns null. The tests supply simulated identities in memory. Use the [root quick start](../README.md#run-in-vs-code) for development and the [current operations guide](../docs/operations.md) for deployment.

## Public signup and team access

Hosted Watchtower lets visitors create a username and sign in immediately as an Analyst. The server rejects role requests. Self-registered Analysts see the same research as the invited team and keep their own bookmarks and review status. Admins can disable or restore these accounts. See [hosted account access](ACCESS.md) for the full rules.

The [personal reviews migration](drizzle/0004_personal_reviews.sql) adds a D1 table keyed by user and finding. Existing invited accounts retain the shared review queue. AWS uses DynamoDB for reviews and controls new registrations with `ALLOW_PUBLIC_SIGNUP`. The AWS owner uses a one-time bootstrap link.

| Area | Original implementation | AWS implementation |
| --- | --- | --- |
| Dashboard and sign-in | [app/page.tsx](app/page.tsx) | [web/page.tsx](../web/page.tsx) |
| User administration | [app/Users.tsx](app/Users.tsx) and [users route](app/api/users/route.ts) | [web/Users.tsx](../web/Users.tsx) and [identity service](../src/identity.ts) |
| Sessions and activation | [account route](app/api/account/route.ts), [member access](app/member-access.ts) and [server](app/server.ts) | [identity service](../src/identity.ts) and [owner bootstrap](../src/bootstrap.ts) |
| Findings and review | [feed route](app/api/feed/route.ts) | [web API](../src/api.ts) |
| Monitoring | [monitor route](app/api/monitor/route.ts) | [collector](../src/collector.ts) and [hourly worker](../src/monitor.ts) |
| Invitation dispatch | [invitation route](app/api/invitations/route.ts) | [SES delivery worker](../src/delivery.ts) |
| IOC exports | [mail and CSV](app/ioc-mail.ts) | [mail and CSV](../web/ioc-mail.ts) |
| Storage | [D1 schema](db/schema.ts) and [SQL migrations](drizzle/) | [DynamoDB adapter](../src/store.ts) |

## Host dependencies

The hosted app uses a Next-compatible React runtime on Cloudflare Workers, a D1 binding named DB, Drizzle, Zod and Lucide. During setup the hosting proxy verifies identity and strips spoofed identity headers. The server checks the established owner binding for each password session. Invited members sign in with their email and password after accepting the invitation. Public accounts use a username and password. The two service routes rely on external authorized job runners. Do not expose those routes behind an untrusted proxy. The [shared SVGs](../web/public/) are identical to the original assets.

The public copy derives the owner's avatar initials from the current login and takes the sender from WATCH_INVITE_SENDER with a fallback to the configured login. [Cloudflare environment types](cloudflare-env.d.ts) list names only. No project identifiers, hosting credentials, runtime state, database contents or private job configuration are shipped. This directory is excluded from the AWS Lambda bundles.

The dashboard and exports omit private monitor notes, including notes on older records. Stored revisions, review status and bookmarks are preserved.

## Test the hosted source

After running `npm ci` from the repository root, run `npm run test:original`. The tests exercise the route handlers, SQL migrations, personal reviews and IOC draft generation using simulated identities and an in-memory SQLite database. They need no cloud services or delivery credentials.
