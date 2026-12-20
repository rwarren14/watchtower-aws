# Watchtower hosted application source

This directory contains the application code from the original hosted Watchtower release, preserved for review and comparison with the standalone AWS implementation. For a working local instance, use the [root quick start](../README.md#run-in-vs-code).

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

The original app uses a Next-compatible React runtime on Cloudflare Workers, a D1 binding named DB, Drizzle, Zod and Lucide. Its original owner access relies on a trusted hosting proxy that verifies identity, strips spoofed identity headers and handles the owner sign-in route. Other members use invitation links and email credentials. The two service routes rely on external authorized job runners. Do not expose those routes behind an untrusted proxy. The [shared SVGs](../web/public/) are identical to the original assets.

The public copy derives the owner's avatar initials from the current login and takes the sender from WATCH_INVITE_SENDER with a fallback to the configured login. [Cloudflare environment types](cloudflare-env.d.ts) list names only. No project identifiers, hosting credentials, runtime state, database contents or private job configuration are shipped. This directory is excluded from the AWS Lambda bundles.

## Test original access behavior

After running `npm ci` from the repository root, run `npm run test:original`. The tests exercise the original route handlers and migrations with a simulated hosting identity and an in-memory SQLite database. They need no cloud services or delivery credentials.
