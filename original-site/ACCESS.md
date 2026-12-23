# Original Watchtower access

These hosted access rules explain the [reference implementation](README.md) and its tests. For the current application, see [account security and recovery](../docs/account-security.md).

Anyone with the Site URL can choose **Sign in** or **Create account**. The dashboard and its APIs require a Watchtower session. Only admins can manage the roster. An app role gives no Site editing or publishing permissions. Keep the production database and owner binding intact on each deployment. Never publish a previous release that depended on the private hosting gate while public access is enabled.

The owner uses **Sign in** with the Watchtower login email (WATCH_LOGIN) and existing Watchtower password in any browser. The server checks the password against the established owner account whose stable ID matches WATCH_OWNER_HASH. Both WATCH_LOGIN and WATCH_OWNER_EMAIL are reserved. Only WATCH_LOGIN is the app login. The original Site identity is needed only for initial password setup and legacy owner sessions. New password sessions last up to 12 hours. Signing out ends the current session. Changing the password invalidates previous sessions. Keep these settings and WATCH_PEPPER in the hosting environment. Existing active members can continue using their email and Watchtower password.

## Create a public Analyst account

Choose a username and enter a password of 15–256 characters twice. Save the credentials in a password manager. Usernames start with a letter and use 4–32 ASCII letters, numbers, underscores or hyphens. They are case-insensitive. Registration signs you in immediately. There is no linked mailbox, password reset email, invitation or ChatGPT requirement for this account.

The server creates only Analysts through public signup. It rejects role parameters and keeps public accounts at Analyst for their lifetime. Admins can disable or restore them in **Users**. Public usernames cannot occupy invited email addresses. Where the platform provides a client address, the signup limit is five attempts per address per hour, independent of the sign-in limit.

Registered Analysts can read the research feed and monitoring history, export indicators, and prepare drafts. Include only public-source material in findings and run descriptions. When preparing a draft, a username-only account supplies its own sender for that draft. Public accounts keep their review status and bookmarks separately from each other and from the invited team. Updated findings reopen for review and retain bookmarks.

## Invite a teammate

1. In Users, create a draft with the recipient's email. Viewers can read. Invited Analysts can also review and bookmark in the shared team queue, export and prepare IOC emails. Admins can also manage users.
2. Confirm the address and role, then choose **Send invite**. A separately configured delivery task can send one email for this dispatch. No hosting grant is needed.
3. The recipient opens the single-use invitation link and sets a password of at least 15 characters before the displayed expiration. The link expires seven days after creation or renewal. Subsequent sign-ins use the invited address and the chosen password.

Changing a role or disabling a member ends their sessions. The owner cannot be demoted or disabled. Administrators cannot edit their own access. Revoking, renewing or reissuing an invitation invalidates the previous link.

## Delivery

The [invitation route](app/api/invitations/route.ts) requires the hosting service credential and a separate [scope-specific proof](app/service.ts) for `invitations`. Only the delivery task may claim invitations. Keep the same-origin policy and do not change Site access.

POST action check records a heartbeat and marks interrupted sends for manual review after 30 minutes. GET returns lastCheck and up to ten queued IDs. A conditional claim returns the approved destination, role, reference, expiration and a fresh one-time token. Only its digest is saved. Use that token only in the fragment of the intended recipient's invitation link. Never expose it in output, logs, subject lines or other messages. A failed delivery clears the digest. Verify each sent or failed receipt via GET with the dispatch ID. Never automatically repeat a send with an uncertain outcome. Gmail acceptance does not confirm inbox delivery.

## Verification

From the repository root, run `npm run test:original` after `npm ci`. Access tests use SQLite with the production migrations and simulated identities. They do not send mail or contact a live service.
