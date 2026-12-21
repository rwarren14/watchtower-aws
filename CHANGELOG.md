# Watchtower changes

## 1.1.0 — Public Analyst registration

- Visitors can create a username and password and sign in immediately. The server assigns Analyst access and rejects role requests. Admins can disable and restore self-registered accounts.
- Public Analysts can review and bookmark findings without changing the invited team’s queue. An updated finding reopens for review and retains its bookmark.
- Self-registered Analysts can export indicators and supply a sender address for a local draft. No invitation is generated during signup.
- The [hosted source](original-site/README.md) tracks version 6 and includes the personal reviews migration and hosted access and export tests.

### Upgrading on AWS

The API uses the existing DynamoDB table and a new per-account partition for reviews. Deploy the updated template with the code so the API has the matching permissions. Public registration is off by default on AWS. Set [`AllowPublicSignup=true`](docs/operations.md#public-analyst-registration) only if the feed and history can be shared with anyone who signs up. Closing signup leaves existing accounts active.

The local preview enables signup automatically. Invited users continue to sign in with email. See the [rollback guide](docs/operations.md#rollback-recovery-and-shutdown) before downgrading an installation with public accounts.
