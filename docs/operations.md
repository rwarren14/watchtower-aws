# Operate Watchtower on AWS

Use a separate development account for the first deployment. This stack starts with an empty database. It does not import existing accounts, invitations, credentials, monitoring history, indicators or schedules. Keep the current deployment independent until you have checked the new one. Never copy production data into the repository or the artifact bucket.

## Prepare the operator environment

Use Bash in the VS Code terminal, Node.js 24.13 or later in the 24.x line, npm, AWS CLI v2, Python 3 and short-lived AWS credentials. No local SAM CLI is required. Choose a region supporting all resources in [template.yaml](../template.yaml), including the Node.js 24 Lambda runtime, HTTP APIs and SES. Verify regional service availability and security controls independently before considering a regulated or GovCloud deployment.

- Use a deployment role limited to this stack, its resources, its upload prefix and passing the required execution roles. Review IAM changes before approval. Limit direct invocation of Bootstrap to the initial trusted operator. The web, monitoring, bootstrap and invitation functions have separate execution roles.
- Use an existing private S3 bucket in the same account and region. Block public access and enable encryption. Keep release artifacts available for rollback. The bucket is outside the stack.
- Verify the exact lowercase sender **email identity** in SES in the target region. The delivery policy references this identity's ARN. [SES sandbox restrictions](https://docs.aws.amazon.com/ses/latest/dg/request-production-access.html) require verified recipients or the simulator. Obtain production access before inviting unverified recipients. SES sends invitations. User-prepared IOC email drafts remain under the operator's control.
- Owner and sender addresses appear in configuration. Do not pass passwords or tokens as parameters. Protect access to Lambda configuration, logs, DynamoDB, the deployment bucket and CloudFormation.

## Build and stage

Run from the project root. The following values are examples. Substitute the approved profile, region, existing bucket and two actual lowercase addresses locally. Confirm the account from the first command before uploading anything.

```bash
export AWS_PROFILE=watchtower-dev AWS_REGION=us-east-1 AWS_PAGER=""
STACK=watchtower-dev
BUCKET=replace-with-private-artifact-bucket
OWNER=owner@example.test
SENDER=invites@example.test
aws sts get-caller-identity
aws s3api get-bucket-location --bucket "$BUCKET"
npm ci
npm run check
```

Stop on any failed check. The build creates `dist/api`, `dist/monitor`, `dist/delivery` and `dist/bootstrap`. Inspect these directories before packaging. If installed, run `cfn-lint template.yaml`. The [package command](https://docs.aws.amazon.com/cli/latest/reference/cloudformation/package.html) uploads the four local code directories to S3 and generates a template referencing the resulting objects.

```bash
aws cloudformation package --template-file template.yaml \
  --s3-bucket "$BUCKET" --s3-prefix "$STACK/releases" \
  --output-template-file dist/packaged.yaml
aws cloudformation validate-template --template-body file://dist/packaged.yaml
```

## Review and apply a change set

The template defaults both schedules to enabled. Start with both off. The following [deploy command](https://docs.aws.amazon.com/cli/latest/reference/cloudformation/deploy.html) creates a change set for review. It does not execute the change set.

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

In CloudFormation, select this account, region, stack and newly generated change set. Review the transformed resources, IAM grants, public HTTPS endpoint, scheduled targets, table retention and any replacements. **Execute only after approval.** Wait for `CREATE_COMPLETE` or `UPDATE_COMPLETE`. Keep the packaged template and corresponding Git commit plus parameter choices for each release. Environment-specific files belong outside Git.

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

The remaining outputs are `MonitorFunction`, `DeliveryFunction`, `TableName` and `AlertTopicArn`. Confirm `AppUrl` is the intended HTTPS API URL. A signed-out browser should see the login page. Verify HTTP 401 on `/api/feed`, 403 on `/api/users`, and 404 on both `/api/monitor` and `/api/invitations`.

## Create the first owner

Run this once in a **private, trusted local terminal** with tracing, recording and screen sharing disabled. Never run it in CI. The [synchronous invocation](https://docs.aws.amazon.com/cli/latest/reference/lambda/invoke.html) returns a sensitive, single-use URL. The script checks its origin, removes its restricted temporary file, then displays the link only in this terminal.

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

Open the URL locally within 15 minutes and choose a unique password of at least 15 characters. Sign out, then sign back in with the owner email and password. Clear the link from terminal scrollback and the clipboard. If an unused link expires, repeat the invocation. Active owners cannot be reinitialized. Keep the owner address stable. There is no automatic owner password recovery or MFA. Protect the password in an approved password manager and define a recovery process before production use.

## Public Analyst registration

The AWS template defaults to `AllowPublicSignup=false`. To match the hosted signup flow, set `PUBLIC_SIGNUP=true` in the deployment example and submit a new change set with the intended schedule settings. This sets `ALLOW_PUBLIC_SIGNUP=true` for the API. Preserve the chosen value on subsequent deployments. The local preview enables signup independently.

**Check the audience first.** Anyone can then create an account, see the findings and monitor history, and export indicators. Use only material appropriate for that audience. Keep private telemetry out of the feed. Monitor account growth, throttles, read volume and costs.

- A username starts with an ASCII letter and contains 4–32 letters, digits, underscores or hyphens. It is case-insensitive. Choose a unique 15–256 character password and save it securely. Registration signs the user in immediately. It requires no invitation, mailbox or ChatGPT account and provides no email password reset.
- Every public account is permanently an Analyst. The app offers no way to request admin privileges. Admins can disable or restore the account in **Users**. Disabling signup alone leaves existing logins and sessions active.
- The API stores personal status and bookmarks in the existing DynamoDB table under `P#<handle>`. Invited members retain the shared team queue. Updated findings return to **New** while keeping bookmarks. Self-registered Analysts can supply a sender for a local email draft. Signup queues no SES mail.

In development, test with separate browser profiles for the owner and two public Analysts. On a populated feed, save and review a finding in one Analyst profile. Confirm the other Analyst and owner see no change. Verify the new Analyst cannot open **Users**. Disable that account as the owner, confirm the previous session loses access, then restore it and verify a fresh sign-in is required. Set `PUBLIC_SIGNUP=false` and redeploy to verify that existing accounts can sign in while new registrations are closed.

## Enable and verify routine operation

1. Optionally create an [SNS subscription](https://docs.aws.amazon.com/sns/latest/dg/sns-email-notifications.html) on `AlertTopicArn` for an authorized endpoint. An email subscription sends a confirmation request. Have the recipient confirm it. Without subscriptions the dashboard still updates, but notices have no subscribers. Treat SNS delivery as at least once and deduplicate monitor notices by run ID.
2. Set `MONITORING=true` and, when SES is ready, `DELIVERY=true`. Repeat the deploy command and approve the new change set. Each rule runs at a one-hour interval. Disabling a rule stops future scheduled invocations. It does not cancel work in flight or restrict IAM-authorized direct invocations.
3. Verify **Monitor history** after the first hourly cycle. The initial findings establish a baseline. A new coverage failure can still generate a notice. Check feed availability, catalog version, last complete run and any research leads against [source coverage](sources.md). Investigate stale results even when no Lambda alarm fires.
4. In **Users**, confirm the delivery heartbeat. With explicit authorization, test a single invitation to a controlled mailbox. Creating a draft does not authorize mail. **Send invite** queues one dispatch. Check role enforcement and expiry. If delivery is uncertain, inspect delivery evidence before an admin issues a fresh link. Never replay a possibly successful dispatch automatically.

Review Lambda invocation, error, throttle and duration metrics, API Gateway 5xx responses, DynamoDB throttling, SES bounces and SNS delivery failures. The four Lambda error alarms publish to the topic. Application-level partial runs are tracked separately. The four CloudWatch log groups retain entries for 30 days while deployed. Avoid recording request bodies, cookies, activation links, raw credentials or sensitive findings. Estimate cost for API requests, function duration and memory, table reads and writes, storage, point-in-time recovery, S3, monitoring, outbound messages and data transfer in the [AWS Pricing Calculator](https://calculator.aws/). Set an account budget before enabling routine operation.

## Rollback, recovery and shutdown

- **Bad release.** Review stack events and let CloudFormation finish any automatic rollback. Prefer a forward fix that preserves review isolation. An application rollback leaves stored records intact.
- **Downgrade before 1.1.0.** Older handlers lack the personal review boundary. Before switching versions, restrict traffic and turn off signup. Use the current admin interface to disable every self-registered account, invalidating its sessions. Confirm that old sessions and fresh logins fail. Review the target version against an isolated copy of the roster and review data before restoring traffic. Keep these accounts disabled until a compatible version is running.
- **Data recovery.** Suspend schedules, restrict access and quiesce writes. If the retained table is intact, preserve its name and ARN. For corruption, [restore to a new table](https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/PointInTimeRecovery.Tutorial.html) at a verified healthy timestamp. Validate in isolation. Recheck encryption, TTL on `ttl`, backups, role permissions and account state. Invalidate restored sessions and activation grants, reconcile disabled users, password changes, queued mail and pending SNS notices before reconnecting. Plan a reviewed CloudFormation import or a template change to bind all four functions and policies to the correct table. The supplied template creates its own table and cannot adopt a restored one by changing an output. Recheck access and history before reenabling schedules.
- **Shutdown.** Disable both rules, wait for active work to finish, record `TableName`, and preserve required backups, logs and release artifacts. After separate approval delete the stack through CloudFormation. `Records` is retained on deletion or replacement. A fresh deployment creates a fresh table. Retained tables, backups, uploaded code, external subscriptions and the preexisting artifact bucket require separate review and may continue to incur costs.
