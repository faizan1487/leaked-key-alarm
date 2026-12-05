# leaked-key-alarm

Emails you when someone creates an IAM access key, signs in to the console, or uses the root user in your AWS account. Also emails you if monthly spend heads past $5.

**v2: auto-remediation.** When a new access key is created for an IAM user, the Lambda can set it to **Inactive** within minutes. It never deletes keys. It is off by default (dry run), and the email always says what it did.

**v3: permanent keys.** Emails you when any permanent (`AKIA…`) access key is *used*, can switch that key off, and checks every day that no permanent keys exist at all.

Deployed in `ap-southeast-2` (Sydney) by default, because the account it was built for is limited to that region by an organization SCP. Set `aws_region` to your own home region; everything works in any single region.

## How it works

```mermaid
flowchart LR
    subgraph AWS account - ap-southeast-2
        API[IAM / console / root activity<br/>any region] --> CT[CloudTrail trail<br/>management events, all regions]
        CT --> S3[(S3 bucket<br/>SSE-S3, 30-day expiry)]
        CT --> LG[(CloudWatch Logs group<br/>7 days)]
        LG -->|subscription filter:<br/>CreateAccessKey, ConsoleLogin, root,<br/>any AKIA key use| L
        L[Lambda notifier<br/>python3.12 arm64<br/>formats the alert] -->|Publish| SNS[SNS topic]
        L -.->|new IAM user key: auto_remediate = true<br/>AKIA key used: auto_disable_akia = true| IAM[IAM UpdateAccessKey<br/>→ Inactive]
        L --> CW[(Lambda logs<br/>14 days)]
        B[AWS Budgets $5/month] --> MAIL
        SCH[EventBridge Scheduler<br/>daily] --> AUD[key-audit Lambda<br/>read-only IAM] -->|Publish if AKIA keys exist| SNS
    end
    SNS --> MAIL[Your email]
```

Why CloudWatch Logs and not EventBridge: AWS sends IAM and root events to EventBridge only in `us-east-1`, which this account can't use. A multi-region trail writes *all* events, global ones included, to one log group in its home region, and the subscription filter picks out the three kinds that matter. The Lambda only runs on a match.

### Auto-remediation (v2)

For every successful `CreateAccessKey`, the Lambda decides one action and puts it on the email's `Action:` line:

| Case | Action line |
|---|---|
| `auto_remediate = false` (default) | `DRY RUN: would set key AKIA… for bob to Inactive` |
| `auto_remediate = true` | `Key AKIA… for bob set to Inactive` |
| Key owner is in `allow_list` | `Skipped: admin is on the allow-list` |
| Root created a root key | `Skipped: root access key …. Delete it by hand` (a role can't manage root keys) |
| The `CreateAccessKey` call itself failed | `None: the call failed, so no key was created` |
| Deactivating failed (key already deleted, permission error…) | `FAILED to deactivate key … : NoSuchEntity` (the email is still sent) |

`allow_list` matches the **key's owner**, case-insensitively. If your allow-listed admin creates a key *for someone else*, that key is still deactivated.

**Permissions (least privilege).** Only when `auto_remediate = true`, the Lambda role gets one extra action:

- `Allow iam:UpdateAccessKey` on `arn:aws:iam::<account>:user/*`: IAM users only, in this account only. No delete, no create, no read.
- `Deny iam:UpdateAccessKey` on every `allow_list` user (with or without an IAM path). An explicit deny always wins, so a bug in the code still can't touch your admin user.
- With `auto_remediate = false`, the role has no IAM permissions at all.

IAM can't restrict `UpdateAccessKey` to "only set Inactive", so the code is what makes it only ever send `Status="Inactive"`; a unit test checks that.

### Permanent keys (v3): detect, respond, prevent

**Why AKIA matters.** Every AWS request is signed by an access key, and CloudTrail records its ID in `userIdentity.accessKeyId`:

- `ASIA…` = **temporary** credentials: console sessions, `aws login`, SSO, IAM roles (Lambda, EC2). They expire on their own within hours. Seeing them is normal.
- `AKIA…` = **permanent** keys of an IAM user (or root). They work until someone deletes them, so a leaked one stays useful to an attacker indefinitely. In an account where people sign in with temporary credentials, *any* AKIA use means a long-lived key exists and is being used.

v2 only catches someone *creating* a key. v3 catches a key that already leaked and is simply being used.

| | What | How | Setting |
|---|---|---|---|
| **Detect** | Email "PERMANENT KEY USED" when any AKIA key makes a call | Same subscription filter, one extra condition: `$.userIdentity.accessKeyId = "AKIA*"`. The Lambda groups events **per key per batch**, so 200 calls become one email listing calls, IPs, regions and errors. | `allowed_akia_keys` = keys you keep on purpose (skipped) |
| **Respond** | Set the used key to Inactive | The same `deactivate` code as v2, the same `allow_list` Deny. Root keys are reported, not touched. | `auto_disable_akia` (default `false` = dry run) |
| **Prevent** | Daily email if any Active AKIA key exists | `key-audit` Lambda, run by EventBridge Scheduler, lists every IAM user's keys (with age and last-used date) and checks `AccountAccessKeysPresent` for a **root** key. No email when the account is clean. | `key_audit_schedule` (default 04:00 UTC) |

**Why one combined filter.** A log group allows at most **2** subscription filters. Extending the one filter keeps a single path into the Lambda and leaves the second slot free.

**Permissions.**
- Notifier: `iam:UpdateAccessKey` on `user/*` only when `auto_remediate` **or** `auto_disable_akia` is on, plus the explicit Deny on `allow_list` users.
- Key audit (separate role): `iam:ListUsers`, `iam:GetAccountSummary` (these two don't support resource scoping, so `*`), `iam:ListAccessKeys` and `iam:GetAccessKeyLastUsed` on `user/*`, `sns:Publish` on the topic, its own logs. Read-only: it cannot change a key.
- Scheduler role: `lambda:InvokeFunction` on the key-audit function only.

**Duplicate emails across batches (not built).** Grouping works within one Lambda batch; a key used over several minutes can arrive in several batches and send several emails. A cheap fix: a DynamoDB table keyed by key ID with a 1-hour TTL. Before emailing, the Lambda does a conditional `PutItem` (`attribute_not_exists`) and skips the email if the item already exists. Free tier, about 10 lines of code, one more IAM permission.

### Daily key check, step by step

```mermaid
sequenceDiagram
    autonumber
    participant S as EventBridge Scheduler
    participant K as key-audit Lambda
    participant IAM as IAM (read-only)
    participant SNS as SNS topic
    actor M as Your inbox

    S->>K: every day 04:00 UTC
    K->>IAM: ListUsers, ListAccessKeys, GetAccessKeyLastUsed
    K->>IAM: GetAccountSummary (root key present?)
    alt Active AKIA key not in allowed_akia_keys, or root key
        K->>SNS: Publish(report: key, user, age, last used)
        SNS->>M: email
    else account clean
        K-->>K: no email
    end
```

### One alert, step by step

```mermaid
sequenceDiagram
    autonumber
    actor A as You / attacker
    participant AWS as AWS API
    participant CT as CloudTrail
    participant LG as CloudWatch Logs
    participant F as Subscription filter
    participant L as Lambda
    participant IAM as IAM
    participant SNS as SNS topic
    actor M as Your inbox

    A->>AWS: CreateAccessKey / ConsoleLogin / root action / any call with an AKIA key
    AWS->>CT: event recorded (any region)
    CT->>LG: delivered in ~2–10 min (also archived to S3)
    LG->>F: every event checked
    F-->>LG: no match: ignored
    F->>L: match: batch of matching events
    L->>L: unzip batch; one alert per v1 event, one alert per AKIA key
    opt auto_remediate / auto_disable_akia is on (not allow-listed, not root)
        L->>IAM: UpdateAccessKey(Status=Inactive)
    end
    L->>SNS: Publish(subject, message with Action line)
    SNS->>M: email alert
```

| File | What it creates |
|---|---|
| `versions.tf` | Provider pins, default tags. No credentials. |
| `variables.tf` | Inputs: alert email, AWS profile, region. |
| `cloudtrail.tf` | Trail, its S3 bucket (private, TLS-only, 30-day lifecycle) and its CloudWatch Logs group. |
| `logs_filter.tf` | Subscription filter on the trail log group → Lambda (v1 events + any AKIA key use). |
| `audit.tf` / `lambda/key_audit.py` | Daily permanent-key check: read-only Lambda, its role, EventBridge Scheduler and its invoke-only role. |
| `lambda.tf` / `lambda/handler.py` | Notifier function (unpacks the log batch, deactivates new IAM user keys if enabled, emails one alert per event) and its log group. |
| `sns.tf` | Alerts topic + email subscription. |
| `iam.tf` | Lambda role (`sns:Publish` on one topic + its own logs, plus `iam:UpdateAccessKey` on IAM users only when `auto_remediate` is on); CloudTrail role (write to its one log group). |
| `tests/` | Unit tests for the Lambda (pytest + moto, which fakes IAM and SNS locally). |
| `budget.tf` | $5 monthly cost budget, email at 80% actual / 100% forecast. |

## Setup

1. **Log the CLI in** to your personal account under its own profile, so office profiles are never used:

   ```sh
   aws login --profile personal
   ```

   Terraform's AWS provider (v5) can't read `aws login` sessions directly, so add a wrapper profile to `~/.aws/config` once:

   ```ini
   [profile personal-tf]
   credential_process = aws configure export-credentials --profile personal --format process
   region = ap-southeast-2
   ```

2. **Configure and apply.**

   ```sh
   cp terraform.tfvars.example terraform.tfvars   # set alert_email; aws_profile = "personal-tf"
                                                  # optional: auto_remediate, allow_list
   terraform init
   terraform plan      # check the account ID in the plan is your personal one
   terraform apply
   ```

3. **Confirm two emails** AWS sends you: "AWS Notification - Subscription Confirmation" (SNS) and the Budgets one. No alarm emails arrive until the SNS one is confirmed.

## Test

### Unit tests (no AWS account needed)

```sh
python3 -m venv .venv && .venv/bin/pip install -r requirements-dev.txt
.venv/bin/pytest -q tests
```

They check: real mode sets the key Inactive and never deletes it, dry run leaves it Active, allow-listed and root keys are skipped, a failed call takes no action, a remediation error still sends the email, and a CloudWatch Logs batch sends one email per event.

### Lambda with fake events

Fake events never touch a real key: in dry run the email says `DRY RUN`, and with `auto_remediate = true` the fake key ID doesn't exist, so the email says `FAILED`.

```sh
aws lambda invoke --profile personal-tf --region ap-southeast-2 \
  --function-name leaked-key-alarm-notifier \
  --cli-binary-format raw-in-base64-out \
  --payload file://test-events/create-access-key-user.json /dev/stdout
```

Other events in `test-events/`: `create-access-key-allow-listed.json`, `create-access-key-root.json`, `create-access-key-failed.json`.

### Safe end-to-end test of auto-remediation

Use a throwaway user that nothing depends on:

1. Apply with `auto_remediate = false`. Then:

   ```sh
   aws iam create-user --user-name alarm-test-user --profile personal-tf
   aws iam create-access-key --user-name alarm-test-user --profile personal-tf
   ```

   Within about 5–10 minutes you get an email with `Action: DRY RUN …`, and the key is still Active.
2. Set `auto_remediate = true`, run `terraform apply`, and create a second key for the same user. The email says `set to Inactive`. Check it:

   ```sh
   aws iam list-access-keys --user-name alarm-test-user --profile personal-tf
   ```

3. Clean up: delete each key (`aws iam delete-access-key --user-name alarm-test-user --access-key-id <id>`), then the user (`aws iam delete-user --user-name alarm-test-user`).

### Safe test of permanent-key detection, response and the daily check (v3)

Use the throwaway `alarm-test-user` (no permissions, nothing depends on it). Keep `auto_remediate = false` during this test, or v2 disables the new key before you can use it.

1. **Prevent.** Run the daily check by hand:

   ```sh
   aws lambda invoke --profile personal-tf --region ap-southeast-2 \
     --function-name leaked-key-alarm-key-audit /dev/stdout
   ```

   It prints `"active_keys": N` and emails each Active key of the test user with its age and last-used date.
2. **Detect.** Create a key and store it in a temporary profile. `aws configure` prompts for the key, so the secret never appears in your shell history; don't paste it anywhere else:

   ```sh
   aws iam create-access-key --user-name alarm-test-user --profile personal-tf
   aws configure --profile alarm-test          # paste key ID + secret, region us-east-1
   aws sts get-caller-identity --profile alarm-test
   ```

   `GetCallerIdentity` needs no permissions, so it succeeds and is logged. Within about 5–10 minutes you get "PERMANENT KEY USED" with that key ID.
3. **Respond.** Set `auto_disable_akia = true`, `terraform apply`, run `aws sts get-caller-identity --profile alarm-test` again. The email says `set to Inactive`, and a third call fails with `InvalidClientTokenId`.
4. **Clean up.** Delete each key (`aws iam delete-access-key --user-name alarm-test-user --access-key-id <id> --profile personal-tf`), the user (`aws iam delete-user --user-name alarm-test-user --profile personal-tf`), and the `[alarm-test]` entries in `~/.aws/credentials` and `~/.aws/config`. Run step 1 again: no email means the account is clean.

Fake-event versions that touch no real key: `test-events/akia-use-batch.json` (5 calls by 2 keys → 2 emails) and `test-events/akia-root-key-use.json`.

### Older alert test

Send two fake events (an access key and a root sign-in) through the Lambda:

```sh
aws lambda invoke --profile personal-tf --region ap-southeast-2 \
  --function-name leaked-key-alarm-notifier \
  --cli-binary-format raw-in-base64-out \
  --payload file://test-events/alarm-test.json /dev/stdout
```

End-to-end: sign out of the console and back in. An email should arrive within about 5–10 minutes.

## Cost (approximate, low-activity personal account)

| Item | Cost |
|---|---|
| CloudTrail, first copy of management events | Free |
| CloudWatch Logs (trail copy, 7 days) | Cents per month (ingestion ~$0.50–0.70/GB; 5 GB/month free tier) |
| S3 storage (30 days of logs) | Cents per month |
| Lambda (runs only on matches, 128 MB arm64) | Free tier |
| SNS email (first 1,000/month) | Free |
| AWS Budgets (first 2) | Free |
| Auto-remediation (one IAM API call per new key) | Free (IAM has no charge) |
| Permanent-key alerts (Lambda runs only when an AKIA key is used) | Free tier |
| Daily key check (~30 Lambda runs + ~30 Scheduler runs/month) | Free tier (Scheduler: 14M free/month) |

## Limits

- **Not real-time.** CloudTrail delivers to CloudWatch Logs in about 5 minutes.
- **Root filter is broad.** Every root API call alerts; that's the point (root shouldn't be used).
- **Retries can duplicate.** If sending fails, Lambda retries the whole batch, so you may get the same alert twice.
- **Lost alerts.** Lambda retries twice over an hour, then drops the batch. CloudTrail S3 logs remain the record.
- **Remediation is after the fact.** A leaked key can be used for about 5–10 minutes before the alarm acts. It limits the damage; it doesn't prevent it.
- **Remediation can be undone.** Anyone with IAM admin rights can set the key Active again or create another one. You still get an email for each new key.
- **Only new IAM user keys.** Root keys, keys that existed before, and temporary credentials (roles, SSO) are not deactivated. Root keys are reported for you to delete by hand.
- **Data events are invisible.** The trail records management events only. A leaked key used *only* for data calls (for example `s3:GetObject` on a bucket it can read) produces no event and no alert. Enabling S3 data events costs money per event.
- **`allowed_akia_keys` is enforced in code, not IAM.** IAM can't scope `UpdateAccessKey` by key ID, only by user. For a guarantee, put the key's user in `allow_list`, which also gets an IAM Deny.
- **Auto-disable can break a real app.** A legitimate key that isn't in `allowed_akia_keys` stops working the moment it is used. That's why `auto_disable_akia` defaults to off.
- **Possible duplicate emails** for one key across batches (see the DynamoDB suggestion above).
- **Daily check is daily.** A key created and leaked between checks is still caught by detection when it's used.
- **Email is plain text** and the SNS topic is not KMS-encrypted (the alert contents aren't secret, and a customer key costs $1/month).
- **Destroying.** `terraform destroy` fails while the bucket has logs unless `force_destroy_bucket = true`.
