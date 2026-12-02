# leaked-key-alarm

Emails you when someone creates an IAM access key, signs in to the console, or uses the root user in your AWS account. Also emails you if monthly spend heads past $5.

Deployed in `ap-southeast-2` (Sydney) by default, because the account it was built for is limited to that region by an organization SCP. Set `aws_region` to your own home region; everything works in any single region.

## How it works

```mermaid
flowchart LR
    subgraph AWS account - ap-southeast-2
        API[IAM / console / root activity<br/>any region] --> CT[CloudTrail trail<br/>management events, all regions]
        CT --> S3[(S3 bucket<br/>SSE-S3, 30-day expiry)]
        CT --> LG[(CloudWatch Logs group<br/>7 days)]
        LG -->|subscription filter:<br/>CreateAccessKey, ConsoleLogin, root| L
        L[Lambda notifier<br/>python3.12 arm64<br/>formats the alert] -->|Publish| SNS[SNS topic]
        L --> CW[(Lambda logs<br/>14 days)]
        B[AWS Budgets $5/month] --> MAIL
    end
    SNS --> MAIL[Your email]
```

Why CloudWatch Logs and not EventBridge: AWS sends IAM and root events to EventBridge only in `us-east-1`, which this account can't use. A multi-region trail writes *all* events, global ones included, to one log group in its home region, and the subscription filter picks out the three kinds that matter. The Lambda only runs on a match.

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
    participant SNS as SNS topic
    actor M as Your inbox

    A->>AWS: CreateAccessKey / ConsoleLogin / root action
    AWS->>CT: event recorded (any region)
    CT->>LG: delivered in ~5 min (also archived to S3)
    LG->>F: every event checked
    F-->>LG: no match: ignored
    F->>L: match: batch of matching events
    L->>L: unzip batch, format each event
    L->>SNS: Publish(subject, message)
    SNS->>M: email alert
```

| File | What it creates |
|---|---|
| `versions.tf` | Provider pins, default tags. No credentials. |
| `variables.tf` | Inputs: alert email, AWS profile, region. |
| `cloudtrail.tf` | Trail, its S3 bucket (private, TLS-only, 30-day lifecycle) and its CloudWatch Logs group. |
| `logs_filter.tf` | Subscription filter on the trail log group → Lambda. |
| `lambda.tf` / `lambda/handler.py` | Notifier function (unpacks the log batch, emails one alert per event) and its log group. |
| `sns.tf` | Alerts topic + email subscription. |
| `iam.tf` | Lambda role (`sns:Publish` on one topic + its own logs); CloudTrail role (write to its one log group). |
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
   terraform init
   terraform plan      # check the account ID in the plan is your personal one
   terraform apply
   ```

3. **Confirm two emails** AWS sends you: "AWS Notification - Subscription Confirmation" (SNS) and the Budgets one. No alarm emails arrive until the SNS one is confirmed.

## Test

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

## Limits

- **Not real-time.** CloudTrail delivers to CloudWatch Logs in about 5 minutes.
- **Root filter is broad.** Every root API call alerts; that's the point (root shouldn't be used).
- **Retries can duplicate.** If sending fails, Lambda retries the whole batch, so you may get the same alert twice.
- **Lost alerts.** Lambda retries twice over an hour, then drops the batch. CloudTrail S3 logs remain the record.
- **Email is plain text** and the SNS topic is not KMS-encrypted (the alert contents aren't secret, and a customer key costs $1/month).
- **Destroying.** `terraform destroy` fails while the bucket has logs unless `force_destroy_bucket = true`.
