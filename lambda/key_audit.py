import json
import logging
import os
from datetime import datetime, timezone

from handler import _client

logger = logging.getLogger()
logger.setLevel(logging.INFO)


def find_active_keys(allowed, now):
    iam = _client("iam")
    found = []
    for page in iam.get_paginator("list_users").paginate():
        for user in page["Users"]:
            name = user["UserName"]
            for kpage in iam.get_paginator("list_access_keys").paginate(UserName=name):
                for key in kpage["AccessKeyMetadata"]:
                    key_id = key["AccessKeyId"]
                    if key["Status"] != "Active" or not key_id.startswith("AKIA") or key_id in allowed:
                        continue
                    last = iam.get_access_key_last_used(AccessKeyId=key_id)["AccessKeyLastUsed"]
                    found.append({
                        "user": name,
                        "key_id": key_id,
                        "age_days": (now - key["CreateDate"]).days,
                        "last_used": last.get("LastUsedDate"),
                        "last_service": last.get("ServiceName"),
                        "last_region": last.get("Region"),
                    })
    return found


def root_key_present():
    return _client("iam").get_account_summary()["SummaryMap"].get("AccountAccessKeysPresent", 0) > 0


def format_report(account, keys, root_key):
    count = len(keys) + (1 if root_key else 0)
    lines = [f"Daily key check: {count} permanent key(s) found", "", f"Account: {account}", ""]
    if root_key:
        lines += ["ROOT ACCESS KEY EXISTS. Delete it: IAM > Security credentials (signed in as root).", ""]
    for k in keys:
        if k["last_used"]:
            used = f"last used {k['last_used']:%Y-%m-%d} ({k['last_service']} in {k['last_region']})"
        else:
            used = "never used"
        lines.append(f"- {k['key_id']}  user {k['user']}, {k['age_days']} days old, {used}")
    lines += [
        "",
        "Deactivate or delete keys you don't need. Add keys you keep on purpose to allowed_akia_keys.",
    ]
    return "\n".join(lines)


def lambda_handler(event, context):
    account = context.invoked_function_arn.split(":")[4]
    allowed = set(json.loads(os.environ.get("ALLOWED_AKIA_KEYS") or "[]"))
    keys = find_active_keys(allowed, datetime.now(timezone.utc))
    root_key = root_key_present()
    logger.info("active permanent keys=%d root_key=%s", len(keys), root_key)

    if not keys and not root_key:
        return {"active_keys": 0, "root_key": False, "emailed": False}

    _client("sns").publish(
        TopicArn=os.environ["TOPIC_ARN"],
        Subject=f"[AWS alarm] Daily key check: permanent keys found - {account}"[:100],
        Message=format_report(account, keys, root_key),
    )
    return {"active_keys": len(keys), "root_key": root_key, "emailed": True}
