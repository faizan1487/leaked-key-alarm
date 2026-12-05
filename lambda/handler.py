import base64
import gzip
import json
import logging
import os
from collections import Counter, OrderedDict

import boto3
from botocore.exceptions import BotoCoreError, ClientError

logger = logging.getLogger()
logger.setLevel(logging.INFO)

_clients = {}


def _client(name):
    if name not in _clients:
        _clients[name] = boto3.client(name)
    return _clients[name]


def _actor(identity):
    if identity.get("type") == "Root":
        return "ROOT ACCOUNT"
    return identity.get("arn") or identity.get("principalId") or "unknown"


def _env_list(name):
    return json.loads(os.environ.get(name) or "[]")


def _allow_list():
    return {name.lower() for name in _env_list("ALLOW_LIST")}


def _allowed_keys():
    return set(_env_list("ALLOWED_AKIA_KEYS"))


def deactivate(user, key_id):
    try:
        _client("iam").update_access_key(UserName=user, AccessKeyId=key_id, Status="Inactive")
    except (ClientError, BotoCoreError) as err:
        logger.exception("deactivate failed key=%s user=%s", key_id, user)
        code = err.response["Error"]["Code"] if isinstance(err, ClientError) else type(err).__name__
        return f"FAILED to deactivate key {key_id} for {user}: {code}"
    return f"Key {key_id} for {user} set to Inactive"


def remediate(record):
    if record.get("eventName") != "CreateAccessKey":
        return None
    if record.get("errorCode"):
        return "None: the call failed, so no key was created"

    identity = record.get("userIdentity") or {}
    requested_user = (record.get("requestParameters") or {}).get("userName")
    key = (record.get("responseElements") or {}).get("accessKey") or {}
    key_id = key.get("accessKeyId")

    if identity.get("type") == "Root" and not requested_user:
        return f"Skipped: root access key {key_id}. Delete it by hand (IAM > Security credentials)"

    user = requested_user or key.get("userName") or identity.get("userName")
    if not key_id or not user:
        return "Skipped: key ID or user name missing from the event"
    if user.lower() in _allow_list():
        return f"Skipped: {user} is on the allow-list"
    if os.environ.get("AUTO_REMEDIATE") != "true":
        return f"DRY RUN: would set key {key_id} for {user} to Inactive (auto_remediate is off)"
    return deactivate(user, key_id)


def respond_to_key_use(key_id, identity):
    if identity.get("type") == "Root":
        return f"Skipped: root access key {key_id}. Delete it by hand (IAM > Security credentials)"
    user = identity.get("userName")
    if not user:
        return "Skipped: user name missing from the event"
    if user.lower() in _allow_list():
        return f"Skipped: {user} is on the allow-list"
    if os.environ.get("AUTO_DISABLE_AKIA") != "true":
        return f"DRY RUN: would set key {key_id} for {user} to Inactive (auto_disable_akia is off)"
    return deactivate(user, key_id)


def is_v1_alert(record):
    identity = record.get("userIdentity") or {}
    if record.get("eventName") in ("CreateAccessKey", "ConsoleLogin"):
        return True
    return identity.get("type") == "Root" and record.get("eventType") != "AwsServiceEvent"


def permanent_key_id(record):
    key_id = str((record.get("userIdentity") or {}).get("accessKeyId") or "")
    return key_id if key_id.startswith("AKIA") else None


def headline(record):
    if (record.get("userIdentity") or {}).get("type") == "Root":
        return "ROOT ACCOUNT USED"
    return {
        "CreateAccessKey": "New access key created",
        "ConsoleLogin": "Console sign-in",
    }.get(record.get("eventName"), record.get("eventName", "?"))


def format_message(record, action=None):
    identity = record.get("userIdentity", {})
    name = record.get("eventName", "?")

    lines = [
        headline(record),
        "",
        f"Event:      {name}",
        f"Actor:      {_actor(identity)}",
        f"Account:    {record.get('recipientAccountId', '?')}",
        f"Region:     {record.get('awsRegion', '?')}",
        f"Source IP:  {record.get('sourceIPAddress', '?')}",
        f"Time (UTC): {record.get('eventTime', '?')}",
    ]

    if name == "ConsoleLogin":
        result = (record.get("responseElements") or {}).get("ConsoleLogin", "?")
        mfa = (record.get("additionalEventData") or {}).get("MFAUsed", "?")
        lines.append(f"Result:     {result} (MFA: {mfa})")

    if name == "CreateAccessKey":
        req = record.get("requestParameters") or {}
        key = ((record.get("responseElements") or {}).get("accessKey") or {}).get("accessKeyId", "?")
        lines.append(f"For user:   {req.get('userName', '(caller)')}")
        lines.append(f"Key ID:     {key}")

    if action:
        lines.append(f"Action:     {action}")

    if record.get("errorCode"):
        lines.append(f"Error:      {record['errorCode']}")

    ua = str(record.get("userAgent", ""))[:200]
    if ua:
        lines.append(f"User agent: {ua}")

    lines += ["", "Not you? Deactivate the key / reset credentials now and check CloudTrail."]
    return "\n".join(lines)


def _counts(values):
    return ", ".join(f"{v} x{n}" if n > 1 else v for v, n in Counter(values).most_common())


def format_key_use(key_id, records, action):
    identity = records[0].get("userIdentity") or {}
    times = sorted(r.get("eventTime", "?") for r in records)
    errors = [r["errorCode"] for r in records if r.get("errorCode")]

    lines = [
        "PERMANENT KEY USED",
        "",
        f"Key ID:     {key_id}",
        f"User:       {_actor(identity)}",
        f"Account:    {records[0].get('recipientAccountId', '?')}",
        f"Events:     {len(records)} (first {times[0]}, last {times[-1]} UTC)",
        f"Calls:      {_counts(r.get('eventName', '?') for r in records)}",
        f"Source IPs: {_counts(r.get('sourceIPAddress', '?') for r in records)}",
        f"Regions:    {_counts(r.get('awsRegion', '?') for r in records)}",
    ]
    if errors:
        lines.append(f"Errors:     {_counts(errors)}")
    lines.append(f"User agent: {str(records[0].get('userAgent', '?'))[:200]}")
    lines.append(f"Action:     {action}")
    lines += [
        "",
        "People here sign in with temporary (ASIA) credentials, so a permanent (AKIA) key in use",
        "means a long-lived key exists and someone is using it. Not you? Deactivate it now.",
    ]
    return "\n".join(lines)


def extract_records(event):
    if "awslogs" in event:
        payload = json.loads(gzip.decompress(base64.b64decode(event["awslogs"]["data"])))
        return [json.loads(e["message"]) for e in payload.get("logEvents", [])]
    return [event]


def _publish(subject, message):
    _client("sns").publish(TopicArn=os.environ["TOPIC_ARN"], Subject=subject[:100], Message=message)


def lambda_handler(event, context):
    records = extract_records(event)
    by_key = OrderedDict()
    sent = 0

    for record in records:
        key_id = permanent_key_id(record)
        if key_id:
            by_key.setdefault(key_id, []).append(record)
        if not is_v1_alert(record):
            continue
        action = remediate(record)
        logger.info("event=%s id=%s action=%s", record.get("eventName"), record.get("eventID"), action)
        _publish(
            f"[AWS alarm] {headline(record)} - {record.get('recipientAccountId', '')}",
            format_message(record, action),
        )
        sent += 1

    allowed = _allowed_keys()
    for key_id, key_records in by_key.items():
        if key_id in allowed:
            logger.info("permanent key %s is in allowed_akia_keys, %d events skipped", key_id, len(key_records))
            continue
        action = respond_to_key_use(key_id, key_records[0].get("userIdentity") or {})
        logger.info("permanent key=%s events=%d action=%s", key_id, len(key_records), action)
        _publish(
            f"[AWS alarm] PERMANENT KEY USED {key_id} - {key_records[0].get('recipientAccountId', '')}",
            format_key_use(key_id, key_records, action),
        )
        sent += 1

    return {"sent": sent}
