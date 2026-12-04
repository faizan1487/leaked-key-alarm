import base64
import gzip
import json
import logging
import os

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


def _allow_list():
    return {name.lower() for name in json.loads(os.environ.get("ALLOW_LIST") or "[]")}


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

    try:
        _client("iam").update_access_key(UserName=user, AccessKeyId=key_id, Status="Inactive")
    except (ClientError, BotoCoreError) as err:
        logger.exception("deactivate failed key=%s user=%s", key_id, user)
        code = err.response["Error"]["Code"] if isinstance(err, ClientError) else type(err).__name__
        return f"FAILED to deactivate key {key_id} for {user}: {code}"
    return f"Key {key_id} for {user} set to Inactive"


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


def extract_records(event):
    if "awslogs" in event:
        payload = json.loads(gzip.decompress(base64.b64decode(event["awslogs"]["data"])))
        return [json.loads(e["message"]) for e in payload.get("logEvents", [])]
    return [event]


def lambda_handler(event, context):
    records = extract_records(event)
    for record in records:
        action = remediate(record)
        logger.info("event=%s id=%s action=%s", record.get("eventName"), record.get("eventID"), action)
        subject = f"[AWS alarm] {headline(record)} - {record.get('recipientAccountId', '')}"[:100]
        _client("sns").publish(
            TopicArn=os.environ["TOPIC_ARN"], Subject=subject, Message=format_message(record, action)
        )
    return {"sent": len(records)}
