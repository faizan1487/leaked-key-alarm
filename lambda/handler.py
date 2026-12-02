import base64
import gzip
import json
import logging
import os

import boto3

logger = logging.getLogger()
logger.setLevel(logging.INFO)

_sns = boto3.client("sns")


def _actor(identity):
    if identity.get("type") == "Root":
        return "ROOT ACCOUNT"
    return identity.get("arn") or identity.get("principalId") or "unknown"


def headline(record):
    if (record.get("userIdentity") or {}).get("type") == "Root":
        return "ROOT ACCOUNT USED"
    return {
        "CreateAccessKey": "New access key created",
        "ConsoleLogin": "Console sign-in",
    }.get(record.get("eventName"), record.get("eventName", "?"))


def format_message(record):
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
        logger.info("event=%s id=%s", record.get("eventName"), record.get("eventID"))
        subject = f"[AWS alarm] {headline(record)} - {record.get('recipientAccountId', '')}"[:100]
        _sns.publish(TopicArn=os.environ["TOPIC_ARN"], Subject=subject, Message=format_message(record))
    return {"sent": len(records)}
