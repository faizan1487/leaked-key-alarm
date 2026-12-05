import json
import sys
from pathlib import Path

import boto3
import pytest
from moto import mock_aws

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "lambda"))

import handler  # noqa: E402


def load_event(name, **key_overrides):
    record = json.loads((ROOT / "test-events" / name).read_text())
    if isinstance(record, dict):
        key = ((record.get("responseElements") or {}).get("accessKey")) or {}
        key.update(key_overrides)
    return record


def new_key(iam, user):
    iam.create_user(UserName=user)
    return iam.create_access_key(UserName=user)["AccessKey"]["AccessKeyId"]


def key_status(iam, user, key_id):
    keys = iam.list_access_keys(UserName=user)["AccessKeyMetadata"]
    return next(k["Status"] for k in keys if k["AccessKeyId"] == key_id)


@pytest.fixture
def aws(monkeypatch):
    monkeypatch.setenv("AWS_DEFAULT_REGION", "ap-southeast-2")
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "testing")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "testing")
    monkeypatch.delenv("AWS_PROFILE", raising=False)
    monkeypatch.setenv("ALLOW_LIST", '["admin"]')
    monkeypatch.setenv("AUTO_REMEDIATE", "false")
    monkeypatch.setenv("AUTO_DISABLE_AKIA", "false")
    monkeypatch.setenv("ALLOWED_AKIA_KEYS", "[]")
    with mock_aws():
        handler._clients.clear()
        sns = boto3.client("sns")
        sqs = boto3.client("sqs")
        topic = sns.create_topic(Name="alerts")["TopicArn"]
        queue = sqs.create_queue(QueueName="inbox")["QueueUrl"]
        queue_arn = sqs.get_queue_attributes(QueueUrl=queue, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
        sns.subscribe(TopicArn=topic, Protocol="sqs", Endpoint=queue_arn, Attributes={"RawMessageDelivery": "true"})
        monkeypatch.setenv("TOPIC_ARN", topic)

        def emails():
            msgs = sqs.receive_message(QueueUrl=queue, MaxNumberOfMessages=10).get("Messages", [])
            return [m["Body"] for m in msgs]

        yield boto3.client("iam"), emails
    handler._clients.clear()
