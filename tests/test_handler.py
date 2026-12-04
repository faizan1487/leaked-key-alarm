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
    key = ((record.get("responseElements") or {}).get("accessKey")) or {}
    key.update(key_overrides)
    return record


@pytest.fixture
def aws(monkeypatch):
    monkeypatch.setenv("AWS_DEFAULT_REGION", "ap-southeast-2")
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "testing")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "testing")
    monkeypatch.delenv("AWS_PROFILE", raising=False)
    monkeypatch.setenv("ALLOW_LIST", '["admin"]')
    monkeypatch.setenv("AUTO_REMEDIATE", "false")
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


def new_key(iam, user):
    iam.create_user(UserName=user)
    return iam.create_access_key(UserName=user)["AccessKey"]["AccessKeyId"]


def key_status(iam, user, key_id):
    keys = iam.list_access_keys(UserName=user)["AccessKeyMetadata"]
    return next(k["Status"] for k in keys if k["AccessKeyId"] == key_id)


def test_enabled_sets_new_key_inactive(aws, monkeypatch):
    iam, emails = aws
    monkeypatch.setenv("AUTO_REMEDIATE", "true")
    key_id = new_key(iam, "alarm-test-user")

    handler.lambda_handler(load_event("create-access-key-user.json", accessKeyId=key_id), None)

    assert key_status(iam, "alarm-test-user", key_id) == "Inactive"
    assert f"Action:     Key {key_id} for alarm-test-user set to Inactive" in emails()[0]


def test_enabled_never_deletes_the_key(aws, monkeypatch):
    iam, _ = aws
    monkeypatch.setenv("AUTO_REMEDIATE", "true")
    key_id = new_key(iam, "alarm-test-user")

    handler.lambda_handler(load_event("create-access-key-user.json", accessKeyId=key_id), None)

    keys = iam.list_access_keys(UserName="alarm-test-user")["AccessKeyMetadata"]
    assert [k["AccessKeyId"] for k in keys] == [key_id]


def test_dry_run_leaves_key_active_and_says_so(aws):
    iam, emails = aws
    key_id = new_key(iam, "alarm-test-user")

    handler.lambda_handler(load_event("create-access-key-user.json", accessKeyId=key_id), None)

    assert key_status(iam, "alarm-test-user", key_id) == "Active"
    assert "Action:     DRY RUN: would set key" in emails()[0]


def test_allow_listed_user_is_skipped_case_insensitively(aws, monkeypatch):
    iam, emails = aws
    monkeypatch.setenv("AUTO_REMEDIATE", "true")
    monkeypatch.setenv("ALLOW_LIST", '["Admin"]')
    key_id = new_key(iam, "admin")

    handler.lambda_handler(load_event("create-access-key-allow-listed.json", accessKeyId=key_id), None)

    assert key_status(iam, "admin", key_id) == "Active"
    assert "Action:     Skipped: admin is on the allow-list" in emails()[0]


def test_root_key_is_reported_not_touched(aws, monkeypatch):
    _, emails = aws
    monkeypatch.setenv("AUTO_REMEDIATE", "true")

    handler.lambda_handler(load_event("create-access-key-root.json"), None)

    body = emails()[0]
    assert "Action:     Skipped: root access key" in body
    assert "ROOT ACCOUNT USED" in body


def test_failed_create_call_takes_no_action(aws, monkeypatch):
    _, emails = aws
    monkeypatch.setenv("AUTO_REMEDIATE", "true")

    handler.lambda_handler(load_event("create-access-key-failed.json"), None)

    body = emails()[0]
    assert "Action:     None: the call failed" in body
    assert "Error:      AccessDenied" in body


def test_remediation_error_still_sends_email(aws, monkeypatch):
    iam, emails = aws
    monkeypatch.setenv("AUTO_REMEDIATE", "true")
    key_id = new_key(iam, "alarm-test-user")
    iam.delete_access_key(UserName="alarm-test-user", AccessKeyId=key_id)

    handler.lambda_handler(load_event("create-access-key-user.json", accessKeyId=key_id), None)

    assert f"Action:     FAILED to deactivate key {key_id} for alarm-test-user: NoSuchEntity" in emails()[0]


def test_other_events_have_no_action_line(aws):
    _, emails = aws
    login = {"eventName": "ConsoleLogin", "userIdentity": {"type": "IAMUser", "arn": "arn:x"}}

    handler.lambda_handler(login, None)

    assert "Action:" not in emails()[0]


def test_cloudwatch_logs_batch_sends_one_email_per_event(aws):
    _, emails = aws
    batch = json.loads((ROOT / "test-events" / "alarm-test.json").read_text())

    assert handler.lambda_handler(batch, None) == {"sent": 2}
    assert len(emails()) == 2
