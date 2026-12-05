import json

import handler
from conftest import ROOT, key_status, load_event, new_key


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
