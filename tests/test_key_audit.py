from datetime import datetime, timezone
from types import SimpleNamespace

import key_audit
from conftest import new_key

CONTEXT = SimpleNamespace(invoked_function_arn="arn:aws:lambda:ap-southeast-2:111122223333:function:key-audit")


def run():
    return key_audit.lambda_handler({}, CONTEXT)


def test_active_key_is_reported_with_age_and_last_used(aws):
    iam, emails = aws
    key_id = new_key(iam, "alarm-test-user")

    assert run() == {"active_keys": 1, "root_key": False, "emailed": True}

    body = emails()[0]
    assert "Daily key check: 1 permanent key(s) found" in body
    assert f"- {key_id}  user alarm-test-user, 0 days old, never used" in body


def test_inactive_and_allowed_keys_are_not_reported(aws, monkeypatch):
    iam, emails = aws
    old = new_key(iam, "old-user")
    iam.update_access_key(UserName="old-user", AccessKeyId=old, Status="Inactive")
    kept = new_key(iam, "ci-deployer")
    monkeypatch.setenv("ALLOWED_AKIA_KEYS", f'["{kept}"]')

    assert run() == {"active_keys": 0, "root_key": False, "emailed": False}
    assert emails() == []


def test_root_access_key_is_flagged(aws, monkeypatch):
    iam, emails = aws
    iam.get_account_summary()
    client = key_audit._client("iam")
    monkeypatch.setattr(client, "get_account_summary", lambda: {"SummaryMap": {"AccountAccessKeysPresent": 1}})

    assert run() == {"active_keys": 0, "root_key": True, "emailed": True}
    assert "ROOT ACCESS KEY EXISTS" in emails()[0]


def test_report_formats_last_used_and_age():
    keys = [{
        "user": "bob", "key_id": "AKIA_EXAMPLE_KEY_ONE", "age_days": 412,
        "last_used": datetime(2026, 11, 30, tzinfo=timezone.utc), "last_service": "s3", "last_region": "us-east-1",
    }]

    body = key_audit.format_report("111122223333", keys, root_key=False)

    assert "- AKIA_EXAMPLE_KEY_ONE  user bob, 412 days old, last used 2026-11-30 (s3 in us-east-1)" in body
