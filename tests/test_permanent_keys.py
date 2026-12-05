import copy

import handler
from conftest import key_status, load_event, new_key


def akia_records():
    return load_event("akia-use-records.json")


def use_of(key_id, user, name="GetCallerIdentity"):
    record = copy.deepcopy(akia_records()[0])
    record["eventName"] = name
    record["userIdentity"].update(accessKeyId=key_id, userName=user, arn=f"arn:aws:iam::111122223333:user/{user}")
    return record


def by_key(bodies):
    return {line.split()[-1]: body for body in bodies for line in body.splitlines() if line.startswith("Key ID:")}


def test_batch_sends_one_email_per_key(aws):
    _, emails = aws

    assert handler.lambda_handler(load_event("akia-use-batch.json"), None) == {"sent": 2}

    bodies = by_key(emails())
    assert set(bodies) == {"AKIA_EXAMPLE_KEY_ONE", "AKIA_EXAMPLE_KEY_TWO"}
    one = bodies["AKIA_EXAMPLE_KEY_ONE"]
    assert one.startswith("PERMANENT KEY USED")
    assert "Events:     3 " in one
    assert "Calls:      GetCallerIdentity x2, ListBuckets" in one
    assert "Source IPs: 203.0.113.10 x2, 198.51.100.7" in one
    assert "Errors:     AccessDenied" in one
    assert "User:       arn:aws:iam::111122223333:user/alarm-test-user" in one


def test_allowed_key_is_not_alerted(aws, monkeypatch):
    _, emails = aws
    monkeypatch.setenv("ALLOWED_AKIA_KEYS", '["AKIA_EXAMPLE_KEY_TWO"]')

    assert handler.lambda_handler(load_event("akia-use-batch.json"), None) == {"sent": 1}

    assert set(by_key(emails())) == {"AKIA_EXAMPLE_KEY_ONE"}


def test_dry_run_leaves_used_key_active(aws):
    iam, emails = aws
    key_id = new_key(iam, "alarm-test-user")

    handler.lambda_handler(use_of(key_id, "alarm-test-user"), None)

    assert key_status(iam, "alarm-test-user", key_id) == "Active"
    assert "Action:     DRY RUN: would set key" in emails()[0]


def test_auto_disable_sets_used_key_inactive(aws, monkeypatch):
    iam, emails = aws
    monkeypatch.setenv("AUTO_DISABLE_AKIA", "true")
    key_id = new_key(iam, "alarm-test-user")

    handler.lambda_handler(use_of(key_id, "alarm-test-user"), None)

    assert key_status(iam, "alarm-test-user", key_id) == "Inactive"
    assert f"Action:     Key {key_id} for alarm-test-user set to Inactive" in emails()[0]


def test_auto_disable_skips_allow_listed_user(aws, monkeypatch):
    iam, emails = aws
    monkeypatch.setenv("AUTO_DISABLE_AKIA", "true")
    key_id = new_key(iam, "admin")

    handler.lambda_handler(use_of(key_id, "admin"), None)

    assert key_status(iam, "admin", key_id) == "Active"
    assert "Action:     Skipped: admin is on the allow-list" in emails()[0]


def test_root_key_use_sends_root_alert_and_key_alert(aws, monkeypatch):
    _, emails = aws
    monkeypatch.setenv("AUTO_DISABLE_AKIA", "true")

    assert handler.lambda_handler(load_event("akia-root-key-use.json"), None) == {"sent": 2}

    bodies = emails()
    assert any(b.startswith("ROOT ACCOUNT USED") for b in bodies)
    key_mail = by_key(bodies)["AKIA_EXAMPLE_ROOT_KEY"]
    assert "Action:     Skipped: root access key AKIA_EXAMPLE_ROOT_KEY. Delete it by hand" in key_mail


def test_temporary_asia_credentials_are_not_alerted(aws):
    _, emails = aws
    record = use_of("ASIA_EXAMPLE_TEMP_KEY", "someone")

    assert handler.lambda_handler(record, None) == {"sent": 0}
    assert emails() == []


def test_new_key_made_with_permanent_key_sends_both_alerts(aws):
    _, emails = aws
    record = load_event("create-access-key-user.json")
    record["userIdentity"] = {"type": "IAMUser", "userName": "bob", "arn": "arn:x:user/bob", "accessKeyId": "AKIA_EXAMPLE_KEY_ONE"}

    assert handler.lambda_handler(record, None) == {"sent": 2}

    heads = sorted(b.splitlines()[0] for b in emails())
    assert heads == ["New access key created", "PERMANENT KEY USED"]
