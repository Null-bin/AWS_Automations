import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from s3_scanner import PAB_KEYS, classify, effective_pab  # noqa: E402

ALL_ON = dict.fromkeys(PAB_KEYS, True)
ALL_OFF = dict.fromkeys(PAB_KEYS, False)
ALL_USERS = {"Grantee": {"URI": "http://acs.amazonaws.com/groups/global/AllUsers"}, "Permission": "READ"}


def test_fully_blocked_is_ok():
    assert classify(ALL_ON, False, [])[0] == "OK"


def test_incomplete_pab_without_exposure_is_at_risk_not_public():
    status, reasons = classify(ALL_OFF, False, [])
    assert status == "EM_RISCO"
    assert "Block Public Access incompleto" in reasons[0]


def test_public_acl_is_public():
    status, reasons = classify(ALL_OFF, False, [ALL_USERS])
    assert status == "PUBLICO"
    assert any("AllUsers" in r for r in reasons)


def test_public_acl_neutralized_by_ignore_public_acls():
    pab = {**ALL_OFF, "IgnorePublicAcls": True}
    assert classify(pab, False, [ALL_USERS])[0] == "EM_RISCO"


def test_public_policy_is_public():
    assert classify(ALL_OFF, True, [])[0] == "PUBLICO"


def test_account_level_pab_counts():
    assert effective_pab(None, ALL_ON) == ALL_ON
    assert effective_pab({"BlockPublicAcls": True}, None)["BlockPublicAcls"] is True
