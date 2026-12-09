"""perform_search("submitter", <username>) matches the task owner (info.user_id)."""

import pytest

import lib.cuckoo.common.web_utils as web_utils

USERS = {"alice": 7, "bob": 9}


@pytest.fixture
def queries(monkeypatch):
    seen = []
    monkeypatch.setattr(web_utils.repconf.mongodb, "enabled", True, raising=False)
    monkeypatch.setattr(web_utils, "_user_id_by_username", lambda name: USERS.get(name, 0))
    monkeypatch.setattr(web_utils, "mongo_find", lambda coll, query, *a, **k: seen.append(query) or [], raising=False)
    return seen


def test_unknown_username_matches_nothing(queries):
    # Must not degrade to {"info.user_id": 0/None}, which would match every ownerless task.
    assert web_utils.perform_search("submitter", "nobody", privs=True) == []
    assert queries == []


def test_admin_can_search_any_owner(queries):
    web_utils.perform_search("submitter", "bob", user_id=7, privs=True)
    assert queries == [{"info.user_id": 9}]


def test_user_can_search_own_tasks(queries, monkeypatch):
    # With TLP red hidden from public searches the owner match is kept inside the TLP $and.
    monkeypatch.setitem(web_utils.web_cfg.general, "public_searches", True)
    monkeypatch.setitem(web_utils.web_cfg.tlp, "public_red", False)
    web_utils.perform_search("submitter", "alice", user_id=7, privs=False)
    assert len(queries) == 1
    assert {"info.user_id": 7} in queries[0]["$and"]


def test_user_cannot_search_other_owners(queries):
    assert web_utils.perform_search("submitter", "bob", user_id=7, privs=False) == []
    assert queries == []


def test_anonymous_user_cannot_search_owners(queries):
    assert web_utils.perform_search("submitter", "alice", user_id=None, privs=False) == []
    assert queries == []


def test_own_search_survives_private_searches(queries, monkeypatch):
    # With public_searches off the non-staff path pins info.user_id to the searcher; same id, same result.
    monkeypatch.setitem(web_utils.web_cfg.general, "public_searches", False)
    web_utils.perform_search("submitter", "alice", user_id=7, privs=False)
    assert queries == [{"info.user_id": 7}]


def test_user_id_by_username_reads_django_users(monkeypatch):
    import django.contrib.auth as django_auth

    class _FakeQS:
        def __init__(self, uid):
            self._uid = uid

        def values_list(self, field, flat=False):
            assert field == "id" and flat is True
            return self

        def first(self):
            return self._uid

    class _FakeManager:
        def filter(self, username=None):
            return _FakeQS({"carol": 42}.get(username))

    class _FakeUser:
        objects = _FakeManager()

    monkeypatch.setattr(django_auth, "get_user_model", lambda: _FakeUser)
    assert web_utils._user_id_by_username("carol") == 42
    assert web_utils._user_id_by_username("  carol  ") == 42
    assert web_utils._user_id_by_username("nobody") == 0
    assert web_utils._user_id_by_username("") == 0
    assert web_utils._user_id_by_username("   ") == 0


def test_user_id_by_username_returns_zero_on_django_error(monkeypatch):
    import django.contrib.auth as django_auth

    monkeypatch.setattr(django_auth, "get_user_model", lambda: (_ for _ in ()).throw(RuntimeError("db unavailable")))
    assert web_utils._user_id_by_username("carol") == 0
