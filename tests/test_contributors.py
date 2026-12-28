"""Contributor tokens: what the Nutrition API and the Food Dataset site get instead of a key."""

import re
from datetime import timedelta

import pytest
import sqlalchemy as sa
from fastapi.testclient import TestClient

from app import contributor_admin
from app.models import Account, ContributorToken, utcnow
from tests.conftest import ADMIN_TOKEN, auth, record_body
from tests.test_accounts import AUTH_HASH, make_client, register
from tests.test_passphrase import change

SECRET = "contributor-secret-for-tests"


@pytest.fixture
def server() -> TestClient:
    return make_client(contributor_secret=SECRET)


def session(client: TestClient, username: str = "alice") -> dict:
    resp = register(client, username)
    assert resp.status_code == 201
    return resp.json()


def mint(client: TestClient, api_key: str, audience: str = "api.example.org") -> str:
    resp = client.post("/v1/contributor-tokens", headers=auth(api_key), json={"audience": audience})
    assert resp.status_code == 201, resp.text
    return resp.json()["token"]


def identity(client: TestClient, token: str) -> dict:
    resp = client.get("/v1/contributor", headers=auth(token))
    assert resp.status_code == 200, resp.text
    return resp.json()


def test_a_token_proves_a_code_a_role_and_whether_the_account_is_new_and_nothing_else(server):
    owner = session(server)
    body = identity(server, mint(server, owner["api_key"]))
    assert set(body) == {"code", "role", "is_new", "audience"}
    assert body["role"] == "contributor" and body["is_new"] is True
    assert re.fullmatch(r"[0-9a-f]{32}", body["code"])
    assert owner["account_id"].replace("-", "") not in body["code"]


def test_a_token_names_the_server_it_was_made_for(server):
    key = session(server)["api_key"]
    one, other = mint(server, key, "api.example.org"), mint(server, key, "Localhost:8080")
    assert identity(server, one)["audience"] == "api.example.org"
    assert identity(server, other)["audience"] == "localhost:8080"


def test_a_token_asked_for_without_a_server_says_so(server):
    resp = server.post("/v1/contributor-tokens", headers=auth(session(server)["api_key"]))
    assert resp.status_code == 201
    assert identity(server, resp.json()["token"])["audience"] is None


@pytest.mark.parametrize(
    "audience", ["", "https://api.example.org", "api.example.org/x", "a b", "a,b", "api.example.org\n", "a" * 256]
)
def test_the_server_is_a_host_name_with_an_optional_port(server, audience):
    key = session(server)["api_key"]
    assert server.post("/v1/contributor-tokens", headers=auth(key), json={"audience": audience}).status_code == 422


def test_the_code_is_stable_per_account_and_differs_between_accounts(server):
    alice, bob = session(server, "alice"), session(server, "bob")
    first = identity(server, mint(server, alice["api_key"]))["code"]
    assert identity(server, mint(server, alice["api_key"]))["code"] == first
    assert identity(server, mint(server, bob["api_key"]))["code"] != first


def test_the_code_depends_on_the_server_secret():
    from app.contributors import contributor_code

    assert contributor_code("one", "acc") != contributor_code("two", "acc")


def test_a_token_opens_no_other_route(server):
    token = mint(server, session(server)["api_key"])
    calls = [
        ("GET", "/v1/me", None), ("GET", "/v1/sync", None), ("GET", "/v1/keyring", None), ("GET", "/v1/keys", None),
        ("GET", "/v1/grants", None), ("PUT", "/v1/records/r1", record_body()), ("DELETE", "/v1/account", {}),
        ("POST", "/v1/contributor-tokens", None), ("POST", "/v1/logout", None),
    ]
    for method, path, body in calls:
        assert server.request(method, path, json=body, headers=auth(token)).status_code == 401, path


def test_an_owner_key_or_a_drop_token_is_not_a_contributor_token(server):
    owner = session(server)["api_key"]
    drop = server.post(
        "/v1/drops", headers=auth(owner), json={"record_id": "r1", "type": "meal", "key_id": "inbox"}
    ).json()["token"]
    assert server.get("/v1/contributor", headers=auth(owner)).status_code == 401
    assert server.get("/v1/contributor", headers=auth(drop)).status_code == 401
    assert server.get("/v1/contributor").status_code == 401
    assert server.post("/v1/contributor-tokens", headers=auth(drop)).status_code == 403


def test_a_token_expires(server):
    token = mint(server, session(server)["api_key"])
    with server.app.state.session_factory() as db:
        db.execute(sa.update(ContributorToken).values(expires_at=utcnow() - timedelta(seconds=1)))
        db.commit()
    assert server.get("/v1/contributor", headers=auth(token)).status_code == 401


def test_signing_out_kills_the_token(server):
    token = mint(server, session(server)["api_key"])
    assert server.delete("/v1/contributor", headers=auth(token)).status_code == 204
    assert server.get("/v1/contributor", headers=auth(token)).status_code == 401


def test_tokens_do_not_pile_up():
    server = make_client(contributor_secret=SECRET, max_contributor_tokens=3)
    key = session(server)["api_key"]
    tokens = [mint(server, key) for _ in range(5)]
    alive = [server.get("/v1/contributor", headers=auth(t)).status_code == 200 for t in tokens]
    assert alive == [False, False, True, True, True]


def test_an_account_stops_being_new_after_a_week(server):
    token = mint(server, session(server)["api_key"])
    for days, expected in ((6, True), (8, False)):
        with server.app.state.session_factory() as db:
            db.execute(sa.update(Account).values(created_at=utcnow() - timedelta(days=days)))
            db.commit()
        assert identity(server, token)["is_new"] is expected


def test_without_a_secret_the_feature_is_off_rather_than_unstable(client: TestClient, owner):
    resp = client.post("/v1/contributor-tokens", headers=owner)
    assert resp.status_code == 503 and resp.json()["detail"]["error"] == "contributor_tokens_disabled"
    assert client.get("/v1/contributor", headers=auth("pnc_x")).status_code == 503


def test_a_new_passphrase_kills_the_tokens(server):
    key = session(server)["api_key"]
    token = mint(server, key)
    assert change(server, auth(key)).status_code == 200
    assert server.get("/v1/contributor", headers=auth(token)).status_code == 401


def test_deleting_the_account_deletes_its_tokens(server):
    owner = session(server)
    token = mint(server, owner["api_key"])
    resp = server.request("DELETE", "/v1/account", json={"auth_hash": AUTH_HASH}, headers=auth(owner["api_key"]))
    assert resp.status_code == 204
    assert server.get("/v1/contributor", headers=auth(token)).status_code == 401


# --- roles, set by the operator only -----------------------------------------


def run_admin(server: TestClient, *args: str) -> int:
    with server.app.state.session_factory() as db:
        return contributor_admin.run(list(args), db, SECRET)


def test_the_operator_sets_a_role_by_username_and_it_applies_to_live_tokens(server):
    token = mint(server, session(server)["api_key"])
    assert run_admin(server, "set-role", "alice", "moderator") == 0
    assert identity(server, token)["role"] == "moderator"


def test_the_operator_finds_and_blocks_the_account_behind_a_code(server, capsys):
    session(server, "bob")
    token = mint(server, session(server, "alice")["api_key"])
    code = identity(server, token)["code"]
    assert run_admin(server, "find", code) == 0
    out = capsys.readouterr().out
    assert "alice" in out and "bob" not in out
    assert run_admin(server, "set-role", code, "blocked") == 0
    assert identity(server, token)["role"] == "blocked"


def test_a_username_equal_to_a_code_does_not_shield_the_account_behind_the_code(server, capsys):
    code = identity(server, mint(server, session(server, "alice")["api_key"]))["code"]
    session(server, code)
    assert run_admin(server, "set-role", code, "blocked") == 0
    assert capsys.readouterr().out == "alice: blocked\n"


def test_an_unknown_account_or_role_changes_nothing(server):
    token = mint(server, session(server)["api_key"])
    assert run_admin(server, "set-role", "nobody", "moderator") == 1
    with pytest.raises(SystemExit):
        run_admin(server, "set-role", "alice", "king")
    assert identity(server, token)["role"] == "contributor"


def test_a_blocked_account_keeps_its_journal(server):
    key = session(server)["api_key"]
    run_admin(server, "set-role", "alice", "blocked")
    assert server.put("/v1/records/r1", json=record_body(), headers=auth(key)).status_code == 200


def test_no_route_lets_a_user_set_a_role(server):
    paths = server.get("/openapi.json").json()["paths"]
    assert not [p for p in paths if "role" in p]
    assert server.post("/admin/accounts", headers=auth(ADMIN_TOKEN)).status_code == 201
