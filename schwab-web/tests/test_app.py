import os
import sys
import time

import pytest
from cryptography.fernet import Fernet

os.environ.update(
    AUTH0_DOMAIN="tenant.example", AUTH0_CLIENT_ID="id", AUTH0_CLIENT_SECRET="secret",
    AUTH0_SECRET="x" * 32, APP_BASE_URL="https://app.example", ALLOWED_EMAILS="Me@example.com",
    SCHWAB_APP_KEY="k" * 32, SCHWAB_APP_SECRET="s" * 16,
    TOKENS_ENCRYPTION_KEY=Fernet.generate_key().decode())
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import app as web  # noqa: E402

ACCOUNTS = [{"securitiesAccount": {
    "type": "MARGIN", "accountNumber": "12345678",
    "currentBalances": {"liquidationValue": 1500.5, "cashBalance": 10},
    "positions": [{"instrument": {"symbol": "<b>X"}, "longQuantity": 3, "shortQuantity": 0,
                   "averagePrice": 2, "marketValue": 6}]}}]


class Reply:
    def __init__(self, status, body):
        self.status_code, self.body, self.ok, self.text = status, body, status < 400, ""

    def json(self):
        return self.body

    def raise_for_status(self):
        if not self.ok:
            raise web.requests.HTTPError(str(self.status_code))


@pytest.fixture
def client(monkeypatch, tmp_path):
    monkeypatch.setattr(web, "schwab", web.Schwab())
    monkeypatch.setattr(web, "HERE", str(tmp_path))
    web.sessions.items.clear()
    return web.app.test_client()


def sign_in(client, email="me@example.com", verified=True, ttl=60):
    web.sessions.items["sid"] = (time.time() + ttl, {"user": {"sub": "u", "email": email, "email_verified": verified}})
    client.set_cookie("session", "sid")


@pytest.fixture
def schwab_api(monkeypatch):
    """Fakes Schwab's servers underneath the real Schwabdev client."""
    api = {"codes": [], "status": 200}

    def post(url, headers, data, timeout):
        api["codes"].append(data.get("code"))
        ok = data.get("code") == "good" and api["codes"].count("good") == 1  # codes work once
        assert data["redirect_uri"] == "https://app.example/schwab/callback"
        return Reply(200 if ok else 400, {"access_token": "at", "refresh_token": "rt", "id_token": "it", "expires_in": 1800})

    monkeypatch.setattr(web.schwabdev.tokens.requests, "post", post)
    monkeypatch.setattr(web.requests.Session, "request", lambda self, method, url, **kw: Reply(api["status"], ACCOUNTS))
    return api


def test_every_route_needs_login(client):
    routes = [r for r in web.app.url_map.iter_rules() if r.endpoint not in web.PUBLIC_ENDPOINTS]
    assert len(routes) >= 7
    for rule in routes:
        res = client.get(rule.rule.replace("<path:filename>", "x"))
        if rule.rule.startswith("/api/"):
            assert res.status_code == 401, rule
        else:
            assert (res.status_code, res.headers.get("Location")) == (302, "/login"), rule
    assert client.get("/nope").status_code == 302
    assert client.get("/api/nope").status_code == 401


def test_only_listed_verified_and_current_logins(client):
    for args in ({"email": "other@example.com"}, {"verified": False}, {"email": None}):
        sign_in(client, **args)
        assert client.get("/").status_code == 403
        assert client.get("/api/accounts").status_code == 403
        assert client.get("/schwab/connect").status_code == 403
    sign_in(client, ttl=-1)
    assert client.get("/").status_code == 302


def test_app_only_reads():
    for rule in web.app.url_map.iter_rules():
        assert rule.methods <= {"GET", "HEAD", "OPTIONS"}


def test_schwab_connect_flow(client, schwab_api):
    sign_in(client)
    assert b"Connect Schwab" in client.get("/").data
    assert client.get("/api/accounts").status_code == 503

    # Not started here, or wrong state
    assert client.get("/schwab/callback?code=good&state=").status_code == 400
    client.get("/schwab/connect")
    assert client.get("/schwab/callback?code=good&state=wrong").status_code == 400
    assert "good" not in schwab_api["codes"]

    state = web.requests.utils.urlparse(client.get("/schwab/connect").headers["Location"]).query.split("state=")[1]
    assert client.get(f"/schwab/callback?code=bad&state={state}").status_code == 502
    assert client.get(f"/schwab/callback?code=good&state={state}").status_code == 302

    page = client.get("/").get_data(as_text=True)
    assert "$1,500.50" in page and "ending 5678" in page and "12345678" not in page
    assert "&lt;b&gt;X" in page
    assert client.get("/api/accounts").get_json() == ACCOUNTS
    assert client.get("/api/orders").status_code == 200
    assert client.get("/api/quotes?symbols=aapl").status_code == 200
    assert client.get("/api/quotes").status_code == 400

    schwab_api["status"] = 401  # e.g. the 7-day sign-in ran out
    assert client.get("/api/accounts").status_code == 503
    schwab_api["status"] = 500
    assert client.get("/api/accounts").status_code == 502


def test_reconnecting_uses_the_new_code(client, schwab_api):
    sign_in(client)
    for _ in range(2):  # the second time, the old tokens still work
        schwab_api["codes"].clear()
        state = client.get("/schwab/connect").headers["Location"].split("state=")[1]
        assert client.get(f"/schwab/callback?code=good&state={state}").status_code == 302
        assert schwab_api["codes"] == ["good"]


def test_saved_tokens_are_encrypted(client, schwab_api, tmp_path):
    sign_in(client)
    state = client.get("/schwab/connect").headers["Location"].split("state=")[1]
    client.get(f"/schwab/callback?code=good&state={state}")
    row = web.schwab.client.tokens._cur.execute("SELECT access_token, refresh_token FROM schwabdev").fetchone()
    assert all(value.startswith("enc:") for value in row)
