"""Every API route: auth, consent, scoring, personal score, privacy controls, security."""
import json
import app as fp
from conftest import typing


# ---------- pages and health ----------
def test_pages_load(client):
    for p in ["/", "/login", "/register", "/performance", "/about", "/community", "/monitor", "/doctors", "/privacy", "/account"]:
        assert client.get(p).status_code == 200, p
    assert client.get("/nope").status_code == 404


def test_health(client):
    j = client.get("/healthz").get_json()
    assert j["ok"] and j["final_model"] and j["models"] >= 6


# ---------- security ----------
def test_security_headers(client):
    h = client.get("/").headers
    assert "default-src 'self'" in h["Content-Security-Policy"]
    assert h["X-Frame-Options"] == "DENY" and h["X-Content-Type-Options"] == "nosniff"
    assert client.get("/api/me").headers["Cache-Control"] == "no-store"


def test_writes_must_be_json(client):
    r = client.post("/api/login", data={"email": "a@b.c", "password": "x"})   # a cross-site HTML form would look like this
    assert r.status_code == 415


def test_login_is_rate_limited(client):
    fp.app.config["RATELIMIT"] = True
    codes = [client.post("/api/login", json={"email": "x@y.z", "password": "wrong-pass"}).status_code for _ in range(12)]
    fp.app.config["RATELIMIT"] = False
    assert codes[:10] == [401] * 10 and codes[-1] == 429


# ---------- accounts ----------
def test_register_needs_consent_and_strong_password(client):
    base = {"name": "A", "email": "a@test.io", "password": "secret123"}
    assert client.post("/api/register", json=base).status_code == 400                                   # no consent
    assert client.post("/api/register", json={**base, "password": "short", "consent": True}).status_code == 400
    assert client.post("/api/register", json={**base, "email": "not-an-email", "consent": True}).status_code == 400


def test_register_login_logout(client, user):
    assert client.get("/api/me").get_json()["user"]["email"] == user["email"]
    assert client.post("/api/register", json={**user, "name": "B", "consent": True}).status_code == 409   # duplicate email
    client.post("/api/logout", json={})
    assert client.get("/api/me").get_json()["user"] is None
    assert client.post("/api/login", json={**user, "password": "wrong-pass"}).status_code == 401
    assert client.post("/api/login", json=user).status_code == 200


def test_protected_routes_need_login(client):
    for path in ["/api/history", "/api/account/export", "/api/passive/summary", "/api/person"]:
        assert client.get(path).status_code == 401, path


# ---------- typing test and personal score ----------
def test_too_little_typing_is_rejected(client, user):
    assert client.post("/api/test", json={"events": typing(150), "seconds": 30}).status_code == 422


def test_scores_and_minimum_typing_rule(client, user):
    r = client.post("/api/test", json={"events": typing(650, 1), "seconds": 180}).get_json()
    assert r["n_windows"] == 3 and 0 <= r["ensemble"] <= 1
    assert fp.FINAL in r["models"] and set(r["models"]) == set(fp.MODELS)
    assert r["person"] == {"windows": 3, "needed": 20, "ready": False, "score": None}       # not enough data yet
    r = client.post("/api/test", json={"events": typing(4000, 2), "seconds": 900}).get_json()
    p = r["person"]
    assert p["ready"] and p["windows"] == 23 and 0 <= p["score"] <= 1                      # median of all 23 windows
    h = client.get("/api/history").get_json()
    assert len(h["tests"]) == 2 and h["person"] == p


# ---------- privacy controls ----------
def test_export_contains_my_data_but_no_password(client, user):
    client.post("/api/test", json={"events": typing(650, 3), "seconds": 180})
    r = client.get("/api/account/export")
    assert "attachment" in r.headers["Content-Disposition"]
    data = r.get_json()
    assert data["profile"]["email"] == user["email"] and data["profile"]["consent_at"]
    assert len(data["typing_tests"]) == 1
    assert "pw" not in json.dumps(data["profile"]) and "secret123" not in r.get_data(as_text=True)


def test_delete_account_removes_everything(client, user):
    client.post("/api/test", json={"events": typing(650, 4), "seconds": 180})
    uid = client.get("/api/me").get_json()["user"]["id"]
    assert client.post("/api/account/delete", json={"password": "wrong-pass"}).status_code == 403
    assert client.post("/api/account/delete", json={"password": user["password"]}).status_code == 200
    assert client.get("/api/me").get_json()["user"] is None
    assert client.post("/api/login", json=user).status_code == 401
    with fp.app.app_context():
        for table, col in (("users", "id"), ("tests", "user_id"), ("passive", "user_id")):
            assert fp.db().execute(f"SELECT COUNT(*) FROM {table} WHERE {col}=?", (uid,)).fetchone()[0] == 0


# ---------- all-day monitoring agent ----------
def test_agent_flow(client, user):
    tok = client.post("/api/agent/token", json={}).get_json()["token"]
    bad = client.post("/api/agent/ingest", json={"events": typing(400)}, headers={"X-Agent-Token": "nope"})
    assert bad.status_code == 401
    r = client.post("/api/agent/ingest", json={"events": typing(420, 5)}, headers={"X-Agent-Token": tok}).get_json()
    assert r["windows"] == 2
    s = client.get("/api/passive/summary?since=0").get_json()
    assert s["windows"] == 2 and s["person"]["windows"] == 2


# ---------- find a doctor ----------
def test_places_validates_input(client):
    assert client.get("/api/places?lat=abc&lon=1").status_code == 400
    assert client.get("/api/places?lat=95&lon=1").status_code == 400


def test_places_falls_back_to_backup_server(client, monkeypatch):
    import io, urllib.error
    calls = []

    class Resp(io.BytesIO):
        def __enter__(self): return self
        def __exit__(self, *a): pass

    def fake(req, timeout=0):
        calls.append(req.full_url)
        if len(calls) == 1:
            raise urllib.error.HTTPError(req.full_url, 502, "busy", None, None)
        return Resp(json.dumps({"elements": [{"type": "node", "lat": 30.0, "lon": 31.0, "tags": {"name": "Neuro"}}]}).encode())

    monkeypatch.setattr(fp.urllib.request, "urlopen", fake)
    fp._PLACES_CACHE.clear()
    r = client.get("/api/places?lat=30.0&lon=31.0&r=5000")
    assert r.status_code == 200 and len(r.get_json()["elements"]) == 1 and len(calls) == 2
    client.get("/api/places?lat=30.0&lon=31.0&r=5000")
    assert len(calls) == 2                                      # second search served from the cache


def test_places_gives_browser_fallback_when_server_is_blocked(client, monkeypatch):
    import urllib.error

    def blocked(req, timeout=0):  # e.g. a free host whose proxy blocks the map servers
        raise urllib.error.HTTPError(req.full_url, 403, "Forbidden", None, None)

    monkeypatch.setattr(fp.urllib.request, "urlopen", blocked)
    fp._PLACES_CACHE.clear()
    r = client.get("/api/places?lat=30.0&lon=31.0&r=5000")
    j = r.get_json()
    assert r.status_code == 503 and "out:json" in j["query"] and j["mirrors"] == fp.OVERPASS
