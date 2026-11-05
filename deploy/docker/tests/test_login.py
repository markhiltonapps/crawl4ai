"""
Tests for the optional single-user UI sign-in (login.py + AuthGateMiddleware).

Run against the real app without its lifespan (no browser), with the login
configured through the same environment variables as production.
"""

from urllib.parse import parse_qs, urlsplit

import pytest

import login

TOKEN = "test-login-api-token"
USER = "owner@example.com"
PASSWORD = "correct horse battery staple"
ORIGIN = {"origin": "http://testserver"}


@pytest.fixture
def client(stock_client, monkeypatch):
    monkeypatch.setenv("CRAWL4AI_API_TOKEN", TOKEN)
    monkeypatch.setenv("CRAWL4AI_LOGIN_USERNAME", USER)
    monkeypatch.setenv("CRAWL4AI_LOGIN_PASSWORD_HASH", login.hash_password(PASSWORD, iterations=1000))
    monkeypatch.delenv("CRAWL4AI_LOGIN_PASSWORD", raising=False)
    monkeypatch.setattr(login, "FAILURE_DELAY_SEC", 0)
    login.reset_failures()
    yield stock_client
    login.reset_failures()


def sign_in(client, password=PASSWORD, next_path="/knowledge/", headers=ORIGIN):
    return client.post("/login", data={"username": USER, "password": password, "next": next_path},
                       headers=headers, follow_redirects=False)


def session_cookie(client) -> dict:
    """The Secure cookie is not replayed over http://testserver, so send it by hand."""
    resp = sign_in(client)
    assert resp.status_code == 303, resp.text
    value = resp.cookies.get(login.COOKIE_NAME)
    assert value
    return {"cookie": f"{login.COOKIE_NAME}={value}"}


class TestWhenDisabled:
    def test_ui_stays_public_and_login_redirects(self, stock_client, monkeypatch):
        monkeypatch.delenv("CRAWL4AI_LOGIN_USERNAME", raising=False)
        assert stock_client.get("/playground/").status_code == 200
        r = stock_client.get("/login?next=/knowledge/", follow_redirects=False)
        assert r.status_code == 303 and r.headers["location"] == "/knowledge/"


class TestGate:
    @pytest.mark.parametrize("path", ["/knowledge/", "/playground/", "/dashboard/"])
    def test_pages_redirect_to_sign_in(self, client, path):
        r = client.get(path, follow_redirects=False)
        assert r.status_code == 303
        loc = urlsplit(r.headers["location"])
        assert loc.path == "/login" and parse_qs(loc.query)["next"] == [path]

    def test_api_without_credentials_is_401(self, client):
        assert client.get("/site-export/abc").status_code == 401

    def test_sign_in_page_is_served(self, client):
        r = client.get("/login")
        assert r.status_code == 200 and 'name="password"' in r.text
        assert "form-action 'self'" in r.headers["content-security-policy"]


class TestSignIn:
    def test_wrong_password(self, client):
        r = sign_in(client, password="nope")
        assert r.status_code == 401 and "Wrong username or password" in r.text
        assert login.COOKIE_NAME not in r.cookies

    def test_wrong_username(self, client):
        r = client.post("/login", data={"username": "someone@else.com", "password": PASSWORD},
                        headers=ORIGIN, follow_redirects=False)
        assert r.status_code == 401

    def test_success_sets_hardened_cookie(self, client):
        r = sign_in(client)
        assert r.status_code == 303 and r.headers["location"] == "/knowledge/"
        set_cookie = r.headers["set-cookie"].lower()
        for attr in ("httponly", "secure", "samesite=strict", "path=/"):
            assert attr in set_cookie

    def test_username_is_case_insensitive(self, client):
        r = client.post("/login", data={"username": USER.upper(), "password": PASSWORD},
                        headers=ORIGIN, follow_redirects=False)
        assert r.status_code == 303

    def test_cross_site_post_refused(self, client):
        assert sign_in(client, headers={"origin": "https://evil.example"}).status_code == 403
        assert sign_in(client, headers={}).status_code == 403

    def test_fetch_metadata_decides_when_present(self, client):
        # Referrer-Policy: no-referrer makes real browsers send Origin: null on form posts.
        assert sign_in(client, headers={"origin": "null", "sec-fetch-site": "same-origin"}).status_code == 303
        assert sign_in(client, headers={**ORIGIN, "sec-fetch-site": "cross-site"}).status_code == 403
        assert sign_in(client, headers={**ORIGIN, "sec-fetch-site": "same-site"}).status_code == 403

    def test_sign_in_page_lets_the_form_send_its_origin(self, client):
        assert client.get("/login").headers["referrer-policy"] == "same-origin"

    @pytest.mark.parametrize("target", ["//evil.example/", "https://evil.example/", "/\\evil.example"])
    def test_open_redirect_blocked(self, client, target):
        r = sign_in(client, next_path=target)
        assert r.headers["location"] == "/"

    def test_lockout_after_repeated_failures(self, client):
        for _ in range(login.MAX_FAILURES):
            sign_in(client, password="nope")
        r = sign_in(client)  # even the right password is refused while locked
        assert r.status_code == 429 and "Too many failed attempts" in r.text

    def test_plain_password_setting(self, client, monkeypatch):
        monkeypatch.delenv("CRAWL4AI_LOGIN_PASSWORD_HASH")
        monkeypatch.setenv("CRAWL4AI_LOGIN_PASSWORD", "plain-secret")
        assert sign_in(client, password="plain-secret").status_code == 303
        assert sign_in(client, password=PASSWORD).status_code == 401


class TestSession:
    def test_session_opens_pages_and_api(self, client):
        cookie = session_cookie(client)
        assert client.get("/knowledge/", headers=cookie).status_code == 200
        assert client.get("/site-export/abc", headers=cookie).status_code == 404  # authenticated, unknown job
        status = client.get("/auth/session", headers=cookie).json()
        assert status == {"login_enabled": True, "signed_in": True, "user": USER}

    def test_signed_in_pages_are_not_cached(self, client):
        r = client.get("/knowledge/", headers=session_cookie(client))
        assert r.headers["cache-control"] == "no-store"
        assert "etag" not in r.headers and "last-modified" not in r.headers

    def test_cookie_writes_need_same_origin(self, client, monkeypatch):
        monkeypatch.setenv("CRAWL4AI_ALLOW_DEEP_CRAWL", "false")
        cookie = session_cookie(client)
        body = {"url": "https://www.example.com/"}
        # 403 = past the auth gate, stopped by the deep-crawl opt-in.
        assert client.post("/site-export", json=body, headers={**cookie, **ORIGIN}).status_code == 403
        assert client.post("/site-export", json=body, headers=cookie).status_code == 401
        assert client.post("/site-export", json=body,
                           headers={**cookie, "origin": "https://evil.example"}).status_code == 401

    def test_password_change_signs_out(self, client, monkeypatch):
        cookie = session_cookie(client)
        monkeypatch.setenv("CRAWL4AI_LOGIN_PASSWORD_HASH", login.hash_password("new one", iterations=1000))
        assert client.get("/knowledge/", headers=cookie, follow_redirects=False).status_code == 303
        assert client.get("/site-export/abc", headers=cookie).status_code == 401

    def test_other_jwts_are_not_sessions(self, client):
        from auth import create_access_token
        forged = create_access_token({"sub": "login:" + USER}, scope="admin")  # no typ/pwv
        cookie = {"cookie": f"{login.COOKIE_NAME}={forged}"}
        assert client.get("/knowledge/", headers=cookie, follow_redirects=False).status_code == 303
        assert client.get("/auth/session", headers=cookie).json()["signed_in"] is False

    def test_garbage_cookie_rejected(self, client):
        cookie = {"cookie": f"{login.COOKIE_NAME}=not-a-jwt"}
        assert client.get("/site-export/abc", headers=cookie).status_code == 401

    def test_logout_clears_cookie(self, client):
        r = client.get("/logout", follow_redirects=False)
        assert r.status_code == 303 and r.headers["location"] == "/login"
        assert f'{login.COOKIE_NAME}=""' in r.headers["set-cookie"] or "max-age=0" in r.headers["set-cookie"].lower()

    def test_api_token_still_works(self, client):
        r = client.get("/site-export/abc", headers={"Authorization": f"Bearer {TOKEN}"})
        assert r.status_code == 404


class TestHome:
    def test_home_path_setting(self, client, monkeypatch):
        monkeypatch.setenv("CRAWL4AI_HOME_PATH", "/knowledge/")
        assert client.get("/", follow_redirects=False).headers["location"] == "/knowledge/"
        monkeypatch.setenv("CRAWL4AI_HOME_PATH", "//evil.example")
        assert client.get("/", follow_redirects=False).headers["location"] == "/"
        monkeypatch.delenv("CRAWL4AI_HOME_PATH")
        assert client.get("/", follow_redirects=False).headers["location"] == "/playground"


def test_hash_round_trip():
    encoded = login.hash_password("s3cret", iterations=1000)
    assert encoded.startswith("pbkdf2_sha256$1000$")
    assert login._verify_hash("s3cret", encoded) and not login._verify_hash("S3cret", encoded)
    assert not login._verify_hash("s3cret", "garbage")
