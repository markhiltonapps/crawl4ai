"""
login.py - optional single-user username/password login for the web UI.

Off unless both CRAWL4AI_LOGIN_USERNAME and a password are configured:

  CRAWL4AI_LOGIN_USERNAME       the one account that may sign in
  CRAWL4AI_LOGIN_PASSWORD_HASH  pbkdf2_sha256$<iterations>$<salt>$<hash>
                                (python3 login.py hash 'the password')
  CRAWL4AI_LOGIN_PASSWORD       plain-text alternative, used only when no hash

When on, the UI pages (/playground, /knowledge, /dashboard) need a signed-in
session, and a session is also accepted as an API credential, so the pages
work without pasting the API token. The static API token keeps working for
scripts.

The session is an HS256 JWT (auth.SECRET_KEY) in an HttpOnly, Secure,
SameSite=Strict cookie. It carries a fingerprint of the password setting, so
changing the password signs every browser out. AuthGateMiddleware validates
it, and additionally requires a same-origin Origin header on cookie-
authenticated writes and WebSockets (CSRF defence beyond SameSite).

Guessing is throttled globally (not per IP, which X-Forwarded-For would let
an attacker rotate): after MAX_FAILURES failed sign-ins within WINDOW_SEC,
sign-in is refused for LOCKOUT_SEC.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import html
import os
import secrets
import sys
import time
from datetime import timedelta
from typing import Dict, List, Optional
from urllib.parse import parse_qs, urlsplit

# Module level, not inside init_login_router: with postponed annotations
# FastAPI resolves `request: Request` against this module's globals.
from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse

COOKIE_NAME = "c4ai_session"
SESSION_DAYS = 30
PBKDF2_ITERATIONS = 600_000
MAX_FAILURES = 10
WINDOW_SEC = 15 * 60
LOCKOUT_SEC = 15 * 60
FAILURE_DELAY_SEC = 1.0


# ─────────────────────────────── settings ───────────────────────────────

def _settings() -> Optional[Dict[str, str]]:
    user = os.environ.get("CRAWL4AI_LOGIN_USERNAME", "").strip()
    pw_hash = os.environ.get("CRAWL4AI_LOGIN_PASSWORD_HASH", "").strip()
    pw_plain = os.environ.get("CRAWL4AI_LOGIN_PASSWORD", "")
    if not user or not (pw_hash or pw_plain):
        return None
    return {"user": user, "hash": pw_hash, "plain": pw_plain}


def login_enabled() -> bool:
    return _settings() is not None


def _password_version(settings: Dict[str, str]) -> str:
    """Changes whenever the configured password changes."""
    material = (settings["hash"] or "plain:" + settings["plain"]) + "|" + settings["user"]
    return hashlib.sha256(material.encode()).hexdigest()[:16]


# ─────────────────────────────── passwords ──────────────────────────────

def hash_password(password: str, iterations: int = PBKDF2_ITERATIONS) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, iterations)
    b64 = lambda b: base64.b64encode(b).decode()  # noqa: E731
    return f"pbkdf2_sha256${iterations}${b64(salt)}${b64(digest)}"


def _verify_hash(password: str, encoded: str) -> bool:
    try:
        algo, iterations, salt, digest = encoded.split("$")
        if algo != "pbkdf2_sha256":
            return False
        got = hashlib.pbkdf2_hmac("sha256", password.encode(),
                                  base64.b64decode(salt), int(iterations))
        return hmac.compare_digest(got, base64.b64decode(digest))
    except (ValueError, TypeError):
        return False


def check_credentials(username: str, password: str) -> bool:
    settings = _settings()
    if not settings:
        return False
    # Evaluate both halves every time so timing does not reveal which failed.
    user_ok = hmac.compare_digest(username.strip().lower().encode(),
                                  settings["user"].lower().encode())
    if settings["hash"]:
        pw_ok = _verify_hash(password, settings["hash"])
    else:
        pw_ok = hmac.compare_digest(password.encode(), settings["plain"].encode())
    return user_ok and pw_ok


# ─────────────────────────────── sessions ───────────────────────────────

def create_session() -> str:
    from auth import create_access_token

    settings = _settings()
    return create_access_token(
        {"sub": "login:" + settings["user"], "typ": "session", "pwv": _password_version(settings)},
        scope="admin",
        expires_delta=timedelta(days=SESSION_DAYS),
    )


def read_session(cookie_value: str) -> Optional[Dict]:
    """Claims of a valid session for the current account and password, else None."""
    import jwt
    from auth import decode_token

    settings = _settings()
    if not settings or not cookie_value:
        return None
    try:
        claims = decode_token(cookie_value)
    except jwt.InvalidTokenError:
        return None
    if (claims.get("typ") != "session"
            or claims.get("sub") != "login:" + settings["user"]
            or not hmac.compare_digest(str(claims.get("pwv", "")), _password_version(settings))):
        return None
    claims["via"] = "session"
    return claims


def cookie_from_headers(headers) -> str:
    """The session cookie from raw ASGI headers ([(b'cookie', b'a=1; b=2')])."""
    for name, value in headers:
        if name == b"cookie":
            for part in value.decode("latin-1").split(";"):
                key, _, val = part.strip().partition("=")
                if key == COOKIE_NAME:
                    return val
    return ""


def same_origin(headers) -> bool:
    """The request comes from this site's own pages.

    Browsers label every request with Sec-Fetch-Site, which page script cannot
    set, so it decides when present. Otherwise Origin (or Referer) must name
    the host this request was sent to. (The baseline Referrer-Policy:
    no-referrer makes form posts send "Origin: null", hence the login page's
    own, laxer policy.)
    """
    h = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in headers}
    if "sec-fetch-site" in h:
        return h["sec-fetch-site"].strip().lower() == "same-origin"
    source = h.get("origin") or h.get("referer") or ""
    if not source or source == "null":
        return False
    src_host = (urlsplit(source).netloc or "").lower()
    hosts = {h.get("host", "").lower()}
    hosts.update(x.strip().lower() for x in h.get("x-forwarded-host", "").split(",") if x.strip())
    return bool(src_host) and src_host in hosts


def safe_next(target: str) -> str:
    """Only same-site absolute paths; anything else goes home."""
    if not target or not target.startswith("/") or target.startswith("//") or "\\" in target:
        return "/"
    return target


# ────────────────────────────── throttling ──────────────────────────────

_failures: List[float] = []
_locked_until = 0.0


def locked_out() -> float:
    """Seconds left on the lockout (0 when sign-in is allowed)."""
    return max(0.0, _locked_until - time.time())


def record_failure() -> None:
    global _locked_until
    now = time.time()
    _failures[:] = [t for t in _failures if now - t < WINDOW_SEC] + [now]
    if len(_failures) >= MAX_FAILURES:
        _locked_until = now + LOCKOUT_SEC
        _failures.clear()


def reset_failures() -> None:
    global _locked_until
    _failures.clear()
    _locked_until = 0.0


# ──────────────────────────────── page ────────────────────────────────

LOGIN_CSP = (
    "default-src 'none'; style-src 'unsafe-inline'; img-src 'self'; "
    "form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
)

_PAGE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex">
<title>Sign in</title>
<style>
  :root {{ --bg:#070708; --panel:#111113; --border:#2a2a2e; --text:#e8e9ed; --muted:#9a9ba3;
          --accent:#4ee5d5; --ink:#062b28; --err:#f87171; }}
  * {{ box-sizing:border-box; }}
  body {{ margin:0; min-height:100vh; display:grid; place-items:center; padding:16px;
         background:var(--bg); color:var(--text); font:16px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif; }}
  form {{ width:100%; max-width:380px; background:var(--panel); border:1px solid var(--border);
         border-radius:12px; padding:28px; }}
  h1 {{ font-size:20px; margin:0 0 20px; }}
  label {{ display:block; font-weight:600; margin:14px 0 6px; }}
  input {{ width:100%; padding:11px 12px; font-size:16px; color:var(--text); background:var(--bg);
          border:1px solid var(--border); border-radius:6px; }}
  input:focus {{ outline:2px solid var(--accent); outline-offset:1px; }}
  button {{ width:100%; margin-top:22px; padding:12px; font:inherit; font-weight:600; cursor:pointer;
           background:var(--accent); color:var(--ink); border:0; border-radius:8px; }}
  .err {{ color:var(--err); margin:0 0 8px; }}
</style>
</head>
<body>
<form method="post" action="/login">
  <h1>Sign in</h1>
  {error}
  <input type="hidden" name="next" value="{next}">
  <label for="username">Username</label>
  <input id="username" name="username" autocomplete="username" required autofocus value="{username}">
  <label for="password">Password</label>
  <input id="password" name="password" type="password" autocomplete="current-password" required>
  <button type="submit">Sign in</button>
</form>
</body>
</html>
"""


def render_page(next_path: str = "/", error: str = "", username: str = "") -> str:
    return _PAGE.format(
        next=html.escape(safe_next(next_path)),
        username=html.escape(username),
        error=f'<p class="err" role="alert">{html.escape(error)}</p>' if error else "",
    )


# ──────────────────────────────── routes ────────────────────────────────

def init_login_router():
    router = APIRouter()

    def page(body: str, status: int = 200) -> HTMLResponse:
        return HTMLResponse(body, status_code=status, headers={
            "Content-Security-Policy": LOGIN_CSP, "Cache-Control": "no-store",
            # So the sign-in form's POST carries a real Origin (see same_origin).
            "Referrer-Policy": "same-origin"})

    @router.get("/login", include_in_schema=False)
    async def login_form(request: Request, next: str = "/"):
        if not login_enabled():
            return RedirectResponse(safe_next(next), status_code=303)
        if read_session(request.cookies.get(COOKIE_NAME, "")):
            return RedirectResponse(safe_next(next), status_code=303)
        return page(render_page(next))

    @router.post("/login", include_in_schema=False)
    async def login_submit(request: Request):
        form = {k: v[0] for k, v in parse_qs((await request.body()).decode("utf-8", "replace")).items()}
        username, password = form.get("username", ""), form.get("password", "")
        next_path = safe_next(form.get("next", "/"))
        if not login_enabled():
            return RedirectResponse(next_path, status_code=303)
        if not same_origin(request.headers.raw):
            return page(render_page(next_path, "Please sign in from this page.", username), 403)
        wait = locked_out()
        if wait:
            minutes = int(wait // 60) + 1
            return page(render_page(next_path, f"Too many failed attempts. Try again in {minutes} minute(s).",
                                    username), 429)
        if not check_credentials(username, password):
            record_failure()
            await asyncio.sleep(FAILURE_DELAY_SEC)
            return page(render_page(next_path, "Wrong username or password.", username), 401)
        reset_failures()
        resp = RedirectResponse(next_path, status_code=303)
        resp.set_cookie(COOKIE_NAME, create_session(), max_age=SESSION_DAYS * 86400,
                        httponly=True, secure=True, samesite="strict", path="/")
        return resp

    @router.api_route("/logout", methods=["GET", "POST"], include_in_schema=False)
    async def logout():
        resp = RedirectResponse("/login", status_code=303)
        resp.delete_cookie(COOKIE_NAME, path="/", secure=True, httponly=True, samesite="strict")
        return resp

    @router.get("/auth/session", include_in_schema=False)
    async def session_status(request: Request):
        claims = read_session(request.cookies.get(COOKIE_NAME, ""))
        return JSONResponse({
            "login_enabled": login_enabled(),
            "signed_in": bool(claims),
            "user": claims["sub"].split(":", 1)[1] if claims else None,
        }, headers={"Cache-Control": "no-store"})

    return router


if __name__ == "__main__":  # python3 login.py hash 'password'
    if len(sys.argv) == 3 and sys.argv[1] == "hash":
        print(hash_password(sys.argv[2]))
    else:
        print("usage: python3 login.py hash 'password'")
