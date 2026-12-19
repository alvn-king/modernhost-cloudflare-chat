"""ModernHost app auth gate — makes a deployed app private by default.

Two ways in:
  * Sign in with ModernHost (SSO) — only the account that deployed the app.
  * A shared password you set on the dashboard — for people without an account.

Everything is driven by env vars ModernHost injects at deploy:
  MH_SSO_SECRET       per-app HMAC secret (NOT ModernHost's global secret)
  MH_OWNER_CLIENT_ID  the only account SSO will admit
  MH_AUTH_URL         the dashboard's sign-in broker
  MH_APP_UUID         this app's id (handed to the broker)
  MH_APP_PASSWORD     optional shared password ("" or unset = disabled)
  MH_SESSION_SECRET   signs this app's own session cookie

If MH_SSO_SECRET is unset (e.g. running on your laptop), the gate is OFF and
the app is wide open, so `flask run` locally needs zero setup.
"""
import hmac
import os
import time
from urllib.parse import urlencode

from flask import redirect, render_template_string, request, session

_SSO_SECRET     = os.environ.get("MH_SSO_SECRET", "")
_OWNER          = os.environ.get("MH_OWNER_CLIENT_ID", "")
_AUTH_URL       = os.environ.get("MH_AUTH_URL", "")
_APP_UUID       = os.environ.get("MH_APP_UUID", "")
_SESSION_SECRET = os.environ.get("MH_SESSION_SECRET", "")
_TOKEN_MAX_AGE  = 120  # seconds a one-time SSO token stays valid

# Never gated: the health probe and the gate's own endpoints/assets.
_OPEN_PATHS = {"/healthz", "/__mh/login", "/__mh/logout"}


def _enabled():
    return bool(_SSO_SECRET and _OWNER)


def _password():
    # Read live so a rotate only needs the redeploy that injects the new env,
    # not a code change.
    return os.environ.get("MH_APP_PASSWORD", "")


def _is_open(path):
    return path in _OPEN_PATHS or path.startswith("/static/")


def _valid_sso(token):
    """A token is '<owner>:<ts>:<sig>' signed by THIS app's secret. It admits
    only the owner, only for a short window, and only with a matching HMAC."""
    try:
        owner, ts, sig = token.split(":", 2)
        if not hmac.compare_digest(owner, _OWNER):
            return False
        if not (0 <= time.time() - int(ts) <= _TOKEN_MAX_AGE):
            return False
        expected = hmac.new(_SSO_SECRET.encode(), f"{owner}:{ts}".encode(), "sha256").hexdigest()
        return hmac.compare_digest(expected, sig)
    except (ValueError, TypeError):
        return False


def _sso_link():
    if not (_AUTH_URL and _APP_UUID):
        return ""
    # Force https so the broker's return-URL check (which requires https and a
    # host match) passes — behind Traefik the app itself sees plain http.
    ret = f"https://{request.host}/"
    return _AUTH_URL + "?" + urlencode({"app": _APP_UUID, "return": ret})


def _login_page(error=""):
    return render_template_string(_LOGIN_HTML, sso_link=_sso_link(),
                                  password_on=bool(_password()), error=error)


def init_auth(app):
    """Wire the gate onto a Flask app. No-op when auth env isn't present."""
    if not _enabled():
        return
    app.secret_key = _SESSION_SECRET or app.secret_key or os.urandom(32)
    # The app is served over HTTPS (Traefik); keep the session cookie off plain
    # HTTP, out of JS, and Lax so it still rides the top-level SSO redirect back.
    app.config.update(SESSION_COOKIE_SECURE=True,
                      SESSION_COOKIE_HTTPONLY=True,
                      SESSION_COOKIE_SAMESITE="Lax")

    @app.before_request
    def _gate():
        if _is_open(request.path):
            return None
        token = request.args.get("mh_sso")
        if token:
            if _valid_sso(token):
                session["mh_auth"] = "sso"
                args = {k: v for k, v in request.args.items() if k != "mh_sso"}
                clean = request.path + (("?" + urlencode(args)) if args else "")
                return redirect(clean)
            return _login_page("That sign-in link didn't work. Please try again."), 401
        if session.get("mh_auth"):
            return None
        return _login_page()

    @app.post("/__mh/login")
    def _mh_login():
        pw = _password()
        if pw and hmac.compare_digest(request.form.get("password", ""), pw):
            session["mh_auth"] = "password"
            return redirect("/")
        return _login_page("Wrong password." if pw else "Password sign-in isn't enabled."), 401

    @app.get("/__mh/logout")
    def _mh_logout():
        session.pop("mh_auth", None)
        return redirect("/")


_LOGIN_HTML = """<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Sign in</title>
<style>
  :root{--midnight:#1C2B4A;--cloud:#4BAEF5;--frost:#F5F7FA}
  *{box-sizing:border-box}
  body{margin:0;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Inter,system-ui,sans-serif;
       background:var(--frost);color:var(--midnight);display:flex;min-height:100vh;
       align-items:center;justify-content:center;padding:24px}
  .card{background:#fff;border:1px solid #eef1f5;border-radius:20px;
        box-shadow:0 10px 40px rgba(28,43,74,.08);padding:32px;max-width:360px;width:100%}
  h1{font-size:18px;margin:0 0 4px}
  p{color:#6b7280;font-size:13px;margin:0 0 20px;line-height:1.5}
  .btn{display:block;width:100%;text-align:center;padding:11px 16px;border-radius:12px;
       font-size:14px;font-weight:600;text-decoration:none;border:0;cursor:pointer}
  .sso{background:var(--cloud);color:#fff;margin-bottom:14px}
  .divider{display:flex;align-items:center;gap:10px;color:#9ca3af;font-size:12px;margin:14px 0}
  .divider::before,.divider::after{content:"";flex:1;height:1px;background:#eef1f5}
  input{width:100%;padding:11px 12px;border:1px solid #e5e7eb;border-radius:12px;font-size:14px;margin-bottom:10px}
  .pw{background:var(--midnight);color:#fff}
  .err{background:#fef2f2;border:1px solid #fee2e2;color:#b91c1c;font-size:13px;
       border-radius:10px;padding:8px 12px;margin-bottom:16px}
  .foot{color:#9ca3af;font-size:11px;text-align:center;margin-top:18px}
</style></head>
<body><div class="card">
  <h1>This app is private</h1>
  <p>Sign in to continue.</p>
  {% if error %}<div class="err">{{ error }}</div>{% endif %}
  {% if sso_link %}<a class="btn sso" href="{{ sso_link }}">Sign in with ModernHost</a>{% endif %}
  {% if password_on %}
    {% if sso_link %}<div class="divider">or</div>{% endif %}
    <form method="POST" action="/__mh/login">
      <input type="password" name="password" placeholder="Password" autofocus>
      <button class="btn pw" type="submit">Enter</button>
    </form>
  {% endif %}
  <div class="foot">Hosted on ModernHost</div>
</div></body></html>
"""
