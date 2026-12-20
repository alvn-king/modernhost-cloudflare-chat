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
<meta name="theme-color" content="#1C2B4A">
<title>Sign in \u2014 ModernHost</title>
<script>/* match the chat app's theme before first paint */
(function(){try{var t=localStorage.getItem('mh_cf_theme');
  if(t==='dark'||t==='light'){document.documentElement.setAttribute('data-theme',t);}
}catch(e){}})();</script>
<style>
  :root{color-scheme:light;
        --bg:#F5F7FA;--bg2:#eef4fb;--panel:#fff;--panel-hover:#eef2f7;
        --text:#1C2B4A;--line:#eef1f5;--muted:#6b7280;--cloud:#4BAEF5;--red:#E01414;
        --shadow:rgba(28,43,74,.08)}
  :root[data-theme="dark"]{color-scheme:dark;
        --bg:#0e1522;--bg2:#131d2f;--panel:#19202e;--panel-hover:#222c3e;
        --text:#e7edf5;--line:#2b3650;--muted:#8a99b0;--cloud:#4BAEF5;--red:#E01414;
        --shadow:rgba(0,0,0,.4)}
  @media(prefers-color-scheme:dark){:root:not([data-theme="light"]){color-scheme:dark;
        --bg:#0e1522;--bg2:#131d2f;--panel:#19202e;--panel-hover:#222c3e;
        --text:#e7edf5;--line:#2b3650;--muted:#8a99b0;--cloud:#4BAEF5;--red:#E01414;
        --shadow:rgba(0,0,0,.4)}}
  *{box-sizing:border-box}
  body{margin:0;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Inter,system-ui,sans-serif;
       background:linear-gradient(135deg,var(--bg2),var(--bg));color:var(--text);
       display:flex;min-height:100vh;min-height:100dvh;align-items:center;justify-content:center;padding:24px}
  .wrap{width:100%;max-width:360px}
  .brand{text-align:center;margin-bottom:26px}
  .logo{height:38px;width:auto;color:var(--text);display:block;margin:0 auto 12px}
  .brand p{color:var(--muted);font-size:13px;margin:0}
  .card{background:var(--panel);border:1px solid var(--line);border-radius:20px;
        box-shadow:0 10px 40px var(--shadow);padding:26px}
  .lead{color:var(--muted);font-size:13px;margin:0 0 18px;line-height:1.55;text-align:center}
  .btn{display:flex;align-items:center;justify-content:center;gap:9px;width:100%;
       padding:13px 16px;border-radius:12px;font-size:15px;font-weight:600;
       text-decoration:none;border:0;cursor:pointer;font-family:inherit}
  .sso{background:var(--red);color:#fff}
  .sso:hover{opacity:.92}
  .bicon{height:18px;width:auto;flex:0 0 auto}
  .divider{display:flex;align-items:center;gap:10px;color:var(--muted);font-size:12px;margin:16px 0}
  .divider::before,.divider::after{content:"";flex:1;height:1px;background:var(--line)}
  input{width:100%;padding:12px;border:1px solid var(--line);border-radius:12px;font-size:15px;
        margin-bottom:10px;background:var(--panel);color:var(--text)}
  input:focus{outline:none;border-color:var(--cloud);box-shadow:0 0 0 3px rgba(75,174,245,.25)}
  .pw{background:var(--panel-hover);color:var(--text);border:1px solid var(--line)}
  .err{background:var(--panel-hover);border:1px solid var(--line);color:var(--red);font-size:13px;
       border-radius:10px;padding:9px 12px;margin-bottom:16px}
  .foot{color:var(--muted);font-size:11px;text-align:center;margin-top:18px;opacity:.85}
</style></head>
<body><div class="wrap">
  <div class="brand">
    <svg class="logo" viewBox="0 0 520 80" role="img" aria-label="ModernHost">
      <path d="M 10,60 Q 10,40 27,40 Q 27,20 48,20 Q 64,11 77,25 Q 88,16 99,25 Q 117,25 117,44 Q 130,44 130,61 Q 130,76 109,76 L 22,76 Q 0,76 10,60 Z"
        fill="#E01414" stroke="#1C2B4A" stroke-width="5.5" stroke-linejoin="round" stroke-linecap="round"/>
      <text x="148" y="62" font-family="'Helvetica Neue',Helvetica,Arial,sans-serif" font-size="48" letter-spacing="-1">
        <tspan font-weight="700" fill="currentColor">Modern</tspan><tspan font-weight="400" fill="currentColor">Host</tspan><tspan font-size="30" font-weight="700" fill="#4BAEF5">.co</tspan>
      </text>
    </svg>
    <p>Sign in to continue</p>
  </div>
  <div class="card">
    <p class="lead">This app is private. Sign in with your ModernHost account to continue.</p>
    {% if error %}<div class="err">{{ error }}</div>{% endif %}
    {% if sso_link %}<a class="btn sso" href="{{ sso_link }}">
      <svg class="bicon" viewBox="0 0 140 96" fill="currentColor" aria-hidden="true"><path d="M 10,60 Q 10,40 27,40 Q 27,20 48,20 Q 64,11 77,25 Q 88,16 99,25 Q 117,25 117,44 Q 130,44 130,61 Q 130,76 109,76 L 22,76 Q 0,76 10,60 Z"/></svg>
      Sign in with ModernHost</a>{% endif %}
    {% if password_on %}
      {% if sso_link %}<div class="divider">or</div>{% endif %}
      <form method="POST" action="/__mh/login">
        <input type="password" name="password" placeholder="Password" autofocus>
        <button class="btn pw" type="submit">Enter</button>
      </form>
    {% endif %}
  </div>
  <div class="foot">Hosted on ModernHost</div>
</div></body></html>
"""
