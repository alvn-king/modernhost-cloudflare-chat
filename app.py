"""ModernHost Cloudflare AI starter — a streaming chat app powered by Cloudflare
Workers AI (open models: Llama and friends), with saved conversations.

It needs two env vars, which ModernHost injects for you when you connect your
Cloudflare key on your account page:
  CF_AI_TOKEN    a Cloudflare API token. Workers AI · Read runs the models;
                 add Account Analytics · Read as well to see your Neuron usage.
  CF_ACCOUNT_ID  your Cloudflare account id (32 hex characters)
Inference runs on your own Cloudflare account (free up to 10k Neurons/day).

Saved chats live in SQLite under MH_DATA_DIR (ModernHost mounts a persistent
volume there). If no writable dir is found, the server simply doesn't persist
and the browser keeps its own local copy — the app still works.

Locally: `export CF_AI_TOKEN=... CF_ACCOUNT_ID=...` then `python app.py`.
"""
import json
import os
import sqlite3
import time
import uuid
from datetime import datetime, timezone

import requests
from flask import (Flask, Response, g, jsonify, render_template, request,
                   session, stream_with_context)

from auth import init_auth

app = Flask(__name__)
init_auth(app)  # private-by-default auth gate (no-op when run locally; see auth.py)
# Session is also used to scope saved chats to whoever is signed in. init_auth sets
# the key when the gate is on; set a fallback so sessions work when it's off (local).
if not app.secret_key:
    app.secret_key = os.environ.get("MH_SESSION_SECRET") or os.urandom(32)

CF_API = "https://api.cloudflare.com/client/v4"
CF_GRAPHQL = f"{CF_API}/graphql"
TIMEOUT = 120
FREE_NEURONS_PER_DAY = 10000  # Cloudflare's free allocation, resets 00:00 UTC

# Models the picker is allowed to use. The server only ever lets a request use a
# model in this map, so a tampered client can't run (and bill) an arbitrary one.
# Keep slugs current with the Workers AI catalogue.
MODELS = {
    # Verified against the live Workers AI catalogue 2026-12-20. The old defaults
    # llama-3.1-8b-instruct and llama-3.2-3b-instruct are PAST their deprecation
    # date (5/30/2026) and off the current catalogue page, so they're dropped.
    "@cf/meta/llama-4-scout-17b-16e-instruct":      "Llama 4 Scout 17B (default)",
    "@cf/meta/llama-3.3-70b-instruct-fp8-fast":     "Llama 3.3 70B (most capable)",
    "@cf/openai/gpt-oss-20b":                       "GPT-OSS 20B (fast)",
    "@cf/mistralai/mistral-small-3.1-24b-instruct": "Mistral Small 3.1 24B",
    "@cf/qwen/qwen2.5-coder-32b-instruct":          "Qwen2.5 Coder 32B (coding)",
}
DEFAULT_MODEL = os.environ.get("CF_AI_MODEL", "@cf/meta/llama-4-scout-17b-16e-instruct")
if DEFAULT_MODEL not in MODELS:
    DEFAULT_MODEL = "@cf/meta/llama-4-scout-17b-16e-instruct"

SYSTEM = os.environ.get(
    "CF_AI_SYSTEM",
    "You are a helpful assistant hosted on ModernHost. Be concise, friendly, and accurate.",
)
MAX_TOKENS = int(os.environ.get("CF_AI_MAX_TOKENS", "2048"))


def _creds():
    return os.environ.get("CF_AI_TOKEN", ""), os.environ.get("CF_ACCOUNT_ID", "")


# ── Saved conversations (SQLite) ─────────────────────────────────────────────
# Source of truth is this DB on the persistent volume; the browser mirrors it in
# localStorage for instant paint + a fallback when the volume/DB is unavailable.

def _resolve_data_dir():
    """First writable dir wins: the injected MH_DATA_DIR (the mounted volume),
    then /data, then a local ./data for laptop dev. None => persistence off."""
    for p in (os.environ.get("MH_DATA_DIR"), "/data",
              os.path.join(os.path.dirname(os.path.abspath(__file__)), "data")):
        if not p:
            continue
        try:
            os.makedirs(p, exist_ok=True)
            probe = os.path.join(p, ".write-probe")
            with open(probe, "w") as fh:
                fh.write("ok")
            os.remove(probe)
            return p
        except Exception:
            continue
    return None


DATA_DIR = _resolve_data_dir()
DB_PATH = os.path.join(DATA_DIR, "chat.db") if DATA_DIR else None


def _db():
    """One connection per request; WAL so a reader never blocks the stream writer."""
    if not DB_PATH:
        return None
    conn = getattr(g, "_db", None)
    if conn is None:
        conn = g._db = sqlite3.connect(DB_PATH, timeout=10)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA busy_timeout=5000")
    return conn


@app.teardown_appcontext
def _close_db(_exc):
    conn = getattr(g, "_db", None)
    if conn is not None:
        conn.close()


def _init_db():
    if not DB_PATH:
        app.logger.warning("No writable data dir; saved chats disabled (client keeps a local copy).")
        return
    try:
        conn = sqlite3.connect(DB_PATH, timeout=10)
        conn.executescript("""
            CREATE TABLE IF NOT EXISTS conversations (
                id         TEXT PRIMARY KEY,
                owner      TEXT NOT NULL,
                title      TEXT NOT NULL DEFAULT 'New chat',
                model      TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS messages (
                id         INTEGER PRIMARY KEY AUTOINCREMENT,
                conv_id    TEXT NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
                role       TEXT NOT NULL,
                content    TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS conv_owner_idx ON conversations(owner, updated_at DESC);
            CREATE INDEX IF NOT EXISTS msg_conv_idx   ON messages(conv_id, id);
        """)
        conn.commit()
        conn.close()
    except Exception:
        app.logger.exception("chat DB init failed; continuing without server persistence")


def _now():
    return datetime.now(timezone.utc).isoformat()


def _owner_key():
    """Scope saved chats to whoever is signed in. SSO admits only the app owner;
    shared-password users share one bucket; local dev is its own."""
    a = session.get("mh_auth")
    if a == "sso":
        return "owner:" + os.environ.get("MH_OWNER_CLIENT_ID", "0")
    if a == "password":
        return "shared"
    return "local"


def _own_conv(conn, conv_id):
    """Return the row only if it belongs to the caller — the IDOR guard."""
    row = conn.execute("SELECT * FROM conversations WHERE id=? AND owner=?",
                        (conv_id, _owner_key())).fetchone()
    return row


_init_db()


@app.get("/")
def index():
    return render_template("index.html", models=MODELS, default_model=DEFAULT_MODEL,
                           persist=bool(DB_PATH))


@app.get("/healthz")
def healthz():
    tok, acct = _creds()
    return {
        "ok": True,
        "default_model": DEFAULT_MODEL,
        "models": list(MODELS),
        "key_present": bool(tok and acct),
        "persist": bool(DB_PATH),
    }


@app.get("/api/conversations")
def list_conversations():
    conn = _db()
    if not conn:
        return jsonify({"persist": False, "conversations": []})
    rows = conn.execute(
        "SELECT id, title, model, updated_at FROM conversations WHERE owner=? "
        "ORDER BY updated_at DESC LIMIT 200", (_owner_key(),)).fetchall()
    return jsonify({"persist": True, "conversations": [dict(r) for r in rows]})


@app.get("/api/conversations/<conv_id>")
def get_conversation(conv_id):
    conn = _db()
    if not conn:
        return jsonify({"error": "not found"}), 404
    if not _own_conv(conn, conv_id):
        return jsonify({"error": "not found"}), 404
    msgs = conn.execute(
        "SELECT role, content FROM messages WHERE conv_id=? ORDER BY id", (conv_id,)).fetchall()
    return jsonify({"id": conv_id, "messages": [dict(m) for m in msgs]})


@app.delete("/api/conversations/<conv_id>")
def delete_conversation(conv_id):
    conn = _db()
    if not conn:
        return jsonify({"ok": True})
    if not _own_conv(conn, conv_id):
        return jsonify({"error": "not found"}), 404
    conn.execute("DELETE FROM messages WHERE conv_id=?", (conv_id,))
    conn.execute("DELETE FROM conversations WHERE id=? AND owner=?", (conv_id, _owner_key()))
    conn.commit()
    return jsonify({"ok": True})


@app.get("/api/usage")
def usage():
    """Today's Workers AI Neurons, from Cloudflare's GraphQL analytics. Needs a
    token with Account Analytics · Read; the inference-only token can't read it,
    in which case Cloudflare returns HTTP 200 with an error in the body — so we
    check the payload, not the status, and the UI just hides the meter."""
    tok, acct = _creds()
    if not (tok and acct):
        return jsonify({"ok": False, "reason": "no-credentials"})
    today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    query = ("query($a:string!,$d:string!){viewer{accounts(filter:{accountTag:$a}){"
             "aiInferenceAdaptiveGroups(limit:1000,filter:{date_geq:$d,date_leq:$d}){"
             "sum{totalNeurons}}}}}")
    try:
        r = requests.post(CF_GRAPHQL, headers={"Authorization": f"Bearer {tok}"},
                          json={"query": query, "variables": {"a": acct, "d": today}},
                          timeout=20)
        body = r.json() if r.content else {}
    except Exception:
        return jsonify({"ok": False, "reason": "unreachable"})
    if body.get("errors"):
        # Almost always a missing Account Analytics scope on the token.
        return jsonify({"ok": False, "reason": "no-analytics-scope"})
    try:
        groups = body["data"]["viewer"]["accounts"][0]["aiInferenceAdaptiveGroups"]
        used = sum((grp.get("sum") or {}).get("totalNeurons", 0) for grp in groups)
    except (KeyError, IndexError, TypeError):
        return jsonify({"ok": False, "reason": "unexpected-shape"})
    used = round(used)
    return jsonify({"ok": True, "used": used, "limit": FREE_NEURONS_PER_DAY,
                    "remaining": max(0, FREE_NEURONS_PER_DAY - used)})


def _clean_history(data):
    """Keep only well-formed, recent turns; cap each so one request can't blow the budget."""
    return [
        {"role": m["role"], "content": str(m["content"])[:8000]}
        for m in (data.get("messages") or [])
        if isinstance(m, dict) and m.get("role") in ("user", "assistant") and m.get("content")
    ][-20:]


def _persist_turn(conv_id, model, user_msg, assistant_msg):
    """Write the just-finished user+assistant pair. Best-effort: a DB hiccup must
    never break the chat (the browser still has its localStorage copy)."""
    if not DB_PATH:
        return
    try:
        conn = sqlite3.connect(DB_PATH, timeout=10)
        conn.execute("PRAGMA busy_timeout=5000")
        owner = _owner_key()
        exists = conn.execute("SELECT 1 FROM conversations WHERE id=? AND owner=?",
                              (conv_id, owner)).fetchone()
        now = _now()
        if not exists:
            title = (user_msg or "New chat").strip().replace("\n", " ")[:60] or "New chat"
            conn.execute("INSERT INTO conversations(id,owner,title,model,created_at,updated_at) "
                        "VALUES(?,?,?,?,?,?)", (conv_id, owner, title, model, now, now))
        else:
            conn.execute("UPDATE conversations SET updated_at=?, model=? WHERE id=? AND owner=?",
                        (now, model, conv_id, owner))
        if user_msg:
            conn.execute("INSERT INTO messages(conv_id,role,content,created_at) VALUES(?,?,?,?)",
                        (conv_id, "user", user_msg, now))
        if assistant_msg:
            conn.execute("INSERT INTO messages(conv_id,role,content,created_at) VALUES(?,?,?,?)",
                        (conv_id, "assistant", assistant_msg, now))
        conn.commit()
        conn.close()
    except Exception:
        app.logger.exception("persist turn failed (chat still served)")


@app.post("/api/chat")
def chat():
    data = request.get_json(silent=True) or {}
    history = _clean_history(data)
    model = data.get("model") if data.get("model") in MODELS else DEFAULT_MODEL
    tok, acct = _creds()

    # Conversation id: honor a client-supplied one if sane, else mint one. The
    # new id is returned to the client in the final `done` event.
    conv_id = data.get("conversation_id")
    if not (isinstance(conv_id, str) and conv_id.replace("-", "").isalnum() and len(conv_id) <= 40):
        conv_id = uuid.uuid4().hex

    if not history:
        return jsonify({"error": "Send at least one message."}), 400
    if not (tok and acct):
        return jsonify({"error": "No Cloudflare credentials set. Connect your Cloudflare "
                                 "key on the ModernHost dashboard, then redeploy."}), 503

    last_user = next((m["content"] for m in reversed(history) if m["role"] == "user"), "")
    messages = [{"role": "system", "content": SYSTEM}] + history

    def sse(event, payload):
        return f"event: {event}\ndata: {json.dumps(payload)}\n\n"

    @stream_with_context
    def generate():
        url = f"{CF_API}/accounts/{acct}/ai/run/{model}"
        full = ""
        try:
            with requests.post(
                url,
                headers={"Authorization": f"Bearer {tok}"},
                json={"messages": messages, "stream": True, "max_tokens": MAX_TOKENS},
                stream=True, timeout=TIMEOUT,
            ) as r:
                if r.status_code in (401, 403):
                    yield sse("error", {"error": "Your Cloudflare token was rejected. Check it on the dashboard."})
                    return
                if r.status_code == 429:
                    yield sse("error", {"error": "Cloudflare rate limit or daily free quota reached. Try again later."})
                    return
                if r.status_code >= 400:
                    detail = ""
                    try:
                        detail = ((r.json().get("errors") or [{}])[0] or {}).get("message", "")
                    except Exception:
                        pass
                    yield sse("error", {"error": f"Cloudflare error {r.status_code}. {detail}".strip()})
                    return

                ctype = (r.headers.get("content-type") or "").lower()
                if "text/event-stream" in ctype:
                    for line in r.iter_lines(decode_unicode=True):
                        if not line or not line.startswith("data:"):
                            continue
                        chunk = line[5:].strip()
                        if chunk == "[DONE]":
                            break
                        try:
                            obj = json.loads(chunk)
                        except ValueError:
                            continue
                        text = obj.get("response", "")
                        if text:
                            full += text
                            yield sse("delta", {"text": text})
                else:
                    body = r.json()
                    text = ((body.get("result") or {}).get("response")) or ""
                    if text:
                        full += text
                        yield sse("delta", {"text": text})
                    elif not body.get("success", True):
                        yield sse("error", {"error": "Cloudflare returned no text."})
                        return
                if full:
                    _persist_turn(conv_id, model, last_user, full)
                yield sse("done", {"model": model, "conversation_id": conv_id})
        except requests.Timeout:
            yield sse("error", {"error": "Cloudflare took too long to respond. Try again."})
        except Exception:
            app.logger.exception("cf chat stream failed")
            yield sse("error", {"error": "Something went wrong talking to Cloudflare AI."})

    return Response(generate(), mimetype="text/event-stream",
                    headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", "3000")))
