"""ModernHost Cloudflare AI starter — a minimal streaming chat app powered by
Cloudflare Workers AI (open models: Llama and friends).

It needs two env vars, which ModernHost injects for you when you connect your
Cloudflare key on your account page:
  CF_AI_TOKEN    a Workers AI API token (Account · Workers AI · Read)
  CF_ACCOUNT_ID  your Cloudflare account id (32 hex characters)
Inference runs on your own Cloudflare account (free up to 10k Neurons/day).
Locally: `export CF_AI_TOKEN=... CF_ACCOUNT_ID=...`
"""
import json
import os

import requests
from flask import Flask, Response, jsonify, render_template, request, stream_with_context

from auth import init_auth

app = Flask(__name__)
init_auth(app)  # private-by-default auth gate (no-op when run locally; see auth.py)

CF_API = "https://api.cloudflare.com/client/v4"
TIMEOUT = 120

# Models the picker is allowed to use. The default is a fast, free-tier-friendly
# 8B; Scout is the most capable (costs more of your daily Neurons); 3B is fastest.
# The server only ever lets a request use a model that's in this map.
MODELS = {
    "@cf/meta/llama-3.1-8b-instruct":          "Llama 3.1 8B (balanced)",
    "@cf/meta/llama-4-scout-17b-16e-instruct": "Llama 4 Scout 17B (most capable)",
    "@cf/meta/llama-3.2-3b-instruct":          "Llama 3.2 3B (fastest)",
}
DEFAULT_MODEL = os.environ.get("CF_AI_MODEL", "@cf/meta/llama-3.1-8b-instruct")
if DEFAULT_MODEL not in MODELS:
    DEFAULT_MODEL = "@cf/meta/llama-3.1-8b-instruct"

SYSTEM = os.environ.get(
    "CF_AI_SYSTEM",
    "You are a helpful assistant hosted on ModernHost. Be concise, friendly, and accurate.",
)
MAX_TOKENS = int(os.environ.get("CF_AI_MAX_TOKENS", "2048"))


def _creds():
    return os.environ.get("CF_AI_TOKEN", ""), os.environ.get("CF_ACCOUNT_ID", "")


@app.get("/")
def index():
    return render_template("index.html", models=MODELS, default_model=DEFAULT_MODEL)


@app.get("/healthz")
def healthz():
    tok, acct = _creds()
    return {
        "ok": True,
        "default_model": DEFAULT_MODEL,
        "models": list(MODELS),
        "key_present": bool(tok and acct),
    }


def _clean_history(data):
    """Keep only well-formed, recent turns; cap each so one request can't blow the budget."""
    return [
        {"role": m["role"], "content": str(m["content"])[:8000]}
        for m in (data.get("messages") or [])
        if isinstance(m, dict) and m.get("role") in ("user", "assistant") and m.get("content")
    ][-20:]


@app.post("/api/chat")
def chat():
    data = request.get_json(silent=True) or {}
    history = _clean_history(data)
    model = data.get("model") if data.get("model") in MODELS else DEFAULT_MODEL
    tok, acct = _creds()

    if not history:
        return jsonify({"error": "Send at least one message."}), 400
    if not (tok and acct):
        return jsonify({"error": "No Cloudflare credentials set. Connect your Cloudflare "
                                 "key on the ModernHost dashboard, then redeploy."}), 503

    messages = [{"role": "system", "content": SYSTEM}] + history

    def sse(event, payload):
        return f"event: {event}\ndata: {json.dumps(payload)}\n\n"

    @stream_with_context
    def generate():
        url = f"{CF_API}/accounts/{acct}/ai/run/{model}"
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
                    # Streamed: lines like  data: {"response": "..."}  ending with  data: [DONE]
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
                            yield sse("delta", {"text": text})
                else:
                    # Streaming not honored — fall back to the single JSON result
                    # so the app still works instead of showing a blank reply.
                    body = r.json()
                    text = ((body.get("result") or {}).get("response")) or ""
                    if text:
                        yield sse("delta", {"text": text})
                    elif not body.get("success", True):
                        yield sse("error", {"error": "Cloudflare returned no text."})
                        return
                yield sse("done", {"model": model})
        except requests.Timeout:
            yield sse("error", {"error": "Cloudflare took too long to respond. Try again."})
        except Exception:
            app.logger.exception("cf chat stream failed")
            yield sse("error", {"error": "Something went wrong talking to Cloudflare AI."})

    return Response(generate(), mimetype="text/event-stream",
                    headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", "3000")))
