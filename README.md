# ModernHost Cloudflare AI starter

A tiny streaming chat app powered by **Cloudflare Workers AI** (open models like
Llama). Deploy it on ModernHost, connect your Cloudflare key once, and you have a
private chatbot running on your own Cloudflare account — free up to 10k Neurons a day.

## How it works

The app calls the Workers AI REST API
(`POST /accounts/{account_id}/ai/run/{model}`) and streams the reply back to the
browser over SSE. It reads two environment variables:

| Env var          | What it is                                        |
|------------------|---------------------------------------------------|
| `CF_AI_TOKEN`    | a Workers AI API token (Account · Workers AI · Read) |
| `CF_ACCOUNT_ID`  | your Cloudflare account id (32 hex characters)    |

On ModernHost both are **injected for you**: connect your Cloudflare key on your
account page, then deploy (or redeploy) this app. Before a key is connected the
app still boots and shows a friendly "connect your key" message.

Optional overrides: `CF_AI_MODEL`, `CF_AI_SYSTEM`, `CF_AI_MAX_TOKENS`.

## Run it locally

```bash
pip install -r requirements.txt
export CF_AI_TOKEN=...      # your Workers AI token
export CF_ACCOUNT_ID=...    # your account id
python app.py              # http://localhost:3000
```

Run locally, auth is off and the app is wide open. On ModernHost it's private by
default (sign in with your ModernHost account, or a shared password you set).

## Models

The picker offers Llama 3.1 8B (balanced, default), Llama 4 Scout 17B (most
capable), and Llama 3.2 3B (fastest). Edit the `MODELS` map in `app.py` to add
any other [Workers AI text model](https://developers.cloudflare.com/workers-ai/models/).
Bigger models use more of your daily Neurons.
