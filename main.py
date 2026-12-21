from fastapi import FastAPI, HTTPException, Header, BackgroundTasks
from pydantic import BaseModel
from datetime import datetime, timezone
import sqlite3
import httpx
import time
import uuid
import asyncio

app = FastAPI(title="API Rate Limiter & Webhook Engine", version="1.0")

# In-memory Sliding Window Rate Limiter (5 requests per 60 seconds per API key)
RATE_LIMIT_MAX_REQ = 5
RATE_LIMIT_WINDOW_SEC = 60
request_logs = {}  # {api_key: [timestamp1, timestamp2, ...]}

def get_db():
    conn = sqlite3.connect("webhooks.db", check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn

db = get_db()
db.execute("""
CREATE TABLE IF NOT EXISTS api_keys (
    api_key TEXT PRIMARY KEY,
    owner TEXT NOT NULL,
    active INTEGER DEFAULT 1,
    created_at TEXT NOT NULL
)
""")
db.execute("""
CREATE TABLE IF NOT EXISTS webhook_logs (
    id TEXT PRIMARY KEY,
    api_key TEXT NOT NULL,
    target_url TEXT NOT NULL,
    event_type TEXT NOT NULL,
    status TEXT NOT NULL,
    attempts INTEGER DEFAULT 0,
    last_error TEXT,
    created_at TEXT NOT NULL
)
""")
db.commit()

class KeyRequest(BaseModel):
    owner: str

class WebhookRequest(BaseModel):
    target_url: str
    event_type: str
    payload: dict

def check_rate_limit(api_key: str):
    now = time.time()
    window_start = now - RATE_LIMIT_WINDOW_SEC
    timestamps = [t for t in request_logs.get(api_key, []) if t > window_start]
    if len(timestamps) >= RATE_LIMIT_MAX_REQ:
        raise HTTPException(
            status_code=429,
            detail=f"Rate limit exceeded. Max {RATE_LIMIT_MAX_REQ} requests per {RATE_LIMIT_WINDOW_SEC}s."
        )
    timestamps.append(now)
    request_logs[api_key] = timestamps
    return RATE_LIMIT_MAX_REQ - len(timestamps)

async def deliver_webhook_with_retry(log_id: str, target_url: str, event_type: str, payload: dict):
    max_retries = 3
    for attempt in range(1, max_retries + 1):
        try:
            async with httpx.AsyncClient(timeout=5.0) as client:
                res = await client.post(target_url, json={"event": event_type, "data": payload})
                res.raise_for_status()
            db.execute(
                "UPDATE webhook_logs SET status = ?, attempts = ?, last_error = NULL WHERE id = ?",
                ("DELIVERED", attempt, log_id)
            )
            db.commit()
            return
        except Exception as e:
            db.execute(
                "UPDATE webhook_logs SET status = ?, attempts = ?, last_error = ? WHERE id = ?",
                ("RETRYING" if attempt < max_retries else "FAILED", attempt, str(e), log_id)
            )
            db.commit()
            if attempt < max_retries:
                await asyncio.sleep(2 ** attempt)  # Exponential backoff: 2s, 4s

@app.post("/keys/generate")
def generate_api_key(req: KeyRequest):
    new_key = f"rk_live_{uuid.uuid4().hex[:16]}"
    now = datetime.now(timezone.utc).isoformat()
    db.execute("INSERT INTO api_keys (api_key, owner, created_at) VALUES (?, ?, ?)", (new_key, req.owner, now))
    db.commit()
    return {"api_key": new_key, "owner": req.owner, "rate_limit": f"{RATE_LIMIT_MAX_REQ}/min"}

@app.get("/api/protected-data")
def get_protected_data(x_api_key: str = Header(None)):
    if not x_api_key:
        raise HTTPException(status_code=401, detail="Missing X-API-Key header")
    row = db.execute("SELECT * FROM api_keys WHERE api_key = ? AND active = 1", (x_api_key,)).fetchone()
    if not row:
        raise HTTPException(status_code=403, detail="Invalid or revoked API key")
    remaining = check_rate_limit(x_api_key)
    return {"message": "Request allowed", "owner": row["owner"], "remaining_requests": remaining}

@app.post("/webhooks/trigger")
def trigger_webhook(req: WebhookRequest, background_tasks: BackgroundTasks, x_api_key: str = Header(None)):
    if not x_api_key:
        raise HTTPException(status_code=401, detail="Missing X-API-Key header")
    row = db.execute("SELECT * FROM api_keys WHERE api_key = ? AND active = 1", (x_api_key,)).fetchone()
    if not row:
        raise HTTPException(status_code=403, detail="Invalid or revoked API key")
    check_rate_limit(x_api_key)
    
    log_id = str(uuid.uuid4())
    now = datetime.now(timezone.utc).isoformat()
    db.execute(
        "INSERT INTO webhook_logs (id, api_key, target_url, event_type, status, created_at) VALUES (?, ?, ?, ?, ?, ?)",
        (log_id, x_api_key, req.target_url, req.event_type, "QUEUED", now)
    )
    db.commit()
    background_tasks.add_task(deliver_webhook_with_retry, log_id, req.target_url, req.event_type, req.payload)
    return {"log_id": log_id, "status": "QUEUED"}

@app.get("/webhooks/logs")
def get_webhook_logs(x_api_key: str = Header(None)):
    if not x_api_key:
        raise HTTPException(status_code=401, detail="Missing X-API-Key header")
    rows = db.execute("SELECT * FROM webhook_logs WHERE api_key = ? ORDER BY created_at DESC", (x_api_key,)).fetchall()
    return [dict(r) for r in rows]
