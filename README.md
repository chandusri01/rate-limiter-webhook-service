# API Rate Limiter & Webhook Delivery Engine

Built with FastAPI, SQLite, and HTTPX.

## Features
- API Key Management (POST /keys/generate)
- Sliding Window Rate Limiter (GET /api/protected-data - 5 req/min)
- Async Webhook Delivery with Auto-Retry (POST /webhooks/trigger)
- Delivery Audit Logs (GET /webhooks/logs)

## Run Locally
Run: uvicorn main:app --reload
