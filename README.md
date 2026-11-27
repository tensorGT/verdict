<p align="center">
  <img src="docs/banner.svg" alt="Verdict Banner" width="100%" />
</p>

# Verdict — Open-Source Visitor Intelligence & Anti-Trial-Abuse Engine

**Verdict** is a self-hosted, auth-agnostic **device fingerprinting, visitor intelligence, and anti-abuse platform** written in **Go** with a zero-dependency **Web SDK** and mobile starter kits.

Drop it in **pre-auth** (block or challenge before signup), **post-auth** (link accounts & detect fraud rings), or **on-demand** (strip free trials or promo codes while still converting users). Keep 100% of your visitor data on your own infrastructure.

---

## Architecture

<p align="center">
  <img src="docs/architecture.svg" alt="Verdict Architecture" width="100%" />
</p>

### Key Design Highlights
- **Dual Runtime Modes:**
  - **Dev Mode (`go run ./cmd/server`):** Boots in seconds with pure-Go SQLite + bounded in-memory LRU/TTL cache (emits a loud startup warning that it is *not meant for production*).
  - **Production Mode (`docker compose up`):** Switches seamlessly to **Nginx L7 Load Balancer**, **PgBouncer → PostgreSQL Primary + WAL Streaming Read Replica**, **Redis 7.4** (Singleflight + TTL Jitter + `SetNX` locks), **Redpanda/Kafka** (Transactional Outbox + DLQ), **Consistent-Hash Sharded Workers**, and **SeaweedFS S3**.
- **Max-Mode Multi-Layer Fingerprinting:**
  - **Hardware & Rendering:** WebGL vendor/renderer/hash, Canvas 2D pixel hash, `OfflineAudioContext` waveform hash, CPU cores, RAM, screen/DPR, and font probing.
  - **Fuzzy Cross-Browser Matching:** 64-bit **SimHash / LSH** + `/24` subnet environment fallback catches cleared cookies, Incognito mode, and switching browsers (e.g. Chrome ↔ Edge ↔ Brave).
  - **Identity & Cross-Layer Checks:** Gmail dot/`+alias` canonicalization, disposable email detection, `User-Agent` vs. GPU/OS spoofing, `CF-IPCountry` vs. timezone mismatch, and passive keystroke/mouse entropy.
  - **Zero-Latency `sealed_result`:** AES-256-GCM encrypted verification token returned on `/v1/collect` for optional local decryption.
- **Granular Live Policy & Observability:**
  - Hot-reloadable score thresholds (`challenge`, `deny_trial`, `block`) and rule weights via `/app/admin.html` or `PUT /v1/admin/policy`.
  - Real-time **SSE stream** (`/v1/stream`), **gRPC** (`:50051`), and **Prometheus** metrics (`/metrics`).

---

## Quick Start (Dev Mode)

```bash
go run ./cmd/server
```

Open in your browser:
- **Signup, Login & Free Trial Test App:** `http://localhost:8080/app/signup.html`
- **Granular Admin Dashboard (Live Policy + SSE Feed):** `http://localhost:8080/app/admin.html`
- **SDK Playground:** `http://localhost:8080/demo/`
- **Prometheus Metrics:** `http://localhost:8080/metrics`

## Production Stack (Docker Compose)

```bash
docker compose up -d --build
curl http://localhost:8080/readyz
```

Services started: `nginx` (`:8080`), `api-1`, `api-2`, `worker-1`, `worker-2`, `pgbouncer`, `postgres-primary` (`:15432`), `postgres-replica`, `redis` (`:16379`), `redpanda` (`:19092`), and `minio` / SeaweedFS S3 (`:19000`).

---

## API Flow (Two-Step `request_id` Pattern)

1. **Client SDK (`web/sdk/verdict.js`)** fetches `GET /v1/challenge`, collects signals, and calls `POST /v1/collect` → receives `{ request_id, visitor_id, confidence, sealed_result }`.
2. **Your Backend** calls `POST /v1/events/{request_id}/verify` with `X-API-Key`:

```json
{
  "request_id": "req_01JDR8K9M2X7P4Q1W5Z",
  "visitor_id": "vis_127e9afd66845663",
  "visitor_found": true,
  "confidence": 0.91,
  "match_type": "fuzzy_hardware_lsh",
  "decision": {
    "risk_score": 80,
    "risk_level": "high",
    "verdict": "deny_trial",
    "recommended_actions": ["strip_free_trial", "require_card_upfront"],
    "policy_id": "pol_default_phase2_v1"
  },
  "rule_hits": [
    { "rule": "device_seen_on_prior_trial", "weight": 45, "detail": "Device already claimed 1 prior trial(s)." },
    { "rule": "email_alias_normalized_match", "weight": 25, "detail": "Normalized email matches existing account." },
    { "rule": "incognito_mode", "weight": 10, "detail": "Private browsing storage heuristic triggered." }
  ]
}
```

See [examples/better-auth-hook.ts](examples/better-auth-hook.ts) for a 15-line Better Auth integration, and [sdk/mobile](sdk/mobile) for Android/iOS starters.

---

## Running Tests

```bash
go test -v ./...
```
