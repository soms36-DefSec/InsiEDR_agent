# InsiEDR Cross-Repo AES-256-GCM & Full-Stack Key Rotation Runbook

> **Non-Negotiable Secret Handling Rule:** Never print, echo, paste into tickets/logs/chat, or commit any plaintext AES key, password, or token. Always verify and reference cryptographic material solely by its leading SHA-256 prefix (`sha256[:12]` or `sha256[:8]`).

---

## 1. Scope & Incident Background

This runbook governs coordinated credential generation, rotation, and validation across **`InsiEDR_Server`** and **`InsiEDR-agent`**.

### Historical Public Git Exposure Requiring Full Rotation
- **`InsiEDR-agent`:**
  - Commit `eff085c` introduced a plaintext AES key (`bb980082`) in `deploy/InsiEDR-Package/agent_config.json` and inherited an earlier AES key (`b9508ab3`) in `agent_config.json.example` (previously also present in `517cb00`, `8c49162`, `dca154b`, `d82ce9e`).
  - Initial legacy-Python prototype commits (`07c71a2`, `517cb00`) also contained a retired 64-hex key (`7cca81d8`), later removed in `e472373`.
  - Active `HEAD` configs (`deploy/InsiEDR-Package/agent_config.json` and `agent_config.json.example`) contain zero secrets. Historical commits are preserved without rewriting Git history via `.gitleaks.toml` (`condition = "AND"` scoped to the exact historical commit SHAs, file paths, and structural regexes).
- **`InsiEDR_Server`:**
  - Historical commits in `.env` (21 Sep), `.env.example`, `scripts/run_soc_batch_matrix.py`, and `scripts/run_real_sensor_matrix.py` exposed AES, PostgreSQL, Redis, and ClickHouse credentials (tracked via `.gitleaksignore`).

Because those historical values appeared in Git history, **all production/lab environments must use freshly generated credentials** and follow the procedures below.

---

## 2. Architecture & Critical Rotation Invariants

1. **Primary & Historical AES-256-GCM Key Loading (`InsiEDR_Server`):**
   - Primary key: `INSIEDR_AES_KEY` (64-char hex = 32 bytes, or `INSIEDR_AES_KEY_PATH`), decoded by `shared/crypto_utils.py:81-89`.
   - Grace-window previous keys: `INSIEDR_PREVIOUS_AES_KEYS` in JSON (`{"<kid>":{"key":"<64-hex>","expires_at":"<YYYY-MM-DDTHH:MM:SSZ>"}}`) or comma format (`<kid>:<64-hex>@<YYYY-MM-DDTHH:MM:SSZ>`).
   - Startup validation (`server/config.py:327-332,635-705`) **rejects** undated entries, naive timestamps without an explicit timezone (`Z` or offset), malformed JSON, or invalid key lengths. Restarts never extend a key's lifetime.
2. **Zero-Log-Loss Contract (HTTP 503):**
   - When an incoming batch fails decryption across both primary and non-expired previous keys, `server/api/ingestion.py:82-118,530-534` (and WebSocket ingestion at `lines 993-996,1021-1024`) raises `UndecryptableBatchError`, returning **HTTP 503** (`error: "undecryptable_batch"`, `Retry-After: 60`), incrementing `ingest_undecryptable_batches_total`, and recording `UNDECRYPTABLE = "undecryptable_batches"` in `ingest_warnings`.
   - Agents retain spooled batches in `spool.db` and retry automatically instead of dropping or quarantining telemetry.
3. **CRITICAL `key_id != "default"` Rule (`server/crypto/aesgcm_plugin.py:85-95`):**
   - When `envelope["key_id"]` matches a key in `INSIEDR_PREVIOUS_AES_KEYS`, `AESGCMPlugin.decrypt()` checks `if now >= expires_at:` at `line 87` and **immediately raises `AESGCMPluginError` without falling through to the primary cipher** (`line 95`).
   - Windows agents send `"key_id": "default"` by default (`deploy/InsiEDR-Package/agent_config.json:5`, `agent_config.json.example:5`).
   - Therefore, retired keys placed in `INSIEDR_PREVIOUS_AES_KEYS` **MUST use a distinct retired `key_id`** (e.g., `prev-20261206T033000Z`), **NEVER `"default"`**. Using `"default"` would break newly rotated `"default"` agents once `expires_at` passes.
4. **Control-Plane HMAC & Transport Behavior:**
   - Server `policy_matrix` (`signature_hmac` in `server/api/ingestion.py:262-264`) and remote tasks (`signature` in `server/api/agents.py:45-46`) are signed with HMAC-SHA256 using only the **primary** `INSIEDR_AES_KEY`, and verified by the agent against its local `aes_key_base64` (`src/transport/sender.rs:687-700`, `src/control/mod.rs:106-132`).
   - During a grace window, un-rotated agents continue uploading telemetry via `INSIEDR_PREVIOUS_AES_KEYS`, but reject signed policy updates / tasks until their `aes_key_base64` is updated.
   - Additionally, `src/transport/sender.rs:702-710` refuses runtime `config_update` credential pushes over plain `http://`. Until HTTPS is enabled on nginx, rotate endpoint AES keys via `site.key` + `install.bat` or local `agent_config.json` update + `--seal-config`.
5. **URL-Safe Database & Cache Passwords (`docker-compose.yml:308-309`):**
   - `docker-compose.yml` interpolates `${POSTGRES_PASSWORD}` into `INSIEDR_DATABASE_DSN` and `${REDIS_PASSWORD}` into `INSIEDR_REDIS_URL` without URL-encoding. Passwords containing `$`, `@`, `:`, `/`, `?`, `#`, or `%` break URL parsing or Compose variable substitution.
   - `scripts/generate_keys.py --full-stack` generates strictly 64-char lowercase hex (`[0-9a-f]{64}`) for all passwords and tokens.

---

## 3. Pre-Flight & Avoiding the 5 Dec Phase 1 Failure (`InsiEDR_Handover_2026-12-05.md` §7.4 & §10.2)

1. **Create Verified Backups First (NEVER run `docker compose down -v`):**
   ```bash
   mkdir -p ~/insiedr-backups
   umask 077
   cp .env ~/insiedr-backups/.env.bak.$(date -u +%Y%m%dT%H%M%SZ)
   chmod 600 ~/insiedr-backups/.env.bak.*
   docker compose exec -T db pg_dump -U insiedr -Fc insiedr_db > ~/insiedr-backups/insiedr_db.$(date -u +%Y%m%dT%H%M%SZ).dump
   pg_restore -l ~/insiedr-backups/insiedr_db.*.dump | tail -n 5
   ```
2. **Clear Exported Shell Variables Before Any Compose Command:**
   Both `docker compose` interpolation and `server/app.py:46` (`if key not in os.environ`) allow exported shell variables to silently override `.env`. Always clear them in the active shell:
   ```bash
   unset POSTGRES_PASSWORD REDIS_PASSWORD CLICKHOUSE_PASSWORD \
         INSIEDR_AES_KEY INSIEDR_PREVIOUS_AES_KEYS \
         INSIEDR_DATABASE_DSN INSIEDR_REDIS_URL INSIEDR_CLICKHOUSE_PASSWORD \
         INSIEDR_SECRET_KEY INSIEDR_OPERATOR_API_KEY INSIEDR_ENROLLMENT_TOKEN
   ```
3. **Verify Compose Substitution via SHA-256 Hashes (Never Plaintext):**
   After writing `.env` (and before recreating containers), confirm `docker compose config` resolves the exact same hashes as `.env`:
   ```bash
   docker compose config | python3 -c '
   import sys, hashlib, re
   for line in sys.stdin:
       m = re.match(r"\s*(INSIEDR_AES_KEY|POSTGRES_PASSWORD|REDIS_PASSWORD|CLICKHOUSE_PASSWORD|INSIEDR_CLICKHOUSE_PASSWORD|INSIEDR_OPERATOR_API_KEY|INSIEDR_SECRET_KEY):\s*(.+)$", line)
       if m:
           val = m.group(2).strip().strip("\"\x27")
           print(f"{m.group(1)}: len={len(val)} sha256={hashlib.sha256(val.encode()).hexdigest()[:12]}")
   '
   ```
4. **Strict Service Password Update Order:**
   - **PostgreSQL (`db`):** `postgres_data` only applies `POSTGRES_PASSWORD` during initial `initdb`. Update the role password in SQL **before** recreating `backend`:
     ```bash
     NEW_PG_PW=$(grep '^POSTGRES_PASSWORD=' .env.new | cut -d= -f2-)
     docker compose exec -T db psql -U insiedr -d insiedr_db -c "ALTER USER insiedr WITH PASSWORD '${NEW_PG_PW}';"
     unset NEW_PG_PW
     ```
   - **ClickHouse (`clickhouse`):** Update `CLICKHOUSE_PASSWORD` and `INSIEDR_CLICKHOUSE_PASSWORD` in `.env`, then run `docker compose up -d --force-recreate clickhouse backend`. **Do NOT** run SQL `ALTER USER default` inside ClickHouse (it fails with `ACCESS_STORAGE_READONLY`).
   - **Redis (`redis`):** Update `REDIS_PASSWORD` in `.env`, then run `docker compose up -d --force-recreate redis backend`.
   - **Backend (`backend`):** Always recreate (not `restart`) so new `.env` values are loaded:
     ```bash
     docker compose up -d --force-recreate backend
     docker compose exec -T backend python -c "from server.app import load_env; from server.config import config; load_env(); config.validate_configuration()"
     ```

---

## 4. Step-by-Step Rotation Workflows

All commands run from the `InsiEDR_Server` repository root using `scripts/generate_keys.py` (which never prints plaintext secrets to stdout or stderr).

### Workflow A: Full-Stack Pre-Pilot Rotation (0 Active Agents)

Use this before onboarding lab endpoints or when all endpoints are offline/reinstalled together.

1. **Generate `.env.new` and `site.key`:**
   ```bash
   python scripts/generate_keys.py \
     --generate --full-stack \
     --template .env.example \
     --write-env .env.new \
     --write-site-key site.key
   ```
   *(If you already have an `.env` and want to preserve custom non-secret settings, pass `--template .env`.)*
2. **Validate the generated artifacts (zero plaintext output):**
   ```bash
   python scripts/generate_keys.py --validate --env .env.new --site-key site.key --strict-prod
   ```
   *(Ensure `INSIEDR_AGENT_TOKENS` / `INSIEDR_AGENT_BEARER_TOKEN` in `.env.new` do not retain `.env.example` placeholder strings before `--strict-prod`.)*
3. **Update PostgreSQL password first** (Section 3, step 4), sync `~/insiedr-secrets/enrollment_token` (if used outside `.env`), then atomically swap `.env`:
   ```bash
   chmod 600 .env.new site.key
   mv .env.new .env
   unset POSTGRES_PASSWORD REDIS_PASSWORD CLICKHOUSE_PASSWORD \
         INSIEDR_AES_KEY INSIEDR_DATABASE_DSN INSIEDR_REDIS_URL \
         INSIEDR_CLICKHOUSE_PASSWORD INSIEDR_SECRET_KEY \
         INSIEDR_OPERATOR_API_KEY INSIEDR_ENROLLMENT_TOKEN
   docker compose up -d --force-recreate clickhouse redis backend
   ```
4. **Confirm Compose env parity** (Section 3, step 3) and transfer `site.key` securely to the Windows packaging host (never commit `site.key` to Git).

### Workflow B: Live Fleet Grace-Window Rotation (Active Agents Enrolled)

Use this when endpoints are actively shipping telemetry and cannot all be updated simultaneously.

1. **Rotate `INSIEDR_AES_KEY` while preserving the previous key for 48 hours:**
   ```bash
   python scripts/generate_keys.py \
     --rotate-from .env \
     --grace-hours 48 \
     --write-env .env.new \
     --write-site-key site.key
   ```
   This assigns a unique retired `key_id` (`prev-<UTC>`) and fixed UTC `expires_at` (`YYYY-MM-DDTHH:MM:SSZ`), never `"default"`.
2. **Validate `.env.new` and `site.key`:**
   ```bash
   python scripts/generate_keys.py --validate --env .env.new --site-key site.key
   ```
3. **Apply to `backend` without touching DB/Redis volumes:**
   ```bash
   chmod 600 .env.new site.key
   mv .env.new .env
   unset INSIEDR_AES_KEY INSIEDR_PREVIOUS_AES_KEYS
   docker compose up -d --force-recreate backend
   ```
4. **Roll out the new `site.key` to all Windows endpoints** within the grace window (Section 5).
5. **Monitor ingestion & clean up after `expires_at`:**
   - Watch `ingest_undecryptable_batches_total` / `UNDECRYPTABLE` warnings until all endpoints are reporting on the new key.
   - Once `expires_at` has passed and zero endpoints rely on the old key, remove `INSIEDR_PREVIOUS_AES_KEYS` from `.env` and run `docker compose up -d --force-recreate backend`.

---

## 5. Agent-Side `site.key` & DPAPI Sealing (`InsiEDR-agent`)

1. **`site.key` Format Contract:**
   - Single-line, **44-character** standard ASCII base64 encoding of the exact 32 bytes in `INSIEDR_AES_KEY`, with **no UTF-8 BOM** and **no trailing newline**.
   - Gitignored in `InsiEDR-agent/.gitignore` (`site.key`, `agent_config.json`). Never place `site.key` in Git commits or CI artifacts.
2. **Fresh Install or Package Upgrade (`deploy/InsiEDR-Package/install.bat`):**
   - Place `site.key` in the same folder as `install.bat` (alongside `insiedr-service.exe`, `insiedr-broker.exe`, `insiedr-updater.exe`, `insiedr_amsi.dll`, `agent_config.json`).
   - Run from an elevated prompt:
     ```bat
     install.bat --enrollment-token "<ENROLLMENT_TOKEN>"
     ```
     `install.bat:75-77` reads `site.key` automatically so the AES key never appears in command-line process logs.
   - If passing `--aes-key` directly instead of `site.key`, **double quotes are mandatory** (`--aes-key "<44-char-b64>"`) because base64 keys end in `=`.
3. **Updating an Already-Installed PC Without Re-Running `install.bat`:**
   - Stop the service (`net stop InsiEDR` or Services MMC).
   - If `C:\ProgramData\InsiEDR\agent_config.json` is DPAPI-sealed (`"dpapi:..."`), unseal first:
     ```bat
     "C:\Program Files\InsiEDR\insiedr-service.exe" --unseal-config
     ```
   - Update `"aes_key_base64"` in `C:\ProgramData\InsiEDR\agent_config.json` with the contents of `site.key`.
   - Re-seal immediately (otherwise the service auto-seals with machine DPAPI 10 minutes after start, `src/core/config.rs:594-625`):
     ```bat
     "C:\Program Files\InsiEDR\insiedr-service.exe" --seal-config
     net start InsiEDR
     ```
4. **Image Cloning Prohibition (`docs/DEPLOYMENT.md:63-64`):**
   - Never clone a Windows disk/VM that already has a configured/sealed `C:\ProgramData\InsiEDR\agent_config.json` — machine DPAPI keys will fail to unseal on another host and `agent_id`s will collide.

---

## 6. Verification & Rollback

### Verification Checklist
- **Server:**
  ```bash
  python scripts/generate_keys.py --validate --env .env --site-key site.key
  curl -fsS http://127.0.0.1/api/health/ready
  docker compose logs --tail 200 backend | grep -i undecryptable || true
  ```
- **Endpoint (Windows):**
  - Run `deploy\InsiEDR-Package\status.bat` -> confirm `health=healthy` and `etw_active=true`.
  - Inspect `C:\ProgramData\InsiEDR\logs\insiedr-service.log` -> confirm HTTP 202 batch ACKs and zero `503 undecryptable_batch` errors.
  - Inspect `C:\ProgramData\InsiEDR\agent_config.json` -> confirm `aes_key_base64`, `agent_token`, and `enrollment_token` start with `dpapi:` after sealing.

### Rollback Procedure
1. **Restore `.env` from backup** (`chmod 600`):
   ```bash
   cp ~/insiedr-backups/.env.bak.<TIMESTAMP> .env
   chmod 600 .env
   ```
2. **If PostgreSQL password was changed**, restore the previous password in `db` (`ALTER USER insiedr WITH PASSWORD ...`).
3. **Preserve spooled telemetry for any already-rotated agents:** If any endpoint already switched to the new key before rollback, keep that key in `INSIEDR_PREVIOUS_AES_KEYS` under a distinct `prev-rollback-<UTC>` ID with a fixed future UTC `expires_at` so HTTP 503 retries recover 100% of `spool.db` batches without log loss.
4. **Recreate services** after clearing shell overrides (`unset ...` + `docker compose up -d --force-recreate`).
