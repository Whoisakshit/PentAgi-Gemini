# Changes made to fit Gemini free-tier quota (15 RPM)

## 1. Client-side rate limiter (code change, needs rebuild)
`backend/pkg/providers/gemini/gemini.go`
- Added a token-bucket rate limiter wrapped around Gemini's HTTP transport.
- Caps requests to **13/minute by default** (safely under Google's 15 RPM free-tier cap).
- New env var: `GEMINI_RATE_LIMIT_RPM` (default 13). Raise it if you upgrade to a paid tier.
- Why: previously PentAGI only *reacted* to 429 errors after the quota was already
  blown; now it paces itself so it rarely gets a 429 in the first place.

Files touched: `backend/pkg/providers/gemini/gemini.go`, `backend/pkg/config/config.go`,
`.env.example`, `docker-compose.yml`, `backend/cmd/installer/files/links/docker-compose.yml`.

## 2. Token budgets & reasoning effort (`config.yml` + high-reasoning preset)
`backend/pkg/providers/gemini/config.yml`
- Balanced token budgets so pentest outputs and reports are not truncated mid-action:
  - Short/simple agents (`simple`, `simple_json`, `reflector`, `enricher`) → 1536 tokens.
  - `searcher`, `installer` → 2048 tokens; `adviser` → 3072 tokens.
  - `primary_agent`, `assistant`, `refiner`, `coder`, `pentester` → 4096 tokens.
  - `generator` (planning / report writer) → 6144 tokens.
- `reasoning.effort` is set to `medium` for `generator`, `adviser`, `coder`, and `pentester`, and `low` for lightweight agents.
- For complex engagements on paid tiers, set `GEMINI_CONFIG_PATH=examples/configs/gemini-pro-pentest.provider.yml` (`gemini-3.1-pro-preview` / `gemini-3.5-flash`).
- Set `FALLBACK_PROVIDER` (e.g., `openai`, `anthropic`, `deepseek`, `ollama`, `custom`) to enable cross-provider failover on transient errors (daily quota exhaustion is excluded from retry loops).

Note: `GEMINI_CONFIG_PATH` overrides the embedded YAML at runtime with no rebuild required.

## 3. Recommended `.env` values to cut iterations (no rebuild needed)
These are already supported by the app, just usually left at their defaults.
Add/adjust in your `.env`:

```
MAX_GENERAL_AGENT_TOOL_CALLS=30      # was 100 — caps primary_agent/assistant/pentester/coder/installer loops
MAX_LIMITED_AGENT_TOOL_CALLS=8       # was 20  — caps searcher/enricher/adviser/etc. loops
EXECUTION_MONITOR_ENABLED=true       # was false — detects and stops repetitive/stuck tool-call loops early
EXECUTION_MONITOR_SAME_TOOL_LIMIT=3  # was 5
EXECUTION_MONITOR_TOTAL_TOOL_LIMIT=6 # was 10
AGENT_PLANNING_STEP_ENABLED=false    # already false by default — keep it off, it's an extra LLM call per task
GEMINI_RATE_LIMIT_RPM=13
```

These directly cut the number of LLM calls a single task/subtask can make before
it's forced to wrap up, which is normally the single biggest driver of request
volume — much more so than the reflector/summarizer.

## 4. How the summarizer & reflector actually behave
- **Correction**: `backend/pkg/csum/chain_summary.go` **is NOT purely non-LLM**. When conversation history exceeds the byte-size thresholds (`SUMMARIZER_LAST_SEC_BYTES`, `SUMMARIZER_MAX_BP_BYTES`, `SUMMARIZER_MAX_QA_BYTES`), `Summarizer` invokes the configured LLM `handler(ctx, text)` to condense old messages before continuing. Raise those thresholds (at the cost of higher input tokens per call) or tune `SUMMARIZER_PRESERVE_LAST` if you want fewer summarization LLM calls.
- The **reflector** is only invoked as an error-recovery path (when the model fails to produce a valid tool call, or right before an agent hits its iteration ceiling). Keeping it bounded by `max_tokens` lets tasks self-correct without burning excessive quota.
- There is no separate "validator" agent type in this codebase (only the agent types listed in `pconfig.AllAgentTypes`). Independent vulnerability proof verification is instead performed deterministically by `/usr/local/bin/vuln-verify` and imported via the `import_verifier_proof` tool.

## 5. Additional Vulnix 2.0 Security & Reliability Env Vars
- `DOCKER_INSIDE=false` / `DOCKER_NET_ADMIN=false` (hardened defaults; avoid mounting `/var/run/docker.sock`)
- `DOCKER_WORKER_MEMORY_MB=2048` / `DOCKER_WORKER_CPUS=2`
- `NOVNC_PASSWORD=` (enforces VNC authentication; ephemeral password generated per session if unset)
- `SCOPE_ALLOWED_TARGETS=`, `SCOPE_BLOCKED_TARGETS=169.254.169.254`, `SCOPE_BLOCK_PRIVATE=false`, `SCOPE_BLOCK_METADATA=true`, `SCOPE_RESOLVE_DNS=false`
- `EXTERNAL_SSL_INSECURE=false` (TLS verification is ON by default across scripts and browser tools)
