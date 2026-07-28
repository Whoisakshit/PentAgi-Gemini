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

## 2. Lower max_tokens per agent (config change, no rebuild needed)
`backend/pkg/providers/gemini/config.yml`
- Cut every agent's `max_tokens` roughly 4-8x from the previous values.
- Short/simple agents (simple, simple_json, reflector, enricher) → 1024 tokens.
- Agents that need more room to avoid truncating output (primary_agent, assistant,
  refiner, coder) → 3072 tokens.
- generator (final report writer) → 4096 tokens — kept a bit higher than 1024
  because a full pentest report/report section genuinely needs more room; at 1024
  it would get cut off mid-report, which breaks core functionality.
- Also dropped `reasoning.effort` from `medium`/`high` down to `low` everywhere —
  "thinking" tokens count against your token budget too, so this saves tokens on
  every single call without materially hurting tool-calling behavior on a
  lite-tier model.

Note: this is a config file only, so it doesn't need a Docker rebuild — mounting
this file (or copying it into place in a running installation) is enough if you
don't want to rebuild the image at all. It's baked into the binary via `go:embed`
though, so if you want it truly built-in, rebuild.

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
volume — much more so than the reflector/validator/summarizer.

## 4. Why the summarizer/reflector were NOT removed
- The "summarizer" (`backend/pkg/csum/chain_summary.go`) is a **local, non-LLM**
  byte-size-based truncation of the conversation history. It costs zero extra API
  requests — removing it would only make your prompts bigger (more input tokens
  per call, and could break long-running tasks by overflowing context), so it was
  left alone.
- The **reflector** is only invoked as an error-recovery path (when the model
  fails to produce a valid tool call, or right before an agent is about to hit its
  iteration ceiling). It's not called on every turn, so it isn't a major
  contributor to your request count. Removing it would mean tasks that go wrong
  just die instead of self-correcting, which does hurt core performance for very
  little quota savings — so it was left in place, just bounded by the lower
  `max_tokens` above like every other agent.
- There is no separate "validator" agent type in this codebase (only the agent
  types listed in `pconfig.AllAgentTypes`); if you meant something else by
  "validator," let me know what you were referring to and I can take a closer look.
