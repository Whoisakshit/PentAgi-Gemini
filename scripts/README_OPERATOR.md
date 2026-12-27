# PentAGI Antigravity Operator CLI

Thin, zero-dependency Python wrapper over verified PentAGI REST endpoints (`/api/v1`) from `backend/pkg/server/router.go`.

## Environment Variables
- `PENTAGI_API_URL` (default: `https://127.0.0.1:8443`)
- `PENTAGI_API_TOKEN` (Bearer API token generated in PentAGI Settings)
- `PENTAGI_INSECURE_SSL` (`true` for local self-signed certs)

## Read-Only Commands
```bash
python scripts/pentagi_operator.py --insecure health
python scripts/pentagi_operator.py --insecure flows
python scripts/pentagi_operator.py --insecure flow 1
python scripts/pentagi_operator.py --insecure tasks 1
python scripts/pentagi_operator.py --insecure assessment 1
python scripts/pentagi_operator.py --insecure logs 1 --kind agent
python scripts/pentagi_operator.py --insecure providers
python scripts/pentagi_operator.py --insecure settings
```

## Mutating / Assessment Commands (Approval-Gated)
Starting an assessment requires explicit `--approve`:
```bash
python scripts/pentagi_operator.py --insecure create-flow \
  --provider gemini \
  --input "Assess authorized target scope ..." \
  --approve
```

## Antigravity MCP Server (stdio)
Run `scripts/pentagi_mcp.py` as an MCP stdio server with `PENTAGI_API_URL`, `PENTAGI_API_TOKEN`, and `PENTAGI_INSECURE_SSL=true`.
`pentagi_create_flow` requires `approved: true`.

## Hardened Docker Overlay
```bash
docker compose -f docker-compose.yml -f docker-compose.hardened.yml up -d
```
