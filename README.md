# Maker Index MCP watcher

Weekly, zero-dependency check of the shops listed in [Digital Manufacturing in the US](https://maker-index.apps.grok.bot/api/manufacturing.json).

The GitHub Actions workflow runs every Sunday at 15:00 UTC (8:00 AM America/Phoenix) and can also be started by hand with **Run workflow**.

## What it does

`check_mcps.py` uses only the Python 3 standard library.

Vendor MCP responses, shop URLs, and discovery files are treated as untrusted data. The watcher probes only public `https://` URLs on port 443, resolves hostnames and rejects loopback/private/link-local/reserved addresses, refuses redirects on MCP JSON-RPC POST probes, follows GET redirects only when the target is also a public HTTPS URL, and strips Unicode control/format/BiDi characters from vendor text before writing `mcp-snapshot.json` or the webhook payload. Snapshots stamp `"_trust": "untrusted-vendor-data"` on the vendor-polled result.

1. Downloads the live directory JSON. Override the URL with `DIRECTORY_JSON_URL`.
2. For each shop that already lists an MCP endpoint, sends MCP `initialize` and `tools/list`. It keeps an `mcp-session-id` when the server returns one, reads both JSON and SSE (`text/event-stream`) replies, rejects redirects on those POST probes, and falls back to `tools/list` alone if a server allows that.
3. Fabworks and CircuitHub require authentication, so anonymous `tools/list` returns 401. The script confirms the endpoint is an MCP auth challenge, then reads the public tool tables:
   - Fabworks: https://www.fabworks.com/resources/developers/mcp.md
   - CircuitHub: https://api.circuithub.com/docs/ai-agents/tools (requested as Markdown)
4. For shops with no listed MCP endpoint, it probes `/mcp`, `/api/mcp`, `/.well-known/mcp.json`, and `/llms.txt` on the website origin, and on the agent API origin when that host is different. A new MCP is recorded only when `initialize` + `tools/list` returns real tools, or when an auth challenge is backed by OAuth protected-resource metadata. HTML pages that return 200 are ignored.
5. Compares the result with `mcp-snapshot.json`.
   - `new_mcps`: a shop that previously had no MCP now has one.
   - `tool_changes`: a known MCP shop changed its tool count or tool names.
   - `new_discovery_files`: a shop without an MCP newly published a real `llms.txt` or a JSON `/.well-known/mcp.json`.
   - `unreachable`: a previously working MCP failed twice. The last good tool list is kept so a temporary outage does not look like every tool was removed. Unreachable alone does not call the webhook.
6. Writes `mcp-snapshot.json` with sorted keys and no timestamps, so git diffs stay readable.

`--dry-run` does the full scan and prints the diff, but never calls the webhook.

On a normal run, the webhook is called only when a previous snapshot exists and there is at least one new MCP, tool change, or new discovery file. The first run is a baseline and stays quiet. No changes also stays quiet.

The webhook POST uses `Content-Type: application/json` and `Authorization: Bearer <GROK_WEBHOOK_SECRET>`.

## GitHub Actions secrets

Add these two repository secrets under **Settings → Secrets and variables → Actions**:

| Secret | Value |
| --- | --- |
| `GROK_WEBHOOK_URL` | The Grok Bot webhook URL that should wake the investigation |
| `GROK_WEBHOOK_SECRET` | The bearer secret for that webhook |

The workflow has `permissions: contents: write` so it can commit `mcp-snapshot.json` back to the default branch when the snapshot changes.

## Local check

```bash
python3 -m unittest test_check_mcps.py
python3 check_mcps.py --dry-run
```
