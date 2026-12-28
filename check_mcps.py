#!/usr/bin/env python3
"""Weekly MCP watcher for the Maker Index manufacturing directory.

Standard library only. Fetches the live shop list, checks known MCP endpoints,
probes shops that do not yet list an MCP, diffs against mcp-snapshot.json, and
POSTs a webhook only when a real change is found after a baseline exists.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import urllib.error
import urllib.request
from urllib.parse import urljoin, urlparse

DEFAULT_DIRECTORY_URL = "https://maker-index.apps.grok.bot/api/manufacturing.json"
SNAPSHOT_NAME = "mcp-snapshot.json"
USER_AGENT = "maker-index-mcp-watch/1.0 (+https://maker-index.apps.grok.bot)"
PROTOCOL_VERSIONS = ("2025-03-26", "2024-11-05")
KNOWN_TIMEOUT = 12
PROBE_TIMEOUT = 8
MAX_BODY = 1_500_000
TICK = chr(96)

DOC_TOOL_SOURCES = {
    "fabworks": [
        "https://www.fabworks.com/resources/developers/mcp.md",
        "https://www.fabworks.com/resources/developers/mcp",
    ],
    "circuithub": [
        "https://api.circuithub.com/docs/ai-agents/tools",
    ],
}


class RedirectPreservingPost(urllib.request.HTTPRedirectHandler):
    """Follow redirects without turning POST into GET."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if req.get_method() == "POST" and code in (301, 302, 303, 307, 308):
            newurl = urljoin(req.full_url, newurl)
            headers_out = {
                k: v
                for k, v in req.header_items()
                if k.lower() not in ("content-length", "host")
            }
            return urllib.request.Request(
                newurl,
                data=req.data,
                headers=headers_out,
                method="POST",
            )
        return super().redirect_request(req, fp, code, msg, headers, newurl)


OPENER = urllib.request.build_opener(RedirectPreservingPost)


def header_get(headers, name):
    want = name.lower()
    for key, value in headers.items():
        if key.lower() == want:
            return value
    return None


def request(url, method="GET", data=None, headers=None, timeout=PROBE_TIMEOUT):
    hdrs = {"User-Agent": USER_AGENT, "Accept": "*/*"}
    if headers:
        hdrs.update(headers)
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    try:
        with OPENER.open(req, timeout=timeout) as resp:
            body = resp.read(MAX_BODY)
            return {
                "status": resp.status,
                "headers": dict(resp.headers.items()),
                "url": resp.geturl(),
                "body": body,
                "error": None,
            }
    except urllib.error.HTTPError as exc:
        try:
            body = exc.read(MAX_BODY)
        except Exception:
            body = b""
        return {
            "status": exc.code,
            "headers": dict(exc.headers.items()) if exc.headers else {},
            "url": getattr(exc, "url", url) or url,
            "body": body,
            "error": None,
        }
    except Exception as exc:
        return {
            "status": None,
            "headers": {},
            "url": url,
            "body": b"",
            "error": type(exc).__name__ + ": " + str(exc),
        }


def decode_body(body):
    if body.startswith(b"\xef\xbb\xbf"):
        body = body[3:]
    return body.decode("utf-8", "replace")


def looks_like_html(content_type, text):
    ct = (content_type or "").lower()
    if "text/html" in ct or "application/xhtml" in ct:
        return True
    start = text.lstrip()[:300].lower()
    return (
        start.startswith("<!doctype html")
        or start.startswith("<html")
        or start.startswith("<head")
        or start.startswith("<!doctype")
    )


def parse_jsonrpc_messages(content_type, text):
    stripped = text.lstrip()
    ct = (content_type or "").lower()
    sse = "text/event-stream" in ct or stripped.startswith("event:") or stripped.startswith("data:")
    messages = []
    if sse:
        data_lines = []

        def flush():
            if not data_lines:
                return
            blob = "\n".join(data_lines)
            data_lines.clear()
            try:
                obj = json.loads(blob)
            except json.JSONDecodeError:
                return
            if isinstance(obj, list):
                messages.extend(obj)
            else:
                messages.append(obj)

        for line in text.splitlines():
            if line.startswith("data:"):
                data_lines.append(line[5:].lstrip())
            elif line.strip() == "":
                flush()
        flush()
        return messages
    try:
        obj = json.loads(text)
    except json.JSONDecodeError:
        return []
    if isinstance(obj, list):
        return obj
    return [obj]


def jsonrpc_result(messages, req_id=None):
    matched = []
    fallback = []
    for msg in messages:
        if not isinstance(msg, dict):
            continue
        if req_id is not None and "id" in msg and msg.get("id") not in (req_id, str(req_id)):
            fallback.append(msg)
            continue
        matched.append(msg)
    for group in (matched, fallback):
        for msg in group:
            if "result" in msg:
                return msg["result"], None
            if "error" in msg:
                return None, msg["error"]
    return None, None


def rpc_post(url, payload, session, protocol, timeout):
    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
    }
    if session:
        headers["Mcp-Session-Id"] = session
    if protocol:
        headers["MCP-Protocol-Version"] = protocol
    return request(url, "POST", json.dumps(payload).encode(), headers, timeout)


def extract_tools(result):
    if not isinstance(result, dict):
        return [], None
    tools = result.get("tools")
    names = []
    if isinstance(tools, list):
        for tool in tools:
            if isinstance(tool, dict) and isinstance(tool.get("name"), str) and tool["name"].strip():
                names.append(tool["name"].strip())
            elif isinstance(tool, str) and tool.strip():
                names.append(tool.strip())
    cursor = result.get("nextCursor")
    if not isinstance(cursor, str) or not cursor:
        cursor = None
    return names, cursor


def list_tools(url, session, protocol, timeout):
    names = []
    cursor = None
    meta = {"http_status": None, "error": None}
    saw_tools = False
    for _ in range(12):
        params = {}
        if cursor:
            params["cursor"] = cursor
        resp = rpc_post(
            url,
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": params},
            session,
            protocol,
            timeout,
        )
        meta["http_status"] = resp["status"]
        if resp["error"]:
            meta["error"] = resp["error"]
            return None, meta
        if resp["status"] in (401, 403):
            meta["error"] = "auth_http_" + str(resp["status"])
            meta["auth"] = True
            return None, meta
        text = decode_body(resp["body"])
        ctype = header_get(resp["headers"], "content-type")
        if looks_like_html(ctype, text):
            meta["error"] = "html_response"
            return None, meta
        messages = parse_jsonrpc_messages(ctype, text)
        result, err = jsonrpc_result(messages, 2)
        if err is not None:
            meta["error"] = err if isinstance(err, str) else json.dumps(err, sort_keys=True)
            return None, meta
        if not isinstance(result, dict) or "tools" not in result:
            meta["error"] = "no_tools_result_http_" + str(resp["status"])
            return None, meta
        saw_tools = True
        page, cursor = extract_tools(result)
        names.extend(page)
        if not cursor:
            break
    if not saw_tools:
        return None, meta
    return sorted(set(names)), meta


def is_auth_challenge(resp):
    if resp["status"] not in (401, 403):
        return False
    www = (header_get(resp["headers"], "www-authenticate") or "").lower()
    text = decode_body(resp["body"]).lower()
    if "resource_metadata" in www or "bearer" in www:
        return True
    if resp["status"] == 401 and any(
        token in text for token in ("authentication", "unauthorized", "invalid_token", "unauthenticated")
    ):
        return True
    return False


def oauth_resource_confirms_mcp(endpoint, resp):
    www = header_get(resp["headers"], "www-authenticate") or ""
    meta_url = None
    marker = 'resource_metadata="'
    idx = www.lower().find(marker)
    if idx >= 0:
        rest = www[idx + len(marker):]
        meta_url = rest.split('"', 1)[0]
    parsed = urlparse(endpoint)
    origin = parsed.scheme + "://" + parsed.netloc
    path = parsed.path.rstrip("/") or "/mcp"
    candidates = []
    if meta_url:
        candidates.append(meta_url)
    candidates.append(origin + "/.well-known/oauth-protected-resource" + path)
    candidates.append(origin + "/.well-known/oauth-protected-resource")
    for url in candidates:
        got = request(url, timeout=PROBE_TIMEOUT)
        if got["status"] != 200:
            continue
        text = decode_body(got["body"])
        ctype = header_get(got["headers"], "content-type")
        if looks_like_html(ctype, text):
            continue
        try:
            obj = json.loads(text)
        except json.JSONDecodeError:
            continue
        if isinstance(obj, dict) and (obj.get("resource") or obj.get("authorization_servers")):
            return True
    return "mcp" in endpoint.lower() and resp["status"] == 401 and "resource_metadata" in www.lower()


def parse_markdown_tool_table(text):
    names = []
    for line in text.splitlines():
        line = line.strip()
        if not line.startswith("|"):
            continue
        cells = [c.strip() for c in line.strip("|").split("|")]
        if not cells:
            continue
        cell = cells[0]
        if cell.startswith(TICK) and cell.endswith(TICK) and len(cell) > 2:
            name = cell.strip(TICK).strip()
            if name and all(ch.isalnum() or ch in "_-" for ch in name) and name.lower() not in ("tool", "name"):
                names.append(name)
    return sorted(set(names))


def tools_from_docs(shop_id, agent_api_url):
    urls = list(DOC_TOOL_SOURCES.get(shop_id, []))
    if agent_api_url:
        urls.append(agent_api_url)
        if not str(agent_api_url).endswith(".md"):
            urls.append(str(agent_api_url).rstrip("/") + ".md")
        if str(agent_api_url).rstrip("/").endswith("/connect"):
            base = str(agent_api_url).rstrip("/")[: -len("/connect")]
            urls.append(base + "/tools")
    seen = set()
    for url in urls:
        if not url or url in seen:
            continue
        seen.add(url)
        resp = request(url, headers={"Accept": "text/markdown, text/plain, */*"}, timeout=KNOWN_TIMEOUT)
        if resp["status"] != 200:
            continue
        text = decode_body(resp["body"])
        ctype = header_get(resp["headers"], "content-type")
        if looks_like_html(ctype, text):
            continue
        names = parse_markdown_tool_table(text)
        if names:
            return names, url
    return [], None


def check_mcp_endpoint(url, timeout=KNOWN_TIMEOUT):
    last = {
        "status": "error",
        "endpoint": url,
        "tool_count": None,
        "tools": [],
        "tools_source": None,
        "detail": None,
        "http_status": None,
        "auth_required": False,
        "protocol_version": None,
        "session": False,
        "oauth_mcp": False,
    }
    auth_resp = None
    for version in PROTOCOL_VERSIONS:
        init = rpc_post(
            url,
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": version,
                    "capabilities": {},
                    "clientInfo": {"name": "maker-index-mcp-watch", "version": "1.0"},
                },
            },
            None,
            None,
            timeout,
        )
        last["http_status"] = init["status"]
        if init["error"]:
            last["detail"] = init["error"]
            continue
        if is_auth_challenge(init):
            auth_resp = init
            break
        text = decode_body(init["body"])
        ctype = header_get(init["headers"], "content-type")
        session = header_get(init["headers"], "mcp-session-id")
        messages = parse_jsonrpc_messages(ctype, text)
        result, err = jsonrpc_result(messages, 1)
        init_ok = isinstance(result, dict) and (
            "protocolVersion" in result or "serverInfo" in result or "capabilities" in result
        )
        negotiated = version
        if isinstance(result, dict) and isinstance(result.get("protocolVersion"), str):
            negotiated = result["protocolVersion"]
        if init_ok:
            rpc_post(
                url,
                {"jsonrpc": "2.0", "method": "notifications/initialized"},
                session,
                negotiated,
                timeout,
            )
            tools, meta = list_tools(url, session, negotiated, timeout)
            if tools is not None and (tools or meta.get("error") is None):
                if tools:
                    last.update(
                        {
                            "status": "ok",
                            "tool_count": len(tools),
                            "tools": tools,
                            "tools_source": "mcp",
                            "detail": None,
                            "protocol_version": negotiated,
                            "session": bool(session),
                            "http_status": meta.get("http_status"),
                        }
                    )
                    return last
            last["detail"] = meta.get("error") or "tools_list_failed"

        tools, meta = list_tools(url, session, negotiated if init_ok else version, timeout)
        if tools:
            last.update(
                {
                    "status": "ok",
                    "tool_count": len(tools),
                    "tools": tools,
                    "tools_source": "mcp",
                    "detail": None if init_ok else "tools_list_without_initialize",
                    "protocol_version": negotiated if init_ok else None,
                    "session": bool(session),
                    "http_status": meta.get("http_status"),
                }
            )
            return last
        if err is not None and last["detail"] is None:
            last["detail"] = err if isinstance(err, str) else "initialize_error"
        elif looks_like_html(ctype, text):
            last["detail"] = "html_response"
        elif last["detail"] is None:
            last["detail"] = "initialize_failed_http_" + str(init["status"])

    if auth_resp is not None:
        confirmed = oauth_resource_confirms_mcp(url, auth_resp)
        last.update(
            {
                "status": "auth_required",
                "auth_required": True,
                "detail": "auth_required_oauth_mcp" if confirmed else "auth_required",
                "http_status": auth_resp["status"],
                "oauth_mcp": confirmed,
            }
        )
        return last

    tools, meta = list_tools(url, None, None, timeout)
    if tools:
        last.update(
            {
                "status": "ok",
                "tool_count": len(tools),
                "tools": tools,
                "tools_source": "mcp",
                "detail": "tools_list_without_initialize",
                "http_status": meta.get("http_status"),
            }
        )
        return last
    if last["detail"] is None:
        last["detail"] = meta.get("error") or "unreachable"
    return last


def origin_of(url):
    if not url or not isinstance(url, str):
        return None
    parsed = urlparse(url.strip())
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        return None
    return parsed.scheme + "://" + parsed.netloc


def classify_llms(resp):
    text = decode_body(resp["body"])
    ctype = header_get(resp["headers"], "content-type")
    present = False
    reason = "absent"
    if resp["error"]:
        reason = "network_error"
    elif resp["status"] != 200:
        reason = "http_" + str(resp["status"])
    elif looks_like_html(ctype, text):
        reason = "html"
    elif not text.strip():
        reason = "empty"
    else:
        sample = text.lstrip()
        if sample.startswith("{") or sample.startswith("["):
            reason = "json_not_llms"
        elif "<html" in sample[:800].lower() or "<!doctype" in sample[:200].lower():
            reason = "html"
        else:
            present = True
            reason = "ok"
    digest = hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()[:16] if present else None
    return {
        "present": present,
        "reason": reason,
        "http_status": resp["status"],
        "sha256_16": digest,
        "final_url": resp["url"],
    }


def classify_well_known(resp):
    text = decode_body(resp["body"])
    ctype = header_get(resp["headers"], "content-type")
    present = False
    reason = "absent"
    if resp["error"]:
        reason = "network_error"
    elif resp["status"] != 200:
        reason = "http_" + str(resp["status"])
    elif looks_like_html(ctype, text):
        reason = "html"
    else:
        try:
            obj = json.loads(text)
        except json.JSONDecodeError:
            obj = None
            reason = "not_json"
        if obj is not None:
            if isinstance(obj, (dict, list)):
                present = True
                reason = "ok"
            else:
                reason = "json_not_object"
    digest = hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()[:16] if present else None
    return {
        "present": present,
        "reason": reason,
        "http_status": resp["status"],
        "sha256_16": digest,
        "final_url": resp["url"],
    }


def probe_discovery(origins):
    llms = {"present": False, "reason": "not_checked", "url": None}
    well = {"present": False, "reason": "not_checked", "url": None}
    discovered = None
    for origin in origins:
        for path in ("/mcp", "/api/mcp"):
            url = origin + path
            result = check_mcp_endpoint(url, timeout=PROBE_TIMEOUT)
            if result["status"] == "ok" and result["tools"]:
                discovered = {
                    "endpoint": url,
                    "tool_count": result["tool_count"],
                    "tools": result["tools"],
                    "tools_source": "mcp",
                }
                break
            if result["status"] == "auth_required" and result.get("oauth_mcp"):
                discovered = {
                    "endpoint": url,
                    "tool_count": None,
                    "tools": [],
                    "tools_source": "auth_required",
                    "auth_required": True,
                }
                break
        llms_url = origin + "/llms.txt"
        llms_info = classify_llms(request(llms_url, timeout=PROBE_TIMEOUT))
        llms_info["url"] = llms_url
        if llms_info["present"]:
            if not llms["present"]:
                llms = llms_info
        elif not llms["present"]:
            llms = llms_info

        well_url = origin + "/.well-known/mcp.json"
        well_info = classify_well_known(request(well_url, timeout=PROBE_TIMEOUT))
        well_info["url"] = well_url
        if well_info["present"]:
            if not well["present"]:
                well = well_info
        elif not well["present"]:
            well = well_info
        if discovered and discovered.get("tools"):
            break
    return {"discovered": discovered, "llms_txt": llms, "well_known_mcp": well}


def load_directory(url):
    resp = request(url, headers={"Accept": "application/json"}, timeout=30)
    if resp["error"] or resp["status"] != 200:
        raise SystemExit(
            "Failed to fetch directory " + url + ": status=" + str(resp["status"]) + " error=" + str(resp["error"])
        )
    try:
        data = json.loads(decode_body(resp["body"]))
    except json.JSONDecodeError as exc:
        raise SystemExit("Directory JSON is invalid: " + str(exc))
    if isinstance(data, list):
        return {"shops": data, "meta": {}}
    if isinstance(data, dict) and isinstance(data.get("shops"), list):
        return {"shops": data["shops"], "meta": data}
    raise SystemExit("Directory JSON has no shops list")


def snapshot_path():
    return os.path.join(os.path.dirname(os.path.abspath(__file__)), SNAPSHOT_NAME)


def load_snapshot(path):
    if not os.path.exists(path):
        return None
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def stable_shop_record(record):
    keep = [
        "name",
        "website",
        "agent_access",
        "known_mcp",
        "endpoint",
        "status",
        "tool_count",
        "tools",
        "tools_source",
        "auth_required",
        "discovery",
    ]
    out = {}
    for key in keep:
        if key in record:
            out[key] = record[key]
    if isinstance(out.get("tools"), list):
        out["tools"] = sorted(out["tools"])
    return out


def write_snapshot(path, snapshot):
    text = json.dumps(snapshot, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        fh.write(text)
    os.replace(tmp, path)


def diff_snapshots(previous, current, observed):
    changes = {
        "new_mcps": [],
        "tool_changes": [],
        "new_discovery_files": [],
        "unreachable": [],
        "directory_added": [],
        "directory_removed": [],
    }
    if not previous:
        return changes
    prev_shops = previous.get("shops") or {}
    cur_shops = current.get("shops") or {}
    for shop_id, cur in sorted(cur_shops.items()):
        live = observed.get(shop_id) or cur
        prev = prev_shops.get(shop_id)
        if prev is None:
            changes["directory_added"].append({"id": shop_id, "name": cur.get("name")})
            if live.get("status") == "ok" and live.get("tools"):
                changes["new_mcps"].append(
                    {
                        "id": shop_id,
                        "name": cur.get("name"),
                        "endpoint": live.get("endpoint"),
                        "tool_count": live.get("tool_count"),
                        "tools": live.get("tools") or [],
                        "reason": "new_directory_shop_with_mcp",
                    }
                )
            continue

        prev_has_mcp = bool(prev.get("known_mcp")) or (
            prev.get("status") in ("ok", "auth_required") and bool(prev.get("endpoint"))
        )
        live_status = live.get("status")
        live_tools = live.get("tools") if isinstance(live.get("tools"), list) else []
        live_has_mcp = (live_status == "ok" and bool(live_tools)) or (
            live_status == "auth_required" and bool(live.get("discovered") or live.get("known_mcp"))
        )

        if not prev_has_mcp and live_has_mcp:
            item = {
                "id": shop_id,
                "name": cur.get("name"),
                "endpoint": live.get("endpoint"),
                "tool_count": live.get("tool_count"),
                "tools": live_tools,
            }
            if live_status == "auth_required":
                item["note"] = "endpoint requires auth"
            changes["new_mcps"].append(item)

        if prev_has_mcp and live_status == "error":
            changes["unreachable"].append(
                {
                    "id": shop_id,
                    "name": cur.get("name"),
                    "endpoint": live.get("endpoint") or prev.get("endpoint"),
                    "detail": live.get("detail"),
                }
            )
        elif prev_has_mcp and live_status in ("ok", "auth_required") and live.get("tools_observed"):
            prev_tools = prev.get("tools") if isinstance(prev.get("tools"), list) else []
            prev_set = set(prev_tools)
            cur_set = set(live_tools)
            count_changed = prev.get("tool_count") != live.get("tool_count")
            if prev_set != cur_set or count_changed:
                changes["tool_changes"].append(
                    {
                        "id": shop_id,
                        "name": cur.get("name"),
                        "endpoint": live.get("endpoint"),
                        "previous_tool_count": prev.get("tool_count"),
                        "tool_count": live.get("tool_count"),
                        "added_tools": sorted(cur_set - prev_set),
                        "removed_tools": sorted(prev_set - cur_set),
                    }
                )

        if not prev_has_mcp and not live.get("known_mcp"):
            prev_disc = prev.get("discovery") or {}
            cur_disc = live.get("discovery") or {}
            for key, label in (("llms_txt", "llms.txt"), ("well_known_mcp", ".well-known/mcp.json")):
                was = bool((prev_disc.get(key) or {}).get("present"))
                now = bool((cur_disc.get(key) or {}).get("present"))
                prev_reason = (prev_disc.get(key) or {}).get("reason")
                if now and not was and prev_reason != "network_error":
                    changes["new_discovery_files"].append(
                        {
                            "id": shop_id,
                            "name": cur.get("name"),
                            "file": label,
                            "url": (cur_disc.get(key) or {}).get("url"),
                        }
                    )

    for shop_id, prev in sorted(prev_shops.items()):
        if shop_id not in cur_shops:
            changes["directory_removed"].append({"id": shop_id, "name": prev.get("name")})
    return changes


def real_changes(changes):
    return bool(changes["new_mcps"] or changes["tool_changes"] or changes["new_discovery_files"])


def post_webhook(payload):
    url = os.environ.get("GROK_WEBHOOK_URL", "").strip()
    secret = os.environ.get("GROK_WEBHOOK_SECRET", "").strip()
    if not url or not secret:
        raise SystemExit("Changes detected but GROK_WEBHOOK_URL or GROK_WEBHOOK_SECRET is not set")
    body = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode()
    req = urllib.request.Request(
        url,
        data=body,
        method="POST",
        headers={
            "Content-Type": "application/json",
            "Authorization": "Bearer " + secret,
            "User-Agent": USER_AGENT,
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            if resp.status >= 300:
                raise SystemExit("Webhook returned HTTP " + str(resp.status))
    except urllib.error.HTTPError as exc:
        raise SystemExit("Webhook returned HTTP " + str(exc.code))
    except SystemExit:
        raise
    except Exception as exc:
        raise SystemExit("Webhook POST failed: " + type(exc).__name__)


def scan(directory_url):
    directory = load_directory(directory_url)
    shops_out = {}
    report = []
    for shop in directory["shops"]:
        if not isinstance(shop, dict):
            continue
        shop_id = str(shop.get("id") or shop.get("name") or "").strip()
        if not shop_id:
            continue
        name = shop.get("name") or shop_id
        website = shop.get("website")
        endpoint = shop.get("mcpEndpoint") or shop.get("mcp_endpoint")
        if isinstance(endpoint, str):
            endpoint = endpoint.strip() or None
        else:
            endpoint = None
        known = bool(endpoint)
        record = {
            "name": name,
            "website": website,
            "agent_access": shop.get("agentAccess"),
            "known_mcp": known,
            "endpoint": endpoint,
            "status": "no_mcp",
            "tool_count": None,
            "tools": [],
            "tools_source": None,
            "auth_required": False,
            "tools_observed": False,
        }
        if known:
            result = check_mcp_endpoint(endpoint, timeout=KNOWN_TIMEOUT)
            if result["status"] == "error":
                result = check_mcp_endpoint(endpoint, timeout=KNOWN_TIMEOUT)
            record["status"] = result["status"]
            record["endpoint"] = endpoint
            record["auth_required"] = bool(result.get("auth_required"))
            record["detail"] = result.get("detail")
            if result["status"] == "ok":
                record["tools"] = result["tools"]
                record["tool_count"] = result["tool_count"]
                record["tools_source"] = "mcp"
                record["tools_observed"] = True
            elif result["status"] == "auth_required":
                docs_tools, docs_url = tools_from_docs(shop_id, shop.get("agentApiUrl"))
                if docs_tools:
                    record["tools"] = docs_tools
                    record["tool_count"] = len(docs_tools)
                    record["tools_source"] = "docs"
                    record["docs_url"] = docs_url
                    record["tools_observed"] = True
        else:
            origins = []
            web_origin = origin_of(website if isinstance(website, str) else None)
            if web_origin:
                origins.append(web_origin)
            api_origin = origin_of(shop.get("agentApiUrl") if isinstance(shop.get("agentApiUrl"), str) else None)
            if api_origin and api_origin not in origins:
                origins.append(api_origin)
            if origins:
                probed = probe_discovery(origins)
                record["discovery"] = {
                    "llms_txt": {
                        "present": bool(probed["llms_txt"].get("present")),
                        "reason": probed["llms_txt"].get("reason"),
                        "url": probed["llms_txt"].get("url"),
                        "sha256_16": probed["llms_txt"].get("sha256_16"),
                    },
                    "well_known_mcp": {
                        "present": bool(probed["well_known_mcp"].get("present")),
                        "reason": probed["well_known_mcp"].get("reason"),
                        "url": probed["well_known_mcp"].get("url"),
                        "sha256_16": probed["well_known_mcp"].get("sha256_16"),
                    },
                }
                discovered = probed["discovered"]
                if discovered and discovered.get("tools"):
                    record["status"] = "ok"
                    record["endpoint"] = discovered["endpoint"]
                    record["tools"] = discovered["tools"]
                    record["tool_count"] = discovered["tool_count"]
                    record["tools_source"] = "mcp"
                    record["tools_observed"] = True
                    record["discovered"] = True
                elif discovered and discovered.get("auth_required"):
                    record["status"] = "auth_required"
                    record["endpoint"] = discovered["endpoint"]
                    record["auth_required"] = True
                    record["discovered"] = True
                else:
                    record["status"] = "no_mcp"
            else:
                record["status"] = "no_website"
                record["discovery"] = {
                    "llms_txt": {"present": False, "reason": "no_website", "url": None, "sha256_16": None},
                    "well_known_mcp": {"present": False, "reason": "no_website", "url": None, "sha256_16": None},
                }
        shops_out[shop_id] = record
        report.append(dict(record, id=shop_id))
    snapshot = {
        "schema": 1,
        "directory_url": directory_url,
        "directory_updated": directory["meta"].get("updated"),
        "shop_count": len(shops_out),
        "shops": {sid: stable_shop_record(rec) for sid, rec in shops_out.items()},
    }
    return snapshot, report


def preserve_previous_on_transient(previous, current, report):
    if not previous:
        return
    prev_shops = previous.get("shops") or {}
    live = {rec["id"]: rec for rec in report}
    for shop_id, cur in current["shops"].items():
        prev = prev_shops.get(shop_id)
        src = live.get(shop_id) or {}
        if not prev:
            continue
        if src.get("status") == "error" and prev.get("status") in ("ok", "auth_required") and prev.get("known_mcp"):
            cur["tools"] = prev.get("tools") or []
            cur["tool_count"] = prev.get("tool_count")
            cur["tools_source"] = prev.get("tools_source")
            cur["endpoint"] = prev.get("endpoint") or cur.get("endpoint")
            cur["status"] = prev.get("status")
            cur["auth_required"] = prev.get("auth_required", False)
        if "discovery" in cur and "discovery" in prev:
            for key in ("llms_txt", "well_known_mcp"):
                now = cur["discovery"].get(key) or {}
                was = prev["discovery"].get(key) or {}
                if now.get("reason") == "network_error" and was:
                    cur["discovery"][key] = was


def print_report(report, changes, baseline, dry_run):
    print("Scanned " + str(len(report)) + " shops" + (" (dry-run)" if dry_run else ""))
    mcp_ok = 0
    for rec in sorted(report, key=lambda r: r["id"]):
        tools = rec.get("tools") or []
        extra = ""
        if rec.get("tools_source") == "docs":
            extra = " via public docs (endpoint requires auth)"
        disc = rec.get("discovery") or {}
        if disc:
            flags = []
            if (disc.get("llms_txt") or {}).get("present"):
                flags.append("llms.txt")
            if (disc.get("well_known_mcp") or {}).get("present"):
                flags.append(".well-known/mcp.json")
            if flags:
                extra += " discovery=" + ",".join(flags)
        verified = rec.get("status") in ("ok", "auth_required") and (
            rec.get("known_mcp") or rec.get("discovered") or bool(tools)
        )
        if verified:
            mcp_ok += 1
        print(
            "- "
            + rec["id"]
            + ": status="
            + str(rec.get("status"))
            + " endpoint="
            + str(rec.get("endpoint"))
            + " tools="
            + str(rec.get("tool_count"))
            + extra
        )
        if tools and rec.get("status") in ("ok", "auth_required"):
            print("    " + ", ".join(tools))
    print("MCP shops verified or auth-confirmed: " + str(mcp_ok))
    if baseline:
        print("Baseline snapshot: no previous mcp-snapshot.json, so no change notification.")
    else:
        print("Diff:")
        print(json.dumps(changes, indent=2, sort_keys=True))


def main(argv=None):
    parser = argparse.ArgumentParser(description="Check Maker Index shops for MCP changes")
    parser.add_argument("--dry-run", action="store_true", help="Scan and print diff; do not POST webhook")
    parser.add_argument("--snapshot", default=None, help="Snapshot path (default: mcp-snapshot.json beside this script)")
    args = parser.parse_args(argv)

    directory_url = os.environ.get("DIRECTORY_JSON_URL", DEFAULT_DIRECTORY_URL).strip() or DEFAULT_DIRECTORY_URL
    path = args.snapshot or snapshot_path()
    previous = load_snapshot(path)
    baseline = previous is None

    current, report = scan(directory_url)
    observed = {rec["id"]: rec for rec in report}
    changes = diff_snapshots(previous, current, observed)
    preserve_previous_on_transient(previous, current, report)

    print_report(report, changes, baseline, args.dry_run)
    write_snapshot(path, current)
    print("Wrote " + path)

    if args.dry_run or baseline:
        return 0
    if not real_changes(changes):
        return 0

    payload = {
        "event": "maker_index_mcp_watch",
        "directory_url": directory_url,
        "new_mcps": changes["new_mcps"],
        "tool_changes": changes["tool_changes"],
        "new_discovery_files": changes["new_discovery_files"],
        "unreachable": changes["unreachable"],
    }
    post_webhook(payload)
    print("Posted webhook for detected changes.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
