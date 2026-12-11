#!/usr/bin/env python3
"""Live verification against a running casu-mcp (not run by pytest).

Usage: MCP_BEARER_TOKEN=... python3 tests/live_verify.py [base_url]
Default base http://127.0.0.1:8007 (loopback on the box). Exercises:
unauthenticated 401, tools/list, and a scratch task round-trip
(create -> patch -> history -> check -> na cleanup; never deleted).
The bearer is read from env and never printed.
"""
import json
import os
import sys
import time
import urllib.error
import urllib.request

BASE = (sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8007").rstrip("/")
TOKEN = os.environ.get("MCP_BEARER_TOKEN", "")
SEQ = [0]


def rpc(method, params=None, auth=True):
    SEQ[0] += 1
    body = {"jsonrpc": "2.0", "id": SEQ[0], "method": method,
            "params": params or {}}
    headers = {"content-type": "application/json",
               "accept": "application/json, text/event-stream"}
    if auth:
        headers["authorization"] = "Bearer " + TOKEN
    req = urllib.request.Request(BASE + "/tasks",
                                 data=json.dumps(body).encode(),
                                 headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            return resp.status, json.loads(resp.read())
    except urllib.error.HTTPError as e:
        return e.code, {}


def call(name, arguments):
    status, data = rpc("tools/call", {"name": name, "arguments": arguments})
    assert status == 200, (name, status, data)
    result = data["result"]
    assert not result.get("isError"), (name, result)
    return json.loads(result["content"][0]["text"])


def main():
    assert TOKEN, "MCP_BEARER_TOKEN env required"
    status, _ = rpc("tools/list", auth=False)
    assert status == 401, status
    print("unauthenticated: 401 ok")
    rpc("initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                       "clientInfo": {"name": "live-verify", "version": "0"}})
    _, data = rpc("tools/list")
    names = [t["name"] for t in data["result"]["tools"]]
    print("tools:", names)
    scratch = "mcp-scratch-%d" % int(time.time())
    created = call("tasks_create", {
        "id": scratch, "headline": "mcp scratch verification",
        "area": "systems", "status": "working", "priority": "low",
        "summary": "scratch task for casu-mcp live verification",
        "note": "created by casu-mcp live_verify"})
    assert created["ok"], created
    patched = call("tasks_patch", {
        "id": scratch, "summary": "patched via mcp",
        "note": "live_verify patch"})
    assert patched["task"]["summary"] == "patched via mcp", patched
    hist = call("tasks_history", {"id": scratch})
    actions = [h["action"] for h in hist["history"]]
    assert "created" in actions and "updated" in actions, actions
    checked = call("tasks_check", {"id": scratch, "note": "verified"})
    assert checked["task"]["state"] == "done", checked
    cleaned = call("tasks_patch", {
        "id": scratch, "state": "na",
        "note": "scratch cleanup; history kept, never deleted"})
    assert cleaned["task"]["state"] == "na", cleaned
    listed = call("tasks_list", {"state": "active", "status": "needs_you"})
    print("scratch %s round-trip ok; active needs_you count=%s"
          % (scratch, listed.get("count")))
    print("LIVE VERIFY PASS")


if __name__ == "__main__":
    main()
