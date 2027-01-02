#!/usr/bin/env python3
"""Publish the living-wiki corpus to the box when nodes change.

Corpus freshness (oz, 2026-12-23): the snapshot casu-mcp serves
must track the living wiki, not the deploy cadence. This builds
the corpus (tools/build_wiki_corpus.py), hashes the node set
(generated timestamp excluded), and only when the hash differs
from the last published one streams it to ec2
state/wiki-corpus.json mode 600 — same pattern as deploy.sh —
then reads back generated/count metadata from the box to verify.
Quiet no-op when unchanged. Node bodies are never printed.

Last-published state: state-local/wiki-corpus-published.json
(gitignored, durable under the repo checkout on the vm).
"""
import hashlib
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
STATE = os.path.join(REPO, "state-local",
                     "wiki-corpus-published.json")
BOX = "ubuntu@casuconsulto.click"
KEY = "/home/hatch/.ssh/bouncer-aws.pem"
REMOTE = "/home/ubuntu/casu-mcp/state/wiki-corpus.json"

sys.path.insert(0, HERE)
import build_wiki_corpus  # noqa: E402


def node_hash(doc):
    payload = json.dumps(doc["nodes"], ensure_ascii=False,
                         sort_keys=True).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def last_published():
    try:
        with open(STATE, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return {}


def ssh(remote_cmd, stdin_bytes=None):
    return subprocess.run(
        ["ssh", "-i", KEY, "-o", "StrictHostKeyChecking=accept-new",
         BOX, remote_cmd],
        input=stdin_bytes, capture_output=True, timeout=120)


def main():
    doc = build_wiki_corpus.build()
    digest = node_hash(doc)
    count = len(doc["nodes"])
    public = sum(1 for n in doc["nodes"]
                 if n["visibility"] == "public")
    if last_published().get("hash") == digest:
        print("wiki corpus unchanged (%d nodes, %d public); "
              "not publishing" % (count, public))
        return 0

    body = json.dumps(doc, ensure_ascii=False).encode("utf-8")
    res = ssh("mkdir -p /home/ubuntu/casu-mcp/state && umask 077 "
              "&& cat > %s.tmp && mv %s.tmp %s"
              % (REMOTE, REMOTE, REMOTE), stdin_bytes=body)
    if res.returncode != 0:
        print("publish failed: ssh exit %d %s"
              % (res.returncode,
                 res.stderr.decode("utf-8", "replace")[:300]),
              file=sys.stderr)
        return 1

    # Verify from the box: metadata only, never bodies.
    probe = ("python3 -c \"import json; "
             "d=json.load(open('%s')); "
             "print(d['generated'], len(d['nodes']), "
             "sum(1 for n in d['nodes'] "
             "if n['visibility']=='public'))\"" % REMOTE)
    res = ssh(probe)
    if res.returncode != 0:
        print("verify failed: ssh exit %d %s"
              % (res.returncode,
                 res.stderr.decode("utf-8", "replace")[:300]),
              file=sys.stderr)
        return 1
    box_generated, box_count, box_public = \
        res.stdout.decode().split()
    if (box_generated != doc["generated"]
            or int(box_count) != count
            or int(box_public) != public):
        print("verify mismatch: box %s %s nodes %s public, "
              "expected %s %d nodes %d public"
              % (box_generated, box_count, box_public,
                 doc["generated"], count, public),
              file=sys.stderr)
        return 1

    os.makedirs(os.path.dirname(STATE), exist_ok=True)
    with open(STATE, "w", encoding="utf-8") as fh:
        json.dump({"hash": digest, "generated": doc["generated"],
                   "nodes": count, "public": public}, fh)
    print("wiki corpus published: %d nodes (%d public), "
          "generated %s, verified on box"
          % (count, public, doc["generated"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
