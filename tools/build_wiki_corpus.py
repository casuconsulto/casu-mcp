#!/usr/bin/env python3
"""Build the living-wiki corpus snapshot casu-mcp serves.

Source: ~/workspace/living-wiki/wiki/nodes/*.md (private repo;
nodes private by default). Output is a single JSON snapshot that
deploy.sh installs into state/ on the box (mode 600, never in git,
never public): wiki_search/wiki_page enforce visibility by grant
scope at read time — full grant sees all nodes, foreign grants see
only visibility: public.
"""
import datetime
import glob
import json
import os
import sys

import yaml

NODES = os.environ.get(
    "LIVING_WIKI_NODES",
    os.path.expanduser("~/workspace/living-wiki/wiki/nodes"))


def build(nodes_dir=NODES):
    nodes = []
    for path in sorted(glob.glob(os.path.join(nodes_dir, "*.md"))):
        text = open(path, encoding="utf-8").read()
        if not text.startswith("---\n"):
            continue
        head, _, body = text[4:].partition("\n---\n")
        fm = yaml.safe_load(head) or {}
        nodes.append({
            "id": fm.get("id"), "kind": fm.get("kind"),
            "title": fm.get("title"), "summary": fm.get("summary"),
            "visibility": fm.get("visibility", "private"),
            "status": fm.get("status"),
            "updated": str(fm.get("updated") or ""),
            "aliases": fm.get("aliases") or [],
            "path": "wiki/nodes/" + os.path.basename(path),
            "body": body.strip(),
        })
    return {"generated": datetime.datetime.now(
                datetime.timezone.utc).isoformat(),
            "source": "living-wiki wiki/nodes",
            "nodes": nodes}


if __name__ == "__main__":
    doc = build()
    json.dump(doc, sys.stdout, ensure_ascii=False)
    print("\nwiki corpus: %d nodes (%d public)" % (
        len(doc["nodes"]),
        sum(1 for n in doc["nodes"]
            if n["visibility"] == "public")), file=sys.stderr)
