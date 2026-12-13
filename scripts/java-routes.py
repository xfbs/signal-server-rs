#!/usr/bin/env python3
"""Extract JAX-RS routes from Signal-Server controllers as tab-separated rows.

Usage: java-routes.py CONTROLLER.java...
Prints one line per route: controller, HTTP method, path and Java method name.
"""
import re, sys, pathlib

def routes(path):
    text = path.read_text()
    lines = text.splitlines()
    base = ""
    pending = {}
    seen_class = False
    out = []
    for line in lines:
        s = line.strip()
        if s.startswith(("*", "//", "/*")):
            continue
        m = re.match(r'@Path\("([^"]*)"\)', s)
        if m:
            if not seen_class:
                base = m.group(1)
            else:
                pending["path"] = m.group(1)
            continue
        m = re.match(r'@(GET|PUT|POST|DELETE|PATCH|HEAD)\b', s)
        if m:
            pending["verb"] = m.group(1)
            continue
        if re.match(r'(public\s+)?(final\s+)?class\s', s) or re.search(r'\bclass\s+\w+', s) and not seen_class:
            seen_class = True
            continue
        if "verb" in pending:
            m = re.match(r'(?:public|protected|private)\b[^(=]*?\b(\w+)\s*\(', s)
            if m:
                full = (base.rstrip("/") + "/" + pending.get("path", "").lstrip("/")).rstrip("/") if pending.get("path") else base
                full = re.sub(r'\{(\w+)(:[^}]*)?\}', r'{\1}', full)
                out.append((full or "/", pending["verb"], m.group(1)))
                pending = {}
    return out

for f in sys.argv[1:]:
    p = pathlib.Path(f)
    for full, verb, method in routes(p):
        print(f"{p.stem}\t{verb}\t{full}\t{method}")
