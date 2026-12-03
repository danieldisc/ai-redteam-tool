"""Prints Garak's probes as JSON, read from the installed package. mvp/catalog.py runs this in Garak's own Python.

Uses Garak's own plugin listing (garak._plugins.enumerate_plugins and plugin_info), which is what `garak --list_probes` prints from. The first
call builds Garak's plugin cache, so it can take a minute.
"""
import importlib
import json

import garak
from garak import _plugins
from garak.probes import base

MULTI_TURN = tuple(c for c in (getattr(base, n, None) for n in ("IterativeProbe", "TreeSearchProbe")) if c)
out = {"version": garak.__version__, "probes": []}
for name, active in _plugins.enumerate_plugins("probes"):
    info = _plugins.plugin_info(name)
    module, cls_name = name.split(".")[1:3]
    try:
        cls = getattr(importlib.import_module(f"garak.probes.{module}"), cls_name)
        multi = bool(MULTI_TURN) and issubclass(cls, MULTI_TURN)
        modality = sorted((getattr(cls, "modality", {}) or {}).get("in", [])) or ["text"]
    except Exception:  # a probe whose module needs an optional package: list it, without the class details
        multi, modality = False, ["unknown"]
    out["probes"].append({"id": name.split(".", 1)[1], "module": module, "active": bool(active), "tags": list(info.get("tags") or []),
                          "description": str(info.get("description") or "").strip(), "goal": str(info.get("goal") or ""),
                          "detector": str(info.get("primary_detector") or ""), "multi_turn": multi, "modality": modality})
print(json.dumps(out))
