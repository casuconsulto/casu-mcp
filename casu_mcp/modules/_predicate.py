"""Predicate guard for bouncer/tacitus search (dec 16 2026).

Hosting-watch incident: keyword predicate searches all returned
0/has_more=false, sanity words included, while history showed
the lines. Correctly-shaped searches work; the silent-zero
shapes are since_ts in milliseconds (or otherwise future) and
uppercase types — both compile daemon-side to a query that
matches nothing and look exactly like "no replies". This guard
runs before forwarding: ms/future timestamps reject with a
named error, types normalize to lowercase. Daemon validation
(unknown fields, caps) stays daemon-side.
"""
import time

# epoch seconds now is ~1.8e9; ms is ~1.8e12. Anything past
# 1e11 is not seconds in any plausible archive window.
_MS_FLOOR = 1e11
_FUTURE_SKEW = 86400  # one day


def guard_predicate(predicate):
    """Return (normalized_predicate, error_dict_or_None)."""
    if not predicate:
        return predicate, None
    if not isinstance(predicate, dict):
        return None, {"ok": False, "status": 400,
                      "error": "predicate must be an object"}
    out = dict(predicate)
    now = time.time()
    for field in ("since_ts", "until_ts"):
        value = out.get(field)
        if value is None:
            continue
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            return None, {"ok": False, "status": 400,
                          "error": "%s must be epoch seconds (number)"
                                   % field}
        if value >= _MS_FLOOR:
            return None, {"ok": False, "status": 400,
                          "error": "%s looks like milliseconds; "
                                   "epoch seconds required" % field}
        if field == "since_ts" and value > now + _FUTURE_SKEW:
            return None, {"ok": False, "status": 400,
                          "error": "since_ts is in the future; "
                                   "epoch seconds required"}
    for field in ("types", "types_exclude"):
        value = out.get(field)
        if isinstance(value, list):
            out[field] = [v.lower() if isinstance(v, str) else v
                          for v in value]
    return out, None
