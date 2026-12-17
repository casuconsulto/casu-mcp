"""Predicate guard: silent-zero shapes must fail loudly.

Dec 16 2026 hosting watch: all keyword predicate searches
returned 0 incl. sanity words present in history. Correct
shapes work; ms since_ts and uppercase types compile to
match-nothing queries indistinguishable from "no replies".
"""
import time

from casu_mcp.modules._predicate import guard_predicate


def test_ms_since_ts_rejects():
    pred, err = guard_predicate(
        {"text_word": "vercel", "since_ts": 1797447193000})
    assert pred is None and err["ok"] is False
    assert "milliseconds" in err["error"]


def test_future_since_ts_rejects():
    pred, err = guard_predicate({"since_ts": time.time() + 10 * 86400})
    assert pred is None and "future" in err["error"]


def test_string_since_ts_rejects():
    pred, err = guard_predicate({"since_ts": "1797447193"})
    assert pred is None and "epoch seconds" in err["error"]


def test_types_lowercased():
    pred, err = guard_predicate(
        {"types": ["PRIVMSG", "Notice"], "text_word": "vercel"})
    assert err is None
    assert pred["types"] == ["privmsg", "notice"]


def test_correct_shape_untouched():
    original = {"types": ["privmsg", "notice"],
                "nick_not_in": ["oz", "tacitus"],
                "text_word": "vercel", "since_ts": 1797447193}
    pred, err = guard_predicate(original)
    assert err is None and pred == original


def test_empty_and_none_pass():
    assert guard_predicate(None) == (None, None)
    assert guard_predicate({}) == ({}, None)
