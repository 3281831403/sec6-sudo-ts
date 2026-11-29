"""sudo timestamp ticket handling.

A ticket records which terminal (or which parent process) already proved the
user's password, when it was created and when it was last used. A policy names
the ticket mode, the inactivity timeout and an explicit clock, and a refresh
turns the old ticket list into a new one without touching the caller's data.
"""

from __future__ import annotations

from collections.abc import Mapping

MODES = ("tty", "ppid")


def _policy_fields(policy):
    if not isinstance(policy, Mapping):
        raise ValueError("timestamp policy must be a mapping")
    timeout = policy.get("timeout")
    if isinstance(timeout, bool) or not isinstance(timeout, int) or timeout <= 0:
        raise ValueError("timestamp policy needs a positive integer timeout")
    return timeout, int(policy.get("now", 0)), bool(policy.get("refresh", False))


def _key(ticket):
    return (
        ticket.get("user"),
        ticket.get("type"),
        ticket.get("tty"),
        ticket.get("ppid"),
    )


def find_ticket(records, request, policy):
    """Return the ticket that matches the request under the configured mode."""
    if not isinstance(request, Mapping):
        raise ValueError("timestamp request must be a mapping")
    user = request.get("user")
    if not isinstance(user, str) or not user:
        raise ValueError("timestamp request needs a user")
    mode = (policy or {}).get("mode", "tty")
    if mode not in MODES:
        raise ValueError("unsupported timestamp mode")
    for ticket in records or []:
        if not isinstance(ticket, Mapping):
            raise ValueError("timestamp record must be a mapping")
        if ticket.get("user") != user:
            continue
        if ticket.get("type") != mode:
            continue
        if mode == "tty":
            tty = request.get("tty")
            if not tty or ticket.get("tty") != tty:
                continue
        else:
            ppid = request.get("ppid")
            if ppid is None or ticket.get("ppid") != ppid:
                continue
        return dict(ticket)
    return None


def check_ticket(records, request, policy):
    """Report whether the matching ticket is usable right now."""
    timeout, now, _ = _policy_fields(policy)
    ticket = find_ticket(records, request, policy)
    if ticket is None:
        return {"ok": False, "reason": "no-ticket"}
    last_used = int(ticket.get("last_used", 0))
    if now < last_used:
        return {"ok": False, "reason": "clock"}
    if now - last_used >= timeout:
        return {"ok": False, "reason": "expired"}
    return {"ok": True, "reason": ""}


def refresh_ticket(records, request, policy):
    """Return a new ticket list with expired entries dropped and one refreshed."""
    timeout, now, refresh = _policy_fields(policy)
    matched_key = None
    ticket = find_ticket(records, request, policy)
    if (
        refresh
        and ticket is not None
        and check_ticket(records, request, policy)["ok"]
    ):
        matched_key = _key(ticket)
    fresh = []
    for item in records or []:
        if not isinstance(item, Mapping):
            raise ValueError("timestamp record must be a mapping")
        last_used = int(item.get("last_used", 0))
        if now < last_used:
            continue
        if now - last_used >= timeout:
            continue
        entry = dict(item)
        if matched_key is not None and _key(item) == matched_key:
            entry["last_used"] = now
        fresh.append(entry)
    return fresh
