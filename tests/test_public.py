"""Public smoke tests for the sudo timestamp helpers."""

from __future__ import annotations

from sudots import check_ticket, find_ticket, refresh_ticket

NOW = 1000
TTY = {"user": "alice", "type": "tty", "tty": "/dev/pts/0", "created": 800, "last_used": 990}
PPID = {"user": "alice", "type": "ppid", "tty": None, "ppid": 4242, "created": 800, "last_used": 990}


def test_default_mode_looks_up_terminal_tickets() -> None:
    assert find_ticket([TTY], {"user": "alice", "tty": "/dev/pts/0"}, {}) is not None


def test_user_matching_is_case_sensitive() -> None:
    assert find_ticket([TTY], {"user": "ALICE", "tty": "/dev/pts/0"}, {"mode": "tty"}) is None


def test_a_ticket_belongs_to_one_terminal() -> None:
    assert find_ticket([TTY], {"user": "alice", "tty": "/dev/pts/9"}, {"mode": "tty"}) is None


def test_a_ticket_from_the_future_is_refused() -> None:
    future = dict(TTY, last_used=NOW + 30)
    assert check_ticket([future], {"user": "alice", "tty": "/dev/pts/0"}, {"timeout": 60, "now": NOW}) == {
        "ok": False,
        "reason": "clock",
    }


def test_refresh_drops_expired_tickets() -> None:
    stale = dict(TTY, last_used=NOW - 500)
    kept = refresh_ticket([TTY, stale], {"user": "alice", "tty": "/dev/pts/0"}, {"timeout": 60, "now": NOW})
    assert len(kept) == 1
    assert kept[0]["last_used"] == NOW - 10