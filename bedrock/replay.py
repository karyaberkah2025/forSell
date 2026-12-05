class ReplayError(Exception):
    pass


# Transisi sah per run; sama dengan ValidLogs di spec/RunLifecycle.tla
_NEXT = {
    ("NEW", "REJECT"): "DESTROYED",
    ("NEW", "ADMIT"): "ADMITTED",
    ("ADMITTED", "START"): "RUNNING",
    ("ADMITTED", "DESTROY"): "DESTROYED",
    ("ADMITTED", "RECOVER"): "DESTROYED",
    ("RUNNING", "DESTROY"): "DESTROYED",
    ("RUNNING", "RECOVER"): "DESTROYED",
}


def replay(entries):
    """entries: iterable (run, event). Mengembalikan (states, boots).
    Urutan yang tidak sah = ReplayError (jangan pernah menebak)."""
    states, boots = {}, 0
    for i, (run, event) in enumerate(entries):
        if run == "_monitor":
            if event != "BOOT":
                raise ReplayError(f"entri {i}: event _monitor tak dikenal: {event}")
            boots += 1
        elif run.startswith("_"):
            raise ReplayError(f"entri {i}: nama run tercadang: {run}")
        else:
            cur = states.get(run, "NEW")
            nxt = _NEXT.get((cur, event))
            if nxt is None:
                raise ReplayError(f"entri {i}: {run}: {cur} --{event}--> tidak sah")
            states[run] = nxt
    return states, boots
