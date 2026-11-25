"""Formats kafka-verifiable-producer JSON events as one readable line per message (runs inside the client container)."""
import json
import sys
import time

name = sys.argv[1] if len(sys.argv) > 1 else "producer"
GREEN, RED, DIM, OFF = "\033[32m", "\033[31m", "\033[2m", "\033[0m"
sent = 0
last_err, repeat = None, 0


def flush_repeats():
    global repeat
    if repeat > 1:
        print(f"  {DIM}[{name}]          (same error repeated {repeat - 1} more times){OFF}", flush=True)
    repeat = 0


for line in sys.stdin:
    try:
        e = json.loads(line)
    except ValueError:
        continue
    t = time.strftime("%H:%M:%S", time.gmtime())
    kind = e.get("name")
    if kind == "startup_complete":
        print(f"  {DIM}[{name}] {t} producer started (one connection, 1 message/second){OFF}", flush=True)
    elif kind == "producer_send_success":
        flush_repeats(); last_err = None
        sent += 1
        print(f"  [{name}] {t} {GREEN}✓ message {sent} delivered{OFF} (partition {e.get('partition')}, offset {e.get('offset')})", flush=True)
    elif kind == "producer_send_error":
        exc = str(e.get("exception", "")).replace("class ", "").split(".")[-1]
        msg = str(e.get("message", ""))[:90]
        if exc == last_err:
            repeat += 1
            continue
        flush_repeats(); last_err = exc; repeat = 1
        print(f"  [{name}] {t} {RED}✗ send failed: {exc}{OFF} {DIM}{msg}{OFF}", flush=True)
    elif kind == "shutdown_complete":
        flush_repeats()
        print(f"  {DIM}[{name}] {t} producer stopped ({sent} messages delivered){OFF}", flush=True)
