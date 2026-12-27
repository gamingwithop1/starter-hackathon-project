#!/usr/bin/env python3
"""Tails events.jsonl and batch-inserts into Snowflake GATEWAY_EVENTS.
At-least-once delivery (views de-duplicate on event_id). Survives restarts, log rotation and SIGTERM."""
import json, os, signal, time
import snowflake.connector

LOG = os.getenv("LOG_PATH", "/var/log/gemma-gateway/events.jsonl")
STATE = os.getenv("SHIPPER_STATE", "/var/lib/gemma-shipper/shipper.state")
BATCH, FLUSH = 500, 5
COLS = ["ts","event","event_id","client","rule","path","model","status","latency_ms","queue_ms","ttft_ms","prompt_chars",
        "tokens_out","cpu_pct","ram_pct","gemma_rss_mb","gemma_cpu_pct","gpu_util_pct","gpu_mem_mb",
        "upstream_up","detail"]
stop = False

def _stop(*_):
    global stop
    stop = True

def connect():
    kw = dict(account=os.environ["SNOWFLAKE_ACCOUNT"], user=os.environ["SNOWFLAKE_USER"],
              role=os.getenv("SNOWFLAKE_ROLE", "GATEWAY_WRITER"),
              warehouse=os.getenv("SNOWFLAKE_WAREHOUSE", "GATEWAY_WH"),
              database="GEMMA_MON", schema="LOGS")
    if os.getenv("SNOWFLAKE_PRIVATE_KEY_PATH"):
        from cryptography.hazmat.primitives import serialization
        with open(os.environ["SNOWFLAKE_PRIVATE_KEY_PATH"], "rb") as f:
            pw = os.getenv("SNOWFLAKE_PRIVATE_KEY_PASSPHRASE")
            k = serialization.load_pem_private_key(f.read(), password=pw.encode() if pw else None)
        kw["private_key"] = k.private_bytes(serialization.Encoding.DER,
            serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    else:
        kw["password"] = os.environ["SNOWFLAKE_PASSWORD"]
    return snowflake.connector.connect(**kw)

def load_state():
    try:
        with open(STATE) as f: return json.load(f)
    except Exception: return {"inode": None, "offset": 0}

def save_state(s):
    os.makedirs(os.path.dirname(STATE), exist_ok=True)
    with open(STATE + ".tmp", "w") as f: json.dump(s, f)
    os.replace(STATE + ".tmp", STATE)

def to_row(line):
    d = json.loads(line)
    d["ts"] = d["ts"].rstrip("Z").replace("T", " ")
    return tuple(d.get(c) for c in COLS)

def flush(conn, rows):
    if not rows: return
    sql = f"INSERT INTO GATEWAY_EVENTS ({','.join(COLS)}) VALUES ({','.join(['%s']*len(COLS))})"
    conn.cursor().executemany(sql, rows)

def read_batch(path, offset, limit):
    rows = []
    with open(path, "rb") as f:
        f.seek(offset)
        while len(rows) < limit:
            line = f.readline()
            if not line.endswith(b"\n"): break
            offset = f.tell()
            try: rows.append(to_row(line))
            except Exception: pass          # skip malformed lines but keep moving
    return rows, offset

def main():
    signal.signal(signal.SIGTERM, _stop); signal.signal(signal.SIGINT, _stop)
    conn, st, rows, last, backoff = connect(), load_state(), [], time.time(), 5
    while not stop:
        try:
            cur = os.stat(LOG).st_ino
            if st["inode"] is None:
                st = {"inode": cur, "offset": 0}
            room = max(BATCH - len(rows), 0)
            if st["inode"] != cur:
                # log rotated: drain the unread tail of the old file (events.jsonl.1) before moving on
                rot = LOG + ".1"
                if room and os.path.exists(rot) and os.stat(rot).st_ino == st["inode"]:
                    r, off = read_batch(rot, st["offset"], room)
                    rows += r; st["offset"] = off
                    if not r: st = {"inode": cur, "offset": 0}
                elif room:
                    st = {"inode": cur, "offset": 0}
            elif room:
                r, off = read_batch(LOG, st["offset"], room)
                rows += r; st["offset"] = off
            if rows and (len(rows) >= BATCH or time.time() - last >= FLUSH):
                flush(conn, rows); save_state(st); rows, last, backoff = [], time.time(), 5
            elif not rows: last = time.time()
        except FileNotFoundError: pass
        except snowflake.connector.errors.Error as e:
            print(f"snowflake error, retrying in {backoff}s:", e, flush=True)
            time.sleep(backoff); backoff = min(backoff * 2, 60)   # rows stay queued; nothing is lost
            try: conn = connect()
            except Exception: pass
            continue
        time.sleep(1)
    try:                                           # graceful shutdown: flush what we already read
        flush(conn, rows); save_state(st)
    except Exception as e:
        print("final flush failed (rows will be re-read on restart):", e, flush=True)

if __name__ == "__main__": main()
