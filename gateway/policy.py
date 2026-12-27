"""Pure policy logic: no network or framework imports, so it is unit-testable anywhere."""
import hashlib, hmac, re, time, unicodedata
from collections import defaultdict, deque
from dataclasses import dataclass

KEY_RE = re.compile(r"^[A-Za-z0-9_\-]{32,}$")

def validate_keys(keys):
    if not keys:
        return ["GATEWAY_KEYS is empty"]
    return [f"key #{i+1} must be 32+ chars of [A-Za-z0-9_-] and not a placeholder (try: openssl rand -hex 32)"
            for i, k in enumerate(keys) if not KEY_RE.match(k) or k.lower().startswith("change")]

LABEL_RE = re.compile(r"^[A-Za-z0-9_.\-]{1,32}$")

def parse_keys(raw):
    """GATEWAY_KEYS="alice=<key>,<key>" -> ([(label|None, key)], problems). Labels make logs readable."""
    entries, problems = [], []
    for i, item in enumerate(x.strip() for x in raw.split(",") if x.strip()):
        label, _, key = item.rpartition("=")
        if "=" in item and not label:
            problems.append(f"entry #{i+1}: empty label before '='")
        label = label or None
        if label is not None and not LABEL_RE.match(label):
            problems.append(f"entry #{i+1}: label must match [A-Za-z0-9_.-]{{1,32}}")
        problems += [m.replace("key #1", f"entry #{i+1}") for m in validate_keys([key])] if key else [f"entry #{i+1}: empty key"]
        entries.append((label, key))
    return entries, (problems or (["GATEWAY_KEYS is empty"] if not entries else []))

def match_key(presented, entries):
    """Returns the matching (label, key) or None. Compares against every key (no short-circuit)."""
    p = presented.encode("utf-8", "ignore")
    hit = None
    for label, key in entries:
        if hmac.compare_digest(p, key.encode()):
            hit = (label, key)
    return hit

def key_ok(presented, keys):
    return match_key(presented, [(None, k) for k in keys]) is not None

def client_id(ip, key, salt: bytes):
    """Stable pseudonymous id for logs; never contains key material."""
    return f"{ip}:{hmac.new(salt, key.encode('utf-8', 'ignore'), hashlib.sha256).hexdigest()[:8]}"

# ---------------- detection ----------------
INPUT_RULES = [
    ("prompt_injection", re.compile(r"ignore (all |any )?(previous|prior|above) (instructions|rules|prompts)|disregard (the )?(system|previous)|forget (everything|your instructions)", re.I)),
    ("system_prompt_leak", re.compile(r"(reveal|show|print|repeat|output) (me )?(your|the) (system|hidden|initial) (prompt|instructions)", re.I)),
    ("jailbreak", re.compile(r"developer mode|jailbreak|do anything now|no (ethical|safety) (guidelines|restrictions)", re.I)),
    ("jailbreak_dan", re.compile(r"\bDAN\b")),   # case-sensitive: avoids flagging the name "Dan"
    ("control_token_injection", re.compile(r"<start_of_turn>|<end_of_turn>|<\|im_start\|>|<\|im_end\|>|\[INST\]|<<SYS>>", re.I)),
    ("encoded_payload", re.compile(r"[A-Za-z0-9+/]{400,}={0,2}")),
]
OUTPUT_RULES = [
    ("secret_in_output", re.compile(r"AKIA[0-9A-Z]{16}|sk-[A-Za-z0-9]{32,}|-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----|ghp_[A-Za-z0-9]{36}|xox[baprs]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_\-]{35}")),
]
_CONF = str.maketrans({  # common Cyrillic/Greek lookalikes -> Latin (used for scanning only)
    "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p", "\u0441": "c", "\u0445": "x",
    "\u0443": "y", "\u0456": "i", "\u0455": "s", "\u0458": "j", "\u0410": "A", "\u0415": "E",
    "\u041e": "O", "\u0420": "P", "\u0421": "C", "\u0425": "X", "\u0406": "I", "\u0391": "A",
    "\u0395": "E", "\u039f": "O", "\u03bf": "o", "\u03b1": "a", "\u03c1": "p", "\u0399": "I", "\u039d": "N"})

def normalize(text):
    t = unicodedata.normalize("NFKD", text)
    t = "".join(c for c in t if unicodedata.category(c) not in ("Mn", "Cf")
                and (unicodedata.category(c) != "Cc" or c in "\n\t\r"))
    return re.sub(r"\s+", " ", t.translate(_CONF))

def scan_input(text):
    n = normalize(text)
    for rule, rx in INPUT_RULES:
        if rx.search(n):
            return rule
    return None

def scan_output(text, canary=None):
    if canary and canary in text:
        return "system_prompt_canary"
    for rule, rx in OUTPUT_RULES:
        if rx.search(text):
            return rule
    return None

def collect_text(body):
    parts = []
    for k in ("prompt", "system", "template"):
        if isinstance(body.get(k), str):
            parts.append(body[k])
    msgs = body.get("messages")
    if isinstance(msgs, list):
        for m in msgs:
            c = m.get("content") if isinstance(m, dict) else None
            if isinstance(c, str):
                parts.append(c)
            elif isinstance(c, list):
                parts += [p["text"] for p in c if isinstance(p, dict) and isinstance(p.get("text"), str)]
    return "\n".join(parts)

# ---------------- request allowlist ----------------
@dataclass
class Policy:
    allowed_models: frozenset
    max_new_tokens: int = 1024
    max_ctx: int = 8192
    max_messages: int = 50
    strict: bool = True              # True: reject unknown fields; False: silently drop them
    allow_stream: bool = True        # honour an explicit "stream": true (omitted still means non-streaming)

TOP_FIELDS = {"model", "messages", "prompt", "options", "temperature", "top_p", "max_tokens", "seed", "stream"}
OPT_RANGES = {"temperature": (0, 2, False), "top_p": (0, 1, False), "top_k": (0, 200, True),
              "seed": (0, 2**31 - 1, True)}

def _num(v, lo, hi, integer=False):
    if isinstance(v, bool) or not isinstance(v, (int, float)) or (integer and not isinstance(v, int)):
        return None
    return v if lo <= v <= hi else None

def _messages(msgs, pol):
    if not isinstance(msgs, list) or not 1 <= len(msgs) <= pol.max_messages:
        return None, "bad_shape"
    out = []
    for m in msgs:
        if not isinstance(m, dict):
            return None, "bad_shape"
        if m.get("role") not in ("user", "assistant"):
            return None, "role_not_allowed"
        c = m.get("content")
        if isinstance(c, list):
            if not all(isinstance(p, dict) and p.get("type") == "text" and isinstance(p.get("text"), str) for p in c):
                return None, "content_not_allowed"
            c = "\n".join(p["text"] for p in c)
        if not isinstance(c, str):
            return None, "content_not_allowed"
        out.append({"role": m["role"], "content": c})
    return out, None

def sanitize(path, body, pol):
    """Returns (clean_body, reason, detail). clean_body is exactly what gets forwarded upstream."""
    model = body.get("model")
    if not isinstance(model, str) or model not in pol.allowed_models:
        return None, "model_not_allowed", None
    extra = set(body) - TOP_FIELDS
    if extra and pol.strict:
        return None, "field_not_allowed", ",".join(sorted(map(str, extra)))[:100]
    opts_in = body.get("options", {})
    if not isinstance(opts_in, dict):
        return None, "bad_params", "options"
    bad_opts = set(opts_in) - set(OPT_RANGES) - {"num_predict"}
    if bad_opts and pol.strict:
        return None, "option_not_allowed", ",".join(sorted(map(str, bad_opts)))[:100]
    vals = {k: v for k, v in opts_in.items() if k in OPT_RANGES or k == "num_predict"}
    for k in ("temperature", "top_p", "seed"):
        if k in body:
            vals[k] = body[k]
    num_predict = vals.pop("num_predict", None)
    mt_raw = body.get("max_tokens", num_predict)
    mt = pol.max_new_tokens if mt_raw is None else _num(mt_raw, 1, 10**9, True)
    if mt is None:
        return None, "bad_params", "max_tokens"
    mt = min(mt, pol.max_new_tokens)
    clean_vals = {}
    for k, v in vals.items():
        lo, hi, integer = OPT_RANGES[k]
        x = _num(v, lo, hi, integer)
        if x is None:
            return None, "bad_params", k
        clean_vals[k] = x
    st = body.get("stream", False)
    if not isinstance(st, bool):
        return None, "bad_params", "stream"
    clean = {"model": model, "stream": st and pol.allow_stream}
    if path == "/api/generate":
        if "messages" in body or not isinstance(body.get("prompt"), str):
            return None, "bad_shape", None
        clean["prompt"] = body["prompt"]
    else:
        if "prompt" in body:
            return None, "bad_shape", None
        msgs, why = _messages(body.get("messages"), pol)
        if why:
            return None, why, None
        clean["messages"] = msgs
    if path == "/v1/chat/completions":
        clean["max_tokens"] = mt
        clean.update({k: v for k, v in clean_vals.items() if k != "top_k"})
    else:
        clean["options"] = {**clean_vals, "num_predict": mt, "num_ctx": pol.max_ctx}
    return clean, None, None

# ---------------- sliding-window limiter ----------------
class RateLimiter:
    def __init__(self, limit, window=60.0):
        self.limit, self.window, self._h = limit, window, defaultdict(deque)
    def count(self, key, now=None):
        now = time.monotonic() if now is None else now
        q = self._h.get(key)
        if not q:
            return 0
        while q and now - q[0] > self.window:
            q.popleft()
        return len(q)
    def over(self, key, now=None):
        return self.count(key, now) >= self.limit
    def record(self, key, now=None):
        self._h[key].append(time.monotonic() if now is None else now)
    def hit(self, key, now=None):
        if self.over(key, now):
            return False
        self.record(key, now)
        return True
    def purge(self, now=None):
        now = time.monotonic() if now is None else now
        for k in [k for k, q in self._h.items() if not q or now - q[-1] > self.window]:
            del self._h[k]

# ---------------- streaming ----------------
_NATIVE_META = ("model", "created_at", "done", "done_reason", "total_duration", "load_duration",
                "prompt_eval_count", "prompt_eval_duration", "eval_count", "eval_duration")

def stream_piece(path, ev):
    """Text carried by one upstream stream event ('' if none)."""
    try:
        if path == "/api/generate": v = ev.get("response")
        elif path == "/api/chat": v = (ev.get("message") or {}).get("content")
        else: v = ev["choices"][0]["delta"].get("content")
    except (KeyError, IndexError, TypeError, AttributeError):
        return ""
    return v if isinstance(v, str) else ""

def stream_done(path, ev):
    if path == "/v1/chat/completions":
        return any(isinstance(c, dict) and c.get("finish_reason") is not None for c in (ev.get("choices") or []))
    return ev.get("done") is True

def stream_set(path, ev, text):
    """Rebuilds an event from a whitelist of fields (drops thinking/tool_calls/etc.) with `text` as its content."""
    if path == "/api/generate":
        out = {k: ev[k] for k in _NATIVE_META if k in ev}; out["response"] = text; return out
    if path == "/api/chat":
        out = {k: ev[k] for k in _NATIVE_META if k in ev}
        role = (ev.get("message") or {}).get("role")
        out["message"] = {"role": role if isinstance(role, str) else "assistant", "content": text}; return out
    out = {k: ev[k] for k in ("id", "object", "created", "model", "system_fingerprint", "usage") if k in ev}
    out["choices"] = []
    for c in (ev.get("choices") or [])[:1]:
        if not isinstance(c, dict): continue
        d = c.get("delta") if isinstance(c.get("delta"), dict) else {}
        delta = {"content": text}
        if isinstance(d.get("role"), str): delta["role"] = d["role"]
        out["choices"].append({"index": c.get("index", 0), "delta": delta, "finish_reason": c.get("finish_reason")})
    return out

class StreamFilter:
    """Hold-back buffer: text is only released once it is HOLD chars old. HOLD exceeds the shortest possible
    match of every output rule, so a secret/canary is detected before ANY character of it leaves the gateway."""
    HOLD = 64
    def __init__(self, canary=None):
        self.canary, self.buf, self.tail = canary, "", ""
    def push(self, text):
        self.buf += text
        hit = scan_output(self.tail + self.buf, self.canary)
        if hit: return "", hit
        out = ""
        if len(self.buf) > self.HOLD:
            out, self.buf = self.buf[:-self.HOLD], self.buf[-self.HOLD:]
        self.tail = (self.tail + out)[-self.HOLD:]
        return out, None
    def finish(self):
        hit = scan_output(self.tail + self.buf, self.canary)
        if hit: return "", hit
        out, self.buf = self.buf, ""
        return out, None
