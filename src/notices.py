"""Announcements and maintenance mode, set by the opencodebypass dev team.

The app reads https://opencodebypass.invalid/api/notices/live every 15 minutes (the server may ask for longer, up to 60):
    {"v": 1, "updated": ts, "next_check_s": 900,
     "maintenance": {"mode": "off|notice|block_soft|block", "title", "message", "title_es", "message_es",
                     "until", "link", "min_version", "max_version"},
     "notices": [{"id", "style", "title", "body", "title_es", "body_es", "link", "link_label",
                  "link_label_es", "show": "banner|popup|both", "dismissible", "start", "end",
                  "min_version", "max_version"}]}

Everything from the server is treated as untrusted: plain text only (the UI never renders it as HTML),
fixed lists for styles and modes, https links only, lengths capped. If the server can't be reached, the
last copy is used for a while and then dropped, so opencodebypass never stays blocked because of a stale copy.

Maintenance modes:
  notice      a popup when the app opens + a banner.
  block_soft  opencodebypass is paused, with a small "continue anyway" (asks once per maintenance).
  block       opencodebypass is paused. "Paused" = the window shows the maintenance screen and Zen Guard stops
              rotating IPs. The proxy keeps running, so OpenCode itself still connects (it just won't
              get new IPs): cutting it would break OpenCode for everyone wired to opencodebypass.
"""

from __future__ import annotations

import ctypes
import json
import random
import re
import threading
import time
import urllib.request
from urllib.parse import urlsplit

from ouc_common import DEST_DIR, VERSION, append_log

NOTICES_URL = "https://opencodebypass.invalid/api/notices/live"
LEGACY_NOTICES_URL = "https://opencodebypass.invalid/api/notices"
CACHE_FILE = DEST_DIR / "notices.json"
STATE_FILE = DEST_DIR / "notices_state.json"   # dismissed notices, "continue anyway" choices
LOG_FILE = DEST_DIR / "logs" / "notices.log"
# The dev team's own PCs: this file makes maintenance not apply here (announcements still show), so the team can
# keep using and testing opencodebypass while users see the maintenance screen.
SKIP_FILE = DEST_DIR / "skip_maintenance.flag"
# Cloudflare's free plan allows 100k requests a day and /api/notices was most of them. So: every 15 min, longer when
# the server asks (next_check_s, "low-spend mode"), doubled after each failed try, +-10 % so apps don't ask together.
REFRESH_EVERY = 15 * 60
MAX_WAIT = 60 * 60
JITTER = 0.10
TRUST_CACHE_FOR = 6 * 3600     # an old copy older than this is ignored (fail open); well over MAX_WAIT
MAX_BYTES = 64 * 1024
TURBO_MAX_BYTES = 4 * 1024 * 1024   # with the Turbo list (4.0.2+): a full list can be ~1 MB

# Ads (kind "ad", 4.0.0+): always labelled "Ad"/"Anuncio" by the window (LSSI art. 20), short fixed format, always
# closable, the button only through opencodebypass.invalid/go/<id> (counts the click, then the advertiser's page). At most 2 at
# once and 1 as a popup; the popup at most once a UTC day, after that the ad stays as a banner. "Seen" is only kept
# here (ids per UTC day) and goes out inside the anonymous daily usage summary, if that's on: no extra request.
AD_GO = "https://opencodebypass.invalid/go/"
# Logos and videos only from by Unkn0Wms1337 itself (the app never loads anything from the advertiser's servers).
# A "pinned" ad (the advertiser paid more) can't be closed for good: its X only hides it until the next UTC day.
# A video goes only in the popup: "hd" and a lighter "sd" fallback, plus a still "poster".
AD_MEDIA = "https://opencodebypass.invalid/ad-media/"
_MEDIA_RE = re.compile(r"^[A-Za-z0-9_-][A-Za-z0-9_./-]{0,150}$")
_IMG_EXT = (".png", ".webp", ".jpg", ".jpeg")
_VID_EXT = (".mp4", ".webm")
AD_TITLE, AD_BODY = 60, 140
AD_SLOTS, AD_POPUPS, AD_BANNERS = 3, 1, 2   # 1 popup + 2 banners at most
ADS_PER_DAY = 40   # paid ads rotate every hour, so one PC can see many in a day (the server takes up to 40)
ADS_KEEP_DAYS = 10
MODES = ("off", "notice", "block_soft", "block")
STYLES = ("stripes", "info", "success", "warning", "danger", "plain")
SHOWS = ("banner", "popup", "both")
MAX_NOTICES = 10

_lock = threading.Lock()
_VER_RE = re.compile(r"^\d{1,4}(\.\d{1,4}){0,3}$")
_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,40}$")
_ORDER_RE = re.compile(r"o_[a-z0-9]{10}")
_CTRL_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f\u200b-\u200f\u2028-\u202e\u2066-\u2069]")


# ---------------------------------------------------------------- validation
def _text(value, limit: int) -> str:
    if not isinstance(value, str):
        return ""
    return _CTRL_RE.sub("", value).strip()[:limit]


def _link(value) -> str:
    if not isinstance(value, str):
        return ""
    v = value.strip()
    if len(v) > 300 or not v.startswith("https://") or any(c in v for c in " \t\r\n\"'<>\\`"):
        return ""
    return v


def _num(value) -> int:
    try:
        n = int(value)
    except (TypeError, ValueError):
        return 0
    return n if 0 <= n < 10_000_000_000 else 0


def _ver(value) -> str:
    return value.strip() if isinstance(value, str) and _VER_RE.match(value.strip()) else ""


def sanitize(raw) -> dict:
    """Keep only well-formed fields. Unknown modes/styles fall back to the safest choice."""
    out = {"v": 1, "updated": 0, "next_check_s": REFRESH_EVERY, "maintenance": {"mode": "off"}, "notices": []}
    if not isinstance(raw, dict):
        return out
    out["updated"] = _num(raw.get("updated"))
    # The server can only make the app wait LONGER, never shorter, and never past MAX_WAIT. 0 or junk -> normal.
    out["next_check_s"] = min(max(_num(raw.get("next_check_s")), REFRESH_EVERY), MAX_WAIT)
    m = raw.get("maintenance")
    if isinstance(m, dict):
        mode = m.get("mode") if m.get("mode") in MODES else "off"
        out["maintenance"] = {
            "mode": mode,
            "title": _text(m.get("title"), 120), "message": _text(m.get("message"), 600),
            "title_es": _text(m.get("title_es"), 120), "message_es": _text(m.get("message_es"), 600),
            "until": _num(m.get("until")), "link": _link(m.get("link")),
            "min_version": _ver(m.get("min_version")), "max_version": _ver(m.get("max_version")),
        }
    items = raw.get("notices")
    if isinstance(items, list):
        for n in items[:MAX_NOTICES]:
            if not isinstance(n, dict) or not isinstance(n.get("id"), str) or not _ID_RE.match(n["id"]):
                continue
            if n.get("kind") == "ad":
                ad = _sanitize_ad(n)
                if ad:
                    out["notices"].append(ad)
                continue
            item = {
                "kind": "notice",
                "id": n["id"],
                "style": n.get("style") if n.get("style") in STYLES else "info",
                "title": _text(n.get("title"), 120), "body": _text(n.get("body"), 600),
                "title_es": _text(n.get("title_es"), 120), "body_es": _text(n.get("body_es"), 600),
                "link": _link(n.get("link")),
                "link_label": _text(n.get("link_label"), 40), "link_label_es": _text(n.get("link_label_es"), 40),
                "show": n.get("show") if n.get("show") in SHOWS else "banner",
                "dismissible": n.get("dismissible") is not False,
                "start": _num(n.get("start")), "end": _num(n.get("end")),
                "min_version": _ver(n.get("min_version")), "max_version": _ver(n.get("max_version")),
            }
            if item["title"] or item["body"]:
                out["notices"].append(item)
    return out


def _sanitize_ad(n: dict) -> dict | None:
    """An ad, or None. Its button may only go to opencodebypass.invalid/go/<its id> (never straight to some other site)."""
    link = _link(n.get("link"))
    if link != AD_GO + n["id"]:
        return None
    one_line = lambda v, lim: _text(v, lim * 2).replace("\n", " ")[:lim].strip()  # noqa: E731
    item = {
        "kind": "ad", "id": n["id"], "style": "plain",
        "title": one_line(n.get("title"), AD_TITLE), "body": one_line(n.get("body"), AD_BODY),
        "title_es": one_line(n.get("title_es"), AD_TITLE), "body_es": one_line(n.get("body_es"), AD_BODY),
        "link": link,
        "link_label": _text(n.get("link_label"), 40), "link_label_es": _text(n.get("link_label_es"), 40),
        "show": "popup" if n.get("show") == "popup" else "banner",
        "dismissible": True,
        "pinned": n.get("pinned") is True,
        "lang": n.get("lang") if n.get("lang") in ("en", "es") else "",   # only for apps in this language
        "logo": _media(n.get("logo"), _IMG_EXT),
        "start": _num(n.get("start")), "end": _num(n.get("end")),
        "min_version": _ver(n.get("min_version")), "max_version": _ver(n.get("max_version")),
    }
    order = n.get("view_order")
    if isinstance(order, str) and _ORDER_RE.fullmatch(order):
        item["view_order"] = order
    v = n.get("video")
    if item["show"] == "popup" and isinstance(v, dict):
        video = {"hd": _media(v.get("hd"), _VID_EXT), "sd": _media(v.get("sd"), _VID_EXT),
                 "poster": _media(v.get("poster"), _IMG_EXT)}
        if video["hd"] or video["sd"]:
            item["video"] = video
    return item if item["title"] else None


def _media(value, exts: tuple[str, ...]) -> str:
    """A logo/video address, only under opencodebypass.invalid/ad-media/ and only of the given kinds. Else ""."""
    v = _link(value)
    if not v.startswith(AD_MEDIA):
        return ""
    rest = v[len(AD_MEDIA):]
    if not _MEDIA_RE.match(rest) or ".." in rest or "//" in rest or not rest.lower().endswith(exts):
        return ""
    return v


def _vtuple(v: str) -> tuple[int, ...]:
    return tuple(int(p) for p in v.split(".")) if v else ()


def _for_version(item: dict, version: str = VERSION) -> bool:
    cur = _vtuple(_ver(version) or "0")
    lo, hi = item.get("min_version", ""), item.get("max_version", "")
    return (not lo or cur >= _vtuple(lo)) and (not hi or cur <= _vtuple(hi))


def spanish() -> bool:
    """Show the Spanish text? Follows opencodebypass's language setting (auto = Windows language)."""
    try:
        from ouc_common import ui_lang
        return ui_lang() == "es"
    except Exception:
        if sys.platform != "win32":
            return False
        try:
            return (ctypes.windll.kernel32.GetUserDefaultUILanguage() & 0x3FF) == 0x0A
        except Exception:
            return False


def _localize(item: dict, keys: tuple[str, ...], es: bool) -> dict:
    out = dict(item)
    for k in keys:
        if es and item.get(f"{k}_es"):
            out[k] = item[f"{k}_es"]
        out.pop(f"{k}_es", None)
    return out


def _shown(n: dict, es: bool) -> dict:
    """A notice in the app's language. An ad's /go/ link also says that language (?l=), for the advertiser's stats."""
    out = _localize(n, ("title", "body", "link_label"), es)
    if out.get("kind") == "ad" and out.get("link") == AD_GO + str(out.get("id")):
        out["link"] = out["link"] + ("?l=es" if es else "?l=en")
    return out


# ---------------------------------------------------------------- storage
def _read_json(path) -> dict:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _write_json(path, data: dict) -> None:
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps(data), encoding="utf-8")
        tmp.replace(path)
    except Exception as exc:
        append_log(LOG_FILE, f"couldn't save {path.name}: {exc}")


def next_wait(ok: bool, fails: int, hint: int = REFRESH_EVERY, rand: float | None = None) -> float:
    """Seconds until the next check. ok: the last check worked; fails: failed tries in a row; hint: next_check_s.

    Success: the server's hint, kept within 15-60 min. Failure (no network, 503, Cloudflare's limit): 15 min, doubled
    for each failure in a row, up to 60. Then +-10 % at random."""
    if ok:
        base = min(max(int(hint or 0), REFRESH_EVERY), MAX_WAIT)
    else:
        base = min(REFRESH_EVERY * (2 ** min(max(fails - 1, 0), 3)), MAX_WAIT)
    r = random.random() if rand is None else rand
    return base * (1 - JITTER + 2 * JITTER * r)


def _download(url: str, timeout: float, limit: int = MAX_BYTES, extra: dict | None = None) -> dict:
    req = urllib.request.Request(url, headers={"User-Agent": f"opencodebypass/{VERSION}", "Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        if resp.status != 200 or urlsplit(resp.geturl())[:2] != urlsplit(url)[:2]:
            raise ValueError(f"unexpected answer ({resp.status})")
        body = resp.read(limit + 1)
    if len(body) > limit:
        raise ValueError("answer too big")
    raw = json.loads(body.decode("utf-8"))
    if (not isinstance(raw, dict) or raw.get("v") != 1 or
            not isinstance(raw.get("maintenance"), dict) or not isinstance(raw.get("notices"), list)):
        raise ValueError("unrecognised notices format")
    if extra is not None and isinstance(raw.get("turbo"), dict):
        extra["turbo"] = raw["turbo"]
    return sanitize(raw)


def _turbo_since() -> int:
    try:
        import turbo
        return turbo.feed_since()
    except Exception:
        return -1


def fetch(timeout: float = 10.0) -> bool:
    """Try live notices first, then the static copy. Keep the cache if both fail.
    The live answer also brings the Turbo list when Turbo is on (one request instead of two)."""
    since = _turbo_since()
    extra: dict = {}
    for url in (NOTICES_URL, LEGACY_NOTICES_URL):
        try:
            if url == NOTICES_URL and since >= 0:
                data = _download(f"{url}?turbo_since={since}", timeout, TURBO_MAX_BYTES, extra)
            else:
                data = _download(url, timeout)
            break
        except Exception as exc:
            append_log(LOG_FILE, f"couldn't read notices from {url}: {exc}")
    else:
        return False
    if extra.get("turbo"):
        try:
            import turbo
            turbo.save_feed(extra["turbo"])
        except Exception as exc:
            append_log(LOG_FILE, f"couldn't keep the Turbo list: {exc}")
    with _lock:
        old = _read_json(CACHE_FILE).get("data") or {}
        _write_json(CACHE_FILE, {"fetched": int(time.time()), "data": data})
    if (old.get("maintenance") or {}).get("mode") != data["maintenance"]["mode"]:
        append_log(LOG_FILE, f"maintenance mode: {data['maintenance']['mode']}")
    return True


def _cached() -> dict:
    with _lock:
        c = _read_json(CACHE_FILE)
    if time.time() - _num(c.get("fetched")) > TRUST_CACHE_FOR:
        return sanitize({})
    return sanitize(c.get("data"))


def _maint_key(m: dict) -> str:
    """Identifies one maintenance, so "continue anyway" isn't remembered into the next one."""
    return f"{m.get('mode')}|{m.get('title')}|{m.get('message')}|{m.get('until')}"


# ---------------------------------------------------------------- what the app shows
def current(version: str = VERSION) -> dict:
    """What the window should show right now (already localized, filtered and with dismissals applied)."""
    data = _cached()
    es = spanish()
    state = _read_json(STATE_FILE)
    dismissed = set(state.get("dismissed") or [])
    now = time.time()

    m = data["maintenance"]
    if m["mode"] != "off" and (not _for_version(m, version) or SKIP_FILE.is_file()):
        m = {"mode": "off"}
    m = _localize(m, ("title", "message"), es)
    m["overridden"] = m["mode"] == "block_soft" and state.get("override") == _maint_key(data["maintenance"])

    notices = []
    ads = popups = banners = 0
    late = []   # today's already-seen popup ad: it stays as a banner only if a banner slot is left over
    today = utc_day(now)
    popup_used = state.get("ad_popup_day") == today
    snoozed = state.get("snoozed") or {}
    for n in data["notices"]:
        if (n["start"] and now < n["start"]) or (n["end"] and now > n["end"]) or not _for_version(n, version):
            continue
        if n.get("pinned"):   # pinned ad: closing it only hides it for today
            if snoozed.get(n["id"]) == today:
                continue
        elif n["dismissible"] and n["id"] in dismissed:
            continue
        if n.get("kind") == "ad":
            if n.get("lang") and n["lang"] != ("es" if es else "en"):
                continue
            if ads >= AD_SLOTS:
                continue
            if n["show"] == "popup":
                if popups >= AD_POPUPS:
                    continue
                popups += 1
                if popup_used:   # one ad popup a day at most; after that it stays as a banner (if one is free)
                    late.append(_shown({**n, "show": "banner"}, es))
                    continue
            else:
                if banners >= AD_BANNERS:
                    continue
                banners += 1
            ads += 1
        notices.append(_shown(n, es))
    for n in late:
        if banners < AD_BANNERS:
            banners += 1
            notices.append(n)
    return {"maintenance": m, "notices": notices, "lang": "es" if es else "en"}


def blocked(version: str = VERSION) -> bool:
    """True while maintenance says opencodebypass must not rotate (read by Zen Guard every tick)."""
    m = current(version)["maintenance"]
    return m["mode"] == "block" or (m["mode"] == "block_soft" and not m.get("overridden"))


def dismiss(notice_id: str, now: float | None = None) -> None:
    """Close a notice for good, or, for a pinned ad, only until the next UTC day."""
    if not isinstance(notice_id, str) or not _ID_RE.match(notice_id):
        return
    if any(n["id"] == notice_id and n.get("pinned") for n in _cached()["notices"]):
        today = utc_day(now)
        with _lock:
            state = _read_json(STATE_FILE)
            snoozed = {k: d for k, d in (state.get("snoozed") or {}).items() if d == today and isinstance(k, str)}
            snoozed[notice_id] = today
            state["snoozed"] = dict(list(snoozed.items())[-20:])
            _write_json(STATE_FILE, state)
        return
    with _lock:
        state = _read_json(STATE_FILE)
        ids = [i for i in (state.get("dismissed") or []) if isinstance(i, str)][-50:]
        if notice_id not in ids:
            ids.append(notice_id)
        state["dismissed"] = ids
        _write_json(STATE_FILE, state)


def utc_day(ts: float | None = None) -> str:
    return time.strftime("%Y-%m-%d", time.gmtime(time.time() if ts is None else ts))


def ad_seen(notice_id: str, how: str = "banner", now: float | None = None, view_order: str = "") -> None:
    """The window showed this ad (banner or popup). Kept per UTC day, only ids, for the daily usage summary."""
    if not isinstance(notice_id, str) or not _ID_RE.match(notice_id):
        return
    day = utc_day(now)
    with _lock:
        state = _read_json(STATE_FILE)
        seen = {d: [i for i in v if isinstance(i, str)][:ADS_PER_DAY] for d, v in (state.get("ads_seen") or {}).items()
                if isinstance(d, str) and isinstance(v, list)}
        ids = seen.get(day, [])
        if notice_id not in ids and len(ids) < ADS_PER_DAY:
            ids.append(notice_id)
        seen[day] = ids
        state["ads_seen"] = dict(sorted(seen.items())[-ADS_KEEP_DAYS:])
        if isinstance(view_order, str) and _ORDER_RE.fullmatch(view_order):
            orders = state.get("ad_orders_seen") or {}
            today = orders.get(day, [])
            if view_order not in today and len(today) < ADS_PER_DAY:
                orders[day] = [*today, view_order]
            state["ad_orders_seen"] = dict(sorted(orders.items())[-ADS_KEEP_DAYS:])
        if how == "popup":
            state["ad_popup_day"] = day
        _write_json(STATE_FILE, state)


def ads_seen_on(day: str) -> list[str]:
    """The ads shown on this PC on that UTC day (for usage_stats.summary)."""
    v = (_read_json(STATE_FILE).get("ads_seen") or {}).get(day)
    return [i for i in v if isinstance(i, str) and _ID_RE.match(i)][:ADS_PER_DAY] if isinstance(v, list) else []


def ad_orders_seen_on(day: str) -> list[str]:
    orders = (_read_json(STATE_FILE).get("ad_orders_seen") or {}).get(day)
    return [o for o in orders if isinstance(o, str) and _ORDER_RE.fullmatch(o)][:ADS_PER_DAY] if isinstance(orders, list) else []


def continue_anyway() -> bool:
    """The user chose "continue anyway" during a block_soft maintenance (remembered for this one only)."""
    data = _cached()
    if data["maintenance"]["mode"] != "block_soft":
        return False
    with _lock:
        state = _read_json(STATE_FILE)
        state["override"] = _maint_key(data["maintenance"])
        _write_json(STATE_FILE, state)
    append_log(LOG_FILE, "user chose to continue during maintenance")
    return True


def start_background(on_change=None) -> None:
    """Refresh every few minutes; call on_change(current()) when what's shown changes."""
    def loop() -> None:
        last = ""
        fails = 0
        while True:
            ok = fetch()
            fails = 0 if ok else fails + 1
            try:
                cur = current()
                key = json.dumps(cur, sort_keys=True)
                if on_change and key != last:
                    last = key
                    on_change(cur)
            except Exception as exc:
                append_log(LOG_FILE, f"notices loop error: {exc}")
            hint = REFRESH_EVERY
            if ok:
                try:
                    hint = _cached()["next_check_s"]
                except Exception:
                    pass
            time.sleep(next_wait(ok, fails, hint))

    threading.Thread(target=loop, name="opencodebypass-notices", daemon=True).start()
