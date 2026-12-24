#!/usr/bin/env python3
"""Harbor OAuth login & JSON export sidecar (sub2api / CPA).

Listens on 127.0.0.1:1324, proxied by Nginx at /api/oauth/.
"""
import base64
import datetime
import hashlib
import hmac
import io
import json
import os
import random
import re
import secrets
import shutil
import sqlite3
import string
import struct
import subprocess
import threading
import time
import urllib.parse
import uuid
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from curl_cffi import requests as cf_requests

DB = os.environ.get("HARBOR_DB", "/opt/harbor/data/harbor.db")
VERSION_FILE = os.environ.get("HARBOR_VERSION_FILE", "/opt/harbor/data/version.json")
GITHUB_REPO = os.environ.get("HARBOR_GITHUB_REPO", "chixiaotao-Exm/Harbor")
DEFAULT_VERSION = "v1.2.3"

_UPDATE_CACHE = {"at": 0.0, "data": None}
_UPDATE_LOCK = threading.Lock()
_UPDATE_STATE = {"running": False, "ok": None, "stage": "", "message": "", "updated_at": 0}

AUTH_URL = "https://auth.openai.com/oauth/authorize"
TOKEN_URL = "https://auth.openai.com/oauth/token"
SENTINEL_REQ_URL = "https://sentinel.openai.com/backend-api/sentinel/req"
SENTINEL_REFERER = "https://sentinel.openai.com/backend-api/sentinel/frame.html?sv=20261031bd56"
CLIENT_ID = "app_EMoamEEZ73f0CkXaXp7hrann"
REDIRECT_URI = "http://localhost:1455/auth/callback"
SCOPE = "openid email profile offline_access"
IMPERSONATE = "chrome136"

TARGET_URLS = {
    "sub2api": os.environ.get("SUB2API_BASE_URL", "https://your-sub2api.example.com"),
    "cpa": os.environ.get("CPA_BASE_URL", "https://your-cpa.example.com"),
    "cpr": os.environ.get("CPR_BASE_URL", "https://your-cpr.example.com"),
}

SESSIONS = {}
SESSIONS_LOCK = threading.Lock()
SESSION_TTL = 1800  # 30 minutes

LOG = []
LOG_LOCK = threading.Lock()
LOG_MAX = 600
LOG_SEQ = 0


def log(text):
    global LOG_SEQ
    t = time.strftime("%H:%M:%S")
    with LOG_LOCK:
        LOG_SEQ += 1
        LOG.append({"i": LOG_SEQ, "at": t, "text": text})
        if len(LOG) > LOG_MAX:
            del LOG[: len(LOG) - LOG_MAX]
        print(t, text, flush=True)
        return LOG_SEQ


def log_since(n):
    with LOG_LOCK:
        return [e for e in LOG if e["i"] > n], LOG_SEQ


def iso_now(offset_seconds=0):
    dt = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(seconds=offset_seconds)
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def normalize_export_target(value):
    value = str(value or "").strip().lower()
    return value if value in ("sub2api", "cpa", "cpr") else "sub2api"


DEFAULT_EXPORT_SETTINGS = {
    "include_proxy": False,
    "fetch_upstream_models": False,
    "custom_scheduling": False,
    "concurrency": 10,
    "load_factor": None,
    "priority": 50,
    "rate_multiplier": 1,
    "openai_passthrough": False,
    "ws_mode_enabled": False,
    "ws_mode": "ctx_pool",
    "long_context_billing": False,
    "codex_cli_only": False,
    "codex_cli_only_allow_app_server": True,
    "codex_fingerprint_enabled": False,
    "codex_fingerprint_mode": "session",
    "auto_reset_credit_enabled": False,
    "auto_reset_credit_5h_threshold": 1,
    "auto_reset_credit_7d_threshold": 1,
    "sub2api_base_url": os.environ.get("SUB2API_BASE_URL", "https://your-sub2api.example.com"),
    "sub2api_api_key": "",
    "group_ids": [],
}


def db():
    c = sqlite3.connect(DB, timeout=25)
    c.row_factory = sqlite3.Row
    c.execute("PRAGMA busy_timeout=25000")
    c.execute(
        """CREATE TABLE IF NOT EXISTS oauth_tokens (
            account_id INTEGER PRIMARY KEY,
            email TEXT NOT NULL DEFAULT '',
            target TEXT NOT NULL DEFAULT 'sub2api',
            access_token TEXT NOT NULL DEFAULT '',
            refresh_token TEXT NOT NULL DEFAULT '',
            id_token TEXT NOT NULL DEFAULT '',
            chatgpt_account_id TEXT NOT NULL DEFAULT '',
            chatgpt_user_id TEXT NOT NULL DEFAULT '',
            organization_id TEXT NOT NULL DEFAULT '',
            plan_type TEXT NOT NULL DEFAULT 'free',
            expires_at TEXT NOT NULL DEFAULT '',
            last_refresh TEXT NOT NULL DEFAULT '',
            auth_url TEXT NOT NULL DEFAULT '',
            proxy_url TEXT NOT NULL DEFAULT '',
            upstream_models_json TEXT NOT NULL DEFAULT '',
            fingerprint_seed TEXT NOT NULL DEFAULT '',
            updated_at INTEGER NOT NULL DEFAULT 0
        )"""
    )
    c.execute(
        """CREATE TABLE IF NOT EXISTS oauth_settings (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            data TEXT NOT NULL DEFAULT '{}'
        )"""
    )
    # Migrate older oauth_tokens tables missing new columns
    cols = {r[1] for r in c.execute("PRAGMA table_info(oauth_tokens)").fetchall()}
    for col, ddl in [
        ("proxy_url", "TEXT NOT NULL DEFAULT ''"),
        ("upstream_models_json", "TEXT NOT NULL DEFAULT ''"),
        ("fingerprint_seed", "TEXT NOT NULL DEFAULT ''"),
    ]:
        if col not in cols:
            c.execute(f"ALTER TABLE oauth_tokens ADD COLUMN {col} {ddl}")
    return c


def load_export_settings():
    out = dict(DEFAULT_EXPORT_SETTINGS)
    c = db()
    try:
        row = c.execute("SELECT data FROM oauth_settings WHERE id=1").fetchone()
    finally:
        c.close()
    if row and row["data"]:
        try:
            saved = json.loads(row["data"])
            if isinstance(saved, dict):
                out.update(saved)
        except Exception:
            pass
    return out


def save_export_settings(patch):
    cur = load_export_settings()
    if isinstance(patch, dict):
        for k in DEFAULT_EXPORT_SETTINGS:
            if k in patch:
                cur[k] = patch[k]
    # Normalize types
    for bkey in (
        "include_proxy",
        "fetch_upstream_models",
        "custom_scheduling",
        "openai_passthrough",
        "ws_mode_enabled",
        "long_context_billing",
        "codex_cli_only",
        "codex_cli_only_allow_app_server",
        "codex_fingerprint_enabled",
        "auto_reset_credit_enabled",
    ):
        cur[bkey] = bool(cur.get(bkey))
    try:
        cur["concurrency"] = max(1, int(cur.get("concurrency") or 10))
    except Exception:
        cur["concurrency"] = 10
    lf = cur.get("load_factor")
    if lf is None or str(lf).strip() == "":
        cur["load_factor"] = None
    else:
        try:
            cur["load_factor"] = int(lf)
        except Exception:
            cur["load_factor"] = None
    try:
        cur["priority"] = int(cur.get("priority") if cur.get("priority") is not None else 50)
    except Exception:
        cur["priority"] = 50
    try:
        rm = float(cur.get("rate_multiplier") if cur.get("rate_multiplier") is not None else 1)
        cur["rate_multiplier"] = int(rm) if rm == int(rm) else rm
    except Exception:
        cur["rate_multiplier"] = 1
    for tkey in ("auto_reset_credit_5h_threshold", "auto_reset_credit_7d_threshold"):
        try:
            cur[tkey] = max(0, min(100, int(cur.get(tkey) if cur.get(tkey) is not None else 1)))
        except Exception:
            cur[tkey] = 1
    cur["ws_mode"] = str(cur.get("ws_mode") or "ctx_pool").strip() or "ctx_pool"
    cur["codex_fingerprint_mode"] = str(cur.get("codex_fingerprint_mode") or "session").strip() or "session"
    cur["sub2api_base_url"] = str(cur.get("sub2api_base_url") or os.environ.get("SUB2API_BASE_URL", "https://your-sub2api.example.com")).strip().rstrip("/")
    cur["sub2api_api_key"] = str(cur.get("sub2api_api_key") or "").strip()
    gids = cur.get("group_ids") or []
    cur["group_ids"] = [int(x) for x in gids if str(x).isdigit()]

    c = db()
    try:
        c.execute(
            "INSERT INTO oauth_settings(id, data) VALUES (1, ?) ON CONFLICT(id) DO UPDATE SET data=excluded.data",
            (json.dumps(cur, ensure_ascii=False),),
        )
        c.commit()
    finally:
        c.close()
    return cur


def fetch_sub2api_groups(base_url, api_key):
    base = (base_url or os.environ.get("SUB2API_BASE_URL", "https://your-sub2api.example.com")).strip().rstrip("/")
    key = (api_key or "").strip()
    if not key:
        return False, "请先输入 sub2api 后台 API Key"
    headers = {
        "x-api-key": key,
        "Authorization": f"Bearer {key}",
        "Accept": "application/json",
    }
    last_err = "请求失败"
    for path in ("/api/v1/admin/groups/all", "/api/v1/admin/groups?page=1&page_size=200"):
        try:
            r = cf_requests.get(f"{base}{path}", headers=headers, timeout=15)
            if r.status_code != 200:
                last_err = f"HTTP {r.status_code}: {r.text[:160]}"
                continue
            j = r.json() or {}
            data = j.get("data") if isinstance(j, dict) else j
            if isinstance(data, dict):
                items = data.get("items") or data.get("groups") or []
            elif isinstance(data, list):
                items = data
            else:
                items = j.get("items") or j.get("groups") or []
            groups = []
            for g in items:
                if isinstance(g, dict) and g.get("id") is not None:
                    groups.append(
                        {
                            "id": int(g["id"]),
                            "name": str(g.get("name") or f"Group #{g['id']}"),
                            "platform": str(g.get("platform") or ""),
                            "description": str(g.get("description") or ""),
                            "status": str(g.get("status") or ""),
                        }
                    )
            return True, groups
        except Exception as e:
            last_err = str(e)
    return False, last_err


def fetch_codex_upstream_models(access_token, chatgpt_account_id="", proxy_url=""):
    if not access_token:
        return None
    headers = {
        "Authorization": f"Bearer {access_token}",
        "originator": "codex_cli_rs",
        "Accept": "application/json",
    }
    if chatgpt_account_id:
        headers["chatgpt-account-id"] = chatgpt_account_id
    use_proxy = proxy_url
    if not use_proxy:
        prx = get_proxy_config()
        use_proxy = prx["socks_url"] if prx else ""
    try:
        r = cf_requests.get(
            "https://chatgpt.com/backend-api/codex/models?client_version=99.0.0",
            headers=headers,
            proxies={"https": use_proxy, "http": use_proxy} if use_proxy else None,
            impersonate=IMPERSONATE,
            timeout=20,
        )
        if r.status_code != 200:
            log(f"拉取上游模型失败: HTTP {r.status_code}")
            return None
        raw_models = (r.json() or {}).get("models") or []
        models_map = {}
        for m in raw_models:
            if not isinstance(m, dict) or not m.get("slug"):
                continue
            slug = m["slug"]
            levels_raw = m.get("supported_reasoning_levels") or []
            levels = []
            for lv in levels_raw:
                if isinstance(lv, dict) and lv.get("effort"):
                    levels.append(lv["effort"])
                elif isinstance(lv, str):
                    levels.append(lv)
            tiers = []
            for st in (m.get("service_tiers") or []):
                if isinstance(st, dict):
                    tiers.append(
                        {
                            "description": st.get("description") or "",
                            "id": st.get("id") or "",
                            "name": st.get("name") or "",
                        }
                    )
            caps = {
                "apply_patch_tool_type": m.get("apply_patch_tool_type"),
                "comp_hash": m.get("comp_hash"),
                "multi_agent_reasoning_effort": m.get("multi_agent_reasoning_effort"),
                "multi_agent_version": m.get("multi_agent_version"),
                "service_tiers": tiers,
                "supports_search_tool": bool(m.get("supports_search_tool")),
                "tool_mode": m.get("tool_mode"),
                "use_responses_lite": bool(m.get("use_responses_lite")),
            }
            models_map[slug] = {
                "codex_tool_capabilities": caps,
                "context_window": m.get("context_window"),
                "default_reasoning_level": m.get("default_reasoning_level"),
                "description": m.get("description") or "",
                "display_name": m.get("display_name") or slug,
                "id": slug,
                "input_modalities": m.get("input_modalities") or ["text"],
                "max_context_window": m.get("max_context_window"),
                "reasoning": bool(levels or m.get("default_reasoning_level")),
                "supported_reasoning_levels": levels,
            }
        if not models_map:
            return None
        return {
            "models": models_map,
            "source": "upstream",
            "synced_at": iso_now(0),
        }
    except Exception as e:
        log(f"拉取上游模型异常: {e}")
        return None


def generate_totp(secret):
    if not secret:
        return "", 0
    cleaned = re.sub(r"[^A-Z2-7]", "", str(secret).upper())
    if not cleaned:
        return "", 0
    pad = (-len(cleaned)) % 8
    try:
        key = base64.b32decode(cleaned + "=" * pad)
    except Exception:
        return "", 0
    now = int(time.time())
    counter = now // 30
    ttl = 30 - (now % 30)
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code = (struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF) % 1000000
    return f"{code:06d}", ttl


def make_pkce():
    raw = secrets.token_bytes(64)
    verifier = base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    return verifier, challenge


def build_auth_url(state, code_challenge):
    params = {
        "client_id": CLIENT_ID,
        "response_type": "code",
        "redirect_uri": REDIRECT_URI,
        "scope": SCOPE,
        "state": state,
        "code_challenge": code_challenge,
        "code_challenge_method": "S256",
        "prompt": "login",
        "id_token_add_organizations": "true",
        "codex_cli_simplified_flow": "true",
    }
    return f"{AUTH_URL}?{urllib.parse.urlencode(params)}"


def cleanup_sessions():
    now = time.time()
    with SESSIONS_LOCK:
        expired = [k for k, v in SESSIONS.items() if now - v["created_at"] > SESSION_TTL]
        for k in expired:
            SESSIONS.pop(k, None)


def create_oauth_session(account_id, email, target="sub2api"):
    cleanup_sessions()
    target = normalize_export_target(target)
    verifier, challenge = make_pkce()
    state = secrets.token_urlsafe(24)
    session_id = secrets.token_hex(16)
    auth_url = build_auth_url(state, challenge)
    sess = {
        "session_id": session_id,
        "state": state,
        "code_verifier": verifier,
        "code_challenge": challenge,
        "auth_url": auth_url,
        "account_id": int(account_id) if account_id else 0,
        "email": email or "",
        "target": target,
        "created_at": time.time(),
    }
    with SESSIONS_LOCK:
        SESSIONS[session_id] = sess
    return sess


def find_session(session_id="", state=""):
    cleanup_sessions()
    with SESSIONS_LOCK:
        if session_id and session_id in SESSIONS:
            return SESSIONS[session_id]
        if state:
            for s in SESSIONS.values():
                if s["state"] == state:
                    return s
    return None


def parse_jwt_claims(token):
    if not token or "." not in token:
        return {}
    try:
        payload = token.split(".")[1]
        payload += "=" * (-len(payload) % 4)
        return json.loads(base64.urlsafe_b64decode(payload).decode("utf-8", errors="replace"))
    except Exception:
        return {}


def extract_claims(id_token, fallback_email=""):
    claims = parse_jwt_claims(id_token)
    auth_info = claims.get("https://api.openai.com/auth") or {}
    email = claims.get("email") or fallback_email or ""
    chatgpt_account_id = auth_info.get("chatgpt_account_id") or ""
    chatgpt_user_id = auth_info.get("chatgpt_user_id") or auth_info.get("user_id") or ""
    plan_type = auth_info.get("chatgpt_plan_type") or "free"
    org_id = ""
    orgs = auth_info.get("organizations") or []
    if isinstance(orgs, list) and orgs:
        for o in orgs:
            if isinstance(o, dict) and o.get("is_default") and o.get("id"):
                org_id = o["id"]
                break
        if not org_id and isinstance(orgs[0], dict):
            org_id = orgs[0].get("id") or ""
    return {
        "email": email,
        "chatgpt_account_id": chatgpt_account_id,
        "chatgpt_user_id": chatgpt_user_id,
        "organization_id": org_id,
        "plan_type": plan_type,
    }


def _normalize_proxy_url(raw):
    s = re.sub(r"\s+", "", str(raw or "").replace("：", ":")).strip()
    if not s:
        return ""
    scheme = "socks5h"
    body = s
    if "://" in s:
        sch, body = s.split("://", 1)
        sch_l = sch.lower()
        if sch_l in ("http", "https"):
            scheme = sch_l
        else:
            scheme = "socks5h"
    # Handle host:port:user:pass (no '@', 4 colon-separated parts where parts[1] is numeric port)
    if "@" not in body:
        parts = body.split(":")
        if len(parts) == 4 and parts[1].isdigit():
            host, port, user, pwd = parts
            return f"{scheme}://{user}:{pwd}@{host}:{port}"
    return f"{scheme}://{body}"


MULTI_REGIONS = ["US", "MX", "JP", "VN", "IN", "AU", "DE", "FR", "NL", "BR", "PH"]


def get_proxy_config(preferred_region=""):
    c = db()
    try:
        row = c.execute("SELECT proxy, region FROM settings WHERE id=1").fetchone()
    finally:
        c.close()
    if not row or not row["proxy"]:
        return None
    lines = [
        ln.strip()
        for ln in str(row["proxy"]).replace("\r\n", "\n").split("\n")
        if ln.strip() and not ln.strip().startswith("#")
    ]
    if not lines:
        return None
    random.shuffle(lines)
    pref = (preferred_region or "").strip().upper()
    if pref and pref != "MULTI" and re.fullmatch(r"[A-Z]{2}", pref):
        region = pref
    else:
        region = (row["region"] or "US").strip().upper() or "US"
    if region == "MULTI":
        region = random.choice(MULTI_REGIONS)

    for raw_line in lines:
        tmpl = _normalize_proxy_url(raw_line)
        if not tmpl:
            continue
        sid = "".join(random.choices(string.ascii_letters + string.digits, k=8))
        resolved = tmpl.replace("{sid}", sid).replace("{region}", region)
        # Harbor settings.proxy stores concrete values like -region-JP-sid-U8DgiHdd-t-60;
        # rotate -sid-XXXX and sync -region-XX (also mapping MULTI) so every account gets a unique exit IP.
        resolved = re.sub(r"(-sid-)([A-Za-z0-9]+)", r"\g<1>" + sid, resolved, count=1)
        resolved = re.sub(r"(-session-)([A-Za-z0-9]+)", r"\g<1>" + sid, resolved, count=1)
        resolved = re.sub(r"(-region-)([A-Za-z]+)(?=-|:|@|/|$)", r"\g<1>" + region, resolved, count=1)
        resolved = re.sub(r"(-country-)([A-Za-z]+)(?=-|:|@|/|$)", r"\g<1>" + region, resolved, count=1)
        u = urllib.parse.urlparse(resolved)
        if not u.hostname:
            continue
        try:
            port = u.port
        except ValueError:
            continue
        http_server = f"http://{u.hostname}:{port}" if port else f"http://{u.hostname}"
        return {
            "sid": sid,
            "region": region,
            "socks_url": resolved,
            "http_url": f"http://{u.username}:{u.password}@{u.hostname}:{port}" if u.username else http_server,
            "http_server": http_server,
            "username": urllib.parse.unquote(u.username or ""),
            "password": urllib.parse.unquote(u.password or ""),
        }
    return None


def exchange_code_for_tokens(code, code_verifier, proxy_url=""):
    form = {
        "grant_type": "authorization_code",
        "client_id": CLIENT_ID,
        "code": code,
        "redirect_uri": REDIRECT_URI,
        "code_verifier": code_verifier,
    }
    headers = {
        "Content-Type": "application/x-www-form-urlencoded",
        "Accept": "application/json",
    }
    use_proxy = proxy_url
    if not use_proxy:
        prx = get_proxy_config()
        use_proxy = prx["socks_url"] if prx else ""
    attempts = []
    if use_proxy:
        attempts.append(("proxy", {"https": use_proxy, "http": use_proxy}))
    else:
        attempts.append(("direct", None))

    last_err = "unknown error"
    for label, proxies in attempts:
        try:
            r = cf_requests.post(
                TOKEN_URL,
                data=form,
                headers=headers,
                proxies=proxies,
                timeout=25,
                impersonate=IMPERSONATE,
            )
            if r.status_code == 200:
                return True, r.json()
            last_err = f"{label} HTTP {r.status_code}: {r.text[:240]}"
            log(f"Token exchange failed ({last_err})")
        except Exception as e:
            last_err = f"{label} error: {e}"
            log(f"Token exchange exception ({last_err})")
    return False, last_err


def save_token_record(account_id, target, token_resp, auth_url="", fallback_email="", proxy_url="", upstream_models=None):
    id_token = token_resp.get("id_token") or ""
    access_token = token_resp.get("access_token") or ""
    refresh_token = token_resp.get("refresh_token") or ""
    expires_in = int(token_resp.get("expires_in") or 864000)

    claims = extract_claims(id_token, fallback_email=fallback_email)
    now_iso = iso_now(0)
    exp_iso = iso_now(expires_in)
    now_ts = int(time.time())
    models_str = json.dumps(upstream_models, ensure_ascii=False) if upstream_models else ""
    fp_seed = str(uuid.uuid4())

    rec = {
        "account_id": int(account_id),
        "email": claims["email"],
        "target": target,
        "access_token": access_token,
        "refresh_token": refresh_token,
        "id_token": id_token,
        "chatgpt_account_id": claims["chatgpt_account_id"],
        "chatgpt_user_id": claims["chatgpt_user_id"],
        "organization_id": claims["organization_id"],
        "plan_type": claims["plan_type"],
        "expires_at": exp_iso,
        "last_refresh": now_iso,
        "auth_url": auth_url,
        "proxy_url": proxy_url or "",
        "upstream_models_json": models_str,
        "fingerprint_seed": fp_seed,
        "updated_at": now_ts,
    }

    c = db()
    try:
        prev = c.execute("SELECT fingerprint_seed FROM oauth_tokens WHERE account_id=?", (rec["account_id"],)).fetchone()
        if prev and prev["fingerprint_seed"]:
            rec["fingerprint_seed"] = prev["fingerprint_seed"]
        c.execute(
            """INSERT INTO oauth_tokens(
                account_id, email, target, access_token, refresh_token, id_token,
                chatgpt_account_id, chatgpt_user_id, organization_id, plan_type,
                expires_at, last_refresh, auth_url, proxy_url, upstream_models_json,
                fingerprint_seed, updated_at
            ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
            ON CONFLICT(account_id) DO UPDATE SET
                email=excluded.email,
                target=excluded.target,
                access_token=excluded.access_token,
                refresh_token=excluded.refresh_token,
                id_token=excluded.id_token,
                chatgpt_account_id=excluded.chatgpt_account_id,
                chatgpt_user_id=excluded.chatgpt_user_id,
                organization_id=excluded.organization_id,
                plan_type=excluded.plan_type,
                expires_at=excluded.expires_at,
                last_refresh=excluded.last_refresh,
                auth_url=excluded.auth_url,
                proxy_url=CASE WHEN excluded.proxy_url != '' THEN excluded.proxy_url ELSE oauth_tokens.proxy_url END,
                upstream_models_json=CASE WHEN excluded.upstream_models_json != '' THEN excluded.upstream_models_json ELSE oauth_tokens.upstream_models_json END,
                fingerprint_seed=CASE WHEN oauth_tokens.fingerprint_seed != '' THEN oauth_tokens.fingerprint_seed ELSE excluded.fingerprint_seed END,
                updated_at=excluded.updated_at""",
            (
                rec["account_id"],
                rec["email"],
                rec["target"],
                rec["access_token"],
                rec["refresh_token"],
                rec["id_token"],
                rec["chatgpt_account_id"],
                rec["chatgpt_user_id"],
                rec["organization_id"],
                rec["plan_type"],
                rec["expires_at"],
                rec["last_refresh"],
                rec["auth_url"],
                rec["proxy_url"],
                rec["upstream_models_json"],
                rec["fingerprint_seed"],
                rec["updated_at"],
            ),
        )
        c.commit()
    finally:
        c.close()
    return rec


def _parse_proxy_entry(proxy_url):
    norm = _normalize_proxy_url(proxy_url)
    if not norm:
        return None
    u = urllib.parse.urlparse(norm)
    if not u.hostname:
        return None
    try:
        uport = u.port
    except ValueError:
        return None
    proto = (u.scheme or "socks5").lower()
    if proto in ("socks5h", "socks5"):
        proto = "socks5"
    elif proto in ("http", "https"):
        proto = proto
    port = int(uport or (1080 if proto == "socks5" else 80))
    user = urllib.parse.unquote(u.username or "")
    pwd = urllib.parse.unquote(u.password or "")
    pkey = f"{proto}|{u.hostname}|{port}|{user}|{pwd}"
    m_sid = re.search(r"-sid-([A-Za-z0-9]+)", user)
    pname = f"harbor-{m_sid.group(1)}" if m_sid else f"harbor-{u.hostname}"
    return {
        "proxy_key": pkey,
        "name": pname,
        "protocol": proto,
        "host": u.hostname,
        "port": port,
        "username": user,
        "password": pwd,
        "status": "active",
        "fallback_mode": "none",
        "expiry_warn_days": 7,
    }


def _ensure_rec_models(rec):
    raw = rec.get("upstream_models_json") or ""
    if raw:
        try:
            d = json.loads(raw)
            if isinstance(d, dict) and d.get("models"):
                return d
        except Exception:
            pass
    fetched = fetch_codex_upstream_models(
        rec.get("access_token") or "",
        rec.get("chatgpt_account_id") or "",
        proxy_url=rec.get("proxy_url") or "",
    )
    if fetched:
        c = db()
        try:
            c.execute(
                "UPDATE oauth_tokens SET upstream_models_json=? WHERE account_id=?",
                (json.dumps(fetched, ensure_ascii=False), int(rec["account_id"])),
            )
            c.commit()
        finally:
            c.close()
        rec["upstream_models_json"] = json.dumps(fetched, ensure_ascii=False)
    return fetched


def to_cpa_json(rec):
    return {
        "id_token": rec["id_token"],
        "access_token": rec["access_token"],
        "refresh_token": rec["refresh_token"],
        "account_id": rec["chatgpt_account_id"],
        "last_refresh": rec["last_refresh"] or iso_now(0),
        "email": rec["email"],
        "type": "codex",
        "expired": rec["expires_at"] or iso_now(864000),
        "plan_type": rec["plan_type"] or "free",
    }


def to_cpr_account(rec):
    """Return one account in CPR's documented account-file schema."""
    account = {
        "authenticationKind": "oauth",
        "label": rec["email"] or rec["chatgpt_account_id"] or f"harbor-{rec['account_id']}",
        "email": rec["email"] or None,
        "userId": rec.get("chatgpt_user_id") or None,
        "accountId": rec.get("chatgpt_account_id") or None,
        "planType": rec.get("plan_type") or None,
        "credentials": {
            "schemaVersion": 2,
            "accessToken": rec.get("access_token") or None,
            "refreshToken": rec.get("refresh_token") or None,
            "idToken": rec.get("id_token") or None,
            "accessTokenExpiresAt": rec.get("expires_at") or None,
            "nextRefreshAt": None,
            "scopes": [],
        },
        "connection": {"transport": "prefer_websocket"},
        "modelAccess": {"mode": "all", "models": []},
    }
    if rec.get("proxy_url"):
        account["outboundProxyUrl"] = rec["proxy_url"]
    return account


def to_cpr_bundle(recs):
    return {
        "version": 1,
        "exportedAt": iso_now(0),
        "documents": [{"provider": "openai", "accounts": [to_cpr_account(r) for r in recs]}],
    }


def to_sub2api_account(rec, settings=None, proxy_entry=None):
    st = settings if isinstance(settings, dict) else load_export_settings()
    creds = {
        "access_token": rec["access_token"],
        "refresh_token": rec["refresh_token"],
        "id_token": rec["id_token"],
        "client_id": CLIENT_ID,
        "expires_at": rec["expires_at"] or iso_now(864000),
        "email": rec["email"],
        "plan_type": rec["plan_type"] or "free",
        "chatgpt_account_id": rec["chatgpt_account_id"],
        "chatgpt_user_id": rec["chatgpt_user_id"],
    }
    if rec.get("organization_id"):
        creds["organization_id"] = rec["organization_id"]

    extra = {
        "email": rec["email"],
    }
    if st.get("openai_passthrough"):
        extra["openai_passthrough"] = True
    if st.get("ws_mode_enabled"):
        extra["openai_oauth_responses_websockets_v2_enabled"] = True
        extra["openai_oauth_responses_websockets_v2_mode"] = st.get("ws_mode") or "ctx_pool"
    if st.get("long_context_billing"):
        extra["openai_long_context_billing_enabled"] = True
    if st.get("codex_cli_only"):
        extra["codex_cli_only"] = True
        extra["codex_cli_only_allow_app_server"] = bool(st.get("codex_cli_only_allow_app_server", True))
    if st.get("codex_fingerprint_enabled"):
        extra["codex_fingerprint_mode"] = st.get("codex_fingerprint_mode") or "session"
        extra["codex_fingerprint_seed"] = rec.get("fingerprint_seed") or str(uuid.uuid4())
    if st.get("auto_reset_credit_enabled"):
        extra["auto_reset_credit_enabled"] = True
        extra["auto_reset_credit_5h_threshold"] = int(st.get("auto_reset_credit_5h_threshold", 1))
        extra["auto_reset_credit_7d_threshold"] = int(st.get("auto_reset_credit_7d_threshold", 1))
    if st.get("fetch_upstream_models"):
        models_meta = _ensure_rec_models(rec)
        if models_meta:
            extra["upstream_model_metadata"] = models_meta

    acc_obj = {
        "name": rec["email"] or f"account-{rec['account_id']}",
        "platform": "openai",
        "type": "oauth",
        "credentials": creds,
        "extra": extra,
        "concurrency": int(st.get("concurrency") or 10) if st.get("custom_scheduling") else 10,
        "priority": int(st.get("priority") if st.get("priority") is not None else 50) if st.get("custom_scheduling") else 50,
        "rate_multiplier": st.get("rate_multiplier", 1) if st.get("custom_scheduling") else 1,
        "auto_pause_on_expired": True,
    }
    if st.get("custom_scheduling") and st.get("load_factor") is not None:
        acc_obj["load_factor"] = int(st["load_factor"])
    if proxy_entry and st.get("include_proxy"):
        acc_obj["proxy_key"] = proxy_entry["proxy_key"]
    gids = st.get("group_ids") or []
    if gids:
        acc_obj["group_ids"] = [int(x) for x in gids if str(x).isdigit()]
    return acc_obj


def to_sub2api_bundle(recs, settings=None):
    st = settings if isinstance(settings, dict) else load_export_settings()
    proxies_map = {}
    accounts_out = []
    for r in recs:
        p_entry = None
        if st.get("include_proxy"):
            purl = r.get("proxy_url") or ""
            if not purl:
                # Fallback to account's saved proxy in harbor.db, or allocate from settings.proxy
                c = db()
                try:
                    arow = c.execute("SELECT proxy FROM accounts WHERE id=?", (int(r["account_id"]),)).fetchone()
                    if arow and arow["proxy"]:
                        purl = arow["proxy"]
                finally:
                    c.close()
            if not purl:
                prx_fb = get_proxy_config()
                if prx_fb:
                    purl = prx_fb["socks_url"]
                    c = db()
                    try:
                        c.execute("UPDATE oauth_tokens SET proxy_url=? WHERE account_id=?", (purl, int(r["account_id"])))
                        c.commit()
                    finally:
                        c.close()
            p_entry = _parse_proxy_entry(purl)
            if p_entry:
                proxies_map[p_entry["proxy_key"]] = p_entry
        accounts_out.append(to_sub2api_account(r, settings=st, proxy_entry=p_entry))
    return {
        "type": "sub2api-data",
        "version": 1,
        "exported_at": iso_now(0),
        "proxies": list(proxies_map.values()),
        "accounts": accounts_out,
    }


def push_to_sub2api(recs):
    st = load_export_settings()
    base = (st.get("sub2api_base_url") or os.environ.get("SUB2API_BASE_URL", "https://your-sub2api.example.com")).strip().rstrip("/")
    key = (st.get("sub2api_api_key") or "").strip()
    if not key:
        return {"ok": False, "error": "请先在「设置」或「导出设置」中填写 sub2api 后台 API Key"}
    if not recs:
        return {"ok": False, "error": "没有可推送的已授权账号"}

    bundle = to_sub2api_bundle(recs, settings=st)
    hdr = {
        "x-api-key": key,
        "Authorization": f"Bearer {key}",
        "Content-Type": "application/json",
        "Accept": "application/json",
    }

    log(f"开始一键导入 sub2api ({base})：共 {len(recs)} 个账号")

    # Map proxy_key -> proxy_id in sub2api if include_proxy is enabled
    proxy_id_by_key = {}
    prx_created = 0
    prx_reused = 0
    if st.get("include_proxy") and bundle.get("proxies"):
        existing_proxies = []
        try:
            pr = cf_requests.get(f"{base}/api/v1/admin/proxies?page=1&page_size=200", headers=hdr, timeout=15)
            if pr.status_code == 200:
                pj = pr.json() or {}
                pdata = pj.get("data") or {}
                existing_proxies = pdata.get("items") if isinstance(pdata, dict) else (pdata if isinstance(pdata, list) else [])
        except Exception:
            pass
        by_name = {str(p.get("name") or ""): int(p["id"]) for p in existing_proxies if isinstance(p, dict) and p.get("id")}
        for p_entry in bundle["proxies"]:
            pkey = p_entry["proxy_key"]
            pname = p_entry["name"]
            if pname in by_name:
                proxy_id_by_key[pkey] = by_name[pname]
                prx_reused += 1
                continue
            # Try creating proxy if key has permission (scoped keys without proxies.write will 403 and safely skip)
            try:
                cr = cf_requests.post(
                    f"{base}/api/v1/admin/proxies",
                    headers=hdr,
                    json={
                        "name": pname,
                        "protocol": p_entry["protocol"],
                        "host": p_entry["host"],
                        "port": p_entry["port"],
                        "username": p_entry["username"],
                        "password": p_entry["password"],
                        "status": "active",
                    },
                    timeout=15,
                )
                if cr.status_code in (200, 201):
                    cj = cr.json() or {}
                    cdata = cj.get("data") if isinstance(cj.get("data"), dict) else cj
                    if cdata.get("id"):
                        proxy_id_by_key[pkey] = int(cdata["id"])
                        prx_created += 1
            except Exception:
                pass

    acc_created = 0
    acc_failed = 0
    group_ids = [int(x) for x in (st.get("group_ids") or []) if str(x).isdigit()]
    errors = []

    for acc_obj in bundle.get("accounts") or []:
        email = acc_obj.get("name") or ""
        creds_clean = {k: v for k, v in (acc_obj.get("credentials") or {}).items() if k != "expires_at"}
        extra_clean = {k: v for k, v in (acc_obj.get("extra") or {}).items() if k != "upstream_model_metadata"}
        payload = {
            "name": email,
            "platform": acc_obj.get("platform") or "openai",
            "type": acc_obj.get("type") or "oauth",
            "credentials": creds_clean,
            "extra": extra_clean,
            "concurrency": int(acc_obj.get("concurrency") or 10),
            "priority": int(acc_obj.get("priority") if acc_obj.get("priority") is not None else 50),
            "rate_multiplier": acc_obj.get("rate_multiplier", 1),
            "auto_pause_on_expired": True,
        }
        if acc_obj.get("load_factor") is not None:
            payload["load_factor"] = int(acc_obj["load_factor"])
        if group_ids:
            payload["group_ids"] = group_ids
        pkey = acc_obj.get("proxy_key")
        if pkey and pkey in proxy_id_by_key:
            payload["proxy_id"] = proxy_id_by_key[pkey]

        try:
            r = cf_requests.post(
                f"{base}/api/v1/admin/accounts",
                headers=hdr,
                json=payload,
                timeout=30,
            )
            if r.status_code in (200, 201):
                rj = r.json() or {}
                rdata = rj.get("data") if isinstance(rj.get("data"), dict) else rj
                new_id = rdata.get("id")
                acc_created += 1
                sync_note = ""
                if new_id and st.get("fetch_upstream_models"):
                    try:
                        sr = cf_requests.post(
                            f"{base}/api/v1/admin/accounts/{new_id}/sync-upstream-models",
                            headers=hdr,
                            timeout=25,
                        )
                        sync_note = ", 上游模型已同步" if sr.status_code in (200, 201) else f", 同步模型 HTTP {sr.status_code}"
                    except Exception:
                        sync_note = ", 同步模型超时"
                log(f"[{email}] 已导入 sub2api (ID=#{new_id}{f', group_ids={group_ids}' if group_ids else ''}{sync_note})")
            else:
                acc_failed += 1
                err_txt = r.text[:220]
                errors.append(f"{email}: HTTP {r.status_code} {err_txt}")
                log(f"[{email}] 导入 sub2api 失败 (HTTP {r.status_code}): {err_txt}")
        except Exception as e:
            acc_failed += 1
            errors.append(f"{email}: {e}")
            log(f"[{email}] 导入 sub2api 异常: {e}")

    summary = (
        f"一键导入 sub2api 完成：成功 {acc_created} / 失败 {acc_failed}"
        + (f"，代理新建 {prx_created} / 复用 {prx_reused}" if st.get("include_proxy") else "")
        + (f"，分组 {group_ids}" if group_ids else "")
    )
    log(summary)
    return {
        "ok": acc_created > 0 and acc_failed == 0,
        "summary": summary,
        "error": errors[0] if (acc_created == 0 and errors) else "",
        "account_created": acc_created,
        "account_failed": acc_failed,
        "proxy_created": prx_created,
        "proxy_reused": prx_reused,
        "group_ids": group_ids,
        "errors": errors,
    }


def safe_filename(s):
    return re.sub(r"[^A-Za-z0-9._@-]+", "_", str(s or "account"))


def _read_local_version():
    data = {"version": DEFAULT_VERSION, "commit": "", "updated_at": 0}
    try:
        if os.path.exists(VERSION_FILE):
            raw = json.loads(open(VERSION_FILE, "r", encoding="utf-8").read())
            if isinstance(raw, dict):
                data.update(raw)
    except Exception:
        pass
    # Also try reading harbor binary version if version is still default
    if not data.get("version"):
        data["version"] = DEFAULT_VERSION
    return data


def _write_local_version(version, commit=""):
    os.makedirs(os.path.dirname(VERSION_FILE), exist_ok=True)
    payload = {
        "version": version or DEFAULT_VERSION,
        "commit": commit or "",
        "updated_at": int(time.time()),
    }
    with open(VERSION_FILE, "w", encoding="utf-8") as f:
        json.dump(payload, f, ensure_ascii=False, indent=2)
    return payload


def _parse_semver(v):
    nums = [int(x) for x in re.findall(r"\d+", str(v or ""))[:3]]
    while len(nums) < 3:
        nums.append(0)
    return tuple(nums)


def check_github_update(force=False):
    now = time.time()
    with _UPDATE_LOCK:
        if not force and _UPDATE_CACHE["data"] and (now - _UPDATE_CACHE["at"] < 300):
            return _UPDATE_CACHE["data"]

    local = _read_local_version()
    cur_ver = local.get("version") or DEFAULT_VERSION

    hdr = {"User-Agent": "Harbor-Updater", "Accept": "application/vnd.github+json"}
    latest_tag = ""
    release_name = ""
    release_url = f"https://github.com/{GITHUB_REPO}/releases"
    release_notes = ""
    asset_url = ""
    sidecar_asset_url = ""
    error_msg = ""

    try:
        # Only check GitHub Releases (/releases/latest)
        rr = cf_requests.get(f"https://api.github.com/repos/{GITHUB_REPO}/releases/latest", headers=hdr, timeout=12)
        if rr.status_code == 200:
            rj = rr.json() or {}
            latest_tag = str(rj.get("tag_name") or "").strip()
            release_name = str(rj.get("name") or latest_tag).strip()
            release_url = str(rj.get("html_url") or release_url)
            release_notes = str(rj.get("body") or "")[:400]
            for a in (rj.get("assets") or []):
                aname = str(a.get("name") or "").lower()
                dl = str(a.get("browser_download_url") or "")
                if not dl:
                    continue
                if ("linux" in aname and "amd64" in aname) or aname == "harbor":
                    asset_url = dl
                elif aname == "oauth_api.py":
                    sidecar_asset_url = dl
        elif rr.status_code == 404:
            error_msg = "暂无已发布的 GitHub Release"
        else:
            error_msg = f"GitHub Releases 查询失败 (HTTP {rr.status_code})"
    except Exception as e:
        error_msg = _clean_exc_msg(e)

    has_update = bool(latest_tag and _parse_semver(latest_tag) > _parse_semver(cur_ver)) and not error_msg
    latest_display = latest_tag or cur_ver
    summary_line = release_name
    if release_notes:
        first_line = next((ln.strip("# ").strip() for ln in release_notes.splitlines() if ln.strip()), "")
        if first_line:
            summary_line = f"{latest_tag}: {first_line}"[:120]

    res = {
        "ok": not bool(error_msg),
        "repo": GITHUB_REPO,
        "current_version": cur_ver,
        "current_commit": "",
        "latest_version": latest_tag or cur_ver,
        "latest_display": latest_display,
        "latest_commit": "",
        "commit_msg": summary_line,
        "release_url": release_url,
        "release_notes": release_notes,
        "asset_url": asset_url,
        "sidecar_asset_url": sidecar_asset_url,
        "has_update": has_update,
        "checked_at": int(now),
        "error": error_msg,
    }
    if not error_msg:
        with _UPDATE_LOCK:
            _UPDATE_CACHE["at"] = now
            _UPDATE_CACHE["data"] = res
    return res


def _do_apply_update():
    global _UPDATE_STATE
    try:
        _UPDATE_STATE = {"running": True, "ok": None, "stage": "checking", "message": "正在从 GitHub Releases 检查最新版本…", "updated_at": int(time.time())}
        info = check_github_update(force=True)
        if not info.get("ok"):
            raise RuntimeError(info.get("error") or "无法连接 GitHub Releases")

        rel_ver = info.get("latest_version") or ""
        cur_ver = info.get("current_version") or DEFAULT_VERSION
        if not rel_ver or _parse_semver(rel_ver) <= _parse_semver(cur_ver):
            _UPDATE_STATE = {
                "running": False,
                "ok": True,
                "stage": "done",
                "message": f"当前已是最新版本 ({cur_ver})",
                "updated_at": int(time.time()),
            }
            return

        ts = time.strftime("%Y%m%d-%H%M%S")
        bak_dir = f"/opt/harbor/backup/update-{ts}"
        os.makedirs(bak_dir, exist_ok=True)

        # 1. Backup & update sidecar oauth_api.py from the Release asset (or release tag source)
        _UPDATE_STATE["stage"] = "download_sidecar"
        _UPDATE_STATE["message"] = f"正在下载 OAuth 边车 ({rel_ver})…"
        sidecar_url = info.get("sidecar_asset_url") or f"https://raw.githubusercontent.com/{GITHUB_REPO}/{rel_ver}/sidecar/oauth_api.py"
        r = cf_requests.get(sidecar_url, headers={"User-Agent": "Harbor-Updater"}, timeout=30)
        if r.status_code == 200 and len(r.text) > 5000:
            cur_script = os.path.abspath(__file__)
            shutil.copy2(cur_script, os.path.join(bak_dir, "oauth_api.py"))
            tmp_script = cur_script + ".new"
            with open(tmp_script, "w", encoding="utf-8") as f:
                f.write(r.text)
            chk = subprocess.run(["python3", "-m", "py_compile", tmp_script], capture_output=True, text=True)
            if chk.returncode != 0:
                os.remove(tmp_script)
                raise RuntimeError(f"新代码语法校验失败: {chk.stderr[:160]}")
            os.replace(tmp_script, cur_script)
            log(f"已从 Release {rel_ver} 更新 oauth_api.py")

        # 2. Download & swap harbor binary from GitHub Release asset
        asset_url = info.get("asset_url") or ""
        restart_harbor = False
        if asset_url and os.path.exists("/opt/harbor/harbor"):
            _UPDATE_STATE["stage"] = "download_binary"
            _UPDATE_STATE["message"] = f"正在下载发布版主程序 ({rel_ver})…"
            rb = cf_requests.get(asset_url, headers={"User-Agent": "Harbor-Updater"}, timeout=120)
            if rb.status_code == 200 and len(rb.content) > 1000000:
                shutil.copy2("/opt/harbor/harbor", os.path.join(bak_dir, "harbor"))
                tmp_bin = "/opt/harbor/harbor.new"
                with open(tmp_bin, "wb") as f:
                    f.write(rb.content)
                os.chmod(tmp_bin, 0o755)
                os.replace(tmp_bin, "/opt/harbor/harbor")
                restart_harbor = True
                log(f"已从 Release {rel_ver} 更新 Harbor 主二进制")

        # 3. Record updated Release version & clear check cache
        _write_local_version(rel_ver, "")
        with _UPDATE_LOCK:
            _UPDATE_CACHE["at"] = 0.0
            _UPDATE_CACHE["data"] = None

        _UPDATE_STATE = {
            "running": False,
            "ok": True,
            "stage": "restarting",
            "message": f"已更新至 {rel_ver}，正在重启服务…",
            "updated_at": int(time.time()),
        }
        log(_UPDATE_STATE["message"])

        # Schedule graceful service restart after HTTP response flushes
        def _delayed_restart():
            time.sleep(1.5)
            if restart_harbor:
                subprocess.run(["systemctl", "restart", "harbor.service"], check=False)
            subprocess.run(["systemctl", "restart", "harbor-oauth.service"], check=False)

        threading.Thread(target=_delayed_restart, daemon=True).start()
    except Exception as e:
        err = _clean_exc_msg(e)
        log(f"一键更新失败: {err}")
        _UPDATE_STATE = {"running": False, "ok": False, "stage": "error", "message": f"更新失败：{err}", "updated_at": int(time.time())}


def parse_callback_input(raw_input):
    raw = str(raw_input or "").strip()
    if not raw:
        return "", ""
    if "://" in raw or raw.startswith("?") or "code=" in raw:
        if "://" not in raw and not raw.startswith("?"):
            raw = "?" + raw
        u = urllib.parse.urlparse(raw)
        qs = urllib.parse.parse_qs(u.query)
        code = (qs.get("code") or [""])[0].strip()
        state = (qs.get("state") or [""])[0].strip()
        return code, state
    return raw, ""


def list_oauth_accounts(q="", flt="all", page=1, size=30):
    page = max(1, int(page or 1))
    size = max(1, min(200, int(size or 30)))
    c = db()
    try:
        where = ["1=1"]
        params = []
        if q:
            where.append("a.email LIKE ?")
            params.append(f"%{q}%")
        if flt == "authorized":
            where.append("COALESCE(o.refresh_token, '') != ''")
        elif flt == "unauthorized":
            where.append("COALESCE(o.refresh_token, '') = ''")
        elif flt == "mfa":
            where.append("a.totp_secret != ''")
        elif flt == "logged":
            where.append("a.session_at > 0")

        wsql = " AND ".join(where)
        total = c.execute(
            f"SELECT COUNT(*) FROM accounts a LEFT JOIN oauth_tokens o ON a.id = o.account_id WHERE {wsql}",
            params,
        ).fetchone()[0]

        summary = c.execute(
            """SELECT
                COUNT(*) AS all_count,
                SUM(CASE WHEN COALESCE(o.refresh_token, '') != '' THEN 1 ELSE 0 END) AS auth_count,
                SUM(CASE WHEN a.totp_secret != '' THEN 1 ELSE 0 END) AS mfa_count
               FROM accounts a LEFT JOIN oauth_tokens o ON a.id = o.account_id"""
        ).fetchone()

        rows = c.execute(
            f"""SELECT
                a.id, a.email, a.has_password,
                (CASE WHEN a.totp_secret != '' THEN 1 ELSE 0 END) AS has_mfa,
                a.session_at, a.price_country, a.updated_at,
                o.target AS oauth_target,
                o.plan_type AS oauth_plan,
                o.chatgpt_account_id AS oauth_account_id,
                o.expires_at AS oauth_expires_at,
                o.updated_at AS oauth_updated_at,
                (CASE WHEN COALESCE(o.refresh_token, '') != '' THEN 1 ELSE 0 END) AS has_oauth
               FROM accounts a
               LEFT JOIN oauth_tokens o ON a.id = o.account_id
               WHERE {wsql}
               ORDER BY has_oauth DESC, a.id DESC
               LIMIT ? OFFSET ?""",
            params + [size, (page - 1) * size],
        ).fetchall()
    finally:
        c.close()

    items = [dict(r) for r in rows]
    pages = max(1, (total + size - 1) // size)
    return {
        "items": items,
        "total": total,
        "page": page,
        "size": size,
        "pages": pages,
        "summary": {
            "all": summary["all_count"] or 0,
            "authorized": summary["auth_count"] or 0,
            "mfa": summary["mfa_count"] or 0,
        },
    }


def get_account_detail(account_id):
    c = db()
    try:
        row = c.execute(
            "SELECT id, email, password, totp_secret, session_at, price_country FROM accounts WHERE id=?",
            (int(account_id),),
        ).fetchone()
    finally:
        c.close()
    if not row:
        return None
    d = dict(row)
    code, ttl = generate_totp(d.get("totp_secret") or "")
    return {
        "id": d["id"],
        "email": d["email"],
        "password": d["password"],
        "has_mfa": bool(d.get("totp_secret")),
        "totp_code": code,
        "totp_ttl": ttl,
        "session_at": d["session_at"],
        "price_country": d["price_country"],
    }


def get_token_records(ids=None, all_authorized=False):
    c = db()
    try:
        if all_authorized or not ids:
            rows = c.execute(
                "SELECT * FROM oauth_tokens WHERE COALESCE(refresh_token, '') != '' ORDER BY updated_at DESC"
            ).fetchall()
        else:
            clean_ids = [int(x) for x in ids if str(x).isdigit()]
            if not clean_ids:
                return []
            ph = ",".join("?" for _ in clean_ids)
            rows = c.execute(
                f"SELECT * FROM oauth_tokens WHERE account_id IN ({ph}) AND COALESCE(refresh_token, '') != '' ORDER BY updated_at DESC",
                clean_ids,
            ).fetchall()
    finally:
        c.close()
    return [dict(r) for r in rows]


def _get_sentinel_token(session, did, flow):
    r = session.post(
        SENTINEL_REQ_URL,
        headers={
            "origin": "https://sentinel.openai.com",
            "referer": SENTINEL_REFERER,
            "content-type": "text/plain;charset=UTF-8",
            "accept": "*/*",
        },
        data=json.dumps({"p": "", "id": did, "flow": flow}),
        timeout=20,
    )
    if r.status_code != 200:
        raise RuntimeError(f"sentinel({flow}) HTTP {r.status_code}: {r.text[:160]}")
    tok = (r.json() or {}).get("token") or ""
    if not tok:
        raise RuntimeError(f"sentinel({flow}) missing token")
    return json.dumps({"p": "", "t": "", "c": tok, "id": did, "flow": flow})


def _decode_cas_cookie(session):
    cas = ""
    try:
        cas = session.cookies.get("oai-client-auth-session", domain="auth.openai.com") or ""
    except Exception:
        pass
    if not cas:
        try:
            cas = session.cookies.get("oai-client-auth-session") or ""
        except Exception:
            pass
    if not cas:
        return {}
    cas = urllib.parse.unquote(cas).strip('"')
    part = cas.split(".")[0]
    part += "=" * (-len(part) % 4)
    try:
        return json.loads(base64.urlsafe_b64decode(part).decode("utf-8", errors="replace"))
    except Exception:
        return {}


def _extract_error_msg(resp, fallback):
    try:
        j = resp.json()
        err = j.get("error")
        if isinstance(err, dict):
            return err.get("message") or err.get("code") or fallback
        if isinstance(err, str) and err:
            return err
    except Exception:
        pass
    return f"{fallback} (HTTP {resp.status_code})"


BAD_WS_STATUSES = {
    "deactivated",
    "inactive",
    "expired",
    "banned",
    "suspended",
    "deleted",
    "disabled",
    "canceled",
    "cancelled",
    "unpaid",
    "past_due",
    "revoked",
}


def _is_workspace_bad(ws):
    if not isinstance(ws, dict) or not ws.get("id"):
        return True, "invalid"
    for flag in ("is_deactivated", "deactivated", "disabled", "is_disabled", "banned", "is_banned", "suspended", "expired", "is_expired"):
        if ws.get(flag) is True:
            return True, flag
    for field in ("status", "subscription_status", "plan_status", "state", "account_status"):
        val = str(ws.get(field) or "").strip().lower()
        if val in BAD_WS_STATUSES:
            return True, f"{field}={val}"
    if ws.get("is_active") is False:
        return True, "is_active=false"
    return False, ""


def _rank_workspaces(workspaces, exclude_ids=None):
    exclude = set(exclude_ids or [])
    orgs_good, personal_good, others_good, bad_fallback = [], [], [], []
    for w in workspaces or []:
        if not isinstance(w, dict) or not w.get("id"):
            continue
        if w["id"] in exclude:
            continue
        is_bad, reason = _is_workspace_bad(w)
        if is_bad:
            bad_fallback.append((w, reason))
            continue
        kind = str(w.get("kind") or "").lower()
        if kind == "organization":
            orgs_good.append(w)
        elif kind == "personal":
            personal_good.append(w)
        else:
            others_good.append(w)
    return orgs_good + others_good + personal_good, bad_fallback


def _clean_exc_msg(e):
    s = str(e or "")
    s = re.sub(r"\.\.?\s*See https://curl\.se/libcurl/c/libcurl-errors\.html[^\n]*", "", s).strip()
    if "curl: (97)" in s or "rejected by the SOCKS5 server" in s:
        return "代理认证失败 (SOCKS5 拒绝，请检查代理账密或流量余额)"
    if "curl: (7)" in s or "Failed to connect" in s:
        return "无法连接代理服务器 (curl 7)"
    if "curl: (28)" in s or "timed out" in s.lower():
        return "代理或目标请求超时 (curl 28)"
    return s[:160]


def protocol_oauth_login(auth_url, email, password, totp_secret="", proxy_url="", exclude_ws_ids=None):
    """Pure-HTTP protocol login to auth.openai.com using curl_cffi (no Playwright)."""
    s = cf_requests.Session(impersonate=IMPERSONATE)
    if proxy_url:
        s.proxies = {"http": proxy_url, "https": proxy_url}

    stage = "init_authorize"
    try:
        log(f"[{email}] 1/5 访问授权页获取会话...")
        r0 = s.get(auth_url, allow_redirects=True, timeout=25)
        if r0.status_code >= 400:
            return {"ok": False, "stage": stage, "error": f"访问授权页失败 (HTTP {r0.status_code})"}
        did = s.cookies.get("oai-did") or ""
        if not did:
            return {"ok": False, "stage": stage, "error": "未获取到 oai-did 会话 Cookie"}

        # 1. Submit email
        stage = "authorize_continue"
        log(f"[{email}] 2/5 校验邮箱 (did={did[:8]}...)")
        st1 = _get_sentinel_token(s, did, "authorize_continue")
        r1 = s.post(
            "https://auth.openai.com/api/accounts/authorize/continue",
            headers={
                "origin": "https://auth.openai.com",
                "referer": "https://auth.openai.com/log-in",
                "content-type": "application/json",
                "accept": "application/json",
                "openai-sentinel-token": st1,
            },
            json={"username": {"value": email, "kind": "email"}, "screen_hint": "login"},
            timeout=20,
        )
        if r1.status_code != 200:
            return {"ok": False, "stage": stage, "error": _extract_error_msg(r1, "邮箱校验失败")}
        j1 = r1.json() or {}
        cont = j1.get("continue_url") or "https://auth.openai.com/log-in/password"

        # 2. Submit password
        stage = "password_verify"
        if not password:
            return {"ok": False, "stage": stage, "error": "账号缺少密码"}
        log(f"[{email}] 3/5 校验密码...")
        st2 = _get_sentinel_token(s, did, "password_verify")
        r2 = s.post(
            "https://auth.openai.com/api/accounts/password/verify",
            headers={
                "origin": "https://auth.openai.com",
                "referer": "https://auth.openai.com/log-in/password",
                "content-type": "application/json",
                "accept": "application/json",
                "openai-sentinel-token": st2,
            },
            json={"password": password},
            timeout=20,
        )
        if r2.status_code != 200:
            return {"ok": False, "stage": stage, "error": _extract_error_msg(r2, "密码校验失败")}
        j2 = r2.json() or {}
        cont = j2.get("continue_url") or ""
        page_obj = j2.get("page") or {}
        page_type = page_obj.get("type") or ""
        page_payload = page_obj.get("payload") or {}
        cas_from_resp = j2.get("oai-client-auth-session") if isinstance(j2.get("oai-client-auth-session"), dict) else {}

        # 3. MFA / TOTP challenge if required
        if "mfa" in cont or "mfa" in page_type:
            stage = "mfa_verify"
            if not totp_secret:
                return {"ok": False, "stage": stage, "error": "账号需要 2FA 验证，但库中缺少 TOTP 密钥"}
            factor_id = page_payload.get("factor_id") or ""
            if not factor_id and isinstance(page_payload.get("factors"), list) and page_payload["factors"]:
                for fac in page_payload["factors"]:
                    if isinstance(fac, dict) and fac.get("factor_type") == "totp" and fac.get("id"):
                        factor_id = fac["id"]
                        break
                if not factor_id and isinstance(page_payload["factors"][0], dict):
                    factor_id = page_payload["factors"][0].get("id") or ""
            if not factor_id and "/mfa-challenge/" in cont:
                factor_id = cont.split("?", 1)[0].rstrip("/").split("/")[-1]

            log(f"[{email}] 4/5 触发 2FA，提交 TOTP 验证码...")
            mfa_url = cont if cont.startswith("http") else f"https://auth.openai.com{cont}"
            rm0 = s.get(mfa_url, allow_redirects=True, timeout=20)

            ri = s.post(
                "https://auth.openai.com/api/accounts/mfa/issue_challenge",
                headers={
                    "origin": "https://auth.openai.com",
                    "referer": rm0.url,
                    "content-type": "application/json",
                    "accept": "application/json",
                },
                json={"id": factor_id, "type": "totp"},
                timeout=20,
            )
            if ri.status_code != 200:
                return {"ok": False, "stage": "mfa_issue", "error": _extract_error_msg(ri, "发起 2FA 挑战失败")}

            # Avoid TOTP 30s window boundary
            code6, ttl = generate_totp(totp_secret)
            if ttl <= 2:
                time.sleep(ttl + 1)
                code6, _ = generate_totp(totp_secret)

            rv = s.post(
                "https://auth.openai.com/api/accounts/mfa/verify",
                headers={
                    "origin": "https://auth.openai.com",
                    "referer": rm0.url,
                    "content-type": "application/json",
                    "accept": "application/json",
                },
                json={"id": factor_id, "type": "totp", "code": code6},
                timeout=20,
            )
            if rv.status_code != 200:
                return {"ok": False, "stage": stage, "error": _extract_error_msg(rv, "2FA 验证码校验失败")}
            jv = rv.json() or {}
            cont = jv.get("continue_url") or ""
            page_type = (jv.get("page") or {}).get("type") or ""
            if isinstance(jv.get("oai-client-auth-session"), dict):
                cas_from_resp = jv["oai-client-auth-session"]
            log(f"[{email}] 2FA 校验通过 -> {cont[:64]}")

        # 4. Follow continue_url / handle workspace selection & consent until callback
        stage = "follow_callback"
        log(f"[{email}] 5/5 跟踪授权回调...")
        tried_ws_ids = set(exclude_ws_ids or [])
        chosen_ws = None
        all_workspaces = []
        consent_submitted = False

        for _ in range(16):
            if not cont:
                break
            if cont.startswith(REDIRECT_URI):
                code, state = parse_callback_input(cont)
                if code:
                    log(f"[{email}] 已捕获回调 code，正在换取 Token...")
                    return {
                        "ok": True,
                        "callback_url": cont,
                        "code": code,
                        "state": state,
                        "chosen_ws": chosen_ws,
                        "workspaces": all_workspaces,
                    }
                return {"ok": False, "stage": stage, "error": f"回调链接缺少 code: {cont[:120]}"}

            if "/add-phone" in cont or page_type == "add_phone":
                return {
                    "ok": False,
                    "stage": "add_phone",
                    "error": "账号触发 OpenAI 绑定手机号验证 (add_phone)，需手动完成",
                }
            if "/email-verification" in cont or page_type == "email_otp":
                return {
                    "ok": False,
                    "stage": "email_verification",
                    "error": "账号触发邮箱验证码校验 (email-verification)，需手动完成",
                }

            next_url = cont if cont.startswith("http") else f"https://auth.openai.com{cont}"
            rf = s.get(next_url, allow_redirects=False, timeout=20)
            loc = rf.headers.get("location") or ""
            if loc:
                cont = loc
                page_type = ""
                continue

            # Check workspace selection from response JSON or oai-client-auth-session cookie
            cas_data = cas_from_resp or _decode_cas_cookie(s)
            workspaces = cas_data.get("workspaces") or []
            if workspaces:
                all_workspaces = workspaces
                good_ws, bad_ws = _rank_workspaces(workspaces, exclude_ids=tried_ws_ids)
                for bw, breason in bad_ws:
                    if bw["id"] not in tried_ws_ids:
                        tried_ws_ids.add(bw["id"])
                        log(f"[{email}] 跳过异常工作区: {bw.get('name') or bw.get('kind')} ({breason})")

                if good_ws:
                    selected_ok = False
                    last_ws_err = ""
                    for cand in good_ws:
                        ws_id = cand["id"]
                        tried_ws_ids.add(ws_id)
                        ws_label = f"{cand.get('name') or cand.get('kind') or 'default'} ({cand.get('kind') or ''})"
                        log(f"[{email}] 尝试选择工作区: {ws_label} [{ws_id[:8]}...]")
                        rw = s.post(
                            "https://auth.openai.com/api/accounts/workspace/select",
                            headers={
                                "origin": "https://auth.openai.com",
                                "referer": next_url,
                                "content-type": "application/json",
                                "accept": "application/json",
                            },
                            json={"workspace_id": ws_id},
                            timeout=20,
                        )
                        if rw.status_code != 200:
                            last_ws_err = _extract_error_msg(rw, "工作区不可用")
                            log(f"[{email}] 工作区 {ws_label} 不可用 ({last_ws_err})，尝试下一个...")
                            continue
                        jw = rw.json() or {}
                        next_cont = jw.get("continue_url") or ""
                        low_cont = next_cont.lower()
                        if any(k in low_cont for k in ("deactivated", "banned", "suspended", "error=", "workspace_error")):
                            last_ws_err = f"跳转到异常页 {next_cont[:80]}"
                            log(f"[{email}] 工作区 {ws_label} 已过期/封禁 ({last_ws_err})，尝试下一个...")
                            continue
                        chosen_ws = cand
                        cont = next_cont
                        if isinstance(jw.get("oai-client-auth-session"), dict):
                            cas_from_resp = jw["oai-client-auth-session"]
                        selected_ok = True
                        break
                    if selected_ok:
                        continue
                    return {
                        "ok": False,
                        "stage": "workspace_select",
                        "error": f"所有可用工作区均选择失败: {last_ws_err or '无有效工作区'}",
                    }

            # Try consent submit if on consent page
            if ("consent" in next_url or "codex" in next_url) and not consent_submitted:
                consent_submitted = True
                log(f"[{email}] 自动确认授权同意页...")
                rc = s.post(
                    "https://auth.openai.com/api/accounts/consent",
                    headers={
                        "origin": "https://auth.openai.com",
                        "referer": next_url,
                        "content-type": "application/json",
                        "accept": "application/json",
                    },
                    json={},
                    timeout=20,
                )
                if rc.status_code == 200:
                    cont = (rc.json() or {}).get("continue_url") or ""
                    continue

            return {
                "ok": False,
                "stage": stage,
                "error": f"停留在中间页 ({rf.status_code}): {next_url[:100]}",
            }

        return {"ok": False, "stage": stage, "error": "重定向次数超限，未获取到回调链接"}
    except Exception as e:
        return {"ok": False, "stage": stage, "error": f"协议登录异常 ({stage}): {_clean_exc_msg(e)}"}


def run_relogin_session(account_id):
    """Pure-HTTP ChatGPT web session relogin using curl_cffi (chrome136) + Harbor per-account proxy."""
    c = db()
    try:
        acc = c.execute(
            "SELECT id, email, password, totp_secret, price_country FROM accounts WHERE id=?",
            (int(account_id),),
        ).fetchone()
    finally:
        c.close()
    if not acc:
        return {"ok": 0, "failed": 1, "error": f"账号 #{account_id} 不存在", "rows": []}
    acc = dict(acc)
    email = acc["email"]

    prx = get_proxy_config(preferred_region=acc.get("price_country") or "")
    proxy_url = prx["socks_url"] if prx else ""
    prx_tag = f"region={prx['region']} sid={prx['sid']}" if prx else "direct"

    s = cf_requests.Session(impersonate=IMPERSONATE)
    if proxy_url:
        s.proxies = {"http": proxy_url, "https": proxy_url}

    stage = "csrf"
    try:
        log(f"[{email}] 1/6 获取 CSRF ({prx_tag})")
        r_csrf = s.get("https://chatgpt.com/api/auth/csrf", timeout=20)
        if r_csrf.status_code != 200:
            raise RuntimeError(f"获取 CSRF 失败 (HTTP {r_csrf.status_code})")
        csrf = (r_csrf.json() or {}).get("csrfToken") or ""
        if not csrf:
            raise RuntimeError("未获取到 csrfToken")

        stage = "signin"
        r_signin = s.post(
            "https://chatgpt.com/api/auth/signin/openai?prompt=login&screen_hint=login",
            headers={
                "content-type": "application/x-www-form-urlencoded",
                "origin": "https://chatgpt.com",
                "referer": "https://chatgpt.com/",
            },
            data={"csrfToken": csrf, "callbackUrl": "https://chatgpt.com/", "json": "true"},
            timeout=20,
        )
        if r_signin.status_code != 200:
            raise RuntimeError(f"获取登录入口失败 (HTTP {r_signin.status_code})")
        auth_url = (r_signin.json() or {}).get("url") or ""
        if not auth_url:
            raise RuntimeError("未获取到 auth_url")

        stage = "init_authorize"
        r0 = s.get(auth_url, allow_redirects=True, timeout=25)
        if r0.status_code >= 400:
            raise RuntimeError(f"访问授权页失败 (HTTP {r0.status_code})")
        did = s.cookies.get("oai-did") or ""
        if not did:
            raise RuntimeError("未获取到 oai-did")

        stage = "authorize_continue"
        log(f"[{email}] 2/6 获取授权会话成功 (did={did[:8]}...)，Sentinel 校验邮箱...")
        r1 = s.post(
            "https://auth.openai.com/api/accounts/authorize/continue",
            headers={
                "origin": "https://auth.openai.com",
                "referer": "https://auth.openai.com/log-in",
                "content-type": "application/json",
                "accept": "application/json",
                "openai-sentinel-token": _get_sentinel_token(s, did, "authorize_continue"),
            },
            json={"username": {"value": email, "kind": "email"}, "screen_hint": "login"},
            timeout=20,
        )
        if r1.status_code != 200:
            raise RuntimeError(_extract_error_msg(r1, "邮箱校验失败"))

        stage = "password_verify"
        if not acc.get("password"):
            raise RuntimeError("账号缺少密码")
        log(f"[{email}] 3/6 邮箱校验通过 (200)，Sentinel 校验密码...")
        r2 = s.post(
            "https://auth.openai.com/api/accounts/password/verify",
            headers={
                "origin": "https://auth.openai.com",
                "referer": "https://auth.openai.com/log-in/password",
                "content-type": "application/json",
                "accept": "application/json",
                "openai-sentinel-token": _get_sentinel_token(s, did, "password_verify"),
            },
            json={"password": acc["password"]},
            timeout=20,
        )
        if r2.status_code != 200:
            raise RuntimeError(_extract_error_msg(r2, "密码校验失败"))
        j2 = r2.json() or {}
        cont = j2.get("continue_url") or ""
        page_obj = j2.get("page") or {}
        page_type = page_obj.get("type") or ""
        page_payload = page_obj.get("payload") or {}
        log(f"[{email}] 密码校验通过 (200) -> next={page_type or 'redirect'}")

        if "mfa" in cont or "mfa" in page_type:
            stage = "mfa_verify"
            if not acc.get("totp_secret"):
                raise RuntimeError("账号需要 2FA，但缺少 TOTP 密钥")
            factor_id = page_payload.get("factor_id") or ""
            if not factor_id and isinstance(page_payload.get("factors"), list) and page_payload["factors"]:
                for fac in page_payload["factors"]:
                    if isinstance(fac, dict) and fac.get("factor_type") == "totp" and fac.get("id"):
                        factor_id = fac["id"]
                        break
                if not factor_id and isinstance(page_payload["factors"][0], dict):
                    factor_id = page_payload["factors"][0].get("id") or ""
            if not factor_id and "/mfa-challenge/" in cont:
                factor_id = cont.split("?", 1)[0].rstrip("/").split("/")[-1]

            log(f"[{email}] 4/6 发起 2FA 挑战 (factor={factor_id[:10]}...) 并提交 TOTP...")
            mfa_url = cont if cont.startswith("http") else f"https://auth.openai.com{cont}"
            rm0 = s.get(mfa_url, allow_redirects=True, timeout=20)
            ri = s.post(
                "https://auth.openai.com/api/accounts/mfa/issue_challenge",
                headers={
                    "origin": "https://auth.openai.com",
                    "referer": rm0.url,
                    "content-type": "application/json",
                    "accept": "application/json",
                },
                json={"id": factor_id, "type": "totp"},
                timeout=20,
            )
            if ri.status_code != 200:
                raise RuntimeError(_extract_error_msg(ri, "发起 2FA 挑战失败"))

            code6, ttl = generate_totp(acc["totp_secret"])
            if ttl <= 2:
                time.sleep(ttl + 1)
                code6, _ = generate_totp(acc["totp_secret"])

            rv = s.post(
                "https://auth.openai.com/api/accounts/mfa/verify",
                headers={
                    "origin": "https://auth.openai.com",
                    "referer": rm0.url,
                    "content-type": "application/json",
                    "accept": "application/json",
                },
                json={"id": factor_id, "type": "totp", "code": code6},
                timeout=20,
            )
            if rv.status_code != 200:
                raise RuntimeError(_extract_error_msg(rv, "2FA 校验失败"))
            jv = rv.json() or {}
            cont = jv.get("continue_url") or ""
            page_type = (jv.get("page") or {}).get("type") or ""
            log(f"[{email}] 2FA 校验通过 (200, code={code6})")

        stage = "callback"
        log(f"[{email}] 5/6 跟踪回调至 chatgpt.com...")
        for _ in range(12):
            if not cont:
                break
            if cont.startswith("https://chatgpt.com/") and "/api/auth/callback/" not in cont:
                break
            if "/add-phone" in cont or page_type == "add_phone":
                raise RuntimeError("账号触发绑定手机号验证 (add_phone)")
            next_url = cont if cont.startswith("http") else f"https://auth.openai.com{cont}"
            rf = s.get(next_url, allow_redirects=False, timeout=25)
            loc = rf.headers.get("location") or ""
            if loc:
                cont = loc
                page_type = ""
                continue
            break

        stage = "fetch_session"
        log(f"[{email}] 6/6 拉取 /api/auth/session 写入会话...")
        rs = s.get("https://chatgpt.com/api/auth/session", timeout=20)
        if rs.status_code != 200:
            raise RuntimeError(f"获取 session 失败 (HTTP {rs.status_code})")
        sj = rs.json() or {}
        if not sj.get("accessToken"):
            raise RuntimeError("session 中缺少 accessToken（登录未完成）")

        now_ts = int(time.time())
        c = db()
        try:
            c.execute(
                "UPDATE accounts SET token=?, session_json=?, session_at=?, proxy=?, updated_at=?, error='' WHERE id=?",
                (str(sj.get("accessToken") or ""), json.dumps(sj, ensure_ascii=False), now_ts, proxy_url or "", now_ts, int(account_id)),
            )
            c.commit()
        finally:
            c.close()

        exp_str = str(sj.get("expires") or "")[:19]
        plan_str = str(((sj.get("account") or {}).get("planType")) or "")
        log(f"[{email}] Web重登成功 ({prx_tag}{', plan=' + plan_str if plan_str else ''}{', expires=' + exp_str if exp_str else ''})，已保存会话")
        return {
            "ok": 1,
            "failed": 0,
            "rows": [{"id": int(account_id), "email": email, "ok": True, "sid": prx["sid"] if prx else "", "region": prx["region"] if prx else ""}],
        }
    except Exception as e:
        err_msg = f"{stage}: {_clean_exc_msg(e)}"
        log(f"[{email}] Web重登失败 ({err_msg})")
        return {
            "ok": 0,
            "failed": 1,
            "error": err_msg,
            "rows": [{"id": int(account_id), "email": email, "ok": False, "error": err_msg}],
        }


def run_auto_login(account_id, target="sub2api", session_id=""):
    c = db()
    try:
        acc = c.execute(
            "SELECT id, email, password, totp_secret, price_country FROM accounts WHERE id=?",
            (int(account_id),),
        ).fetchone()
    finally:
        c.close()
    if not acc:
        return {"ok": False, "error": f"账号 #{account_id} 不存在"}
    acc = dict(acc)

    prx = get_proxy_config(preferred_region=acc.get("price_country") or "")
    proxy_url = prx["socks_url"] if prx else ""
    prx_tag = f" [proxy region={prx['region']} sid={prx['sid']}]" if prx else " [direct]"

    exclude_ws_ids = set()
    best_result = None
    max_attempts = 3

    for attempt in range(1, max_attempts + 1):
        sess = find_session(session_id=session_id) if (session_id and attempt == 1) else None
        if not sess:
            sess = create_oauth_session(acc["id"], acc["email"], target=target)

        if attempt == 1:
            log(f"[{acc['email']}] 开始纯协议 OAuth 登录 ({sess['target']}){prx_tag}")
        else:
            log(f"[{acc['email']}] 第 {attempt} 次重试（已排除 {len(exclude_ws_ids)} 个已过期/异常工作区）{prx_tag}")

        res = protocol_oauth_login(
            auth_url=sess["auth_url"],
            email=acc["email"],
            password=acc["password"],
            totp_secret=acc["totp_secret"],
            proxy_url=proxy_url,
            exclude_ws_ids=exclude_ws_ids,
        )

        if not res.get("ok") or not res.get("code"):
            if best_result is not None:
                log(f"[{acc['email']}] 后续工作区不可用，保留之前获取的有效 Token")
                break
            err_msg = res.get("error") or "未获取到回调 code"
            log(f"[{acc['email']}] 协议登录失败 ({res.get('stage', '')}): {err_msg}")
            return {
                "ok": False,
                "error": err_msg,
                "stage": res.get("stage", ""),
                "auth_url": sess["auth_url"],
                "session_id": sess["session_id"],
            }

        ok_ex, tok_or_err = exchange_code_for_tokens(res["code"], sess["code_verifier"], proxy_url=proxy_url)
        if not ok_ex:
            if best_result is not None:
                break
            log(f"[{acc['email']}] 换取 Token 失败: {tok_or_err}")
            return {
                "ok": False,
                "error": f"换取 Token 失败: {tok_or_err}",
                "auth_url": sess["auth_url"],
                "callback_url": res.get("callback_url", ""),
                "session_id": sess["session_id"],
            }

        claims = extract_claims(tok_or_err.get("id_token") or "", fallback_email=acc["email"])
        plan = (claims.get("plan_type") or "free").lower()
        chosen_ws = res.get("chosen_ws")
        all_ws = res.get("workspaces") or []

        best_result = (sess, res, tok_or_err, claims)

        # If an organization workspace yielded plan=free (expired team) and other untried workspaces exist, retry next
        if chosen_ws and chosen_ws.get("kind") == "organization" and plan == "free":
            exclude_ws_ids.add(chosen_ws["id"])
            remaining_good, _ = _rank_workspaces(all_ws, exclude_ids=exclude_ws_ids)
            if remaining_good and attempt < max_attempts:
                ws_name = chosen_ws.get("name") or chosen_ws["id"][:8]
                log(f"[{acc['email']}] 工作区 {ws_name} 已过期 (plan=free)，自动切换下一个有效工作区...")
                continue
        break

    sess, res, tok_or_err, claims_final = best_result
    st_cfg = load_export_settings()
    up_models = None
    if st_cfg.get("fetch_upstream_models"):
        log(f"[{acc['email']}] 正在自动获取上游模型列表...")
        up_models = fetch_codex_upstream_models(
            tok_or_err.get("access_token") or "",
            claims_final.get("chatgpt_account_id") or "",
            proxy_url=proxy_url,
        )
        if up_models:
            log(f"[{acc['email']}] 已获取上游模型 {len(up_models.get('models') or {})} 个")
    rec = save_token_record(
        account_id=acc["id"],
        target=sess["target"],
        token_resp=tok_or_err,
        auth_url=sess["auth_url"],
        fallback_email=acc["email"],
        proxy_url=proxy_url,
        upstream_models=up_models,
    )
    log(f"[{acc['email']}] 协议 OAuth 授权成功 (plan={rec['plan_type']}, target={sess['target']})")
    return {
        "ok": True,
        "session_id": sess["session_id"],
        "auth_url": sess["auth_url"],
        "callback_url": res.get("callback_url", ""),
        "token": {
            "account_id": rec["account_id"],
            "email": rec["email"],
            "target": rec["target"],
            "plan_type": rec["plan_type"],
            "chatgpt_account_id": rec["chatgpt_account_id"],
            "expires_at": rec["expires_at"],
            "updated_at": rec["updated_at"],
        },
        "sub2api_json": to_sub2api_bundle([rec]),
        "cpa_json": to_cpa_json(rec),
        "cpr_json": to_cpr_bundle([rec]),
    }


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send_json(self, obj, code=200):
        b = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(b)))
        try:
            self.end_headers()
            self.wfile.write(b)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def _send_bytes(self, data, content_type, filename):
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(data)))
        try:
            self.end_headers()
            self.wfile.write(data)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def _read_body(self):
        try:
            n = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            n = 0
        if n <= 0:
            return {}
        try:
            return json.loads(self.rfile.read(n).decode("utf-8", errors="replace"))
        except Exception:
            return {}

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        p = parsed.path
        qs = urllib.parse.parse_qs(parsed.query)

        if p == "/api/oauth/health":
            return self._send_json({"ok": True, "targets": TARGET_URLS})

        if p == "/api/oauth/update/check":
            force = (qs.get("force") or ["0"])[0] in ("1", "true")
            return self._send_json(check_github_update(force=force))

        if p == "/api/oauth/update/status":
            return self._send_json({"ok": True, "state": _UPDATE_STATE})

        if p == "/api/oauth/update/apply":
            if _UPDATE_STATE.get("running"):
                return self._send_json({"ok": True, "state": _UPDATE_STATE})
            threading.Thread(target=_do_apply_update, daemon=True).start()
            return self._send_json({"ok": True, "started": True})

        if p == "/api/oauth/settings":
            return self._send_json({"ok": True, "settings": load_export_settings()})

        if p == "/api/oauth/logs":
            try:
                since = int((qs.get("since") or ["-1"])[0])
            except ValueError:
                since = -1
            items, seq = log_since(since)
            return self._send_json({"seq": seq, "items": items})

        if p == "/api/oauth/accounts":
            q = (qs.get("q") or [""])[0].strip()
            flt = (qs.get("filter") or ["all"])[0].strip()
            page = int((qs.get("page") or ["1"])[0] or 1)
            size = int((qs.get("size") or ["30"])[0] or 30)
            return self._send_json(list_oauth_accounts(q=q, flt=flt, page=page, size=size))

        if p == "/api/oauth/account":
            aid = (qs.get("id") or [""])[0]
            if not aid.isdigit():
                return self._send_json({"ok": False, "error": "invalid id"}, 400)
            detail = get_account_detail(int(aid))
            if not detail:
                return self._send_json({"ok": False, "error": "not found"}, 404)
            return self._send_json({"ok": True, "account": detail})

        if p == "/api/oauth/push-sub2api":
            ids = body.get("ids")
            all_flag = bool(body.get("all"))
            recs = get_token_records(ids=ids, all_authorized=all_flag or not ids)
            res = push_to_sub2api(recs)
            return self._send_json(res, 200 if res.get("ok") else 400)

        if p == "/api/oauth/export":
            fmt = (qs.get("format") or ["sub2api"])[0].strip().lower()
            ids_raw = (qs.get("ids") or [""])[0].strip()
            ids = [int(x) for x in ids_raw.split(",") if x.strip().isdigit()] if ids_raw else None
            all_flag = (qs.get("all") or ["0"])[0] in ("1", "true")
            recs = get_token_records(ids=ids, all_authorized=all_flag or not ids)
            if not recs:
                return self._send_json({"ok": False, "error": "没有可导出的已授权账号"}, 400)

            ts = time.strftime("%Y%m%d-%H%M%S")
            if fmt == "cpa":
                if len(recs) == 1:
                    payload = json.dumps(to_cpa_json(recs[0]), ensure_ascii=False, indent=2).encode("utf-8")
                    fname = f"codex-{safe_filename(recs[0]['email'])}.json"
                    return self._send_bytes(payload, "application/json; charset=utf-8", fname)
                buf = io.BytesIO()
                with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
                    for r in recs:
                        fname = f"codex-{safe_filename(r['email'])}.json"
                        zf.writestr(fname, json.dumps(to_cpa_json(r), ensure_ascii=False, indent=2))
                return self._send_bytes(buf.getvalue(), "application/zip", f"cpa-codex-{ts}.zip")
            if fmt == "cpr":
                payload = json.dumps(to_cpr_bundle(recs), ensure_ascii=False, indent=2).encode("utf-8")
                return self._send_bytes(payload, "application/json; charset=utf-8", f"cpr-openai-oauth-{ts}.json")
            else:
                payload = json.dumps(to_sub2api_bundle(recs), ensure_ascii=False, indent=2).encode("utf-8")
                return self._send_bytes(
                    payload,
                    "application/json; charset=utf-8",
                    f"sub2api-openai-oauth-{ts}.json",
                )

        return self._send_json({"error": "not found"}, 404)

    def do_POST(self):
        p = self.path.split("?")[0]
        body = self._read_body()

        if p == "/api/oauth/auth-url":
            aid = body.get("account_id")
            target = normalize_export_target(body.get("target"))
            detail = None
            email = str(body.get("email") or "").strip()
            if aid is not None and str(aid).isdigit():
                detail = get_account_detail(int(aid))
                if not detail:
                    return self._send_json({"ok": False, "error": "账号不存在"}, 404)
                email = detail["email"]
            sess = create_oauth_session(aid or 0, email, target=target)
            log(f"[{email or '手动'}] 已生成 {target} 授权链接")
            return self._send_json(
                {
                    "ok": True,
                    "session_id": sess["session_id"],
                    "state": sess["state"],
                    "auth_url": sess["auth_url"],
                    "target": target,
                    "target_url": TARGET_URLS[target],
                    "account": detail,
                }
            )

        if p == "/api/oauth/exchange":
            session_id = str(body.get("session_id") or "").strip()
            callback_url = str(body.get("callback_url") or body.get("code") or "").strip()
            code, state = parse_callback_input(callback_url)
            if not code:
                return self._send_json({"ok": False, "error": "未能从回调链接中解析出 code 参数"}, 400)

            sess = find_session(session_id=session_id, state=state)
            if not sess:
                return self._send_json({"ok": False, "error": "授权会话不存在或已过期，请重新生成授权链接"}, 400)

            if state and sess["state"] and state != sess["state"]:
                return self._send_json({"ok": False, "error": "state 校验不匹配，请确认使用了当前生成的授权链接"}, 400)

            aid = body.get("account_id") or sess.get("account_id") or 0
            target = normalize_export_target(body.get("target") or sess.get("target"))

            ok_ex, tok_or_err = exchange_code_for_tokens(code, sess["code_verifier"])
            if not ok_ex:
                return self._send_json({"ok": False, "error": f"换取 Token 失败: {tok_or_err}"}, 400)

            rec = save_token_record(
                account_id=int(aid) if aid else int(time.time()),
                target=target,
                token_resp=tok_or_err,
                auth_url=sess["auth_url"],
                fallback_email=sess.get("email") or "",
            )
            log(f"[{rec['email']}] 回调换取 Token 成功 (plan={rec['plan_type']}, target={target})")
            return self._send_json(
                {
                    "ok": True,
                    "token": {
                        "account_id": rec["account_id"],
                        "email": rec["email"],
                        "target": rec["target"],
                        "plan_type": rec["plan_type"],
                        "chatgpt_account_id": rec["chatgpt_account_id"],
                        "expires_at": rec["expires_at"],
                        "updated_at": rec["updated_at"],
                    },
                    "sub2api_json": to_sub2api_bundle([rec]),
                    "cpa_json": to_cpa_json(rec),
                    "cpr_json": to_cpr_bundle([rec]),
                }
            )

        if p == "/api/oauth/update/apply":
            if _UPDATE_STATE.get("running"):
                return self._send_json({"ok": True, "state": _UPDATE_STATE})
            threading.Thread(target=_do_apply_update, daemon=True).start()
            return self._send_json({"ok": True, "started": True})

        if p == "/api/oauth/settings":
            saved = save_export_settings(body)
            return self._send_json({"ok": True, "settings": saved})

        if p == "/api/oauth/sub2api-groups":
            base_url = body.get("base_url") or load_export_settings().get("sub2api_base_url")
            api_key = body.get("api_key") or load_export_settings().get("sub2api_api_key")
            ok_g, data_or_err = fetch_sub2api_groups(base_url, api_key)
            if not ok_g:
                return self._send_json({"ok": False, "error": data_or_err}, 400)
            return self._send_json({"ok": True, "groups": data_or_err})

        if p == "/api/oauth/relogin-session":
            ids = body.get("ids")
            if not ids and body.get("id") is not None:
                ids = [body["id"]]
            clean_ids = [int(x) for x in (ids or []) if str(x).isdigit()]
            if not clean_ids:
                return self._send_json({"ok": 0, "failed": 0, "error": "missing ids", "rows": []}, 400)
            res = run_relogin_session(clean_ids[0])
            return self._send_json(res, 200)

        if p == "/api/oauth/auto-login":
            aid = body.get("account_id")
            if aid is None or not str(aid).isdigit():
                return self._send_json({"ok": False, "error": "缺少有效的 account_id"}, 400)
            target = normalize_export_target(body.get("target"))
            session_id = str(body.get("session_id") or "").strip()
            res = run_auto_login(int(aid), target=target, session_id=session_id)
            return self._send_json(res, 200 if res.get("ok") else 400)

        if p == "/api/oauth/push-sub2api":
            ids = body.get("ids")
            all_flag = bool(body.get("all"))
            recs = get_token_records(ids=ids, all_authorized=all_flag or not ids)
            res = push_to_sub2api(recs)
            return self._send_json(res, 200 if res.get("ok") else 400)

        if p == "/api/oauth/export":
            fmt = str(body.get("format") or "sub2api").lower()
            if fmt not in ("sub2api", "cpa", "cpr"):
                fmt = "sub2api"
            ids = body.get("ids")
            all_flag = bool(body.get("all"))
            recs = get_token_records(ids=ids, all_authorized=all_flag or not ids)
            if not recs:
                return self._send_json({"ok": False, "error": "没有可导出的已授权账号"}, 400)
            if fmt == "cpa":
                data = to_cpa_json(recs[0]) if len(recs) == 1 else [to_cpa_json(r) for r in recs]
                fname = (
                    f"codex-{safe_filename(recs[0]['email'])}.json"
                    if len(recs) == 1
                    else f"cpa-codex-{time.strftime('%Y%m%d-%H%M%S')}.json"
                )
            elif fmt == "cpr":
                data = to_cpr_bundle(recs)
                fname = f"cpr-openai-oauth-{time.strftime('%Y%m%d-%H%M%S')}.json"
            else:
                data = to_sub2api_bundle(recs)
                fname = f"sub2api-openai-oauth-{time.strftime('%Y%m%d-%H%M%S')}.json"
            return self._send_json(
                {
                    "ok": True,
                    "format": fmt,
                    "count": len(recs),
                    "filename": fname,
                    "data": data,
                }
            )

        if p == "/api/oauth/delete":
            ids = body.get("ids") or []
            clean_ids = [int(x) for x in ids if str(x).isdigit()]
            if not clean_ids:
                return self._send_json({"ok": False, "error": "missing ids"}, 400)
            c = db()
            try:
                ph = ",".join("?" for _ in clean_ids)
                cur = c.execute(f"DELETE FROM oauth_tokens WHERE account_id IN ({ph})", clean_ids)
                c.commit()
                deleted = cur.rowcount
            finally:
                c.close()
            log(f"已清除 {deleted} 条 OAuth 授权记录")
            return self._send_json({"ok": True, "deleted": deleted})

        return self._send_json({"error": "not found"}, 404)


class Server(ThreadingHTTPServer):
    request_queue_size = 1024


if __name__ == "__main__":
    # Initialize table on startup
    c = db()
    c.close()
    log("Harbor OAuth sidecar starting on 127.0.0.1:1324")
    Server(("127.0.0.1", 1324), Handler).serve_forever()
