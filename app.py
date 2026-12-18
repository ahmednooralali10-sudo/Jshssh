import os
import re
import sys
import json
import time
import base64
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed

import requests
from requests.adapters import HTTPAdapter
import urllib3
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


AES_KEY = bytes([89, 103, 38, 116, 99, 37, 68, 69, 117, 104, 54, 37, 90, 99, 94, 56])
AES_IV  = bytes([54, 111, 121, 90, 68, 114, 50, 50, 69, 51, 121, 99, 104, 106, 77, 37])

OB_VERSION = "OB55"
REGION_BASES = {
    "IND": "https://client.ind.freefiremobile.com",
    "ME":  "https://clientbp.freefiremobile.com",
}

MAX_WORKERS = 200
_print_lock = threading.Lock()


def log(msg):
    with _print_lock:
        print(msg, flush=True)

def ok(m):   log(f"   \033[92m✅\033[0m {m}")
def err(m):  log(f"   \033[91m❌\033[0m {m}")
def info(m): log(f"   \033[96mℹ\033[0m {m}")
def warn(m): log(f"   \033[93m⚠\033[0m {m}")


_session = requests.Session()
_session.verify = False
_adapter = HTTPAdapter(
    pool_connections=MAX_WORKERS,
    pool_maxsize=MAX_WORKERS,
    max_retries=0,
    pool_block=False,
)
_session.mount("https://", _adapter)
_session.mount("http://", _adapter)


def RishuxEncryption(data: bytes) -> bytes:
    return AES.new(AES_KEY, AES.MODE_CBC, AES_IV).encrypt(pad(data, AES.block_size))

def RishuxVarint(number: int) -> bytes:
    result = bytearray()
    while number > 127:
        result.append((number & 127) | 128)
        number >>= 7
    result.append(number)
    return bytes(result)

def RishuxGuildPayload(guild_id: int) -> bytes:
    return (RishuxVarint(8)  + RishuxVarint(guild_id) +
            RishuxVarint(16) + RishuxVarint(1))


def decode_jwt(jwt: str) -> dict:
    try:
        p = jwt.split(".")[1]
        p += "=" * (-len(p) % 4)
        return json.loads(base64.urlsafe_b64decode(p))
    except Exception:
        return {}

def jwt_expired(jwt: str) -> bool:
    d = decode_jwt(jwt)
    exp = d.get("exp", 0)
    return exp != 0 and exp <= time.time()


def _collect_jwts(obj, out):
    if isinstance(obj, list):
        for item in obj:
            _collect_jwts(item, out)
        return
    if not isinstance(obj, dict):
        return

    jwt = None
    for k in ("jwt", "token", "access_token_jwt"):
        v = obj.get(k)
        if isinstance(v, str) and v.count(".") == 2 and v.startswith("eyJ"):
            jwt = v
            break

    if jwt:
        meta = decode_jwt(jwt)
        acc_id = (obj.get("account_id")
                  or meta.get("account_id")
                  or meta.get("external_id"))
        nickname = (obj.get("nickname")
                    or meta.get("nickname")
                    or obj.get("name")
                    or str(acc_id or "?"))
        out.append({
            "jwt":        jwt,
            "account_id": acc_id,
            "nickname":   nickname,
        })
        return

    for k in ("accounts", "users", "data", "list", "jwt_list"):
        if k in obj:
            _collect_jwts(obj[k], out)
            return


def load_jwt_json(path: str) -> list:
    with open(path, "r", encoding="utf-8") as f:
        content = f.read()
    content = re.sub(r",\s*([}\]])", r"\1", content)

    records = []
    try:
        _collect_jwts(json.loads(content), records)
    except json.JSONDecodeError:
        pass

    if not records:
        for m in re.finditer(r'eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+', content):
            jwt = m.group(0)
            meta = decode_jwt(jwt)
            records.append({
                "jwt":        jwt,
                "account_id": meta.get("account_id"),
                "nickname":   meta.get("nickname", "?"),
            })

    seen, out = set(), []
    for r in records:
        if r["jwt"] in seen:
            continue
        seen.add(r["jwt"])
        out.append(r)
    return out


def RishuxRequest(base_url: str, jwt: str, payload: bytes):
    headers = {
        "Host":            base_url.replace("https://", "").replace("http://", ""),
        "User-Agent":      "UnityPlayer/2022.3.47f1 (UnityWebRequest/1.0, libcurl/8.5.0-DEV)",
        "Accept":          "*/*",
        "Accept-Encoding": "deflate, gzip",
        "X-GA-SV":         str(int(time.time())),
        "Authorization":   f"Bearer {jwt}",
        "X-GA":            "v1 1",
        "ReleaseVersion":  OB_VERSION,
        "Content-Type":    "application/octet-stream",
        "X-Unity-Version": "2022.3.47f1",
    }
    try:
        r = _session.post(f"{base_url}/RequestJoinClan",
                          headers=headers,
                          data=RishuxEncryption(payload),
                          timeout=15)
        return r.status_code, r.content
    except requests.RequestException as e:
        return None, str(e)


def get_target_bases(selected_region: str) -> list:
    if selected_region in REGION_BASES:
        return [(selected_region, REGION_BASES[selected_region])]
    return list(REGION_BASES.items())


def process_record(rec, guild_id, selected_region, stats, total):
    jwt      = rec["jwt"]
    acc_id   = rec.get("account_id") or "?"
    nickname = rec.get("nickname") or "?"

    if jwt_expired(jwt):
        with stats["lock"]:
            stats["processed"] += 1
            stats["failed"] += 1
            n = stats["processed"]
        err(f"[{n}/{total}] {acc_id} ({nickname}) — JWT expired")
        return

    payload = RishuxGuildPayload(guild_id)
    status, body, used_region = None, None, selected_region
    for reg, base in get_target_bases(selected_region):
        used_region = reg
        status, body = RishuxRequest(base, jwt, payload)
        if status == 200:
            break

    with stats["lock"]:
        stats["processed"] += 1
        n = stats["processed"]
        if status == 200:
            stats["success"] += 1
            ok(f"[{n}/{total}] {acc_id} ({nickname}) [{used_region}] → guild {guild_id} ✓")
        else:
            stats["failed"] += 1
            extra = ""
            if isinstance(body, bytes) and body:
                extra = f"  body={body[:40].hex()}"
            err(f"[{n}/{total}] {acc_id} ({nickname}) [{used_region}] → guild {guild_id} ✗ HTTP {status}{extra}")


def print_banner():
    os.system("cls" if os.name == "nt" else "clear")
    print("\n\033[1;36m")
    print("██╗     ███████╗ █████╗ ")
    print("██║     ██╔════╝██╔══██╗")
    print("██║     ███████╗╚██████║")
    print("██║     ╚════██║ ╚═══██║")
    print("███████╗███████║ █████╔╝")
    print("╚══════╝╚══════╝ ╚════╝ ")
    print("\033[0m   \033[1;33mLEADER SARKAR 9 👑 · IND & MENA\033[0m\n")


def choose_region() -> str:
    print("Select Server / Region:")
    print("  [1] IND  (India)")
    print("  [2] ME   (Middle East / MENA)")
    print("  [3] ALL  (Try ME then IND)")
    while True:
        choice = input("[?] Select (1/2/3): ").strip()
        if choice == "1":
            return "IND"
        if choice == "2":
            return "ME"
        if choice == "3":
            return "ALL"
        err("Invalid choice. Enter 1, 2, or 3.")


def main():
    print_banner()

    while True:
        path = input("Path Of Ur Jwt Json File: ").strip()
        if not path:
            err("Path is required")
            continue
        if not os.path.exists(path):
            err(f"File not found: {path}")
            continue
        try:
            records = load_jwt_json(path)
        except Exception as e:
            err(f"Failed to read: {e}")
            continue
        if not records:
            err("No JWTs found in that file")
            continue
        info(f"Loaded {len(records)} JWT(s) from {path}")
        break

    selected_region = choose_region()

    while True:
        raw = input("[?] Enter Guild ID: ").strip()
        if raw.isdigit() and int(raw) > 0:
            guild_id = int(raw)
            break
        err("Invalid Guild Id")

    total   = len(records)
    workers = min(MAX_WORKERS, total)

    print()
    print("-" * 62)
    print(f"  JWT File  : {path}")
    print(f"  JWTs      : {total}")
    print(f"  Region    : {selected_region}")
    print(f"  Guild ID  : {guild_id}")
    print(f"  Workers   : {workers}  (concurrent, max {MAX_WORKERS})")
    print("-" * 62)
    print()

    stats = {"processed": 0, "success": 0, "failed": 0, "lock": threading.Lock()}

    t0 = time.time()
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = [
            pool.submit(process_record, rec, guild_id, selected_region, stats, total)
            for rec in records
        ]
        for _ in as_completed(futures):
            pass
    elapsed = time.time() - t0

    print()
    print("=" * 62)
    print("📊 SUMMARY")
    print(f"   Region   : {selected_region}")
    print(f"   Guild ID : {guild_id}")
    print(f"   ✅ Success: {stats['success']}")
    print(f"   ❌ Failed : {stats['failed']}")
    print(f"   📦 Total  : {stats['processed']}")
    print(f"   ⏱  Time   : {elapsed:.1f}s")
    if elapsed > 0:
        print(f"   ⚡ Rate   : {stats['processed']/elapsed:.0f} req/s")
    print("=" * 62)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n[!] Stopped.")
        sys.exit(0)
