#!/usr/bin/env python3
"""Сборка единого каталога VPN-серверов из провайдеров NuVpnPogodiPC."""

import argparse
import concurrent.futures
import datetime
import json
import pathlib
import shutil
import statistics
import subprocess
import sys
import time

sys.path.insert(0, r"D:/Programs/NuVpnPogodiPC/build")
import providers  # noqa: E402

PROBE_URL = "https://api.ipify.org"
CURL_FALLBACK = r"C:/Windows/System32/curl.exe"
NODE_TIMEOUT = 15.0
BASELINE_TIMEOUT = 10.0

SOURCE_CONCURRENCY = {"censor": 1, "bunny": 1}
SOURCE_PAUSE_SEC = {"censor": 1.5, "bunny": 1.0}

SOURCE_PRIORITY = {
    "bunny": 0,
    "censor": 1,
    "dp": 2,
    "rusvpn": 3,
    "anonvpn": 4,
    "browsec": 5,
}
SHORT_BY_SOURCE = {
    "bunny": "BN",
    "censor": "CT",
    "dp": "DP",
    "rusvpn": "RV",
    "anonvpn": "AV",
    "browsec": "BR",
}
COUNTRY_BY_CODE = {
    "SE": "Швеция",
    "FI": "Финляндия",
    "US": "США",
    "GB": "Британия",
    "PL": "Польша",
    "DE": "Германия",
    "NL": "Нидерланды",
}
PLACE_RULES = (
    (("frankfurt", "germany", "de-"), "Германия"),
    (("netherlands", "nl-", "amsterdam"), "Нидерланды"),
    (("vienna", "at-"), "Австрия"),
    (("ct-relay", "censor"), "Россия"),
    (("dp", "vpg"), "Россия"),
)


def _iso_now():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _read_text(path, default=""):
    try:
        with open(path, "r", encoding="utf-8") as fh:
            return fh.read()
    except OSError:
        return default


def _remaining(deadline):
    left = deadline - time.monotonic()
    if left <= 0:
        raise TimeoutError("общий таймаут узла истёк")
    return left


def _curl_path():
    return shutil.which("curl") or CURL_FALLBACK


def _curl(cmd, config):
    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    return subprocess.run(cmd, input=config, capture_output=True, text=True, creationflags=flags)


def probe_node(session, deadline):
    """Возвращает exit_ip. Бросает исключение при любом сбое."""
    host = str(session["host"])
    port = int(session["port"])
    scheme = "https" if str(session.get("scheme") or "http").lower() == "https" else "http"
    user = session.get("username") or ""
    password = session.get("password") or ""
    timeout = int(max(1, min(15, _remaining(deadline))))

    proxy = f"{scheme}://{host}:{port}"
    if user or password:
        proxy = f"{scheme}://{user}:{password}@{host}:{port}"
    config = f'proxy = "{proxy}"\nsilent\nmax-time = {timeout}\n'
    cmd = [_curl_path(), "-s", "--ssl-no-revoke", "-K", "-", "--max-time", str(timeout), PROBE_URL]

    started = time.monotonic()
    proc = _curl(cmd, config)
    elapsed = int(round((time.monotonic() - started) * 1000))

    body = (proc.stdout or "").strip()
    if not _looks_like_ip(body):
        reason = (proc.stderr or "").strip() or f"код возврата {proc.returncode}"
        raise RuntimeError("curl: " + sanitize(reason, [user, password])[:200])
    return body, elapsed


def _looks_like_ip(text):
    parts = text.split(".")
    if len(parts) != 4:
        return False
    return all(p.isdigit() and 0 <= int(p) <= 255 for p in parts)


def direct_ip():
    """Прямой (без прокси) GET https://api.ipify.org. None при сбое."""
    timeout = int(BASELINE_TIMEOUT)
    config = f'url = "{PROBE_URL}"\nmax-time = {timeout}\n'
    cmd = [_curl_path(), "-s", "--ssl-no-revoke", "-K", "-"]
    try:
        proc = _curl(cmd, config)
    except OSError:
        return None
    ip = (proc.stdout or "").strip()
    return ip if _looks_like_ip(ip) else None


def sanitize(text, creds):
    text = str(text)[:300]
    for secret in creds:
        if secret:
            text = text.replace(secret, "***")
    return text


def collect_servers(registry, per_source):
    """[(source, provider, title, key)] — по одному на узел."""
    items = []
    for name, provider in registry.items():
        if not getattr(provider, "enabled", True):
            continue
        url = str(getattr(provider, "url", "") or "")
        if (getattr(provider, "type", None) == "unified" or name == "unified"
                or "nu-vpn-pogodi-catalog" in url):
            continue
        nodes = None
        for attempt in range(2):
            try:
                nodes = list(provider.servers())
                break
            except Exception as exc:
                if attempt:
                    print(f"[warn] {name}: servers() failed: {type(exc).__name__}: {exc}")
                else:
                    time.sleep(2)
        if nodes is None:
            continue
        if per_source > 0:
            nodes = nodes[:per_source]
        for key, title in nodes:
            items.append((str(name), provider, str(title), str(key)))
    return items


def short_for(source):
    return SHORT_BY_SOURCE.get(str(source), "??")


def place_for(source, title, key):
    signature = f"{title} {key} {source}".lower()
    if source == "anonvpn":
        return COUNTRY_BY_CODE.get(str(title).strip()[:2].upper(), "Другое")
    if source == "browsec" and "lv" in signature:
        return "Латвия"
    for needles, place in PLACE_RULES:
        if any(needle in signature for needle in needles):
            return place
    return "Другое"


def _rank(rec):
    ping = rec.get("ping_ms")
    return (SOURCE_PRIORITY.get(rec["source"], 99),
            float("inf") if ping is None else ping)


def dedupe_servers(servers):
    """Схлопывает адреса scheme+host+port, сохраняя все источники."""
    by_address = {}
    result = []
    for rec in servers:
        if not rec.get("host"):
            result.append(rec)
            continue
        address = (rec.get("scheme"), rec["host"], rec.get("port"))
        current = by_address.get(address)
        if current is None:
            current = dict(rec)
            current["sources"] = list(rec.get("sources") or [rec["source"]])
            by_address[address] = current
            result.append(current)
            continue
        for source in rec.get("sources") or [rec["source"]]:
            if source not in current["sources"]:
                current["sources"].append(source)
        if _rank(rec) < _rank(current):
            current.update({key: value for key, value in rec.items()
                            if key != "sources"})
    for rec in result:
        rec["sources"] = sorted(set(rec.get("sources") or [rec["source"]]))
    return result


def build_places(servers):
    """Лучший ok-узел на каждую пару place+short."""
    groups = {}
    for rec in servers:
        if rec.get("status") == "ok":
            groups.setdefault((rec["place"], rec["short"]), []).append(rec)
    result = {}
    for (place, short), members in groups.items():
        best = min(members, key=lambda r: (_rank(r)[1], r["id"]))
        total = sum(1 for r in servers
                    if r["place"] == place and r["short"] == short)
        result[f"{place}|{short}"] = {
            "place": place,
            "short": short,
            "source": best["source"],
            "best_id": best["id"],
            "host": best["host"],
            "port": best["port"],
            "scheme": best["scheme"],
            "ping_ms": best["ping_ms"],
            "alive": len(members),
            "total": total,
        }
    return {"groups": result}


def check_item(item, baseline_ip):
    source, provider, title, key = item
    creds = []
    place = place_for(source, title, key)
    short = short_for(source)
    record = {
        "id": f"{source}:{key}",
        "source": source,
        "key": key,
        "title": str(title),
        "place": place,
        "short": short,
        "label": f"{place} · {short}",
        "sources": [source],
        "scheme": "http",
        "host": "",
        "port": 0,
        "needs_auth": False,
        "exit_ip": "",
        "ping_ms": None,
        "status": "fail",
        "error": "",
        "verified_by": "curl",
        "checked_at": _iso_now(),
    }
    deadline = time.monotonic() + NODE_TIMEOUT
    try:
        session = None
        for attempt in range(2):
            try:
                session = provider.get(key)
                break
            except providers.ProviderError as exc:
                if source != "bunny":
                    raise
                if attempt == 0:
                    time.sleep(3)
                    continue
                record["status"] = "no-session"
                record["error"] = sanitize(f"ProviderError: {exc}", creds)
                return record
        if not isinstance(session, dict) or not session.get("host"):
            raise RuntimeError("провайдер не вернул сессию")
        user = session.get("username") or ""
        password = session.get("password") or ""
        creds = [user, password]
        record.update({
            "scheme": str(session.get("scheme") or "http").lower(),
            "host": str(session["host"]),
            "port": int(session["port"]),
            "needs_auth": bool(user or password),
        })
        try:
            exit_ip, ping_ms = probe_node(session, deadline)
        except RuntimeError as exc:
            if "код возврата 28" not in str(exc):
                raise
            time.sleep(2)
            exit_ip, ping_ms = probe_node(session, time.monotonic() + 10)
        record["exit_ip"] = exit_ip
        record["ping_ms"] = ping_ms
        if baseline_ip and exit_ip == baseline_ip:
            record["status"] = "leak"
            record["error"] = "выходной IP совпадает с прямым"
        else:
            record["status"] = "ok"
    except Exception as exc:
        record["error"] = sanitize(f"{type(exc).__name__}: {exc}", creds)
    return record


def _check_serial(item, baseline_ip, pause):
    result = check_item(item, baseline_ip)
    if pause > 0:
        time.sleep(pause)
    return result


def _run_source(source, source_items, baseline_ip, concurrency, pause):
    results = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, concurrency)) as pool:
        futures = [pool.submit(_check_serial, item, baseline_ip, pause)
                   for item in source_items]
        for future in concurrent.futures.as_completed(futures):
            results.append(future.result())
    return results


def build_summary(servers):
    summary = {}
    for rec in servers:
        entry = summary.setdefault(
            rec["source"], {"total": 0, "alive": 0, "no_session": 0,
                            "median_ms": None, "_pings": []})
        entry["total"] += 1
        if rec["status"] == "ok":
            entry["alive"] += 1
            entry["_pings"].append(rec["ping_ms"])
        elif rec["status"] == "no-session":
            entry["no_session"] += 1
    for entry in summary.values():
        pings = entry.pop("_pings")
        entry["median_ms"] = int(round(statistics.median(pings))) if pings else None
    return summary


def print_report(servers, summary):
    print(f"{'источник':<10} | {'узел':<28} | {'статус':<10} | {'мс':>6} | exit_ip")
    print("-" * 82)
    for rec in servers:
        ping = "-" if rec["ping_ms"] is None else str(rec["ping_ms"])
        print(f"{rec['source']:<10} | {rec['key']:<28.28} | "
              f"{rec['status']:<10} | {ping:>6} | {rec['exit_ip']}")
    print()
    for source, entry in summary.items():
        median = "-" if entry["median_ms"] is None else entry["median_ms"]
        print(f"{source}: total={entry['total']} alive={entry['alive']} "
              f"no_session={entry['no_session']} median={median}")


def main(argv=None):
    base = r"D:/Programs/NuVpnPogodiPC/dist/config"
    parser = argparse.ArgumentParser(description="Сборка каталога VPN-серверов")
    parser.add_argument("--config", default=base + "/settings.json")
    parser.add_argument("--out", default=None)
    parser.add_argument("--workers", type=int, default=8)
    parser.add_argument("--source-workers", action="append", default=[],
                        metavar="SOURCE=K", help="перекрыть параллельность источника")
    parser.add_argument("--per-source", type=int, default=8,
                        help="узлов на источник, 0 = все")
    args = parser.parse_args(argv)

    source_concurrency = dict(SOURCE_CONCURRENCY)
    for spec in args.source_workers:
        name, sep, value = spec.partition("=")
        if not sep or not name or not value.isdigit():
            parser.error(f"--source-workers: ожидается SOURCE=K, получено {spec!r}")
        source_concurrency[name] = int(value)

    out_path = args.out or str(
        pathlib.Path(__file__).resolve().parent / "servers.json")
    install_id = _read_text(base + "/install_id.txt").strip()
    try:
        settings = json.loads(_read_text(args.config, "{}"))
    except json.JSONDecodeError as exc:
        print(f"ошибка чтения {args.config}: {exc}")
        return 1

    registry, _settings = providers.build_registry(settings, install_id, print)
    items = collect_servers(registry, args.per_source)
    print(f"узлов к проверке: {len(items)}")

    baseline_ip = direct_ip()
    print(f"baseline_ip: {baseline_ip or 'не получен (проверка утечки пропущена)'}")

    servers = []
    groups = {}
    for item in items:
        groups.setdefault(item[0], []).append(item)
    if groups:
        with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, len(groups))) as pool:
            futures = [
                pool.submit(_run_source, source, source_items, baseline_ip,
                            source_concurrency.get(source, args.workers),
                            SOURCE_PAUSE_SEC.get(source, 0))
                for source, source_items in groups.items()]
            for future in concurrent.futures.as_completed(futures):
                servers.extend(future.result())
    servers = dedupe_servers(servers)
    servers.sort(key=lambda r: (r["source"], r["id"]))

    summary = build_summary(servers)
    payload = {
        "version": 1,
        "built_at": _iso_now(),
        "ttl_seconds": 1800,
        "baseline_ip": baseline_ip or "",
        "summary": summary,
        "places": build_places(servers),
        "servers": servers,
    }
    with open(out_path, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, ensure_ascii=False, indent=2)

    print_report(servers, summary)
    print("ready")
    print(out_path)
    return 0


if __name__ == "__main__":
    sys.exit(main())
