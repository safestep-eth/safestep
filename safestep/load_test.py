import json
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor

BASE_URL = "http://127.0.0.1:5000"
TOTAL_REQUESTS = 60
WORKERS = 15


def hit_get_alerts(_):
    start = time.perf_counter()
    with urllib.request.urlopen(f"{BASE_URL}/api/alerts", timeout=5) as resp:
        resp.read()
        status = resp.status
    return status, (time.perf_counter() - start) * 1000


def hit_verify_sms(_):
    payload = json.dumps({
        "message": "URGENT: Your account is blocked! Click http://fake-telebirr-bonus.com and enter your PIN."
    }).encode("utf-8")
    req = urllib.request.Request(
        f"{BASE_URL}/api/verify-sms",
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    start = time.perf_counter()
    with urllib.request.urlopen(req, timeout=5) as resp:
        resp.read()
        status = resp.status
    return status, (time.perf_counter() - start) * 1000


def run_suite(name, fn):
    t0 = time.perf_counter()
    with ThreadPoolExecutor(max_workers=WORKERS) as pool:
        results = list(pool.map(fn, range(TOTAL_REQUESTS)))
    elapsed = time.perf_counter() - t0
    times_ms = [r[1] for r in results]
    ok_count = sum(1 for r in results if r[0] == 200)
    print(
        f"[{name}] {ok_count}/{TOTAL_REQUESTS} OK in {elapsed:.2f}s | "
        f"avg: {sum(times_ms)/len(times_ms):.1f} ms | max: {max(times_ms):.1f} ms"
    )


if __name__ == "__main__":
    run_suite("GET /api/alerts", hit_get_alerts)
    run_suite("POST /api/verify-sms", hit_verify_sms)