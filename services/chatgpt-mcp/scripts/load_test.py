"""Synthetic, in-process authenticated protocol test; never contacts production or an exit node."""
import argparse
import asyncio
import json
import logging
import resource
import statistics
import tempfile
import time

from cryptography.hazmat.primitives.asymmetric import rsa
import httpx
import jwt
from kotsafe_mcp.config import Config
from kotsafe_mcp.server import create_server
from kotsafe_mcp.store import Store


async def run(users, requests, concurrency):
    logging.disable(logging.CRITICAL)
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(key.public_key())); jwk["kid"] = "synthetic"
    with tempfile.TemporaryDirectory(prefix="kotsafe-mcp-load-") as directory:
        config = Config("https://load.example.test", "https://auth.example.test", {"keys": [jwk]},
                        frozenset({"synthetic"}), directory + "/state.sqlite3", "kotsafe-test", {"keys": [jwk]})
        store = Store(config.database)
        tokens = []
        for i in range(users):
            subject = f"synthetic-{i}"
            store.set_owner(subject, True, "firebase-" + subject)
            pair = store.pair(subject, "Synthetic phone", {"status"})
            device = store.enroll(pair["pairing_code"], "firebase-" + subject)
            store.poll(device["device_id"], ["status"], ["get_device_status"])
            tokens.append(jwt.encode(dict(iss=config.issuer, aud=config.resource, sub=subject,
                iat=int(time.time()), exp=int(time.time()) + 600, jti=subject,
                azp="synthetic", scope="kotsafe:status"), key, algorithm="RS256", headers={"kid": "synthetic"}))
        _, app = create_server(config, store)
        timings, outcomes = [], {}
        semaphore = asyncio.Semaphore(concurrency)
        async with app.app.router.lifespan_context(app.app):
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=config.origin) as client:
                async def request(i):
                    async with semaphore:
                        start = time.perf_counter()
                        response = await client.post("/mcp", headers={"Authorization": "Bearer " + tokens[i % users],
                            "Accept": "application/json, text/event-stream", "MCP-Protocol-Version": "2025-11-25"},
                            json={"jsonrpc": "2.0", "id": i, "method": "tools/call", "params": {"name": "list_devices", "arguments": {}}})
                        timings.append((time.perf_counter() - start) * 1000)
                        result = response.json()
                        outcome = "ok" if response.status_code == 200 and not result.get("error") and not result.get("result", {}).get("isError") else "rejected"
                        outcomes[outcome] = outcomes.get(outcome, 0) + 1
                started = time.perf_counter()
                await asyncio.gather(*(request(i) for i in range(requests)))
                elapsed = time.perf_counter() - started
        store.close()
        timings.sort()
        print(json.dumps({"synthetic_only": True, "users": users, "requests": requests,
            "concurrency": concurrency, "outcomes": outcomes, "seconds": round(elapsed, 3),
            "requests_per_second": round(requests / elapsed, 1), "median_ms": round(statistics.median(timings), 2),
            "p95_ms": round(timings[min(len(timings)-1, int(len(timings)*0.95))], 2),
            "process_peak_rss_MiB_linux": round(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024, 1),
            "limitations": "No network/TLS/Android/real relay contention; not a production capacity guarantee"}, indent=2))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--users", type=int, default=20)
    parser.add_argument("--requests", type=int, default=400)
    parser.add_argument("--concurrency", type=int, default=8)
    args = parser.parse_args()
    if not (1 <= args.users <= 100 and 1 <= args.requests <= 2000 and 1 <= args.concurrency <= 16):
        parser.error("Use users 1–100, requests 1–2000 and concurrency 1–16")
    asyncio.run(run(args.users, args.requests, args.concurrency))
