"""Real loopback HTTP + official MCP client; synthetic identities, no device or internet."""
import asyncio
import json
import socket
import threading
import time

import httpx
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client
import uvicorn

from kotsafe_mcp.server import create_server


def test_socket_sdk_device_operation_and_live_revocation(env):
    _, app = create_server(env.config, env.store)
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=0,
                            log_level="critical", access_log=False, proxy_headers=False))
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(16)
        port = listener.getsockname()[1]
        thread = threading.Thread(target=server.run, kwargs={"sockets": [listener]}, daemon=True)
        thread.start()
        try:
            deadline = time.monotonic() + 5
            while not server.started and thread.is_alive() and time.monotonic() < deadline:
                time.sleep(0.02)
            assert server.started, "Loopback pilot server did not start"

            async def scenario():
                base = f"http://127.0.0.1:{port}"
                host = {"Host": "mcp.example.test"}
                async with httpx.AsyncClient(base_url=base, headers=host, trust_env=False) as device:
                    assert (await device.post("/mcp", json={})).status_code == 401
                    pair = env.store.pair("alice", "Synthetic socket device", {"status"})
                    enrolled = await device.post("/agent/enroll", json={"code": pair["pairing_code"]},
                        headers={"Authorization": "Bearer " + env.firebase_token()})
                    assert enrolled.status_code == 200
                    credentials = enrolled.json()
                    device.headers["Authorization"] = "Bearer " + credentials["device_token"]
                    poll = {"permissions": ["status"], "supported_actions": ["get_device_status"]}
                    assert (await device.post("/agent/poll", json=poll)).status_code == 200
                    async with httpx.AsyncClient(headers={**host, "Authorization": "Bearer " + env.token()},
                                                 trust_env=False) as transport:
                        async with streamable_http_client(base + "/mcp", http_client=transport) as (read, write, _):
                            async with ClientSession(read, write) as session:
                                await session.initialize()
                                tools = await session.list_tools()
                                assert "get_device_status" in {tool.name for tool in tools.tools}
                                listing = await session.call_tool("list_devices", {})
                                assert not listing.isError
                                assert credentials["device_id"] in json.dumps(listing.model_dump())
                                operation = await session.call_tool("get_device_status", {
                                    "device_id": credentials["device_id"], "request_id": "socket-pilot-status-001"})
                                assert not operation.isError
                                result = operation.structuredContent or json.loads(operation.content[0].text)
                                operation_id = result["operation_id"]
                                delivered = await device.post("/agent/poll", json=poll)
                                assert delivered.json()["command"]["operation_id"] == operation_id
                                uploaded = await device.post("/agent/result", json={"operation_id": operation_id,
                                    "status": "SUCCEEDED", "data": {"vpn_capture_active": False}})
                                assert uploaded.status_code == 200
                                completed = await session.call_tool("get_operation", {"operation_id": operation_id})
                                assert not completed.isError
                                data = completed.structuredContent or json.loads(completed.content[0].text)
                                assert data["status"] == "SUCCEEDED"
                                assert data["data"]["vpn_capture_active"] is False
                    # The same credential is rejected immediately after a local owner disable.
                    env.store.set_owner("alice", False)
                    assert (await device.post("/agent/poll", json=poll)).status_code == 403
                    denied = await device.post("/mcp", json={},
                        headers={"Authorization": "Bearer " + env.token()})
                    assert denied.status_code == 401
            asyncio.run(scenario())
        finally:
            server.should_exit = True
            thread.join(timeout=5)
            assert not thread.is_alive(), "Loopback pilot server did not stop cleanly"
