# Copyright 2026 The f0_hpot Authors
# SPDX-License-Identifier: Apache-2.0
"""Only consume the ephemeral, generated config supplied by client-matrix.mjs."""
import asyncio
import json
import re
import sqlite3
import sys

from kubernetes import client, config
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client


async def main():
    data = json.load(sys.stdin)
    kube = data["config"]
    server = kube["clusters"][0]["cluster"]["server"]
    if not re.fullmatch(r"http://127[.]0[.]0[.]1:[0-9]+/[a-z0-9]+/mcp", data["url"]):
        raise ValueError("expected local MCP fixture")
    if not re.fullmatch(r"https://127[.]0[.]0[.]1:[0-9]+/[a-z0-9]+/kube", server):
        raise ValueError("expected local Kubernetes fixture")
    if kube["users"] != [{"name": "reader", "user": {"token": kube["users"][0]["user"]["token"]}}] or \
            kube["clusters"] != [{"name": "inventory", "cluster": {"server": server}}]:
        raise ValueError("unexpected client configuration")
    async with streamable_http_client(data["url"]) as (read, write, *_):
        async with ClientSession(read, write) as session:
            await session.initialize()
            tools = await session.list_tools()
            assert [t.name for t in tools.tools] == ["inventory_status"]
            reply = await session.call_tool("inventory_status", {})
            assert reply.content[0].text == "Inventory unavailable"

    cfg = client.Configuration()
    config.load_kube_config_from_dict(data["config"], client_configuration=cfg, persist_config=False)
    assert cfg.host.startswith("https://127.0.0.1:")
    cfg.ssl_ca_cert = data["ca"]
    cfg.proxy = None
    with client.ApiClient(cfg) as api:
        try:
            client.VersionApi(api).get_code(_request_timeout=4)
        except client.exceptions.ApiException as err:
            assert err.status == 401
        else:
            raise AssertionError("the simulator should refuse access")

    db = sqlite3.connect(":memory:")
    db.execute("CREATE VIRTUAL TABLE docs USING fts5(content)")
    db.executemany("INSERT INTO docs VALUES (?)", [(data["doc"],), ("Facilities list",)])
    rows = db.execute("SELECT content FROM docs WHERE docs MATCH 'inventory'").fetchall()
    assert rows == [(data["doc"],)]
    db.close()


if __name__ == "__main__":
    asyncio.run(main())
