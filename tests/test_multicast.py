"""组播订阅清单与逐组试投的测试。

分两层：
- API 层：真实 UDP 组播 socket + TestClient，验证清单校验、实测收发；
- 管理器层：在测试进程自己的事件循环里直接驱动，用受控注入的报文
  验证「发包时订阅」「撤销」「迟到不可认领」等时序规则。
"""
from __future__ import annotations

import asyncio
import socket
import struct
import threading
import time
import uuid

import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.multicast import (
    IP_MULTICAST_ALL,
    IP_PKTINFO,
    MulticastManager,
    SubscriptionUpdate,
    normalize_group,
)
from app.packets import parse_packet


@pytest.fixture()
def client():
    with TestClient(app) as c:
        yield c


def put_groups(client, groups):
    return client.put("/subscriptions", json={"groups": groups})


# ---------------------------------------------------------------- API 层


class TestSubscriptionApi:
    def test_default_is_empty(self, client):
        body = client.get("/subscriptions").json()
        assert body["groups"] == [] and body["count"] == 0
        assert body["max_groups"] == 4
        assert body["port"] == 9998

    def test_replace_whole_list(self, client):
        r = put_groups(client, ["239.0.1.10", "239.0.2.10"])
        assert r.status_code == 200
        assert r.json()["groups"] == ["239.0.1.10", "239.0.2.10"]
        # 整份替换：只保留本次提交的组
        r = put_groups(client, ["239.0.3.10"])
        assert r.json()["groups"] == ["239.0.3.10"]
        assert client.get("/subscriptions").json()["groups"] == ["239.0.3.10"]

    def test_clear(self, client):
        put_groups(client, ["239.0.1.10"])
        assert client.delete("/subscriptions").json()["groups"] == []
        assert put_groups(client, []).json()["groups"] == []

    def test_accepts_bare_list(self, client):
        r = client.put("/subscriptions", json=["239.0.1.10"])
        assert r.status_code == 200, r.text
        assert r.json()["groups"] == ["239.0.1.10"]

    @pytest.mark.parametrize(
        "bad",
        [
            ["239.0.1.10", "239.0.1.11", "239.0.1.12", "239.0.1.13", "239.0.1.14"],
            ["10.0.0.1"],
            ["224.0.0.1"],
            ["239.0.0.0/8"],
            ["::1"],
            ["not-an-ip"],
            ["239.0.1.10", "239.0.1.10"],
            [""],
        ],
    )
    def test_invalid_list_keeps_original(self, client, bad):
        put_groups(client, ["239.0.9.9"])
        r = put_groups(client, bad)
        assert r.status_code == 422, r.text
        assert client.get("/subscriptions").json()["groups"] == ["239.0.9.9"]

    def test_join_failure_keeps_original_list(self, client, monkeypatch):
        put_groups(client, ["239.0.9.9"])
        manager: MulticastManager = app.state.multicast

        real_join = manager._join

        def flaky_join(group):
            if group == "239.0.4.4":
                raise OSError(99, "Cannot assign requested address")
            return real_join(group)

        monkeypatch.setattr(manager, "_join", flaky_join)
        r = put_groups(client, ["239.0.5.5", "239.0.4.4"])
        assert r.status_code == 409
        detail = r.json()["detail"]
        assert detail["failed_group"] == "239.0.4.4"
        # 原清单继续有效，本次新增已回滚
        assert client.get("/subscriptions").json()["groups"] == ["239.0.9.9"]
        assert manager.groups == ["239.0.9.9"]

    def test_joined_group_receives_real_multicast_packet(self, client):
        group = "239.0.7.7"
        assert put_groups(client, [group]).status_code == 200
        r = client.post("/test-send", json={"group": group, "test_id": "t-real-1"})
        assert r.status_code == 200, r.text
        body = r.json()
        assert body["status"] == "ok" and body["matched"] is True
        assert body["received_group"] == group
        assert body["received_id"] == "t-real-1"
        assert body["subscribed_at_send"] is True
        assert body["waited_ms"] < 1000

    def test_unsubscribed_group_is_still_actually_sent(self, client):
        """未订阅的组也照发；用独立 socket 同端口旁听确认报文真的上线。"""
        group = "239.0.7.8"
        listener = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            listener.bind(("0.0.0.0", 9998))
            listener.setsockopt(
                socket.IPPROTO_IP,
                socket.IP_ADD_MEMBERSHIP,
                struct.pack("=4s4s", socket.inet_aton(group), socket.inet_aton("0.0.0.0")),
            )
            listener.settimeout(2.0)
            assert put_groups(client, []).status_code == 200
            r = client.post("/test-send", json={"group": group, "test_id": "t-unsub-1"})
            assert r.status_code == 200, r.text
            body = r.json()
            assert body["status"] == "timeout"
            assert body["matched"] is False
            assert body["subscribed_at_send"] is False
            assert body["received_group"] is None and body["received_id"] is None
            assert 1000 <= body["waited_ms"] < 1500

            data, _ = listener.recvfrom(65535)
            pkt = parse_packet(data)
            assert pkt is not None
            assert b"t-unsub-1" in data
        finally:
            listener.close()

    def test_subscribe_after_send_does_not_claim(self, client):
        """发包时未订阅：中途补订阅也不能让本次请求成功。"""
        group = "239.0.7.9"
        result: dict = {}

        def worker():
            result["body"] = client.post(
                "/test-send", json={"group": group, "test_id": "t-late-join"}
            ).json()

        t = threading.Thread(target=worker)
        t.start()
        time.sleep(0.25)
        assert put_groups(client, [group]).status_code == 200
        t.join()
        body = result["body"]
        assert body["status"] == "timeout"
        assert body["subscribed_at_send"] is False
        assert body["received_group"] is None and body["received_id"] is None

    def test_removal_while_waiting_returns_revoked(self, client):
        group, other = "239.0.8.1", "239.0.8.2"
        put_groups(client, [group, other])
        result: dict = {}

        def worker():
            result["body"] = client.post(
                "/test-send", json={"group": group, "test_id": "t-revoke"}
            ).json()

        # 先屏蔽发送，制造「正在等待」的窗口
        manager: MulticastManager = app.state.multicast
        sent = []
        real_send = manager._send_packet
        manager._send_packet = lambda g, p: sent.append((g, p))  # type: ignore[method-assign]
        try:
            t = threading.Thread(target=worker)
            t.start()
            time.sleep(0.2)
            # 只退订该组；另一个组仍在清单中
            r = put_groups(client, [other])
            assert r.status_code == 200
            t.join()
        finally:
            manager._send_packet = real_send  # type: ignore[method-assign]

        body = result["body"]
        assert body["status"] == "revoked"
        assert body["matched"] is False
        assert "订阅已撤销" in body["message"]
        assert body["waited_ms"] < 900
        assert sent and sent[0][0] == group

    def test_duplicate_test_id_is_rejected(self, client):
        group = "239.0.8.3"
        put_groups(client, [group])
        assert client.post("/test-send", json={"group": group, "test_id": "dup"}).status_code == 200
        r = client.post("/test-send", json={"group": group, "test_id": "dup"})
        assert r.status_code == 409

    def test_test_send_validation(self, client):
        assert client.post("/test-send", json={"group": "10.1.1.1"}).status_code == 422
        assert client.post("/test-send", json={"group": "239.1.1.1", "test_id": "x" * 200}).status_code == 422
        assert client.post("/test-send", json={}).status_code == 422
        # 容忍多余字段（便于值班脚本复用），目标组仍会被严格校验
        assert client.post("/test-send", json={"group": "10.1.1.1", "extra": 1}).status_code == 422
        assert client.post("/test-send", json={"target_group": "10.1.1.1"}).status_code == 422


class TestGroupValidation:
    def test_normalize(self):
        assert normalize_group(" 239.1.2.3 ") == "239.1.2.3"
        assert normalize_group("239.255.255.255") == "239.255.255.255"
        with pytest.raises(ValueError):
            normalize_group("238.1.1.1")

    def test_model_rejects_too_many(self):
        with pytest.raises(ValueError):
            SubscriptionUpdate(groups=["239.0.0.1"] * 5)


# ---------------------------------------------------------------- 管理器层


def make_manager(port: int = 0, wait_seconds: float = 0.3) -> MulticastManager:
    # port=0 由内核挑空闲端口，避免与其他用例互相干扰
    return MulticastManager(port=port, wait_seconds=wait_seconds, ttl=1)


def test_manager_uses_dedicated_port():
    assert MulticastManager().port == 9998


def test_revoked_id_cannot_be_claimed_after_rejoin():
    """退订导致撤销后，重新加入该组也不能认领这次迟到的报文。"""

    async def scenario():
        manager = make_manager(wait_seconds=0.4)
        await manager.start()
        try:
            g1, g2 = "239.0.9.1", "239.0.9.2"
            manager.apply([g1])
            sent = []
            manager._send_packet = lambda g, p: sent.append(p)  # type: ignore[method-assign]

            task = asyncio.create_task(manager.test_send(g1, "late-id"))
            await asyncio.sleep(0.05)
            manager.apply([g2])  # 退订 g1 → 本次撤销
            result = await task
            assert result.status == "revoked"

            wire = sent[0]
            pkt = parse_packet(wire)
            assert pkt is not None
            before = manager.state()["stats"]["late"]

            # 重新加入 g1 后，把这次迟到的报文注入
            manager.apply([g1, g2])
            manager._handle(pkt_bytes_for(wire, pkt), g1, ("127.0.0.1", 1234))
            stats = manager.state()["stats"]
            assert stats["late"] == before + 1
            assert stats["matched"] == 0
        finally:
            await manager.stop()

    asyncio.run(scenario())


def pkt_bytes_for(wire: bytes, _pkt) -> bytes:  # noqa: ANN001
    return wire


def test_still_subscribed_group_completes_original_send():
    """退订一个组只撤销它的等待请求；仍在清单中的组继续完成试投。"""

    async def scenario():
        manager = make_manager(wait_seconds=0.5)
        await manager.start()
        try:
            g1, g2 = "239.0.10.1", "239.0.10.2"
            manager.apply([g1, g2])
            sent: dict[str, bytes] = {}
            manager._send_packet = lambda g, p: sent.__setitem__(g, p)  # type: ignore[method-assign]

            t1 = asyncio.create_task(manager.test_send(g1, "id-1"))
            t2 = asyncio.create_task(manager.test_send(g2, "id-2"))
            await asyncio.sleep(0.05)
            manager.apply([g2])  # 只退订 g1

            r1 = await t1
            assert r1.status == "revoked"

            # g2 的报文字面到达——目标组与编号相符，应完成
            pkt = parse_packet(sent[g2])
            manager._handle(sent[g2], g2, ("127.0.0.1", 1))
            r2 = await asyncio.wait_for(t2, 1.0)
            assert r2.status == "ok"
            assert r2.received_group == g2 and r2.received_id == "id-2"
            assert pkt is not None
        finally:
            await manager.stop()

    asyncio.run(scenario())


def test_packet_for_other_group_is_not_matched():
    async def scenario():
        manager = make_manager(wait_seconds=0.3)
        await manager.start()
        try:
            g1, g2 = "239.0.11.1", "239.0.11.2"
            manager.apply([g1, g2])
            sent = {}
            manager._send_packet = lambda g, p: sent.__setitem__(g, p)  # type: ignore[method-assign]
            task = asyncio.create_task(manager.test_send(g1, "id-g"))
            await asyncio.sleep(0.05)
            # 同一编号但目标组是 g2：不匹配
            manager._handle(sent[g1], g2, ("127.0.0.1", 1))
            result = await task
            assert result.status == "timeout"
            assert result.matched is False
        finally:
            await manager.stop()

    asyncio.run(scenario())


def test_unsubscribed_send_times_out_after_one_second():
    async def scenario():
        manager = make_manager(port=0, wait_seconds=1.0)
        await manager.start()
        try:
            manager.apply([])
            started = time.monotonic()
            result = await manager.test_send("239.0.12.1", "id-timeout")
            elapsed = time.monotonic() - started
            assert result.status == "timeout"
            assert 0.95 <= elapsed < 1.6
            assert result.received_group is None and result.received_id is None
        finally:
            await manager.stop()

    asyncio.run(scenario())


def test_late_packet_without_waiter_is_ignored():
    async def scenario():
        manager = make_manager(port=0, wait_seconds=0.2)
        await manager.start()
        try:
            group = "239.0.13.1"
            manager.apply([group])
            sent = {}
            manager._send_packet = lambda g, p: sent.__setitem__(g, p)  # type: ignore[method-assign]
            result = await manager.test_send(group, "id-late")
            assert result.status == "timeout"
            before = manager.state()["stats"]["late"]
            manager._handle(sent[group], group, ("127.0.0.1", 1))
            stats = manager.state()["stats"]
            assert stats["late"] == before + 1
            assert stats["matched"] == 0
        finally:
            await manager.stop()

    asyncio.run(scenario())
