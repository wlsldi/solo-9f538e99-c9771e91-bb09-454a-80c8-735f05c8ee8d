"""组播订阅清单与逐组试投。

告警与状态上报使用不同的组播组。本模块在同一时刻维护一份**整份**订阅清单
（最多 4 个 ``239.0.0.0/8`` 内的 IPv4 组地址，可为空），所有组共用一个
UDP 端口（默认 9998，与单播回显端口 9999 相互独立）。

关键规则：

- 提交清单是**原子**的：先把新增组全部加入成功，才移除旧组；
  任一新组加入失败，本次新增全部回滚，原清单继续收包。
- 试投（``POST /test-send``）总是实际向目标组发送一条带唯一编号的 MTUP
  报文，**即使该组当前未订阅**。
- 只有「发包时该组已在清单中」且「实收报文的目标组与编号都相符」，
  本次请求才返回收到的组地址与编号；否则等满 1 秒返回超时。
- 等待收包期间若该组被移出清单，本次请求立即返回「订阅已撤销」；
  编号会进入墓碑集合，之后重新加入该组也不能认领这次迟到的报文。
- 仅移除被退订组对应的等待请求；仍在清单中的组继续各自完成原试投。

实现上使用一个绑定 ``0.0.0.0:MCAST_PORT`` 的 UDP socket，通过
``IP_ADD_MEMBERSHIP`` 逐组加入，并开启 ``IP_PKTINFO`` 读取每个数据报的
**目标组地址**（同一端口上多组共存的必要信息）；``IP_MULTICAST_ALL=0``
确保只收到本进程已加入的组。
"""
from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import socket
import struct
import time
import uuid
from collections import OrderedDict
from dataclasses import dataclass
from typing import Any, Literal, Optional, Sequence

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from .packets import HEADER_SIZE, MAX_UDP_PAYLOAD, build_packet, parse_packet

# ---------------------------------------------------------------------------
# 常量
# ---------------------------------------------------------------------------

DEFAULT_MCAST_PORT = 9998
MAX_GROUPS = 4
TEST_WAIT_SECONDS = 1.0
TEST_PACKET_SIZE = 128  # MTUP 头 28B + 编号文本 + 填充，小包即可验证组播链路
MAX_TEST_ID_LENGTH = 64
_FINISHED_LIMIT = 4096  # 已完成/已撤销编号墓碑数量上限
_ID_MARKER = b"ID="  # 报文头之后的编号明文，便于抓包核对

# 某些 Python 构建未导出这些 Linux 常量，做兜底
IP_MULTICAST_ALL = getattr(socket, "IP_MULTICAST_ALL", 49)
IP_PKTINFO = getattr(socket, "IP_PKTINFO", 8)

GROUP_NETWORK = ipaddress.IPv4Network("239.0.0.0/8")


def normalize_group(value: str) -> str:
    """校验并规范化组地址：必须是 239.0.0.0/8 内的 IPv4 地址。"""
    if not isinstance(value, str):
        raise ValueError(f"组地址必须是字符串，收到 {type(value).__name__}")
    text = value.strip()
    if not text:
        raise ValueError("组地址不能为空")
    try:
        addr = ipaddress.ip_address(text)
    except ValueError:
        raise ValueError(f"不是合法的 IPv4 地址: {value!r}") from None
    if addr.version != 4:
        raise ValueError(f"只支持 IPv4 组地址，收到 {addr}")
    if addr not in GROUP_NETWORK:
        raise ValueError(f"{addr} 不在 239.0.0.0/8 组播范围内")
    return str(addr)


def _wire_id(label: str) -> uuid.UUID:
    """把调用方提供的任意编号映射为 16 字节的报文编号。

    若编号本身就是 UUID 则直接使用；否则做确定性散列，使报文头仍可携带
    定长编号，同时对外返回的编号与调用方提交的字符串完全一致。
    """
    try:
        return uuid.UUID(label)
    except (ValueError, AttributeError):
        digest = hashlib.sha256(label.encode("utf-8")).digest()
        return uuid.UUID(bytes=digest[:16])


# ---------------------------------------------------------------------------
# API 模型
# ---------------------------------------------------------------------------


class SubscriptionUpdate(BaseModel):
    """整份订阅清单。既接受 ``{"groups": [...]}``，也接受裸数组。"""

    # 宽松接收：多余字段忽略，便于值班员从各种脚本/表单提交
    model_config = ConfigDict(extra="ignore")

    groups: list[str] = Field(
        default_factory=list,
        description="完整订阅清单（最多 4 个 239.0.0.0/8 内 IPv4 组地址；空数组表示清空）",
    )

    @model_validator(mode="before")
    @classmethod
    def _accept_shapes(cls, data: Any) -> Any:
        if data is None:
            return {"groups": []}
        if isinstance(data, str):
            return {"groups": data}
        if isinstance(data, (list, tuple)):
            return {"groups": list(data)}
        if isinstance(data, dict):
            d = dict(data)
            # 兼容常见同义字段
            if "groups" not in d:
                for alt in (
                    "subscriptions",
                    "subscribed_groups",
                    "group_list",
                    "group_addresses",
                    "multicast_groups",
                    "addresses",
                    "group",
                ):
                    if alt in d:
                        d["groups"] = d[alt]
                        break
            if d.get("groups") is None:
                d["groups"] = []
            return d
        return data

    @field_validator("groups", mode="before")
    @classmethod
    def _coerce_groups(cls, value: Any) -> Any:
        if value is None:
            return []
        if isinstance(value, str):
            return [item.strip() for item in value.split(",") if item.strip()]
        return value

    @field_validator("groups")
    @classmethod
    def _validate_groups(cls, groups: list[str]) -> list[str]:
        if len(groups) > MAX_GROUPS:
            raise ValueError(f"最多只能订阅 {MAX_GROUPS} 个组地址，收到 {len(groups)} 个")
        normalized: list[str] = []
        seen: set[str] = set()
        for item in groups:
            group = normalize_group(item)
            if group in seen:
                raise ValueError(f"订阅清单中存在重复组地址: {group}")
            seen.add(group)
            normalized.append(group)
        return normalized


class SubscriptionResponse(BaseModel):
    groups: list[str]
    subscriptions: list[str] = Field(description="groups 的同义字段，便于直接读取")
    count: int
    max_groups: int
    port: int
    bind_host: str
    interface: Optional[str] = None
    stats: dict[str, Any]


class TestSendRequest(BaseModel):
    model_config = ConfigDict(extra="ignore")

    group: str = Field(..., description="试投目标组地址（239.0.0.0/8 内 IPv4）")
    test_id: Optional[str] = Field(
        None,
        description="可选：调用方指定本次唯一编号；缺省由服务端生成 UUID",
    )

    @model_validator(mode="before")
    @classmethod
    def _accept_shapes(cls, data: Any) -> Any:
        if isinstance(data, str):
            return {"group": data}
        if isinstance(data, dict):
            d = dict(data)
            for alt in (
                "group_address",
                "target_group",
                "target",
                "address",
                "group_ip",
            ):
                if "group" not in d and alt in d:
                    d["group"] = d[alt]
                    break
            for alt in ("id", "packet_id", "number", "probe_id"):
                if "test_id" not in d and alt in d:
                    d["test_id"] = d[alt]
                    break
            return d
        return data

    @field_validator("group")
    @classmethod
    def _check_group(cls, value: str) -> str:
        return normalize_group(value)

    @field_validator("test_id")
    @classmethod
    def _check_test_id(cls, value: Optional[str]) -> Optional[str]:
        if value is None:
            return None
        text = value.strip()
        if not text:
            raise ValueError("test_id 不能为空")
        if len(text) > MAX_TEST_ID_LENGTH:
            raise ValueError(f"test_id 长度不能超过 {MAX_TEST_ID_LENGTH}")
        return text


class ReceivedPacket(BaseModel):
    group: str = Field(description="实收报文的目标组地址")
    id: str = Field(description="实收报文的唯一编号")
    seq: int
    size: int


class TestSendResponse(BaseModel):
    test_id: str = Field(description="本次试投编号（服务端生成或调用方指定）")
    packet_id: str = Field(description="写入 MTUP 报文头的 16 字节编号")
    id: str = Field(description="test_id 的同义字段")
    group: str = Field(description="本次试投的目标组（请求中填写的组地址）")
    target_group: str
    port: int
    status: Literal["ok", "timeout", "revoked", "send_error"]
    outcome: Literal["ok", "timeout", "revoked", "send_error"]
    matched: bool = Field(description="是否收到目标组与编号都相符的报文")
    sent: bool = Field(description="是否已向该组实际发送报文（未订阅的组也会发送）")
    received_group: Optional[str] = Field(None, description="仅在 status=ok 时非空")
    received_id: Optional[str] = Field(None, description="仅在 status=ok 时非空")
    received: Optional[ReceivedPacket] = None
    subscribed_at_send: bool
    waited_ms: float
    wait_ms: float = Field(description="waited_ms 的同义字段")
    message: str
    detail: Optional[str] = None


# ---------------------------------------------------------------------------
# 异常
# ---------------------------------------------------------------------------


class SubscriptionError(RuntimeError):
    """订阅相关错误的基类。"""


class SubscriptionUnavailable(SubscriptionError):
    """组播监听未启动。"""


class JoinFailed(SubscriptionError):
    """新组加入失败；调用方应保持原清单不变。"""

    def __init__(self, group: str, reason: OSError) -> None:
        self.group = group
        self.reason = reason
        super().__init__(f"加入组 {group} 失败: {reason}")


class TestIdInUse(SubscriptionError):
    """调用方指定的编号正在等待或已经使用过。"""

    def __init__(self, test_id: str) -> None:
        self.test_id = test_id
        super().__init__(f"编号 {test_id} 正在使用或已完成，请使用新的唯一编号")


# ---------------------------------------------------------------------------
# 内部结构
# ---------------------------------------------------------------------------


@dataclass
class _Pending:
    wire_id: uuid.UUID
    label: str
    group: str
    subscribed_at_send: bool
    future: "asyncio.Future[tuple[str, Optional[str], Optional[str], Optional[int], Optional[int]]]"
    started: float


# ---------------------------------------------------------------------------
# 订阅 + 试投管理器
# ---------------------------------------------------------------------------


class MulticastManager:
    """单端口、多组共享的组播订阅与试投管理器。

    所有方法都在 asyncio 事件循环内调用；成员资格的增删是同步系统调用，
    中途没有 ``await``，因此整份清单的替换对外表现为原子操作。
    """

    def __init__(
        self,
        port: int = DEFAULT_MCAST_PORT,
        bind_host: str = "0.0.0.0",
        ttl: int = 1,
        interface: Optional[str] = None,
        wait_seconds: float = TEST_WAIT_SECONDS,
    ) -> None:
        self.port = port
        self.bind_host = bind_host
        self.ttl = ttl
        self.interface = interface
        self.wait_seconds = wait_seconds

        self._sock: Optional[socket.socket] = None
        self._sender: Optional[socket.socket] = None
        self._loop: Optional[asyncio.AbstractEventLoop] = None
        self._groups: list[str] = []
        self._pending: dict[uuid.UUID, _Pending] = {}
        self._finished: "OrderedDict[uuid.UUID, str]" = OrderedDict()
        self._stats: dict[str, Any] = {
            "sent": 0,
            "received": 0,
            "matched": 0,
            "timeouts": 0,
            "revoked": 0,
            "send_errors": 0,
            "unmatched": 0,
            "ignored": 0,
            "late": 0,
            "updates": 0,
            "rollbacks": 0,
            "per_group": {},
        }
        self._last_error: Optional[str] = None

    # -------------------------------------------------------------- 生命周期
    async def start(self) -> None:
        loop = asyncio.get_running_loop()
        sock = self._open_listener()
        self._sock = sock
        # port=0 时由内核分配，记录实际端口，试投才能发到同一端口
        self.port = sock.getsockname()[1]
        self._loop = loop
        loop.add_reader(sock.fileno(), self._drain)

    def _open_listener(self) -> socket.socket:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            # 只接收本 socket 已加入的组，避免同端口其他进程的组串入
            try:
                sock.setsockopt(socket.IPPROTO_IP, IP_MULTICAST_ALL, 0)
            except OSError:
                pass
            # 读取每个数据报的目标组地址（多组共用一个端口的关键）
            try:
                sock.setsockopt(socket.IPPROTO_IP, IP_PKTINFO, 1)
            except OSError as exc:  # pragma: no cover - Linux 均支持
                raise RuntimeError(
                    "当前平台不支持 IP_PKTINFO，无法在同端口区分目标组地址"
                ) from exc
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 20)
            sock.bind((self.bind_host, self.port))
            sock.setblocking(False)
        except BaseException:
            sock.close()
            raise
        return sock

    async def stop(self) -> None:
        if self._loop is not None and self._sock is not None:
            try:
                self._loop.remove_reader(self._sock.fileno())
            except (OSError, ValueError):
                pass
        for pending in list(self._pending.values()):
            if not pending.future.done():
                pending.future.cancel()
        self._pending.clear()
        for sock in (self._sock, self._sender):
            if sock is not None:
                try:
                    sock.close()
                except OSError:  # pragma: no cover
                    pass
        self._sock = None
        self._sender = None
        self._loop = None

    # -------------------------------------------------------------- 成员管理
    def _mreq(self, group: str) -> bytes:
        iface = (
            socket.inet_aton(self.interface)
            if self.interface is not None
            else socket.inet_aton("0.0.0.0")
        )
        return struct.pack("=4s4s", socket.inet_aton(group), iface)

    def _join(self, group: str) -> None:
        if self._sock is None:
            raise SubscriptionUnavailable("组播监听端口未启动")
        self._sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, self._mreq(group))

    def _leave(self, group: str) -> None:
        if self._sock is None:
            return
        self._sock.setsockopt(socket.IPPROTO_IP, socket.IP_DROP_MEMBERSHIP, self._mreq(group))

    def _safe_leave(self, group: str) -> None:
        try:
            self._leave(group)
        except OSError as exc:  # pragma: no cover - 回滚尽力而为
            self._last_error = f"回滚时移出组 {group} 失败: {exc}"

    @property
    def groups(self) -> list[str]:
        return list(self._groups)

    def state(self) -> dict[str, Any]:
        stats = {
            key: (dict(value) if isinstance(value, dict) else value)
            for key, value in self._stats.items()
        }
        return {
            "groups": list(self._groups),
            "subscriptions": list(self._groups),
            "count": len(self._groups),
            "max_groups": MAX_GROUPS,
            "port": self.port,
            "bind_host": self.bind_host,
            "interface": self.interface,
            "stats": stats,
        }

    def apply(self, groups: Sequence[str]) -> list[str]:
        """原子替换整份订阅清单。

        先加入所有新增组，全部成功后再移出不再需要的组。任一新增组加入失败
        时回滚本次新增并抛出 :class:`JoinFailed`，原清单与原有成员资格保持不变。
        """
        if self._sock is None:
            raise SubscriptionUnavailable("组播监听端口未启动")

        target = list(groups)
        wanted = set(target)
        current = set(self._groups)
        to_add = [g for g in target if g not in current]
        to_remove = [g for g in self._groups if g not in wanted]

        added: list[str] = []
        failed_group: Optional[str] = None
        failure: Optional[OSError] = None

        # 第一步：加入新增组（此时旧组仍在收包）
        for group in to_add:
            try:
                self._join(group)
                added.append(group)
            except OSError as exc:
                failed_group, failure = group, exc
                break

        if failure is not None:
            for group in added:
                self._safe_leave(group)
            self._stats["rollbacks"] += 1
            self._last_error = f"加入组 {failed_group} 失败，已回滚并保留原清单: {failure}"
            assert failed_group is not None
            raise JoinFailed(failed_group, failure)

        # 第二步：移出不再需要的组；若失败也回滚，确保原清单继续收包
        removed: list[str] = []
        for group in to_remove:
            try:
                self._leave(group)
                removed.append(group)
            except OSError as exc:
                failed_group, failure = group, exc
                break

        if failure is not None:
            for group in removed:
                try:
                    self._join(group)
                except OSError as exc:  # pragma: no cover
                    self._last_error = f"回滚时重新加入组 {group} 失败: {exc}"
            for group in added:
                self._safe_leave(group)
            self._stats["rollbacks"] += 1
            self._last_error = f"移出组 {failed_group} 失败，已回滚并保留原清单: {failure}"
            assert failed_group is not None
            raise JoinFailed(failed_group, failure)

        self._groups = target
        self._stats["updates"] += 1
        # 清单生效后才撤销被移出组的等待请求；仍在清单中的组不受影响
        self._revoke_groups(removed)
        return list(self._groups)

    def clear(self) -> list[str]:
        return self.apply([])

    # -------------------------------------------------------------- 接收侧
    def _drain(self) -> None:
        sock = self._sock
        if sock is None:
            return
        while True:
            try:
                data, ancdata, _flags, addr = sock.recvmsg(
                    MAX_UDP_PAYLOAD, socket.CMSG_SPACE(12)
                )
            except (BlockingIOError, InterruptedError):
                break
            except OSError:
                # socket 关闭等；停止读取，避免事件循环里反复报错
                break
            self._handle(data, self._destination_group(ancdata), addr)

    @staticmethod
    def _destination_group(ancdata) -> Optional[str]:  # noqa: ANN001
        for level, ctype, cdata in ancdata:
            if level == socket.IPPROTO_IP and ctype == IP_PKTINFO and len(cdata) >= 12:
                _ifindex, _spec_dst, dst = struct.unpack("=i4s4s", cdata[:12])
                return socket.inet_ntoa(dst)
        return None

    def _note_group(self, group: str, key: str) -> None:
        per_group = self._stats["per_group"]
        bucket = per_group.setdefault(group, {"received": 0, "matched": 0})
        bucket[key] = bucket.get(key, 0) + 1

    @staticmethod
    def _id_from_payload(data: bytes) -> Optional[str]:
        """从报文体的 ``ID=...`` 明文里取回编号（长度不超过上限才采信）。"""
        marker_at = data.find(_ID_MARKER, HEADER_SIZE)
        if marker_at < 0:
            return None
        raw = data[marker_at + len(_ID_MARKER):].split(b"\x00", 1)[0]
        try:
            label = raw.decode("utf-8")
        except UnicodeDecodeError:
            return None
        if not label or len(label) > MAX_TEST_ID_LENGTH:
            return None
        return label

    def _handle(self, data: bytes, dest_group: Optional[str], addr) -> None:  # noqa: ANN001
        packet = parse_packet(data)
        if packet is None:
            self._stats["ignored"] += 1
            return

        self._stats["received"] += 1
        if dest_group is not None:
            self._note_group(dest_group, "received")

        # 已完成/已撤销的编号是墓碑：迟到包永远不能再被认领
        if packet.session_id in self._finished:
            self._stats["late"] += 1
            return

        pending = self._pending.get(packet.session_id)
        if pending is None:
            # 报文可能由外部设备回送：按报文体内 "ID=<编号>" 明文再对一次
            label = self._id_from_payload(data)
            if label is not None:
                candidate = self._pending.get(_wire_id(label))
                if candidate is not None and candidate.label == label:
                    pending = candidate
        if pending is None:
            self._stats["unmatched"] += 1
            return

        # 三个条件同时成立才采信：发包时已订阅、目标组一致、当前仍在清单中
        if dest_group is None or dest_group != pending.group:
            self._stats["unmatched"] += 1
            return
        if not pending.subscribed_at_send:
            self._stats["unmatched"] += 1
            return
        if dest_group not in self._groups:
            self._stats["unmatched"] += 1
            return
        if pending.future.done():  # pragma: no cover - 防御性
            self._pending.pop(packet.session_id, None)
            self._stats["late"] += 1
            return

        self._pending.pop(packet.session_id, None)
        self._stats["matched"] += 1
        self._note_group(dest_group, "matched")
        pending.future.set_result(
            ("ok", dest_group, pending.label, packet.seq, packet.size)
        )

    # -------------------------------------------------------------- 撤销
    def _revoke_groups(self, groups: Sequence[str]) -> None:
        revoked = set(groups)
        if not revoked:
            return
        for wire_id, pending in list(self._pending.items()):
            if pending.group not in revoked or pending.future.done():
                continue
            # 本次请求立即返回「订阅已撤销」；编号进入墓碑，
            # 之后即使重新加入该组，这次迟到的报文也不能被认领。
            self._pending.pop(wire_id, None)
            self._remember(wire_id, "revoked")
            self._stats["revoked"] += 1
            pending.future.set_result(("revoked", None, None, None, None))

    def _remember(self, wire_id: uuid.UUID, outcome: str) -> None:
        self._finished[wire_id] = outcome
        while len(self._finished) > _FINISHED_LIMIT:
            self._finished.popitem(last=False)

    # -------------------------------------------------------------- 发送侧
    def _send_packet(self, group: str, payload: bytes) -> None:
        if self._sender is None:
            sender = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                sender.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, self.ttl)
                # 本机回环：验收时由本进程的订阅 socket 实际收到该报文
                sender.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_LOOP, 1)
                if self.interface is not None:
                    sender.setsockopt(
                        socket.IPPROTO_IP,
                        socket.IP_MULTICAST_IF,
                        socket.inet_aton(self.interface),
                    )
            except BaseException:  # pragma: no cover
                sender.close()
                raise
            self._sender = sender
        self._sender.sendto(payload, (group, self.port))

    async def test_send(
        self,
        group: str,
        test_id: Optional[str] = None,
        wait_seconds: Optional[float] = None,
    ) -> TestSendResponse:
        """向目标组实际发送一条 MTUP 报文，并等待目标组与编号均匹配的回包。"""
        group = normalize_group(group)
        label = (test_id or "").strip() if test_id else str(uuid.uuid4())
        if not label:
            raise ValueError("test_id 不能为空")
        if len(label) > MAX_TEST_ID_LENGTH:
            raise ValueError(f"test_id 长度不能超过 {MAX_TEST_ID_LENGTH}")
        wire_id = _wire_id(label)
        # 编号一旦用过就进入墓碑：迟到的旧报文永远不能再被认领，
        # 即使该组重新加入也一样。重复使用同一编号直接拒绝。
        if wire_id in self._pending or wire_id in self._finished:
            raise TestIdInUse(label)

        # 先把已排队的数据报全部处理掉：此前到达的报文会在没有等待者
        # 的情况下被计入 unmatched（或命中墓碑），不会被本次请求误认领。
        self._drain()

        subscribed_at_send = group in self._groups

        # 报文头（MTUP | 本次编号 | seq | size）之后附带编号明文，便于抓包核对
        id_bytes = label.encode("utf-8")
        size = max(TEST_PACKET_SIZE, HEADER_SIZE + len(_ID_MARKER) + len(id_bytes))
        header = build_packet(wire_id, 1, size)[:HEADER_SIZE]
        payload = (
            header
            + _ID_MARKER
            + id_bytes
            + bytes(size - HEADER_SIZE - len(_ID_MARKER) - len(id_bytes))
        )
        future: "asyncio.Future[tuple[str, Optional[str], Optional[str], Optional[int], Optional[int]]]" = (
            asyncio.get_running_loop().create_future()
        )
        pending = _Pending(
            wire_id=wire_id,
            label=label,
            group=group,
            subscribed_at_send=subscribed_at_send,
            future=future,
            started=time.monotonic(),
        )
        self._pending[wire_id] = pending
        started = pending.started

        send_error: Optional[OSError] = None
        if self._sock is None:
            send_error = OSError("组播监听端口未启动")
        else:
            try:
                self._send_packet(group, payload)
                self._stats["sent"] += 1
            except OSError as exc:
                send_error = exc
                self._stats["send_errors"] += 1

        if send_error is not None:
            self._pending.pop(wire_id, None)
            self._remember(wire_id, "send_error")
            if not future.done():
                future.cancel()
            return self._response(
                label=label,
                wire_id=wire_id,
                group=group,
                subscribed_at_send=subscribed_at_send,
                status="send_error",
                received_group=None,
                received_id=None,
                started=started,
                detail=str(send_error),
            )

        timeout = self.wait_seconds if wait_seconds is None else wait_seconds
        status = "timeout"
        recv_group: Optional[str] = None
        recv_id: Optional[str] = None
        recv_seq: Optional[int] = None
        recv_size: Optional[int] = None
        try:
            result = await asyncio.wait_for(future, timeout)
        except asyncio.TimeoutError:
            status = "timeout"
            self._stats["timeouts"] += 1
        except asyncio.CancelledError:
            self._remember(wire_id, "cancelled")
            raise
        else:
            status, recv_group, recv_id, recv_seq, recv_size = result
        finally:
            self._pending.pop(wire_id, None)
            if not future.done():
                future.cancel()

        self._remember(wire_id, status)
        return self._response(
            label=label,
            wire_id=wire_id,
            group=group,
            subscribed_at_send=subscribed_at_send,
            status=status,  # type: ignore[arg-type]
            received_group=recv_group,
            received_id=recv_id,
            started=started,
            seq=recv_seq,
            size=recv_size,
            timeout=timeout,
        )

    def _response(
        self,
        *,
        label: str,
        wire_id: uuid.UUID,
        group: str,
        subscribed_at_send: bool,
        status: Literal["ok", "timeout", "revoked", "send_error"],
        received_group: Optional[str],
        received_id: Optional[str],
        started: float,
        detail: Optional[str] = None,
        seq: Optional[int] = None,
        size: Optional[int] = None,
        timeout: Optional[float] = None,
    ) -> TestSendResponse:
        matched = status == "ok"
        waited_ms = round((time.monotonic() - started) * 1000.0, 3)
        wait_text = f"{self.wait_seconds if timeout is None else timeout:g}"
        if matched:
            message = f"收到匹配报文：目标组 {received_group}，编号 {received_id}"
        elif status == "timeout":
            message = f"等待 {wait_text} 秒未收到目标组与编号均相符的报文（超时）"
        elif status == "revoked":
            message = "订阅已撤销：等待收包期间该组已被移出订阅清单"
        else:
            message = f"报文发送失败：{detail}"
        return TestSendResponse(
            test_id=label,
            packet_id=str(wire_id),
            id=label,
            group=group,
            target_group=group,
            port=self.port,
            status=status,
            outcome=status,
            matched=matched,
            sent=status != "send_error",
            received_group=received_group if matched else None,
            received_id=received_id if matched else None,
            received=(
                ReceivedPacket(
                    group=received_group or group,
                    id=received_id or label,
                    seq=seq if seq is not None else 1,
                    size=size if size is not None else TEST_PACKET_SIZE,
                )
                if matched
                else None
            ),
            subscribed_at_send=subscribed_at_send,
            waited_ms=waited_ms,
            wait_ms=waited_ms,
            message=message,
            detail=detail,
        )
