"""FastAPI 入口：探测 API、本地回显端配置、组播订阅与逐组试投。

- ``GET  /``                    服务简介
- ``GET  /echo/config``         查看回显端当前配置与 epoch
- ``PUT  /echo/config``         设置丢弃阈值 / 断联（校验失败保留原状态）
- ``POST /probe``               发起一次探测（默认范围 576~1400 字节）
- ``GET  /probe/{id}``          查询历史探测结论
- ``GET  /probes``              历史探测结论列表
- ``GET  /subscriptions``       查看当前整份组播订阅清单
- ``PUT  /subscriptions``       原子替换整份订阅清单（最多 4 个组，可清空）
- ``DELETE /subscriptions``     清空订阅清单
- ``POST /test-send``           向指定组实际试投一条带唯一编号的 MTUP 报文

交互式文档见 ``/docs``。
"""
from __future__ import annotations

import asyncio
import os
import socket
from collections import OrderedDict
from contextlib import asynccontextmanager
from typing import AsyncIterator

from fastapi import Body, FastAPI, HTTPException, Request

from .echo_server import EchoConfig, EchoProtocol, EchoState
from .multicast import (
    DEFAULT_MCAST_PORT,
    MAX_GROUPS,
    JoinFailed,
    MulticastManager,
    SubscriptionError,
    SubscriptionResponse,
    SubscriptionUnavailable,
    SubscriptionUpdate,
    TestIdInUse,
    TestSendRequest,
    TestSendResponse,
    normalize_group,
)
from .netutil import set_dont_fragment
from .prober import ProbeRequest, ProbeResult, Prober

ECHO_HOST = os.environ.get("ECHO_HOST", "0.0.0.0")
ECHO_PORT = int(os.environ.get("ECHO_PORT", "9999"))
PROBE_TARGET_HOST = os.environ.get("PROBE_TARGET_HOST", "127.0.0.1")

# 组播订阅与试投：与单播回显端口（ECHO_PORT）相互独立
MCAST_PORT = int(os.environ.get("MCAST_PORT", str(DEFAULT_MCAST_PORT)))
MCAST_BIND_HOST = os.environ.get("MCAST_BIND_HOST", "0.0.0.0")
MCAST_INTERFACE = os.environ.get("MCAST_INTERFACE") or None
MCAST_TTL = int(os.environ.get("MCAST_TTL", "1"))

MAX_RESULTS = 200  # 内存中保留的探测结论条数上限


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    state = EchoState()

    # 回显端 socket：设置 DF，回包同样禁止 IP 分片
    echo_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    echo_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    set_dont_fragment(echo_sock)
    echo_sock.bind((ECHO_HOST, ECHO_PORT))
    echo_sock.setblocking(False)

    loop = asyncio.get_running_loop()
    echo_protocol = EchoProtocol(state)
    echo_transport, _ = await loop.create_datagram_endpoint(
        lambda: echo_protocol, sock=echo_sock
    )

    app.state.echo_state = state
    app.state.echo_protocol = echo_protocol
    app.state.prober = Prober(state, (PROBE_TARGET_HOST, ECHO_PORT))
    app.state.results = OrderedDict()  # probe_id -> ProbeResult

    # 组播订阅：独立于单播探测端口的 UDP 端口，多组共用
    manager = MulticastManager(
        port=MCAST_PORT,
        bind_host=MCAST_BIND_HOST,
        ttl=MCAST_TTL,
        interface=MCAST_INTERFACE,
    )
    try:
        await manager.start()
    except OSError as exc:
        raise RuntimeError(f"组播端口 {MCAST_BIND_HOST}:{MCAST_PORT} 绑定失败: {exc}") from exc
    app.state.multicast = manager
    try:
        yield
    finally:
        await manager.stop()
        echo_transport.close()


app = FastAPI(
    title="遥测网关 UDP 探测与组播验收",
    version="1.1.0",
    description=(
        "小包能到回显端、大包却超时？用本服务确认遥测网关可用的最大 UDP 负载。\n\n"
        "- 探测报文带 DF 位（禁止 IP 分片）与本次探测编号，只有对应回包才算成功；\n"
        "- 大包超时/发送失败先用小包复核，小包也失败则报告链路不确定；\n"
        "- 探测期间改动回显端配置会使本次结论作废；\n"
        "- 在下方 `PUT /echo/config` 设置丢弃阈值或断联，再 `POST /probe` 验证。\n\n"
        "**组播验收**：告警与状态上报走不同的组播组，网关上线前逐组验收。\n"
        "- `PUT /subscriptions` 提交整份订阅清单（最多 4 个 `239.0.0.0/8` 内地址，可清空），"
        "各组共用一个独立于单播探测的 UDP 端口；任一新组加入失败时原清单继续收包；\n"
        "- `POST /test-send` 向指定组实际发送一条带唯一编号的 MTUP 报文（未订阅的组也照发），"
        "只有发包时已订阅且实收目标组与编号都相符才返回收到的组地址和编号，否则等满 1 秒返回超时；\n"
        "- 等待收包时该组被退订，本次立即返回「订阅已撤销」，重新加入也不能认领这次迟到的报文。"
    ),
    lifespan=lifespan,
)


@app.get("/", summary="服务简介")
async def index() -> dict:
    return {
        "service": "telemetry-gateway-udp-probe",
        "docs": "/docs",
        "endpoints": {
            "config": ["GET /echo/config", "PUT /echo/config"],
            "probe": ["POST /probe", "GET /probes", "GET /probe/{probe_id}"],
            "multicast": [
                "GET /subscriptions",
                "PUT /subscriptions",
                "DELETE /subscriptions",
                "POST /test-send",
            ],        },
    }


@app.get("/echo/config", summary="查看回显端配置")
async def get_config(request: Request) -> dict:
    state: EchoState = request.app.state.echo_state
    proto: EchoProtocol = request.app.state.echo_protocol
    return {
        "epoch": state.epoch,
        "config": state.config,
        "stats": {"echoed": proto.echoed, "dropped": proto.dropped},
    }


@app.put("/echo/config", summary="设置丢弃阈值或断联")
async def put_config(cfg: EchoConfig, request: Request) -> dict:
    # 入参先经 Pydantic 校验；校验失败直接 422，不会进入这里，原状态保持不变
    state: EchoState = request.app.state.echo_state
    epoch = state.apply(cfg)
    return {"epoch": epoch, "config": state.config}


@app.post("/probe", response_model=ProbeResult, summary="发起一次最大负载探测")
async def run_probe(req: ProbeRequest, request: Request) -> ProbeResult:
    prober: Prober = request.app.state.prober
    try:
        result = await prober.probe(req)
    except OSError as exc:
        # 目标地址无法解析/不可达等，探测未能发起
        raise HTTPException(status_code=400, detail=f"无法发起探测: {exc}") from exc
    results: OrderedDict[str, ProbeResult] = request.app.state.results
    results[result.probe_id] = result
    while len(results) > MAX_RESULTS:
        results.popitem(last=False)
    return result


@app.get("/probe/{probe_id}", response_model=ProbeResult, summary="查询历史探测结论")
async def get_probe(probe_id: str, request: Request) -> ProbeResult:
    results: OrderedDict[str, ProbeResult] = request.app.state.results
    try:
        return results[probe_id]
    except KeyError:
        raise HTTPException(status_code=404, detail="probe_id 不存在或已被淘汰") from None


@app.get("/probes", summary="历史探测结论列表")
async def list_probes(request: Request) -> list[dict]:
    results: OrderedDict[str, ProbeResult] = request.app.state.results
    return [
        {
            "probe_id": r.probe_id,
            "status": r.status,
            "max_confirmed_size": r.max_confirmed_size,
            "reason": r.reason,
            "finished_at": r.finished_at,
        }
        for r in reversed(list(results.values()))
    ]


# ---------------------------------------------------------------- 组播订阅


def _manager(request: Request) -> MulticastManager:
    return request.app.state.multicast


def _raise_subscription_error(exc: SubscriptionError, status: int) -> HTTPException:
    return HTTPException(status_code=status, detail=str(exc))


@app.get(
    "/subscriptions",
    response_model=SubscriptionResponse,
    summary="查看当前组播订阅清单",
)
async def get_subscriptions(request: Request) -> SubscriptionResponse:
    return SubscriptionResponse(**_manager(request).state())


# 兼容：把订阅清单也挂在 /multicast 下
@app.get(
    "/multicast/subscriptions",
    response_model=SubscriptionResponse,
    include_in_schema=False,
)
async def get_multicast_subscriptions(request: Request) -> SubscriptionResponse:
    return SubscriptionResponse(**_manager(request).state())


@app.put(
    "/subscriptions",
    response_model=SubscriptionResponse,
    summary="原子替换整份组播订阅清单（最多 4 个，可清空）",
)
async def put_subscriptions(
    request: Request,
    payload: SubscriptionUpdate = Body(
        ...,
        openapi_examples={
            "两组": {
                "summary": "告警组 + 状态组",
                "value": {"groups": ["239.0.1.10", "239.0.2.10"]},
            },
            "清空": {"summary": "清空整份清单", "value": {"groups": []}},
        },
    ),
) -> SubscriptionResponse:
    manager = _manager(request)
    try:
        manager.apply(payload.groups)
    except JoinFailed as exc:
        # 新组加入失败：本次新增已回滚，原清单继续收包
        raise HTTPException(
            status_code=409,
            detail={
                "error": "join_failed",
                "message": str(exc),
                "failed_group": exc.group,
                "groups": manager.groups,
                "subscriptions": manager.groups,
            },
        ) from exc
    except SubscriptionUnavailable as exc:
        raise _raise_subscription_error(exc, 503) from exc
    return SubscriptionResponse(**manager.state())


@app.put(
    "/subscriptions/{group}",
    response_model=SubscriptionResponse,
    summary="追加一个组到订阅清单（最多 4 个）",
)
async def add_subscription(group: str, request: Request) -> SubscriptionResponse:
    manager = _manager(request)
    try:
        target = normalize_group(group)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    # 未提供整份清单时的便捷追加：仍按「整份清单」原子提交
    try:
        current = manager.groups
        if target not in current and len(current) >= MAX_GROUPS:
            raise HTTPException(
                status_code=409,
                detail={
                    "error": "too_many_groups",
                    "message": f"最多只能订阅 {MAX_GROUPS} 个组地址",
                    "groups": current,
                },
            )
        manager.apply([*current, target])
    except JoinFailed as exc:
        raise HTTPException(
            status_code=409,
            detail={
                "error": "join_failed",
                "message": str(exc),
                "failed_group": exc.group,
                "groups": manager.groups,
            },
        ) from exc
    except SubscriptionUnavailable as exc:
        raise _raise_subscription_error(exc, 503) from exc
    return SubscriptionResponse(**manager.state())


@app.delete(
    "/subscriptions/{group}",
    response_model=SubscriptionResponse,
    summary="从订阅清单移除一个组（不影响其他组）",
)
async def remove_subscription(group: str, request: Request) -> SubscriptionResponse:
    manager = _manager(request)
    try:
        target = normalize_group(group)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    try:
        manager.apply([g for g in manager.groups if g != target])
    except JoinFailed as exc:  # pragma: no cover - 移除不涉及加入
        raise _raise_subscription_error(exc, 409) from exc
    except SubscriptionUnavailable as exc:
        raise _raise_subscription_error(exc, 503) from exc
    return SubscriptionResponse(**manager.state())


@app.put(
    "/multicast/subscriptions",
    response_model=SubscriptionResponse,
    include_in_schema=False,
)
async def put_multicast_subscriptions(
    request: Request, payload: SubscriptionUpdate = Body(...)
) -> SubscriptionResponse:
    return await put_subscriptions(request, payload)


@app.post(
    "/subscriptions",
    response_model=SubscriptionResponse,
    summary="提交整份订阅清单（PUT 的同义别名）",
)
async def post_subscriptions(
    request: Request, payload: SubscriptionUpdate = Body(...)
) -> SubscriptionResponse:
    return await put_subscriptions(request, payload)


@app.delete(
    "/subscriptions",
    response_model=SubscriptionResponse,
    summary="清空组播订阅清单",
)
async def delete_subscriptions(request: Request) -> SubscriptionResponse:
    manager = _manager(request)
    try:
        manager.clear()
    except JoinFailed as exc:  # pragma: no cover - 清空不涉及加入
        raise _raise_subscription_error(exc, 409) from exc
    except SubscriptionUnavailable as exc:
        raise _raise_subscription_error(exc, 503) from exc
    return SubscriptionResponse(**manager.state())


@app.delete(
    "/multicast/subscriptions",
    response_model=SubscriptionResponse,
    include_in_schema=False,
)
async def delete_multicast_subscriptions(request: Request) -> SubscriptionResponse:
    return await delete_subscriptions(request)


@app.post(
    "/test-send",
    response_model=TestSendResponse,
    summary="向指定组试投一条带唯一编号的 MTUP 报文并等待匹配回包",
)
async def test_send(req: TestSendRequest, request: Request) -> TestSendResponse:
    manager = _manager(request)
    try:
        return await manager.test_send(req.group, req.test_id)
    except TestIdInUse as exc:
        raise HTTPException(
            status_code=409,
            detail={"error": "test_id_in_use", "message": str(exc), "test_id": exc.test_id},
        ) from exc
    except SubscriptionUnavailable as exc:
        raise _raise_subscription_error(exc, 503) from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@app.post(
    "/multicast/test-send",
    response_model=TestSendResponse,
    summary="试投的 /multicast 别名（同样实际发送并等待匹配）",
)
async def test_send_alias(req: TestSendRequest, request: Request) -> TestSendResponse:
    return await test_send(req, request)
