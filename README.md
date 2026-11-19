# 遥测网关 UDP 探测与组播验收

两类能力，同一条服务：

1. **最大负载探测**：确认遥测网关可用的最大 UDP 负载（FastAPI + asyncio，
   默认在 576～1400 字节内二分搜索，返回确认值与无法判定原因）。
2. **组播订阅与逐组试投**：告警与状态上报走不同的组播组，网关上线前在
   `/docs` 里提交整份订阅清单，再逐组试投验收。

## 快速开始

### Docker Compose（推荐）

```bash
docker compose up --build
# 打开 http://localhost:8000/docs
```

### 本地运行

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --host 0.0.0.0 --port 8000
```

### 运行测试

```bash
pip install -r requirements-dev.txt
pytest tests/ -v
```

## 值班流程（/docs 内即可操作）

### 一、组播订阅清单与逐组验收

1. **提交整份订阅清单**：`PUT /subscriptions`（doc 中已带示例，亦可 `POST`）

   ```json
   {"groups": ["239.0.1.10", "239.0.2.10"]}
   ```

   - 最多 **4 个** 且都必须在 `239.0.0.0/8` 内；空数组表示清空。
   - 所有组共用一个 **独立于单播探测端口的 UDP 端口**（默认 `9998/udp`，
     可用 `MCAST_PORT` 修改），清单在同一时刻只有一份。
   - 提交是**原子替换**：先把新增组全部加入成功，才移除不再需要的组。
     **任一新组加入失败 → 本次新增全部回滚，原清单继续收包**，接口返回
     `409 join_failed` 并回显仍然有效的清单。
   - 便捷接口：`GET /subscriptions` 查看；`DELETE /subscriptions` 清空；
     `PUT /subscriptions/{group}` 追加、`DELETE /subscriptions/{group}` 移除单组。
2. **逐组试投**：`POST /test-send`

   ```json
   {"group": "239.0.1.10", "test_id": "gw-20261119-001"}
   ```

   - 填写的是同一范围（`239.0.0.0/8`）内的组地址；服务端**实际向该组发送**
     一条带唯一编号的 MTUP 报文，**未订阅的组也照发**。
   - 只有「**发包时该组已在清单中**」且「**实收报文的目标组与编号都相符**」，
     才在本次请求中返回 `received_group`（收到的组地址）与 `received_id`
     （收到的编号），`status=ok`。
   - 否则**等满 1 秒**仍无匹配，返回 `status=timeout`（`matched=false`，
     两个字段为 `null`）。
   - 等待收包期间该组被移出清单 → 本次立即返回 `status=revoked`，
     `message="订阅已撤销…"`；该编号进入墓碑，**重新加入该组也不能认领
     这次迟到的报文**。
   - 只撤销被移出组的等待请求；**仍在清单中的组继续完成原试投**。
   - `test_id` 可省略（服务端生成 UUID）；同一编号并发/重复提交返回 `409`。
3. **抓包核对**：试投报文为 MTUP 格式（见下），报文头之后还有 `ID=<编号>`
   明文，便于在接收端直接核对编号。

### 二、最大负载探测

1. **设置回显端行为**：`PUT /echo/config`
   - `{"mode": "normal", "drop_threshold": 1000}` — UDP 负载超过 1000 字节即丢弃；
   - `{"mode": "disconnect", "drop_threshold": null}` — 断联，丢弃一切报文；
   - 入参校验失败返回 422，**原配置保持不变**。
2. **发起探测**：`POST /probe`（Body 可全部缺省）

   ```json
   {"min_size": 576, "max_size": 1400, "timeout_ms": 500, "small_size": 64}
   ```
3. **读取结论**：

   | `status` | 含义 | `max_confirmed_size` |
   |---|---|---|
   | `ok` | 已确认最大可用负载 | 确认值（等于 `max_size` 时 `reached_range_max=true`，实际上限可能更高） |
   | `below_range` | 链路正常，但范围下限都确认不了 | `null` |
   | `undetermined` | 大包失败后小包复核也失败，**链路不确定** | 此前已确认的下界（无则 `null`），**绝不把故障当作尺寸上限** |
   | `invalidated` | 探测期间回显端配置被修改，**本次结论作废** | `null` |

   `attempts[]` 列出每次探测（`probe`）与小包复核（`link-verify`）的尺寸、结果与 RTT。
4. 历史结论：`GET /probes`、`GET /probe/{probe_id}`（内存保留最近 200 条）。

## 报文格式

探测与试投共用 28 字节定长头（大端）`magic | UUID | seq | size | 填充`：

```
| 0..3   | 4..19        | 20..23 | 24..27 | 28 .. size-1 |
| "MTUP" | 本次编号(16B) | seq    | size   | padding      |
```

试投报文为 128 字节（含 `ID=<编号>` 明文），探测报文长度由二分搜索决定。
只有 magic / 编号 / seq / size 全部对应的报文才被采信。

## 判定规则与需求对应

- **禁止 IP 分片**：探测与回显 socket 均设置 `IP_MTU_DISCOVER/IP_PMTUDISC_DO`（DF=1），
  结果中 `df_enabled` 如实上报；超过路径 MTU 时发送直接失败（EMSGSIZE），按发送失败处理。
- **报文带本次探测编号**：每次运行生成 UUID，连同序号写入报文头；只有对应回包才算成功。
- **大包失败小包复核**：大包超时或发送失败 → 立即用 `small_size`（默认 64B）复核链路；
  小包通 = 确为尺寸受限，继续二分；小包也不通 = `undetermined`，故障不记为尺寸上限。
- **配置改变结论作废**：回显端配置带单调递增的 `epoch`，探测开始/每步/结束比对。
- **并发与迟到回包隔离**：每次探测运行使用独立临时端口 socket 并 connect 到回显端。
- **单端口多组共存**：组播接收 socket 开 `IP_PKTINFO` 读取每个报文的目标组地址，
  `IP_MULTICAST_ALL=0` 只收本进程已加入的组。
- **订阅原子性**：先加入、后移除；任一新组失败即回滚本次新增并保留原清单。
- **试投采信条件**：发包时已订阅 + 目标组一致 + 编号一致；超时 1 秒；
  退订即撤销且编号墓碑化，迟到包永不被认领。

## 环境变量

| 变量 | 默认 | 说明 |
|---|---|---|
| `ECHO_HOST` | `0.0.0.0` | 回显端监听地址 |
| `ECHO_PORT` | `9999` | 回显端 UDP 端口 |
| `PROBE_TARGET_HOST` | `127.0.0.1` | 探测默认目标（`POST /probe` 可用 `target_host/target_port` 覆盖） |
| `MCAST_PORT` | `9998` | 组播订阅/试投共用 UDP 端口（独立于 `ECHO_PORT`） |
| `MCAST_BIND_HOST` | `0.0.0.0` | 组播接收 socket 绑定地址 |
| `MCAST_INTERFACE` | 未设置 | 加入/发送组播所用网卡地址（多网卡时指定） |
| `MCAST_TTL` | `1` | 试投报文 TTL |

## 项目结构

```
app/
  main.py        # FastAPI 路由与生命周期
  echo_server.py # 本地回显端（阈值丢弃/断联，epoch）
  prober.py      # 二分探测引擎（DF、探测编号、小包复核、作废判定）
  multicast.py   # 整份组播订阅清单 + 逐组试投（单端口多组、撤销与墓碑）
  packets.py     # MTUP 报文编解码
  netutil.py     # DF 位设置
tests/
  test_api.py       # 探测与回显端
  test_multicast.py # 订阅清单、试投、撤销/迟到/单端口多组
Dockerfile / docker-compose.yml
```
