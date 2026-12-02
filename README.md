# 双网 DNS-SD 联调台

联调台同时接入两张网，值班员用这个页面找出**两张网内同名的打印机**
（`_ipp._tcp.local.`），并在页面上驱动两路本地 UDP 样例做分包宣告、
换址和 TTL 0 告别，观察缓存与地址拼装的实时变化。

## 组成

| 模块 | 作用 |
| --- | --- |
| `app/dnsmsg.py` | DNS/mDNS 报文编解码：头部、压缩名、Question、PTR/SRV/A/TXT 资源记录 |
| `app/engine.py` | 每路一个 `RouteEngine`：独立 UDP socket + 独立缓存，RFC 6762 缓存规则与 DNS-SD 地址拼装 |
| `app/sample_responder.py` | 一路本地 UDP 样例：应答查询、分包宣告、换址（保留旧记录 / cache-flush）、告别、静默 |
| `app/web.py` + `templates/index.html` | Flask 发现页：状态展示、立即查询、向样例发控制命令 |
| `tests/test_integration.py` | 真实 UDP 端到端测试（无 mock），18 项断言 |

## 两种部署

### Docker Compose（推荐，两张独立 bridge 网）

```bash
docker compose up --build
# 打开 http://localhost:8000
```

`web` 容器同时接入 `net1`(172.20.1.0/24) 和 `net2`(172.20.2.0/24)，
两个样例各挂一张网，记录物理上不可能串路。样例与网页之间走单播 UDP
5353（Docker 自建 bridge 的组播支持不稳定，单播同样完整覆盖 DNS-SD/
RFC 6762 的报文与缓存语义；控制命令走 UDP 5354）。

### 本机直接运行（无需 Docker）

```bash
pip install -r requirements.txt
./run_local.sh            # 起两个样例 + 网页，打开 http://localhost:8000
```

本机模式用 loopback /8 的不同地址模拟两张网：网页绑 127.0.0.1 / 127.0.0.2，
样例绑 127.0.0.11 / 127.0.0.22。

## 页面能做什么

- 展示两路各自的服务实例、拼出的 `ipp://地址:端口`、PTR/SRV/A/TXT 明细、
  TTL 剩余时间与 cache-flush 标记；2 秒自动刷新。
- 立即查询 `_ipp._tcp.local.`（整路或单路）。
- 对任意一路样例发命令：分包宣告、换址（保留旧记录 / 带 cache-flush）、
  TTL=0 告别、静默 / 恢复。

## 关键行为与 RFC 6762 对应关系

1. **同路拼装、两路隔离**：地址只用同一条 socket 收到且仍有效的
   PTR→SRV→A 拼出；每个引擎缓存独立，一路无应答不影响另一路。
2. **新 SRV 到、目标 A 未齐**：以最新 SRV 为准；它不可解析时状态置
   `pending`，若存在仍在 TTL 内的旧 SRV+A 组合，则继续显示旧地址
   （页面标注"旧地址续命"），新记录齐全后整体切换。
3. **cache-flush（§10.2）**：带 CF 位的记录立即替换同名同类型的其它
   rdata；CF 不跨名字删除，旧 target 名下的 A 记录靠 TTL 过期回收。
4. **TTL 0 告别（§10.1）**：匹配记录立即删除，服务即刻撤下；样例同时
   停止应答后续查询，模拟真实设备关机。
5. **TTL 过期（§10.4）**：每次收包和每次构建视图时清理过期记录，
   相关记录一过期地址就撤下。
6. **查询节奏（§5.2）**：1/1/2/4/8 秒退避，稳态 15 秒；页面也可手动触发。

## 控制命令（UDP 5354，JSON）

`announce`、`change`（带 flush）、`change_noflush`、`goodbye`、
`reset`、`silence`、`speak`、`status`。换址命令先发新 PTR+SRV，间隔
`PACKET_GAP` 秒后再发新 A，用于制造"SRV 已到、A 未到"的观察窗口。

## 测试

```bash
PYTHONPATH=$(pwd) python3 tests/test_integration.py
```

覆盖：分包拼装、两路同名不同址、缓存按路隔离、换址续命窗口、新 A 到达
切换、cache-flush 替换、TTL 过期回收、TTL 0 告别、静默过期、单路故障
隔离，共 18 项。
