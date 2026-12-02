# 双网 DNS-SD 联调台 · 打印机改名（RFC 6762 探名仲裁）

联调台同时接入两张网，值班员在发现页选出打印机样例并填写 **DNS-SD 新实例名**，
驱动同网的 UDP 样例按 RFC 6762 §8.1/§8.2 的探名（probing）流程完成改名，并实时
观察每台设备各自的改名结果、缓存与地址拼装变化。

## 组成

| 模块 | 作用 |
| --- | --- |
| `app/dnsmsg.py` | DNS/mDNS 报文编解码：头部、压缩名、Question、PTR/SRV/A/TXT 资源记录，新增 §8.1 probe 报文（question + authority 段 ANY 类 SRV）与 SRV rdata 构造 |
| `app/engine.py` | 每路一个 `RouteEngine`：独立 UDP socket + 独立缓存；支持同路多个对端（同网多台打印机），记录每条 RR 的来源设备 |
| `app/sample_responder.py` | UDP 样例：应答查询、分包宣告、换址、告别、静默；**新增探名改名、邻居名表、§8.2 冲突仲裁、TTL 0 告别后同址发布新名** |
| `app/web.py` + `templates/index.html` | Flask 发现页：每台打印机一个改名表单，探名进度轮询，逐设备展示改名结果 |
| `tests/test_integration.py` | 真实 UDP 端到端测试（无 mock），基线 18 项断言 |
| `tests/test_rename.py` | 改名/探名仲裁真实 UDP 端到端测试，21 项断言 |

## 拓扑（Docker Compose）

```
web 容器（双 socket）
├── net1 172.20.1.0/24：sample1(172.20.1.20) + sample2(172.20.1.21)  ← 同网两台
└── net2 172.20.2.0/24：sample3(172.20.2.20)                         ← 另一路一台
```

同网的两台打印机可以争同一个实例名；两张网物理隔离，跨网同名互不影响。
样例与网页之间走单播 UDP 5353（Docker 自建 bridge 的组播支持不稳定，单播同样
完整覆盖 DNS-SD/RFC 6762 的报文与缓存语义；控制命令走 UDP 5354）。

## 两种部署

### Docker Compose（推荐）

```bash
docker compose up --build
# 打开 http://localhost:8000
```

### 本机直接运行（无需 Docker）

```bash
pip install -r requirements.txt
./run_local.sh            # 起三个样例（net1 两台、net2 一台）+ 网页
```

本机模式用 loopback /8 的不同地址模拟两张网：网页绑 127.0.0.1 / 127.0.0.2，
样例绑 127.0.0.11 / 127.0.0.12（net1）与 127.0.0.22（net2）。

## 改名（探名）如何工作

在发现页对某台打印机填写新实例名并提交后，该样例执行 RFC 6762 §8.1：

1. **UDP 探查候选名**：向同网所有设备发 3 轮 probe（authority 段携带本设备提议的
   SRV RR，class ANY、TTL 0），每轮之间留监听窗。
2. **等待期间原名照常应答**：探名不触碰任何在线记录，旧名的 PTR/SRV/A/TXT 全程
   继续回答普通查询。
3. **候选名已被同网设备占用 → 退回**：收到占用方的防御应答（或邻居名表已确认
   占用）即判定冲突，放弃改名、继续使用原名，页面给出"被拒 + 占用方地址"。
4. **同网两台争同一个空名**：按 §8.2(a) 比较提议 SRV rdata 的字典序，大者发防御
   应答并胜出，小者静默并记录冲突、保留原名；rdata 相同（§8.2(c) 场景）时以发送者
   IP 做确定性末位裁决，保证**恰好一台改成**。
5. **另一路的同名设备照常发布，不算占名**：probe 只在本路 socket 上收发，跨网
   缓存物理隔离，因此两路可以同时查到同名服务。
6. **改名提交**：先发旧名全套记录的 TTL 0 告别（§10.1）撤下旧名，再以**原来的
   IP 地址和端口**宣告新名（分包发两遍，抗单包丢失）。

页面通过 `GET /api/rename_status/<route>?peer=<id>` 每秒轮询，展示
`probing（第 n/3 轮）→ conflict（被拒）/ renamed（成功）` 的逐设备结果。

## 关键行为与 RFC 6762 对应关系

1. **同路拼装、两路隔离**：地址只用同一条 socket 收到且仍有效的 PTR→SRV→A 拼出。
2. **服务枚举 PTR 是共享记录（§10.2）**：`_ipp._tcp.local` 的 PTR 不带 cache-flush
   位，同网多台设备各自贡献一条、互不冲刷；SRV/TXT/A 仍带 CF。
3. **探名仲裁（§8.1/§8.2）**：三轮 probe + 防御应答 + SRV rdata 字典序 tie-break。
4. **TTL 0 告别（§10.1）**：匹配记录立即删除；改名时旧名告别、新名同址发布。
5. **cache-flush（§10.2）/ TTL 过期（§10.4）/ 查询退避（§5.2）**：沿用基线语义。
6. **应答回到查询者源端口**：单播查询应答发往对方的真实地址:端口（可能是临时
   端口），主动宣告与防御应答则全网发送。

## 控制命令（UDP 5354，JSON）

`announce`、`change`、`change_noflush`、`goodbye`、`reset`、`silence`、`speak`、
`status`，以及改名相关的：

- `rename`（参数 `name`：候选新实例名）——立即返回，probe 在后台线程跑；
- `rename_status`——返回当前实例名与 `probing/conflict/renamed/error` 状态。

## 测试

```bash
PYTHONPATH=$(pwd) python3 tests/test_integration.py   # 基线 18 项
PYTHONPATH=$(pwd) python3 tests/test_rename.py        # 改名探名 21 项
```

`test_rename.py` 覆盖：同网双机发现、占用名被拒且保留原名、两台同时争一个空名
恰好一台胜出且落选者保留原名、跨网同名不算占用、赢家旧名 TTL 0 告别并以原 IP:端口
发布新名、探名期间原名照常应答、§8.2(a) rdata 大小裁决的确定性。
