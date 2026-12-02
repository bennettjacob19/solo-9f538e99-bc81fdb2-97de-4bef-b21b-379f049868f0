"""End-to-end tests for the two-route DNS-SD station.

Runs two real UDP samples on loopback addresses and two real RouteEngines
(no mocks), then drives the same scenarios the web page offers:

  1. fragmented announcement -> PTR+SRV+A assembled on each route,
  2. same instance name, different address per network,
  3. change with old records kept -> old address stays until new A arrives,
  4. change with cache-flush -> RFC 6762 sibling replacement,
  5. TTL 0 goodbye -> service withdrawn,
  6. TTL expiry after a responder goes silent -> service withdrawn,
  7. one route silent never blocks discovery on the other.

Run:  PYTHONPATH=/home/node/pylibs:/workspace python3 tests/test_integration.py
"""
from __future__ import annotations

import json
import socket
import sys
import time

sys.path.insert(0, "/workspace")

from app.engine import RouteEngine  # noqa: E402
from app.sample_responder import SampleResponder  # noqa: E402

# web side / sample side of each emulated network
NETS = [
    dict(id="net1", local="127.0.0.1", peer_sample="127.0.0.11",
         addr="10.10.1.20"),
    dict(id="net2", local="127.0.0.2", peer_sample="127.0.0.22",
         addr="10.20.2.20"),
]
SHORT_TTL = 12
RESULTS = []


def check(name: str, ok: bool, detail: str = ""):
    RESULTS.append((name, ok, detail))
    print(f"{'PASS' if ok else 'FAIL'}  {name}" + (f"  ({detail})" if detail
                                                   else ""))


def wait_until(predicate, timeout: float, interval: float = 0.2):
    deadline = time.time() + timeout
    while time.time() < deadline:
        value = predicate()
        if value:
            return value
        time.sleep(interval)
    return predicate()


def control(peer: str, command: str, **kw) -> dict:
    body = dict(kw)
    body["command"] = command
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(3)
    try:
        sock.sendto(json.dumps(body).encode(), (peer, 5354))
        data, _ = sock.recvfrom(4096)
        return json.loads(data.decode())
    finally:
        sock.close()


def service(engine: RouteEngine, instance: str =
            "office-printer._ipp._tcp.local."):
    snap = engine.build_snapshot()
    for svc in snap["services"]:
        if svc["instance"] == instance:
            return svc
    return None


def main() -> int:
    samples, engines = [], []
    try:
        for net in NETS:
            sample = SampleResponder(
                net["id"], net["peer_sample"], net["local"],
                address=net["addr"], ttl=SHORT_TTL, gap=0.4)
            sample.start()
            samples.append((net, sample))
            engine = RouteEngine(net["id"], net["local"],
                                 net["peer_sample"], verbose=False)
            engine.start()
            engines.append((net, engine))

        # ---- 1 & 2: fragmented announce, same name on both networks ------
        # Unsolicited announcements are UDP and may drop; the engine's own
        # query loop plus the sample's query answers re-learn everything.
        for net, engine in engines:
            svc = wait_until(
                lambda e=engine, n=net: service(e)
                if (service(e) or {}).get("address") == n["addr"]
                and (service(e) or {}).get("status") == "ready" else None,
                timeout=15)
            check(f"{net['id']} 分包宣告后拼出 PTR/SRV/A",
                  bool(svc) and svc["port"] == 631,
                  detail=json.dumps(svc, ensure_ascii=False) if svc
                  else "no service")
        names = {service(e)["instance"] for _, e in engines}
        addrs = {service(e)["address"] for _, e in engines}
        check("两路同名实例一致、地址各自不同",
              names == {"office-printer._ipp._tcp.local."} and len(addrs) == 2,
              detail=f"names={names} addrs={addrs}")

        # Route isolation: net1 cache must not contain net2's printer IP.
        raw1 = engines[0][1].build_snapshot()["raw_records"]
        leaked = [r for r in raw1 if r["rdata"] == NETS[1]["addr"]]
        check("缓存按路隔离，net1 收不到 net2 的 A 记录", not leaked,
              detail=str(leaked))

        # ---- 3: change with old records retained (no flush) ---------------
        net1, eng1 = engines[0]
        new_target = "printer-relocated._ipp._tcp.local."
        control(net1["peer_sample"], "change_noflush",
                address="10.10.9.9", port=631, target=new_target)
        # During the gap the cache holds the new SRV (new target, no A yet)
        # plus the still-valid old SRV/A; the old address must stay on
        # display until the new A completes the triple.
        def fallback_seen():
            svc = service(eng1)
            return svc if (svc and svc["status"] == "pending"
                           and svc.get("fallback", {}).get("address")
                           == net1["addr"]) else None
        mid = wait_until(fallback_seen, timeout=3, interval=0.05)
        check("新 SRV 已到、新 A 未齐时旧地址续命显示",
              bool(mid),
              detail=json.dumps(mid, ensure_ascii=False) if mid else
              "intermediate window not observed")
        svc = wait_until(
            lambda: service(eng1)
            if (service(eng1) or {}).get("address") == "10.10.9.9"
            else None,
            timeout=8)
        check("新 A 到达后切换到新地址",
              bool(svc) and svc["status"] == "ready",
              detail=json.dumps(svc, ensure_ascii=False) if svc else "none")

        # ---- 4: cache-flush change (RFC 6762 §10.2) -----------------------
        before = eng1.build_snapshot()["stats"]["flushes"]
        control(net1["peer_sample"], "change", address="10.10.7.7",
                port=9100, target="printer-v2._ipp._tcp.local.")
        flushed = wait_until(
            lambda: eng1.build_snapshot()["stats"]["flushes"] > before, 6)
        svc = wait_until(
            lambda: service(eng1)
            if (service(eng1) or {}).get("address") == "10.10.7.7"
            else None,
            timeout=8)
        check("cache-flush 换址：旧 rdata 被替换、新地址生效",
              flushed and bool(svc) and svc["port"] == 9100,
              detail=json.dumps(svc, ensure_ascii=False) if svc else "none")
        raw = eng1.build_snapshot()["raw_records"]
        # RFC 6762 §10.2: the CF bit only replaces same-name/same-type
        # siblings.  The new SRV shares the instance name, so the old SRV is
        # flushed immediately; old A records live under the old target name,
        # so they are NOT flushed and leave via TTL expiry (§10.4).
        old_srv_left = [r for r in raw if r["type"] == "SRV"
                        and "printer-v2" not in r["rdata"]]
        check("cache-flush 后同名旧 SRV 已从缓存删除", not old_srv_left,
              detail=str([r["rdata"] for r in old_srv_left]))
        time.sleep(SHORT_TTL + 1.5)
        raw_after = eng1.build_snapshot()["raw_records"]
        old_left = [r for r in raw_after if r["rdata"] in
                    ("10.10.1.20", "10.10.9.9")]
        check("旧 target 的 A 记录随 TTL 过期回收（flush 不跨名删除）",
              not old_left, detail=str(old_left))
        still = service(eng1)
        check("过期回收后当前地址不受影响",
              bool(still) and still["address"] == "10.10.7.7",
              detail=json.dumps(still, ensure_ascii=False) if still else "")

        # ---- 5: TTL 0 goodbye (RFC 6762 §10.1) ----------------------------
        reply = control(net1["peer_sample"], "goodbye")
        check("样例应答告别命令", reply.get("ok") is True, detail=str(reply))
        gone = wait_until(lambda: service(eng1) is None, timeout=4)
        check("TTL=0 告别后该路服务立即撤下", gone,
              detail="service still present" if not gone else "")
        check("告别计数已累加",
              eng1.build_snapshot()["stats"]["goodbyes"] >= 1)

        # ---- other route keeps working while net1 is empty ----------------
        svc2 = service(engines[1][1])
        check("一路告别后另一路照常发现",
              bool(svc2) and svc2["address"] == NETS[1]["addr"],
              detail=json.dumps(svc2, ensure_ascii=False) if svc2 else "none")

        # ---- 6: silence -> TTL expiry withdraws the address ---------------
        net2, eng2 = engines[1]
        control(net2["peer_sample"], "silence")
        check("静默前服务可见", service(eng2) is not None)
        gone2 = wait_until(lambda: service(eng2) is None,
                           timeout=SHORT_TTL + 5)
        check("样例静默后记录随 TTL 过期自动撤下", gone2,
              detail=f"ttl={SHORT_TTL}s")
        control(net2["peer_sample"], "speak")
        back = wait_until(lambda: service(eng2) is not None, timeout=8)
        check("恢复样例后重新发现服务", bool(back),
              detail=json.dumps(back, ensure_ascii=False) if back else "none")

        # ---- 7: never-answering route does not block the good route -------
        dead = RouteEngine("net-dead", "127.0.0.3", "127.0.0.33",
                           verbose=False)
        dead.start()
        engines.append((dict(id="net-dead"), dead))
        time.sleep(2.5)
        still = service(eng2)
        check("无应答的一路不影响其他路发现",
              bool(still) and dead.build_snapshot()["services"] == [],
              detail=f"dead stats={dead.build_snapshot()['stats']}")

    finally:
        for _, engine in engines:
            engine.stop()
        for _, sample in samples:
            sample.stop()
        time.sleep(0.3)

    failed = [n for n, ok, _ in RESULTS if not ok]
    print("\n%d/%d 通过" % (len(RESULTS) - len(failed), len(RESULTS)))
    if failed:
        print("失败项:", "; ".join(failed))
        return 1
    print("全部通过")
    return 0


if __name__ == "__main__":
    sys.exit(main())
