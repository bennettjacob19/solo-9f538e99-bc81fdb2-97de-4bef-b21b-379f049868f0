"""End-to-end tests for RFC 6762 §8.1/§8.2 probing and printer renaming.

Real UDP sockets on loopback, no mocks.  Topology:

  net1 (web 127.0.0.1): p1 127.0.0.11 + p2 127.0.0.12  (two printers)
  net2 (web 127.0.0.2): p3 127.0.0.22                   (one printer)

Scenarios:
  1. discovery sees all three printers, two on the same route;
  2. renaming to a name already published on the same network is rejected,
     and the device keeps its old name;
  3. two devices on the same network contend for one free name at the same
     time: exactly one wins, the loser keeps its old name;
  4. a name used on the *other* network is not a conflict (route isolation);
  5. the winner's old name is withdrawn with TTL 0 goodbyes and the new name
     is published with the same IP address and port;
  6. during probing the old name still answers normal queries;
  7. raw probe tie-break: the lexicographically greater SRV rdata answers,
     the smaller one stays silent (§8.2 (a) determinism).

Run:  PYTHONPATH=/workspace python3 tests/test_rename.py
"""
from __future__ import annotations

import json
import socket
import sys
import threading
import time

sys.path.insert(0, "/workspace")

from app.dnsmsg import (Question, TYPE_PTR, TYPE_SRV, build_srv_rdata,
                        encode_probe, encode_query, norm_name,
                        parse_message)  # noqa: E402
from app.engine import RouteEngine  # noqa: E402
from app.sample_responder import (CONTROL_PORT, MDNS_PORT,
                                  SampleResponder)  # noqa: E402

# (id, web-side address, sample bind address, printer IP, start instance)
P1 = dict(id="p1", local="127.0.0.1", bind="127.0.0.11",
          addr="10.10.1.20", inst="Office-Printer._ipp._tcp.local")
P2 = dict(id="p2", local="127.0.0.1", bind="127.0.0.12",
          addr="10.10.1.21", inst="Marketing-Printer._ipp._tcp.local")
P3 = dict(id="p3", local="127.0.0.2", bind="127.0.0.22",
          addr="10.20.2.20", inst="Warehouse-Printer._ipp._tcp.local")
SHORT_TTL = 12
RESULTS = []


def check(name: str, ok: bool, detail: str = ""):
    RESULTS.append((name, ok, detail))
    print(f"{'PASS' if ok else 'FAIL'}  {name}" + (f"  ({detail})" if detail
                                                   else ""))


def wait_until(predicate, timeout: float, interval: float = 0.1):
    deadline = time.time() + timeout
    while time.time() < deadline:
        value = predicate()
        if value:
            return value
        time.sleep(interval)
    return predicate()


def control(bind: str, command: str, timeout: float = 3.0, **kw) -> dict:
    body = dict(kw)
    body["command"] = command
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.sendto(json.dumps(body).encode(), (bind, CONTROL_PORT))
        data, _ = sock.recvfrom(4096)
        return json.loads(data.decode())
    finally:
        sock.close()


def wait_phase(bind: str, phases, timeout: float) -> dict:
    deadline = time.time() + timeout
    last = {}
    while time.time() < deadline:
        last = control(bind, "rename_status", timeout=2.0)
        if (last.get("state") or {}).get("phase") in phases:
            return last
        time.sleep(0.1)
    return last


def instances(engine: RouteEngine) -> set[str]:
    return {s["instance"] for s in engine.build_snapshot()["services"]}


def svc_by_instance(engine: RouteEngine, instance: str):
    want = norm_name(instance)
    for svc in engine.build_snapshot()["services"]:
        if svc["instance"] == want:
            return svc
    return None


def ask(web_local: str, peer_bind: str, name: str, qtype: int = TYPE_SRV):
    """Send a normal query from an ephemeral web-side port and return the
    unicast response (or None on timeout).

    The responder sends its reply to this exact source address:port, so no
    shared-socket delivery tricks are needed.
    """
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(2.0)
    try:
        sock.bind((web_local, 0))
        sock.sendto(encode_query([Question(norm_name(name), qtype)]),
                    (peer_bind, MDNS_PORT))
        data, _ = sock.recvfrom(4096)
        return parse_message(data)
    except OSError:
        return None
    finally:
        sock.close()


def main() -> int:
    samples: list[SampleResponder] = []
    engines: list[RouteEngine] = []
    try:
        # ---- bring up the three devices and two route engines -------------
        s1 = SampleResponder("net1", P1["bind"], P1["local"],
                             instance=P1["inst"], address=P1["addr"],
                             ttl=SHORT_TTL, gap=0.3,
                             peers=[P1["local"], P2["bind"]])
        s2 = SampleResponder("net1", P2["bind"], P1["local"],
                             instance=P2["inst"], address=P2["addr"],
                             ttl=SHORT_TTL, gap=0.3,
                             peers=[P2["local"], P1["bind"]])
        s3 = SampleResponder("net2", P3["bind"], P3["local"],
                             instance=P3["inst"], address=P3["addr"],
                             ttl=SHORT_TTL, gap=0.3,
                             peers=[P3["local"]])
        for s in (s1, s2, s3):
            s.start()
            samples.append(s)

        e1 = RouteEngine("net1", P1["local"], peers=[
            {"id": "p1", "addr": P1["bind"], "control_port": CONTROL_PORT},
            {"id": "p2", "addr": P2["bind"], "control_port": CONTROL_PORT}],
            verbose=False)
        e2 = RouteEngine("net2", P3["local"], peers=[
            {"id": "p3", "addr": P3["bind"], "control_port": CONTROL_PORT}],
            verbose=False)
        e1.start()
        e2.start()
        engines += [e1, e2]

        # ---- 1: discovery, two printers on one route, one on the other ----
        def net1_ready():
            insts = instances(e1)
            return insts if {norm_name(P1["inst"]),
                             norm_name(P2["inst"])} <= insts else None
        check("net1 同时发现两台打印机",
              bool(wait_until(net1_ready, 15)),
              detail=str(instances(e1)))
        net2 = wait_until(
            lambda: instances(e2) if norm_name(P3["inst"]) in instances(e2)
            else None, 15)
        check("net2 发现独立的第三台打印机", bool(net2), detail=str(net2))
        check("两路缓存隔离：net2 看不到 net1 的实例",
              not (instances(e2) & instances(e1)),
              detail=f"net1={instances(e1)} net2={instances(e2)}")

        # ---- 2: occupied-name rename must be rejected ---------------------
        reply = control(P1["bind"], "rename",
                        name=P2["inst"])  # p1 wants p2's current name
        check("占用名申请被同步拒绝（邻居缓存快路径）",
              reply.get("ok") is False and reply.get("conflict") is True,
              detail=str(reply))
        time.sleep(0.4)
        st = control(P1["bind"], "rename_status")
        check("被拒设备继续使用原名",
              st.get("instance") == norm_name(P1["inst"])
              and st["state"]["phase"] == "conflict",
              detail=str(st))
        check("拒绝后原名在发现页仍可见",
              svc_by_instance(e1, P1["inst"]) is not None)

        # ---- 3: simultaneous contention for one free name -----------------
        free_name = "Color-Printer._ipp._tcp.local"
        barrier = threading.Barrier(2)
        outcomes = {}

        def contend(dev):
            barrier.wait()
            outcomes[dev["id"]] = control(dev["bind"], "rename",
                                          name=free_name, timeout=4.0)

        t1 = threading.Thread(target=contend, args=(P1,))
        t2 = threading.Thread(target=contend, args=(P2,))
        t1.start(); t2.start()
        t1.join(); t2.join()
        # Both requests were accepted into the probing phase.
        check("两台的争名申请都进入探名流程",
              all(r.get("queued") == "rename"
                  for r in outcomes.values()),
              detail=str(outcomes))
        for dev in (P1, P2):
            wait_phase(dev["bind"],
                       ("renamed", "conflict", "error"), timeout=8)
        time.sleep(1.2)  # let the winner's announcements land in the cache
        final = {dev["id"]: control(dev["bind"], "rename_status")
                 for dev in (P1, P2)}
        winners = [dev_id for dev_id, st_ in final.items()
                   if st_["state"].get("phase") == "renamed"
                   and st_["state"].get("candidate") == norm_name(free_name)]
        losers = [dev_id for dev_id, st_ in final.items()
                  if st_["state"].get("phase") == "conflict"]
        check("同网两台争同一个空名：恰好一台改成",
              len(winners) == 1 and len(losers) == 1,
              detail=f"winners={winners} losers={losers}")
        loser_dev = P1 if losers[0] == "p1" else P2
        winner_dev = P2 if winners[0] == "p2" else P1
        check("落选设备继续使用原名",
              final[losers[0]].get("instance")
              == norm_name(loser_dev["inst"]),
              detail=str(final[losers[0]]))
        check("赢家已切换到新实例名",
              final[winners[0]].get("instance") == norm_name(free_name),
              detail=str(final[winners[0]]))
        check("发现页 net1 上新名与落选者原名同时可查",
              {norm_name(free_name), norm_name(loser_dev["inst"])}
              <= instances(e1),
              detail=str(instances(e1)))

        # ---- 4: same name on the OTHER network is not a conflict ----------
        # p3 (net2) renames to the name p1/p2 fought over on net1.
        r3 = control(P3["bind"], "rename", name=free_name, timeout=4.0)
        check("另一路同名设备照常发布，不算占名（申请被受理）",
              r3.get("queued") == "rename", detail=str(r3))
        st3 = wait_phase(P3["bind"], ("renamed", "conflict"), 8)
        check("跨网改名成功",
              st3["state"].get("phase") == "renamed", detail=str(st3))
        time.sleep(1.0)
        check("同网两台 + 另一路同名：两路仍能同时查到该名",
              norm_name(free_name) in instances(e1)
              and norm_name(free_name) in instances(e2),
              detail=f"net1={instances(e1)} net2={instances(e2)}")

        # ---- 5: winner kept the same IP address and port ------------------
        win_svc = svc_by_instance(e1, free_name)
        check("赢家以原 IP 和端口发布新名",
              win_svc is not None and win_svc["status"] == "ready"
              and win_svc["address"] == winner_dev["addr"]
              and win_svc["port"] == 631,
              detail=json.dumps(win_svc, ensure_ascii=False) if win_svc
              else "missing")
        check("赢家旧名已被 TTL 0 告别撤下",
              svc_by_instance(e1, winner_dev["inst"]) is None,
              detail=str(instances(e1)))

        # ---- 6: old name keeps answering while probing --------------------
        probe_name = "Lab-Printer._ipp._tcp.local"
        # Warm the control channel so the first measured datagram is not a
        # cold-start delay, then issue the rename.
        control(loser_dev["bind"], "rename_status")
        ctl_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        ctl_sock.settimeout(4.0)
        ctl_sock.sendto(json.dumps(
            {"command": "rename", "name": probe_name}).encode(),
            (loser_dev["bind"], CONTROL_PORT))
        kick_raw, _ = ctl_sock.recvfrom(4096)
        kick = json.loads(kick_raw.decode())
        ctl_sock.close()
        # While the probe rounds run, the old name must keep answering
        # ordinary SRV queries; retry across the whole probe window in case
        # the very first datagram is still in flight.
        answering = False
        probe_deadline = time.time() + 1.0
        while time.time() < probe_deadline:
            msg = ask(loser_dev["local"], loser_dev["bind"],
                      loser_dev["inst"])
            if msg is not None and any(
                    r.name == norm_name(loser_dev["inst"])
                    and r.rtype == TYPE_SRV for r in msg.answers):
                answering = True
                break
            phase = control(loser_dev["bind"], "rename_status",
                            timeout=2.0).get("state", {}).get("phase")
            if phase not in ("probing",):
                break
            time.sleep(0.1)
        check("探名等待期间原名照常应答", kick.get("queued") == "rename"
              and answering,
              detail=f"kick={kick} answering={answering}")
        stl = wait_phase(loser_dev["bind"], ("renamed", "conflict"), 8)
        check("无竞争时探名通过并改名成功",
              stl["state"].get("phase") == "renamed", detail=str(stl))
        time.sleep(1.0)
        lab = svc_by_instance(e1, probe_name)
        check("再次改名后新名以原地址发布",
              lab is not None and lab["address"] == loser_dev["addr"]
              and lab["port"] == 631,
              detail=json.dumps(lab, ensure_ascii=False) if lab else "none")

        # ---- 7: raw probe tie-break determinism (§8.2 (a)) ----------------
        # A hand-built probe with a deliberately small SRV rdata must be
        # answered defensively by an owner; a deliberately large one must
        # be met with silence.
        owner = s3  # currently publishes free_name on net2
        owner_name = norm_name(free_name)
        small = build_srv_rdata(1, "a-slightly-smaller-target.local")
        big = build_srv_rdata(65535,
                              "zzz-much-greater-target-name._ipp._tcp.local")

        def raw_probe(blob):
            # Probe from an ephemeral web-side port.  The owner unicasts a
            # copy of its defensive response to this exact source port (in
            # addition to the multicast), so no shared 5353 socket is needed.
            # Bounded read count keeps the test from livelocking on the
            # responder's periodic announcements.
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.settimeout(1.2)
            defensive = None
            try:
                sock.bind((P3["local"], 0))
                sock.sendto(encode_probe(owner_name, blob),
                            (P3["bind"], MDNS_PORT))
                for _ in range(8):
                    try:
                        data, _ = sock.recvfrom(4096)
                    except socket.timeout:
                        break
                    msg = parse_message(data)
                    if msg is not None and msg.is_response and any(
                            r.name == owner_name for r in msg.answers):
                        defensive = msg
                        break
            finally:
                sock.close()
            return defensive

        time.sleep(1.3)  # ride out the defensive-answer rate limit window
        answered = raw_probe(small)
        check("较小 rdata 的 probe 收到防御应答（占用方胜出）",
              answered is not None and any(
                  r.name == owner_name for r in answered.answers),
              detail="no answer" if answered is None
              else str([r.type_name for r in answered.answers]))
        time.sleep(1.3)
        silent = raw_probe(big)
        check("较大 rdata 的 probe 无人应答（发起方在 tie-break 中胜出）",
              silent is None,
              detail="got an answer anyway" if silent else "silence")

    finally:
        for engine in engines:
            engine.stop()
        for sample in samples:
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
