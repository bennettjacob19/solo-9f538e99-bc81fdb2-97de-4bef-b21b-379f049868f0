"""Local UDP sample that impersonates one IPP printer on one network.

Several of these may run on the *same* emulated network (different bind
addresses), so the demo covers two printers contending for one service
instance name as well as two isolated networks each hosting a printer.

It speaks just enough mDNS/DNS-SD for the station to discover it:

* answers PTR/SRV/A/TXT questions on UDP 5353 (unicast, so the demo also
  works inside Docker user-defined bridges where multicast is unavailable);
* sends announcements split across several datagrams to exercise the
  receiver's fragmented-record assembly;
* implements RFC 6762 §8.1/§8.2 name probing: a rename sends three probe
  rounds for the candidate name; a defensive answer means the name is
  already taken on this network and the rename is rejected, while during
  the whole probe window the old name keeps answering normally;
* two devices probing the same free name at once resolve the race with
  the §8.2 (a) lexicographic SRV-rdata tie-break, so exactly one wins;
* after a successful rename it sends TTL 0 goodbyes for every old-name
  record and announces the new name from the same IP address and port;
* control port 5354 accepts JSON commands: announce / change /
  change_noflush / goodbye / reset / silence / speak / rename /
  rename_status / status.
"""
from __future__ import annotations

import json
import os
import socket
import threading
import time

from .dnsmsg import (TYPE_A, TYPE_ANY, TYPE_PTR, TYPE_SRV, TYPE_TXT,
                     build_srv_rdata, encode_probe, encode_response,
                     make_record, norm_name, parse_message)

MDNS_PORT = 5353
CONTROL_PORT = 5354

# RFC 6762 §8.1: three probe rounds with 250 ms spacing; each round leaves
# a listening window.  Timings are a little relaxed for a containerised
# demo while preserving the three-round shape.
PROBE_ROUNDS = 3
PROBE_GAP = 0.35
# Don't answer defensive probes for the same name more than once per second.
DEFENSE_MIN_GAP = 1.0


class SampleResponder:
    def __init__(self, route_id: str, bind_addr: str, peer_addr: str,
                 instance: str = "Office-Printer._ipp._tcp.local",
                 address: str = "10.10.1.20", port: int = 631,
                 ttl: int = 30, gap: float = 0.8,
                 peers: list[str] | None = None):
        self.route_id = route_id
        self.bind_addr = bind_addr
        self.peer_addr = peer_addr
        # Every device reachable on this network (never includes ourselves).
        self.peers = list(peers) if peers else [peer_addr]
        if bind_addr in self.peers:
            self.peers.remove(bind_addr)
        self.instance = norm_name(instance)
        self.service = norm_name("_ipp._tcp.local")
        self.target = self.instance  # SRV target == instance (typical)
        self.address = address
        self.port = port
        self.ttl = ttl
        self.gap = gap  # delay between fragmented announcement packets

        self._sock: socket.socket | None = None
        self._ctl: socket.socket | None = None
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self.silent = False
        self.withdrawn = False
        self.generation = 0
        self.announced = False
        self.tx_packets = 0
        self.rx_queries = 0

        # name -> {"src": ip, "srv_rdata": bytes|None, "expires": float}
        # Learned by passively watching other devices' responses on this
        # network; powers the fast reject and the probe tie-break logic.
        self._neighbors: dict[str, dict] = {}
        # Conflict events delivered to the in-flight rename worker, if any.
        self._conflicts: list[dict] = []
        self._conflict_event = threading.Event()
        self._renaming = False
        self._candidate = ""
        self._candidate_blob = b""
        self.rename_state: dict = {"phase": "idle"}
        self._last_defense: dict[str, float] = {}

    # -- record sets ---------------------------------------------------------
    def _records(self, ttl: int | None = None, flush: bool = True,
                 instance: str | None = None, target: str | None = None):
        """Build the owned RR set.  Defaults to the current identity; an
        explicit instance/target is used by the rename transition."""
        ttl = self.ttl if ttl is None else ttl
        inst = self.instance if instance is None else norm_name(instance)
        tgt = self.target if target is None else norm_name(target)
        return [
            # RFC 6762 §10.2: the service-enumeration PTR is a *shared* RR —
            # every printer on the network contributes one — so it must NOT
            # carry the cache-flush bit, or peers would erase each other.
            make_record(self.service, TYPE_PTR, ttl, flush=False,
                        target_name=inst),
            # SRV/TXT/A are unique to this host and stay cache-flush.
            make_record(inst, TYPE_SRV, ttl, flush=flush,
                        port=self.port, target=tgt, priority=0, weight=0),
            make_record(inst, TYPE_TXT, ttl, flush=flush,
                        txt=["txtvers=1", "rp=ipp/print",
                             f"note=sample on {self.route_id}"]),
            make_record(tgt, TYPE_A, ttl, flush=flush,
                        address=self.address),
        ]

    def _send(self, records: list, *, split: bool = False,
              to: str | None = None, port: int = MDNS_PORT):
        if self._sock is None:
            return
        if not split:
            groups = [records]
        else:
            # Each record in its own datagram -> the station must assemble
            # PTR + SRV + A before it can print an address.
            groups = [[r] for r in records]
        for group in groups:
            data = encode_response(group)
            if to is None:
                # Unsolicited announcements are multicast in real mDNS: every
                # device on the network must see them (neighbours need them to
                # build the name-ownership table behind probe tie-breaks).
                self._send_all_peers(data)
            else:
                # A unicast reply goes back to the exact sender address:port,
                # which may be an ephemeral query port rather than 5353.
                self._sock.sendto(data, (to, port))
            self.tx_packets += 1
            if split and len(groups) > 1:
                time.sleep(self.gap)

    def _send_all_peers(self, data: bytes):
        if self._sock is None:
            return
        for peer in self.peers:
            self._sock.sendto(data, (peer, MDNS_PORT))

    # -- neighbour cache (passive observation of same-network devices) -------
    def _remember(self, msg, src: str, now: float):
        for rec in (*msg.answers, *msg.authorities, *msg.additionals):
            if rec.rtype not in (TYPE_PTR, TYPE_SRV, TYPE_TXT):
                continue
            if rec.ttl == 0:
                # Only a real owner's goodbye clears ownership; a stray TTL 0
                # must not erase someone else's in-flight probe entry.
                entry = self._neighbors.get(rec.name)
                if entry is not None and entry.get("src") == src:
                    self._neighbors.pop(rec.name, None)
                continue
            entry = self._neighbors.setdefault(rec.name, {})
            entry["src"] = src
            entry["expires"] = now + max(rec.ttl, 1)
            # A live response (non-zero TTL) means the sender actually
            # publishes the name — this is an ownership entry, unlike the
            # short-lived entries created for in-flight probes.
            entry["owned"] = True
            entry.pop("probing", None)
            if rec.rtype == TYPE_SRV:
                entry["srv_rdata"] = rec.rdata
            if rec.rtype == TYPE_PTR:
                entry.setdefault("srv_rdata", None)

    def _neighbor_holds(self, name: str, now: float | None = None) -> dict | None:
        now = time.time() if now is None else now
        entry = self._neighbors.get(name)
        if entry is None:
            return None
        if entry.get("expires", 0) <= now:
            self._neighbors.pop(name, None)
            return None
        return entry

    # -- behaviours ----------------------------------------------------------
    def announce(self, split: bool = True):
        with self._lock:
            if self.silent:
                return {"ok": True, "skipped": "silent"}
            self.withdrawn = False
            self._send(self._records(), split=split)
            self.announced = True
            return {"ok": True, "sent": len(self._records()) if split else 1,
                    "generation": self.generation, "address": self.address,
                    "port": self.port, "instance": self.instance}

    def change_address(self, new_address: str, new_port: int | None = None,
                       new_target: str | None = None, flush: bool = True,
                       split: bool = True):
        """Move the printer: new SRV first, new A one packet later.

        The SRV target is a new host name, so during the gap the cache holds
        a new SRV whose A record has not arrived — the exact window where the
        station must keep showing the old address as long as the old records
        are themselves still valid.

        With ``flush=False`` the old SRV stays valid (fallback possible);
        with ``flush=True`` RFC 6762 §10.2 removes the old SRV at once, so
        the service is pending without a fallback until the new A arrives.
        """
        with self._lock:
            old_target = self.target
            self.address = new_address
            if new_port is not None:
                self.port = new_port
            if new_target:
                self.target = norm_name(new_target)
            self.generation += 1
            if self.silent:
                return {"ok": True, "skipped": "silent"}
            srv = make_record(self.instance, TYPE_SRV, self.ttl, flush=flush,
                              port=self.port, target=self.target)
            # Shared service-enumeration PTR: never cache-flush (§10.2).
            ptr = make_record(self.service, TYPE_PTR, self.ttl, flush=False,
                              target_name=self.instance)
            a = make_record(self.target, TYPE_A, self.ttl, flush=flush,
                            address=self.address)
            # Packet 1: PTR + new SRV (no new A yet).
            self._send([ptr, srv], split=False)
            time.sleep(self.gap)
            # Packet 2: new A completes the new triple.
            self._send([a], split=False)
            return {"ok": True, "old_target": old_target,
                    "new_target": self.target,
                    "new": f"{self.address}:{self.port}",
                    "flush": flush, "generation": self.generation}

    def goodbye(self):
        """RFC 6762 §10.1: TTL 0 for every owned record, CF bit set.

        The sample also stops answering subsequent questions, like a real
        printer that has shut its mDNS stack down.
        """
        with self._lock:
            if self.silent:
                return {"ok": True, "skipped": "silent"}
            zero = self._records(ttl=0)
            self._send(zero, split=False)
            self.announced = False
            self.withdrawn = True
            return {"ok": True, "sent": len(zero),
                    "generation": self.generation}

    def reset(self, address: str | None = None, port: int | None = None):
        result = self.goodbye()
        time.sleep(self.gap)
        with self._lock:
            if address:
                self.address = address
            if port:
                self.port = port
            self.generation += 1
        result2 = self.announce(split=True)
        return {"ok": True, "goodbye": result, "announce": result2}

    def set_silence(self, silent: bool):
        with self._lock:
            self.silent = silent
            if not silent:
                self.withdrawn = False
            return {"ok": True, "silent": self.silent}

    # -- RFC 6762 §8.1/§8.2 name probing -------------------------------------
    def rename(self, new_name: str) -> dict:
        """Probe for ``new_name`` on the local network, then rename.

        Rejects synchronously on obvious pre-conditions; the actual probe
        sequence runs on a worker thread (it blocks for ~1 s) and reports
        progress through :attr:`rename_state`, readable via the
        ``rename_status`` control command.
        """
        candidate = norm_name(new_name)
        with self._lock:
            if self._renaming:
                return {"ok": False, "error": "another rename in progress",
                        "state": dict(self.rename_state)}
            if candidate == self.instance:
                return {"ok": False,
                        "error": "candidate equals current instance name"}
            if self.silent:
                return {"ok": False, "error": "responder is silent"}
            # Fast pre-check: the passive neighbour cache already knows the
            # name is published on this network.  In-flight probes of other
            # contenders do not count as ownership.  The probe below remains
            # the authoritative test.
            seen = self._neighbor_holds(candidate)
            if seen is not None and seen.get("owned"):
                self.rename_state = {
                    "phase": "conflict", "candidate": candidate,
                    "reason": "neighbor cache", "src": seen.get("src", ""),
                    "at": time.time()}
                return {"ok": False, "conflict": True,
                        "reason": "name already used on this network",
                        "src": seen.get("src", ""),
                        "state": dict(self.rename_state)}
            self._renaming = True
            self._conflicts = []
            self._conflict_event.clear()
            self._candidate = candidate
            self._candidate_blob = build_srv_rdata(self.port, candidate)
            self.rename_state = {"phase": "probing", "candidate": candidate,
                                 "round": 0, "at": time.time()}
        threading.Thread(target=self._rename_worker, daemon=True,
                         name=f"{self.route_id}-rename").start()
        return {"ok": True, "queued": "rename", "candidate": candidate,
                "state": dict(self.rename_state)}

    def _rename_worker(self):
        candidate = self._candidate
        old_name = self.instance
        try:
            conflict = self._probe_candidate(candidate, self._candidate_blob)
            if conflict is not None:
                with self._lock:
                    self.rename_state = {
                        "phase": "conflict", "candidate": candidate,
                        "reason": conflict.get("reason", "defensive answer"),
                        "src": conflict.get("src", ""), "at": time.time()}
                self.log(f"rename rejected: {candidate} held by "
                         f"{conflict.get('src')} ({conflict.get('reason')})")
                return
            # All probe rounds clean: commit the rename.  The IP address and
            # port of the service stay exactly the same.
            with self._lock:
                old_records = self._records(ttl=0)
                self.instance = candidate
                self.target = candidate
                self.generation += 1
                new_records = self._records()
                self._neighbors.pop(candidate, None)
                self.rename_state = {"phase": "committing",
                                     "candidate": candidate,
                                     "old_name": old_name, "at": time.time()}
            # 1) TTL 0 goodbye withdraws every old-name record (§10.1).
            self._send(old_records, split=False)
            time.sleep(self.gap)
            # 2) Publish the new name, same IP:port, split across datagrams;
            #    send twice so one dropped UDP packet cannot stall discovery.
            self._send(new_records, split=True)
            time.sleep(1.0)
            self._send(new_records, split=True)
            with self._lock:
                self.announced = True
                self.rename_state = {
                    "phase": "renamed", "candidate": candidate,
                    "old_name": old_name, "address": self.address,
                    "port": self.port, "at": time.time()}
            self.log(f"renamed {old_name} -> {candidate} "
                     f"(same {self.address}:{self.port})")
        except Exception as exc:  # pragma: no cover - defensive
            with self._lock:
                self.rename_state = {"phase": "error",
                                     "candidate": candidate,
                                     "error": str(exc), "at": time.time()}
        finally:
            with self._lock:
                self._renaming = False

    def _probe_candidate(self, candidate: str, blob: bytes) -> dict | None:
        """Send three probe rounds; return a conflict event or ``None``.

        Every round transmits to *all* same-network peers and then waits
        ``PROBE_GAP`` seconds for defensive answers.  The old name keeps
        answering queries throughout — probing never touches live records.
        """
        packet = encode_probe(candidate, blob)
        for round_no in range(1, PROBE_ROUNDS + 1):
            with self._lock:
                self.rename_state.update(phase="probing", round=round_no)
            self._send_all_peers(packet)
            # Event-driven wait: no busy lock polling, so the control and
            # query threads stay schedulable throughout the probe window.
            if self._conflict_event.wait(timeout=PROBE_GAP):
                with self._lock:
                    if self._conflicts:
                        return dict(self._conflicts[0])
        return None

    # -- mDNS receive: queries, probes and neighbour traffic -----------------
    def _handle_probe(self, msg, src: str, src_port: int = MDNS_PORT):
        """RFC 6762 §8.2 reaction to an incoming probe."""
        now = time.time()
        for auth in msg.authorities:
            if auth.rtype != TYPE_SRV or auth.rclass != TYPE_ANY:
                continue
            name = auth.name
            incoming_blob = auth.rdata
            with self._lock:
                own_active = self._renaming and name == self._candidate
                own_blob = self._candidate_blob if own_active else b""

            # A probe for a name we ourselves publish is always an ownership
            # conflict (unless the rdata is identical, i.e. our own probe).
            if name == self.instance and not own_active:
                if self.silent or self.withdrawn:
                    continue
                own_srv_blob = build_srv_rdata(self.port, self.target)
                if incoming_blob != own_srv_blob and own_srv_blob > incoming_blob:
                    self._defend(name, src, now, src_port)
                continue

            # Record the contender's probe *before* arbitrating, so a probe
            # arriving while we are already probing can see the other side's
            # rdata in the neighbour table.  Short TTL: a winner's real
            # announcements overwrite it; a loser's entry expires on its own.
            prev = self._neighbors.get(name, {})
            if src != self.bind_addr and not prev.get("owned"):
                self._neighbors[name] = {
                    "src": src, "srv_rdata": incoming_blob,
                    "expires": now + 2.0, "probing": True,
                    "owned": prev.get("owned", False)}

            entry = self._neighbor_holds(name, now)
            if entry is not None and entry.get("owned") \
                    and entry.get("src") != src:
                # A third party already owns/publishes the name: the probing
                # newcomer loses regardless, answer defensively on its behalf.
                self._defend(name, src, now, src_port)
                continue

            if own_active and incoming_blob == own_blob:
                # We are probing this exact free name ourselves, and now see
                # another contender's probe.  §8.2 (a) compares the proposed
                # SRV rdata; the greater side answers defensively and wins,
                # the smaller side stays silent and records its conflict.
                # §8.2 (c) makes identical rdata a re-probe case on real
                # hardware; here address:port is unique per device, so the
                # sender IP is the deterministic final tie-break that
                # guarantees exactly one winner.
                i_win = (own_blob, self.bind_addr) > (incoming_blob, src)
                if i_win:
                    self._defend(name, src, now, src_port)
                else:
                    self._conflicts.append({
                        "name": name, "src": src,
                        "reason": "concurrent probe tie-break lost",
                        "their_rdata": incoming_blob.hex()})
                    self._conflict_event.set()
                continue

            if entry is not None and entry.get("src") != src \
                    and entry.get("srv_rdata") is not None:
                # A later third contender: defend if the recorded contender
                # outranks the newcomer under the same ordering.
                if (entry["srv_rdata"], entry["src"]) > (incoming_blob, src):
                    self._defend(name, src, now, src_port)
                continue

            # Genuinely free name, first probe seen and we are not probing
            # it ourselves: stay quiet (RFC 6762: free names get no answer).

    def _defend(self, name: str, src: str, now: float,
                src_port: int = MDNS_PORT):
        last = self._last_defense.get(name, 0.0)
        if now - last < DEFENSE_MIN_GAP:
            return
        self._last_defense[name] = now
        with self._lock:
            if self.silent or self.withdrawn:
                return
            records = self._records()
        # RFC 6762 §8.2: a defensive response is multicast so every probing
        # host on the network hears it, not just the one that triggered it.
        self._send(records, split=False)
        # Also unicast a copy to the probing host's source port: a probe may
        # originate from an ephemeral port that the multicast (to 5353) would
        # never reach.
        if src_port != MDNS_PORT:
            self._send(records, split=False, to=src, port=src_port)
        self.log(f"defensive answer for {name} against probe from {src}")

    def _answer_queries(self):
        while not self._stop.is_set():
            try:
                data, addr = self._sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                return
            msg = parse_message(data)
            if msg is None:
                continue
            src = addr[0]
            src_port = addr[1]
            now = time.time()
            if msg.is_response:
                with self._lock:
                    self._remember(msg, src, now)
                continue
            # A non-empty authority section marks a probe (§8.1).
            if msg.authorities:
                self._handle_probe(msg, src, src_port)
                continue
            with self._lock:
                if self.silent or self.withdrawn:
                    continue
                wanted = {q.name for q in msg.questions}
                self.rx_queries += 1
                owned = {self.service, self.instance, self.target}
                if not (wanted & owned) and not any(
                        q.qtype == TYPE_PTR and q.name == self.service
                        for q in msg.questions):
                    continue
                # Answer with the records relevant to each question.
                by_name_type = {}
                for rec in self._records():
                    by_name_type.setdefault((rec.name, rec.rtype), rec)
                answer = []
                for q in msg.questions:
                    if (q.name, q.qtype) in by_name_type:
                        answer.append(by_name_type[(q.name, q.qtype)])
                    elif q.name == self.service:
                        answer.append(by_name_type[(self.service, TYPE_PTR)])
                if answer:
                    # Deduplicate while preserving order.
                    seen, uniq = set(), []
                    for rec in answer:
                        key = (rec.name, rec.rtype, rec.rdata_text)
                        if key not in seen:
                            seen.add(key)
                            uniq.append(rec)
                    # Query answers are unicast back to the querier's exact
                    # address:port; only unsolicited announcements go
                    # network-wide.
                    self._send(uniq, split=False, to=src, port=src_port)

    def _control_loop(self):
        while not self._stop.is_set():
            try:
                data, addr = self._ctl.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                return
            try:
                cmd = json.loads(data.decode())
            except ValueError:
                reply = {"ok": False, "error": "bad json"}
            else:
                reply = self._dispatch(cmd)
            try:
                self._ctl.sendto(json.dumps(reply).encode(), addr)
            except OSError:
                pass

    def _dispatch(self, cmd: dict) -> dict:
        name = cmd.get("command")
        # Commands that sleep between fragmented packets must not block the
        # UDP control socket (a blocked recvfrom drops subsequent commands).
        if name in ("change", "change_noflush", "reset"):
            threading.Thread(target=self._dispatch_blocking,
                             args=(dict(cmd),), daemon=True).start()
            return {"ok": True, "queued": name}
        return self._dispatch_blocking(cmd)

    def _dispatch_blocking(self, cmd: dict) -> dict:
        name = cmd.get("command")
        if name == "announce":
            return self.announce(split=bool(cmd.get("split", True)))
        if name == "change":
            return self.change_address(cmd["address"],
                                       cmd.get("port"),
                                       new_target=cmd.get("target"),
                                       flush=bool(cmd.get("flush", True)),
                                       split=bool(cmd.get("split", True)))
        if name == "change_noflush":
            return self.change_address(cmd["address"],
                                       cmd.get("port"),
                                       new_target=cmd.get("target"),
                                       flush=False)
        if name == "goodbye":
            return self.goodbye()
        if name == "reset":
            return self.reset(cmd.get("address"), cmd.get("port"))
        if name == "silence":
            return self.set_silence(True)
        if name == "speak":
            return self.set_silence(False)
        if name == "rename":
            return self.rename(cmd.get("name", ""))
        if name == "rename_status":
            with self._lock:
                return {"ok": True, "route_id": self.route_id,
                        "instance": self.instance, "address": self.address,
                        "port": self.port,
                        "state": dict(self.rename_state),
                        "renaming": self._renaming}
        if name == "status":
            with self._lock:
                return {"ok": True, "route_id": self.route_id,
                        "instance": self.instance,
                        "address": self.address, "port": self.port,
                        "target": self.target, "generation": self.generation,
                        "silent": self.silent, "withdrawn": self.withdrawn,
                        "announced": self.announced,
                        "tx_packets": self.tx_packets,
                        "rx_queries": self.rx_queries,
                        "rename_state": dict(self.rename_state),
                        "neighbors": sorted(self._neighbors.keys())}
        return {"ok": False, "error": f"unknown command {name!r}"}

    def log(self, msg: str):
        print(f"[{time.strftime('%H:%M:%S')}][{self.route_id}] {msg}",
              flush=True)

    def start(self):
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind((self.bind_addr, MDNS_PORT))
        self._sock.settimeout(0.5)

        self._ctl = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._ctl.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._ctl.bind((self.bind_addr, CONTROL_PORT))
        self._ctl.settimeout(0.5)

        threading.Thread(target=self._answer_queries, daemon=True,
                         name=f"{self.route_id}-mdns").start()
        threading.Thread(target=self._control_loop, daemon=True,
                         name=f"{self.route_id}-ctl").start()
        print(f"[{time.strftime('%H:%M:%S')}][{self.route_id}] sample "
              f"responder on {self.bind_addr}, answering to {self.peer_addr}",
              flush=True)
        # Unsolicited initial announcement, split into separate datagrams.
        # Sent twice with a short pause so one dropped UDP datagram cannot
        # leave the station with a PTR-only cache.
        def _initial():
            self.announce(split=True)
            time.sleep(1.2)
            self.announce(split=True)
        threading.Thread(target=_initial, daemon=True).start()

    def stop(self):
        self._stop.set()
        for sock in (self._sock, self._ctl):
            if sock:
                sock.close()
        self._sock = self._ctl = None


def _parse_peers() -> list[str]:
    raw = os.environ.get("PEERS", "").strip()
    if raw:
        return [p.strip() for p in raw.split(",") if p.strip()]
    return [os.environ.get("PEER_ADDR", "127.0.0.1")]


def main():
    route_id = os.environ.get("ROUTE_ID", "net1")
    bind_addr = os.environ.get("BIND_ADDR", "127.0.0.11")
    peer_addr = os.environ.get("PEER_ADDR", "127.0.0.1")
    address = os.environ.get("PRINTER_ADDR", "10.10.1.20")
    port = int(os.environ.get("PRINTER_PORT", "631"))
    ttl = int(os.environ.get("RECORD_TTL", "30"))
    gap = float(os.environ.get("PACKET_GAP", "0.8"))
    instance = os.environ.get("INSTANCE",
                              "Office-Printer._ipp._tcp.local")
    sample = SampleResponder(route_id, bind_addr, peer_addr,
                             instance=instance, address=address, port=port,
                             ttl=ttl, gap=gap, peers=_parse_peers())
    sample.start()
    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        sample.stop()


if __name__ == "__main__":
    main()
