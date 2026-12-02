"""Local UDP sample that impersonates one IPP printer on one network.

Two of these run side by side (different bind addresses / emulated networks),
both advertising the *same* service instance name, so the discovery page can
show the same-named printer with a different address on each route.

It speaks just enough mDNS/DNS-SD for the station to discover it:

* answers PTR/SRV/A/TXT questions on UDP 5353 (unicast, so the demo also
  works inside Docker user-defined bridges where multicast is unavailable);
* sends announcements split across several datagrams to exercise the
  receiver's fragmented-record assembly;
* control port 5354 accepts JSON commands: announce / change /
  change_noflush / goodbye / reset / silence / speak.
"""
from __future__ import annotations

import json
import os
import socket
import threading
import time

from .dnsmsg import (TYPE_A, TYPE_PTR, TYPE_SRV, TYPE_TXT,
                     encode_response, make_record, norm_name, parse_message)

MDNS_PORT = 5353
CONTROL_PORT = 5354


class SampleResponder:
    def __init__(self, route_id: str, bind_addr: str, peer_addr: str,
                 instance: str = "Office-Printer._ipp._tcp.local",
                 address: str = "10.10.1.20", port: int = 631,
                 ttl: int = 30, gap: float = 0.8):
        self.route_id = route_id
        self.bind_addr = bind_addr
        self.peer_addr = peer_addr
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

    # -- record sets ---------------------------------------------------------
    def _records(self, ttl: int | None = None, flush: bool = True):
        ttl = self.ttl if ttl is None else ttl
        return [
            make_record(self.service, TYPE_PTR, ttl, flush=flush,
                        target_name=self.instance),
            make_record(self.instance, TYPE_SRV, ttl, flush=flush,
                        port=self.port, target=self.target, priority=0,
                        weight=0),
            make_record(self.instance, TYPE_TXT, ttl, flush=flush,
                        txt=[f"txtvers=1", f"rp=ipp/print",
                             f"note=sample on {self.route_id}"]),
            make_record(self.target, TYPE_A, ttl, flush=flush,
                        address=self.address),
        ]

    def _send(self, records: list, *, split: bool = False):
        if self._sock is None:
            return
        if not split:
            groups = [records]
        else:
            # Each record in its own datagram -> the station must assemble
            # PTR + SRV + A before it can print an address.
            groups = [[r] for r in records]
        for group in groups:
            self._sock.sendto(encode_response(group),
                              (self.peer_addr, MDNS_PORT))
            self.tx_packets += 1
            if split and len(groups) > 1:
                time.sleep(self.gap)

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
                    "port": self.port}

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
            ptr = make_record(self.service, TYPE_PTR, self.ttl, flush=flush,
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
            return {"ok": True, "sent": len(zero), "generation":
                    self.generation}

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

    # -- loops ---------------------------------------------------------------
    def _answer_queries(self):
        while not self._stop.is_set():
            try:
                data, addr = self._sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                return
            msg = parse_message(data)
            if msg is None or msg.is_response:
                continue
            with self._lock:
                if self.silent or self.withdrawn:
                    continue
                wanted = {q.name for q in msg.questions}
                self.rx_queries += 1
                owned = {self.service, self.instance, self.target}
                if not (wanted & owned) and not any(
                        q.rtype == TYPE_PTR and q.name == self.service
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
                    self._send(uniq, split=False)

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
        if name == "status":
            return {"ok": True, "route_id": self.route_id,
                    "address": self.address, "port": self.port,
                    "target": self.target, "generation": self.generation,
                    "silent": self.silent, "withdrawn": self.withdrawn,
                    "announced": self.announced,
                    "tx_packets": self.tx_packets,
                    "rx_queries": self.rx_queries}
        return {"ok": False, "error": f"unknown command {name!r}"}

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
                             ttl=ttl, gap=gap)
    sample.start()
    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        sample.stop()


if __name__ == "__main__":
    main()
