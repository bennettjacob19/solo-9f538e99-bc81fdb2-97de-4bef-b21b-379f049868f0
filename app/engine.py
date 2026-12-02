"""Per-route mDNS discovery engine (RFC 6762 cache rules + DNS-SD assembly).

Each :class:`RouteEngine` owns one UDP socket bound to the local address of
one of the two attached networks.  The two engines run independently, so a
network that never answers does not slow discovery down on the other side.

Service view assembly (``build_snapshot``) only uses records from the *same
route*: a PTR/SRV/A triple received on socket A can never resolve a name seen
on socket B — that is exactly what "same-named printer on each network"
needs to be distinguished.
"""
from __future__ import annotations

import copy
import json
import socket
import threading
import time

from .dnsmsg import (Question, Record, TYPE_PTR, TYPE_SRV, TYPE_A, TYPE_TXT,
                     norm_name, parse_message, encode_query)

SERVICE_TYPE = norm_name("_ipp._tcp.local")
MDNS_PORT = 5353

# RFC 6762 §5.2: first queries at 1s, then back off 2/4/8 ... capped at 15s.
BACKOFF = [1, 1, 2, 4, 8, 15]
QUERY_TYPES = (TYPE_PTR, TYPE_SRV, TYPE_A, TYPE_TXT)


class RouteEngine:
    def __init__(self, route_id: str, local_addr: str,
                 peer_addr: str | None = None,
                 control_port: int = 5354, verbose: bool = True,
                 peers: list[dict] | None = None):
        """One engine per attached network.

        ``peers`` lists every device reachable on this network, each as
        ``{"id", "addr", "control_port"}`` — a network may hold several
        printers that can contend for the same instance name.  The legacy
        single-peer form (``peer_addr``) is still accepted.
        """
        self.route_id = route_id
        self.local_addr = local_addr
        self.control_port = control_port
        self.verbose = verbose
        if peers:
            self.peers = [dict(p) for p in peers]
            for p in self.peers:
                p.setdefault("control_port", control_port)
                p.setdefault("id", p["addr"])
        else:
            self.peers = [{"id": peer_addr or "peer",
                           "addr": peer_addr,
                           "control_port": control_port}]
        self.peer_addr = self.peers[0]["addr"]

        self._sock: socket.socket | None = None
        self._lock = threading.RLock()
        # cache[name][rtype] = {rkey: Record}
        self._cache: dict[str, dict[int, dict[tuple, Record]]] = {}
        self._stop = threading.Event()
        self._wake = threading.Event()
        self._threads: list[threading.Thread] = []
        self._attempt = 0
        self._last_error = ""
        self._pending_since: dict[str, float] = {}

        self.rx_packets = 0
        self.rx_records = 0
        self.goodbyes = 0
        self.flushes = 0
        self.tx_queries = 0
        self.last_packet_at = 0.0

    # -- lifecycle -----------------------------------------------------------
    def start(self):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((self.local_addr, MDNS_PORT))
        sock.settimeout(0.5)
        self._sock = sock
        self._threads = [
            threading.Thread(target=self._receive_loop, daemon=True,
                             name=f"{self.route_id}-rx"),
            threading.Thread(target=self._query_loop, daemon=True,
                             name=f"{self.route_id}-tx"),
        ]
        for t in self._threads:
            t.start()
        self.log(f"engine started, bound {self.local_addr}:{MDNS_PORT}, "
                 f"peer {self.peer_addr}")

    def stop(self):
        self._stop.set()
        self._wake.set()
        for t in self._threads:
            t.join(timeout=2)
        if self._sock:
            self._sock.close()
            self._sock = None

    def log(self, msg: str):
        if self.verbose:
            print(f"[{time.strftime('%H:%M:%S')}][{self.route_id}] {msg}",
                  flush=True)

    # -- cache primitives ----------------------------------------------------
    def _expire_locked(self, now: float):
        """Drop records whose TTL ran out (RFC 6762 §10.4)."""
        removed = 0
        for name in list(self._cache):
            for rtype in list(self._cache[name]):
                bucket = self._cache[name][rtype]
                dead = [k for k, rec in bucket.items()
                        if rec.expires_at <= now]
                for k in dead:
                    rec = bucket.pop(k)
                    removed += 1
                    self.log(f"expire  {rec.type_name:4s} {rec.name} "
                             f"-> {rec.rdata_text}")
                if not bucket:
                    del self._cache[name][rtype]
            if name in self._cache and not self._cache[name]:
                del self._cache[name]
        return removed

    def _store_locked(self, rec: Record, now: float):
        """Apply one incoming RR per RFC 6762 §10.2 / §10.4 / §10.5."""
        name = rec.name
        rtype = rec.rtype
        rec.updated_at = now

        # TTL 0 goodbye: delete the matching record immediately.
        if rec.ttl == 0:
            bucket = self._cache.get(name, {}).get(rtype, {})
            if rec.rkey in bucket:
                old = bucket.pop(rec.rkey)
                self.goodbyes += 1
                self.log(f"goodbye {old.type_name:4s} {old.name} -> "
                         f"{old.rdata_text}")
                if not bucket and name in self._cache and rtype in \
                        self._cache[name]:
                    del self._cache[name][rtype]
                if not self._cache.get(name):
                    self._cache.pop(name, None)
                self._pending_since.pop(name, None)
            return

        rec.expires_at = now + rec.ttl
        types = self._cache.setdefault(name, {})
        bucket = types.setdefault(rtype, {})

        if rec.flush:
            # Cache-flush: replace every other rdata of the same rrtype/name
            # with the same class (RFC 6762 §10.2).  The record itself is
            # upserted afterwards.
            flushed = [k for k in bucket if k != rec.rkey]
            for k in flushed:
                old = bucket.pop(k)
                self.flushes += 1
                self.log(f"flush   {old.type_name:4s} {old.name} removed "
                         f"{old.rdata_text}")
        existing = bucket.get(rec.rkey)
        if existing is None:
            self.log(f"learn   {rec.type_name:4s} {rec.name} -> "
                     f"{rec.rdata_text} (ttl={rec.ttl}"
                     f"{', CF' if rec.flush else ''})")
        else:
            rec.updated_at = max(now, existing.updated_at)
        bucket[rec.rkey] = rec

    def _all_records_locked(self) -> list[Record]:
        out = []
        for types in self._cache.values():
            for bucket in types.values():
                out.extend(bucket.values())
        return out

    # -- socket loops --------------------------------------------------------
    def _receive_loop(self):
        while not self._stop.is_set():
            try:
                data, addr = self._sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                return
            now = time.time()
            msg = parse_message(data)
            if msg is None or not msg.is_response:
                continue
            with self._lock:
                self.rx_packets += 1
                self.last_packet_at = now
                self._expire_locked(now)
                for rec in (*msg.answers, *msg.authorities, *msg.additionals):
                    if rec.rtype not in (TYPE_PTR, TYPE_SRV, TYPE_A, TYPE_TXT):
                        continue
                    rec.source = addr[0]
                    self.rx_records += 1
                    self._store_locked(rec, now)

    def _query_loop(self):
        while not self._stop.is_set():
            self.send_query()
            delay = BACKOFF[min(self._attempt, len(BACKOFF) - 1)]
            self._attempt += 1
            self._wake.wait(timeout=delay)
            self._wake.clear()

    def send_query(self):
        """Multicast/unicast one full service-instance question set."""
        if self._sock is None:
            return
        questions = [Question(SERVICE_TYPE, TYPE_PTR)]
        # Follow-up questions for every known instance/target keep the
        # discovery "warm" and re-learn records after a goodbye.
        with self._lock:
            known = list(self._cache.keys())
        for name in known:
            if name == SERVICE_TYPE:
                continue
            for rtype in QUERY_TYPES:
                questions.append(Question(name, rtype))
        try:
            for peer in self.peers:
                self._sock.sendto(encode_query(questions),
                                  (peer["addr"], MDNS_PORT))
            self.tx_queries += 1
            self._attempt = 0
        except OSError as exc:  # pragma: no cover - depends on environment
            self._last_error = str(exc)

    def request_now(self):
        """Let the web page trigger an immediate query."""
        self._wake.set()

    # -- control channel to the sample responder -----------------------------
    def send_command(self, command: str, payload: dict | None = None,
                     peer_id: str | None = None, timeout: float = 2.0) -> dict:
        body = dict(payload or {})
        body["command"] = command
        peer = self._resolve_peer(peer_id)
        if peer is None:
            return {"ok": False, "error": f"unknown peer {peer_id!r}"}
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(timeout)
        try:
            sock.sendto(json.dumps(body).encode(),
                        (peer["addr"], peer["control_port"]))
            data, _ = sock.recvfrom(4096)
            reply = json.loads(data.decode())
            reply.setdefault("peer", peer["id"])
            reply.setdefault("peer_addr", peer["addr"])
            return reply
        except (OSError, ValueError) as exc:
            return {"ok": False, "error": str(exc), "peer": peer["id"],
                    "peer_addr": peer["addr"]}
        finally:
            sock.close()

    def _resolve_peer(self, peer_id: str | None) -> dict | None:
        if peer_id is None:
            return self.peers[0]
        for peer in self.peers:
            if peer["id"] == peer_id or peer["addr"] == peer_id:
                return peer
        return None

    def peer_ids(self) -> list[str]:
        return [p["id"] for p in self.peers]

    # -- DNS-SD view assembly -------------------------------------------------
    def _alive_locked(self, rec: Record, now: float) -> bool:
        return rec.expires_at > now

    def build_snapshot(self) -> dict:
        """Assemble print service addresses from live PTR/SRV/A records."""
        now = time.time()
        with self._lock:
            self._expire_locked(now)
            cache_copy = copy.deepcopy(self._cache)
            rx_packets = self.rx_packets
            rx_records = self.rx_records
            tx_queries = self.tx_queries
            goodbyes = self.goodbyes
            flushes = self.flushes
            last_error = self._last_error
            pending = dict(self._pending_since)

        def alive(rec: Record) -> bool:
            return rec.expires_at > now

        services = []
        ptr_bucket = cache_copy.get(SERVICE_TYPE, {}).get(TYPE_PTR, {})
        for rkey, ptr in sorted(ptr_bucket.items()):
            _ = rkey
            if not alive(ptr):
                continue
            instance = ptr.rdata_text
            srv_bucket = cache_copy.get(instance, {}).get(TYPE_SRV, {})
            srvs = sorted((r for r in srv_bucket.values() if alive(r)),
                          key=lambda r: r.updated_at, reverse=True)

            entry = {
                "instance": instance,
                "status": "pending",
                "address": None,
                "port": None,
                "target": None,
                "srv_known": len(srv_bucket),
                "a_known": 0,
                "pending_since": pending.get(instance),
                "records": [],
                "sources": [],
            }
            newest = srvs[0] if srvs else None
            chosen = None
            chosen_a = None
            if newest is not None:
                a_bucket = cache_copy.get(newest.target, {}).get(TYPE_A, {})
                a_recs = [a for a in a_bucket.values() if alive(a)]
                entry["target"] = newest.target
                entry["a_known"] = len(a_bucket)
                if a_recs:
                    # The newest SRV is fully resolvable: switch to it.
                    chosen = newest
                    chosen_a = a_recs[0]
            if chosen is not None:
                entry.update(status="ready",
                             address=chosen_a.address,
                             port=chosen.port,
                             target=chosen.target)
                entry["records"] = self._record_dump(cache_copy, instance,
                                                     chosen, now)
            elif srv_bucket:
                # Newest SRV learned but its target A has not arrived yet.
                # Keep the previous address on screen as long as an older
                # SRV+A pair is itself still valid (RFC 6762 leaves valid
                # records in the cache until their TTL expires).
                entry["status"] = "pending"
                if instance not in pending:
                    with self._lock:
                        self._pending_since[instance] = now
                    entry["pending_since"] = now
                old = self._last_good_address(cache_copy, instance, now)
                if old:
                    entry["fallback"] = old
                entry["records"] = self._record_dump(cache_copy, instance,
                                                     None, now)
            else:
                entry["status"] = "pending"
            entry["sources"] = sorted({r.source for r in srv_bucket.values()
                                       if r.source and alive(r)})
            services.append(entry)

        return {
            "route_id": self.route_id,
            "local_addr": self.local_addr,
            "peer_addr": self.peer_addr,
            "peers": [{"id": p["id"], "addr": p["addr"],
                       "control_port": p["control_port"]}
                      for p in self.peers],
            "now": now,
            "services": services,
            "stats": {
                "rx_packets": rx_packets,
                "rx_records": rx_records,
                "tx_queries": tx_queries,
                "goodbyes": goodbyes,
                "flushes": flushes,
                "last_packet_ago": (now - self.last_packet_at
                                    if self.last_packet_at else None),
                "last_error": last_error,
            },
            "raw_records": self._raw_dump(cache_copy, now),
        }

    def _last_good_address(self, cache_copy, instance: str, now: float):
        """Return the newest still-valid SRV+A pair for an instance."""
        srv_bucket = cache_copy.get(instance, {}).get(TYPE_SRV, {})
        candidates = []
        for srv in srv_bucket.values():
            if srv.expires_at <= now:
                continue
            a_bucket = cache_copy.get(srv.target, {}).get(TYPE_A, {})
            for a in a_bucket.values():
                if a.expires_at > now:
                    candidates.append((srv.updated_at, srv, a))
        if not candidates:
            return None
        _, srv, a = max(candidates, key=lambda c: c[0])
        return {"address": a.address, "port": srv.port, "target": srv.target}

    def _record_dump(self, cache_copy, instance: str, chosen_srv, now: float):
        out = []
        types = cache_copy.get(instance, {})
        for rtype, bucket in sorted(types.items()):
            for rec in bucket.values():
                out.append({
                    "type": rec.type_name,
                    "name": rec.name,
                    "rdata": rec.rdata_text,
                    "ttl": rec.ttl,
                    "alive": rec.expires_at > now,
                    "flush": rec.flush,
                    "expires_in": round(max(0, rec.expires_at - now), 1),
                })
        if chosen_srv is not None:
            for bucket in cache_copy.get(chosen_srv.target, {}).values():
                for rec in bucket.values():
                    out.append({
                        "type": rec.type_name,
                        "name": rec.name,
                        "rdata": rec.rdata_text,
                        "ttl": rec.ttl,
                        "alive": rec.expires_at > now,
                        "flush": rec.flush,
                        "expires_in": round(max(0, rec.expires_at - now), 1),
                    })
        return out

    def _raw_dump(self, cache_copy, now: float):
        out = []
        for name, types in sorted(cache_copy.items()):
            for rtype, bucket in sorted(types.items()):
                for rec in bucket.values():
                    out.append({
                        "type": rec.type_name,
                        "name": name,
                        "rdata": rec.rdata_text,
                        "ttl": rec.ttl,
                        "alive": rec.expires_at > now,
                        "flush": rec.flush,
                        "expires_in": round(max(0, rec.expires_at - now), 1),
                    })
        return out
