"""Minimal DNS-SD / mDNS message codec (RFC 1035 + RFC 6762/6763).

Only the parts needed for the joint-debugging station are implemented:
message header, compressed names, question section and the RR types used by
``_ipp._tcp.local.`` service discovery (PTR/SRV/A/TXT).

Wire layout helpers in this module never raise on a truncated packet: they
return what can be decoded, because an mDNS listener must keep running even
when a peer sends something odd.
"""
from __future__ import annotations

import struct
from dataclasses import dataclass, field

# -- RR type / class constants -------------------------------------------------
TYPE_A = 1
TYPE_PTR = 12
TYPE_TXT = 16
TYPE_SRV = 33
TYPE_ANY = 255

CLASS_IN = 1
CLASS_CS = 0x8000  # class IN with the RFC 6762 cache-flush bit (bit 15)
CACHE_FLUSH_BIT = 0x8000

TYPE_NAMES = {TYPE_A: "A", TYPE_PTR: "PTR", TYPE_TXT: "TXT",
              TYPE_SRV: "SRV", TYPE_ANY: "ANY"}


def norm_name(name: str) -> str:
    """Normalize an mDNS name: lower case, single trailing dot."""
    name = name.strip()
    if not name:
        return "."
    return name.rstrip(".").lower() + "."


# -- Message containers --------------------------------------------------------
@dataclass
class Question:
    name: str
    qtype: int
    qclass: int = CLASS_IN
    qu: bool = False  # unicast-response bit (class bit 15)

    def class_raw(self) -> int:
        return self.qclass | (CACHE_FLUSH_BIT if self.qu else 0)


@dataclass
class Record:
    """One resource record held in the cache."""
    name: str
    rtype: int
    rclass: int
    ttl: int
    rdata: bytes
    flush: bool = False
    rdata_text: str = ""
    # SRV/A structured rdata
    priority: int = 0
    weight: int = 0
    port: int = 0
    target: str = ""          # SRV target (normalized)
    address: str = ""         # A record IPv4 text
    txt: list = field(default_factory=list)
    expires_at: float = 0.0   # wall-clock expiry, filled in by the engine
    updated_at: float = 0.0
    source: str = ""          # sender IP this record arrived from (per-route)

    @property
    def type_name(self) -> str:
        return TYPE_NAMES.get(self.rtype, str(self.rtype))

    @property
    def rkey(self) -> tuple:
        """Identity of the rdata, used to tell record updates apart."""
        if self.rtype == TYPE_SRV:
            return (self.target, self.port)
        if self.rtype in (TYPE_PTR,):
            return (self.rdata_text,)
        return (self.rdata,)


@dataclass
class DNSMessage:
    qid: int = 0
    flags: int = 0
    questions: list = field(default_factory=list)
    answers: list = field(default_factory=list)
    authorities: list = field(default_factory=list)
    additionals: list = field(default_factory=list)

    @property
    def is_response(self) -> bool:
        return bool(self.flags & 0x8400)

    @property
    def opcode(self) -> int:
        return (self.flags >> 11) & 0xF


# -- Decoding ------------------------------------------------------------------
def _decode_name(buf: bytes, offset: int, base: int = 0):
    """Decode a wire name starting at ``offset``.

    ``base`` is the absolute position of the rdata containing this name;
    non-pointer labels inside an rdata are indexed relative to that base per
    RFC 1035 §4.1.4, while compression pointers are always absolute.
    """
    labels = []
    seen_pointers = 0
    pos = offset
    consumed = None
    while True:
        if pos >= len(buf):
            break
        length = buf[pos]
        if length == 0:
            if consumed is None:
                consumed = pos + 1
            break
        if length & 0xC0 == 0xC0:  # compression pointer (absolute offset)
            if pos + 1 >= len(buf):
                break
            pointer = ((length & 0x3F) << 8) | buf[pos + 1]
            if consumed is None:
                consumed = pos + 2
            seen_pointers += 1
            if seen_pointers > 16 or pointer >= len(buf):  # loop / bogus
                break
            pos = pointer
            continue
        pos += 1
        labels.append(buf[pos:pos + length].decode("utf-8", "replace"))
        pos += length
    if consumed is None:
        consumed = pos
    return (norm_name(".".join(labels)) if labels else "."), consumed


def _parse_rdata(rtype: int, rdata: bytes, buf: bytes | None = None,
                 rdata_off: int = 0):
    """Decode typed rdata.

    PTR/SRV rdata may contain compression pointers (RFC 1035 4.1.4); those
    reference the whole message, so the full buffer and the rdata's absolute
    offset are needed to resolve them.
    """
    out = dict(rdata_text="", target="", port=0, priority=0, weight=0,
               address="", txt=[])
    if rtype == TYPE_A and len(rdata) == 4:
        out["address"] = ".".join(str(b) for b in rdata)
        out["rdata_text"] = out["address"]
    elif rtype == TYPE_PTR:
        if buf is not None:
            name, _ = _decode_name(buf, rdata_off)
        else:
            name, _ = _decode_name(rdata, 0)
        out["rdata_text"] = name
    elif rtype == TYPE_SRV and len(rdata) >= 7:
        out["priority"], out["weight"], out["port"] = struct.unpack(
            "!HHH", rdata[:6])
        if buf is not None:
            name, _ = _decode_name(buf, rdata_off + 6)
        else:
            name, _ = _decode_name(rdata, 6)
        out["target"] = name
        out["rdata_text"] = f"{name}:{out['port']}"
    elif rtype == TYPE_TXT:
        pos = 0
        while pos < len(rdata):
            ln = rdata[pos]
            pos += 1
            if ln == 0 or pos + ln > len(rdata):
                break
            out["txt"].append(rdata[pos:pos + ln].decode("utf-8", "replace"))
            pos += ln
        out["rdata_text"] = " ".join(out["txt"])
    else:
        out["rdata_text"] = rdata.hex()
    return out


def _parse_rr(buf: bytes, offset: int):
    name, offset = _decode_name(buf, offset)
    if offset + 10 > len(buf):
        return None, offset
    rtype, rclass, ttl, rdlen = struct.unpack("!HHIH", buf[offset:offset + 10])
    offset += 10
    rdata = buf[offset:offset + rdlen]
    next_offset = offset + rdlen
    flush = bool(rclass & CACHE_FLUSH_BIT)
    rec = Record(name=name, rtype=rtype, rclass=rclass & 0x7FFF, ttl=ttl,
                 rdata=rdata, flush=flush,
                 **_parse_rdata(rtype, rdata, buf=buf, rdata_off=offset))
    return rec, next_offset


def parse_message(data: bytes) -> DNSMessage | None:
    if len(data) < 12:
        return None
    qid, flags, qd, an, ns, ar = struct.unpack("!6H", data[:12])
    msg = DNSMessage(qid=qid, flags=flags)
    offset = 12
    try:
        for _ in range(qd):
            name, offset = _decode_name(data, offset)
            if offset + 4 > len(data):
                return msg
            qtype, qclass = struct.unpack("!HH", data[offset:offset + 4])
            offset += 4
            msg.questions.append(Question(
                name=name, qtype=qtype, qclass=qclass & 0x7FFF,
                qu=bool(qclass & CACHE_FLUSH_BIT)))
        for bucket, count in ((msg.answers, an),
                              (msg.authorities, ns),
                              (msg.additionals, ar)):
            for _ in range(count):
                rec, offset = _parse_rr(data, offset)
                if rec is None:
                    return msg
                bucket.append(rec)
    except struct.error:
        return msg
    return msg


# -- Encoding ------------------------------------------------------------------
class _Writer:
    def __init__(self):
        self.buf = bytearray()
        self.name_offsets: dict[str, int] = {}

    def pack(self, fmt, *values):
        self.buf.extend(struct.pack(fmt, *values))

    def write_name(self, name: str):
        name = norm_name(name)
        if name == ".":
            self.buf.append(0)
            return
        labels = name.rstrip(".").split(".")
        for i in range(len(labels)):
            suffix = norm_name(".".join(labels[i:]))
            if suffix in self.name_offsets:
                ptr = self.name_offsets[suffix]
                self.buf.extend(struct.pack("!H", 0xC000 | ptr))
                return
            self.name_offsets[suffix] = len(self.buf)
            label = labels[i].encode("utf-8")
            self.buf.append(len(label))
            self.buf.extend(label)
        self.buf.append(0)

    def write_question(self, q: Question):
        self.write_name(q.name)
        self.pack("!HH", q.qtype, q.class_raw())

    def write_rr(self, rec: Record):
        start = len(self.buf)
        self.write_name(rec.name)
        self.pack("!HHIH", rec.rtype,
                  rec.rclass | (CACHE_FLUSH_BIT if rec.flush else 0),
                  rec.ttl, len(rec.rdata))
        self.buf.extend(rec.rdata)
        return start


def encode_query(questions: list[Question], qid: int = 0) -> bytes:
    w = _Writer()
    # mDNS queries use id 0 and flags 0 (standard query, opcode 0).
    w.pack("!6H", qid, 0, len(questions), 0, 0, 0)
    for q in questions:
        w.write_question(q)
    return bytes(w.buf)


def build_srv_rdata(port: int, target: str, priority: int = 0,
                    weight: int = 0) -> bytes:
    """Raw SRV rdata on the wire; used as the RFC 6762 tie-break token."""
    w = _Writer()
    w.pack("!HHH", priority, weight, port)
    w.write_name(target)
    return bytes(w.buf)


def encode_probe(candidate: str, srv_rdata_blob: bytes,
                 qid: int = 0) -> bytes:
    """RFC 6762 §8.1 probe for a candidate service instance name.

    The question section asks for SRV (and TXT) of the candidate; the
    authority section carries the *proposed* SRV RR with class ANY and
    TTL 0.  Its rdata bytes are what peers compare in the §8.2 tie-break.
    """
    candidate = norm_name(candidate)
    w = _Writer()
    w.pack("!6H", qid, 0, 2, 0, 1, 0)
    w.write_question(Question(candidate, TYPE_SRV))
    w.write_question(Question(candidate, TYPE_TXT))
    w.write_name(candidate)
    w.pack("!HHIH", TYPE_SRV, 255, 0, len(srv_rdata_blob))  # class ANY
    w.buf.extend(srv_rdata_blob)
    return bytes(w.buf)


def encode_response(records: list[Record], qid: int = 0,
                    authoritative: bool = True) -> bytes:
    w = _Writer()
    flags = 0x8400 if authoritative else 0x8000  # response + AA
    w.pack("!6H", qid, flags, 0, len(records), 0, 0)
    # rdata may contain compressed names (PTR/SRV), so build it with the
    # writer and back-patch the 16-bit length field.
    for rec in records:
        name_start = len(w.buf)
        w.write_name(rec.name)
        len_pos = len(w.buf)
        w.pack("!HHIH", rec.rtype,
               rec.rclass | (CACHE_FLUSH_BIT if rec.flush else 0),
               rec.ttl, 0)
        rdata_start = len(w.buf)
        if rec.rtype == TYPE_PTR:
            w.write_name(rec.rdata_text)
        elif rec.rtype == TYPE_SRV:
            w.pack("!HHH", rec.priority, rec.weight, rec.port)
            w.write_name(rec.target)
        elif rec.rtype == TYPE_A:
            w.buf.extend(bytes(int(p) for p in rec.address.split(".")))
        else:
            w.buf.extend(rec.rdata)
        struct.pack_into("!H", w.buf, len_pos + 8, len(w.buf) - rdata_start)
        _ = name_start
    return bytes(w.buf)


def make_record(name: str, rtype: int, ttl: int, *, flush: bool = True,
                rclass: int = CLASS_IN, **kw) -> Record:
    """Convenience builder that fills rdata from typed keyword arguments."""
    rec = Record(name=norm_name(name), rtype=rtype, rclass=rclass, ttl=ttl,
                 rdata=b"", flush=flush)
    if rtype == TYPE_A:
        rec.address = kw["address"]
        rec.rdata = bytes(int(p) for p in rec.address.split("."))
        rec.rdata_text = rec.address
    elif rtype == TYPE_PTR:
        rec.rdata_text = norm_name(kw["target_name"])
    elif rtype == TYPE_SRV:
        rec.priority = kw.get("priority", 0)
        rec.weight = kw.get("weight", 0)
        rec.port = kw["port"]
        rec.target = norm_name(kw["target"])
        rec.rdata_text = f"{rec.target}:{rec.port}"
    elif rtype == TYPE_TXT:
        parts = [p.encode("utf-8") for p in kw.get("txt", [])]
        rec.txt = kw.get("txt", [])
        rec.rdata = b"".join(bytes([len(p)]) + p for p in parts)
        rec.rdata_text = " ".join(rec.txt)
    else:
        rec.rdata = kw.get("rdata", b"")
        rec.rdata_text = rec.rdata.hex()
    return rec
