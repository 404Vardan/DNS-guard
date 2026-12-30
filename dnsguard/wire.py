"""Build and read DNS packets: A, CNAME and "no such name" answers only."""
import re
import secrets
import socket
import struct
import time
from dataclasses import dataclass

A, CNAME, IN = 1, 5, 1
SERVFAIL, NXDOMAIN = 2, 3
HEADER = struct.Struct("!6H")
MAX_POINTERS = 10  # per name; honest packets need one or two
LABEL = re.compile(rb"[A-Za-z0-9_-]{1,63}")


class WireError(ValueError):
    """The packet or name is not something we can use."""


@dataclass(frozen=True)
class Record:
    name: str
    rtype: int
    value: str  # an address for A, a name for CNAME
    ttl: int


@dataclass
class Message:
    txid: int
    is_reply: bool
    rcode: int
    qname: str
    qtype: int
    qclass: int
    records: list
    truncated: bool = False  # the server says: too long for UDP, ask over TCP


# ---------- building ----------

def _pack_name(name):
    labels = [part.encode("ascii", "replace") for part in name.rstrip(".").split(".")]
    if not all(LABEL.fullmatch(label) for label in labels):
        raise WireError(f"bad name: {name!r}")
    packed = b"".join(bytes([len(label)]) + label for label in labels) + b"\0"
    if len(packed) > 255:
        raise WireError("name too long")
    return packed


def _pack_record(record):
    if record.rtype == A:
        value = socket.inet_aton(record.value)
    else:
        value = _pack_name(record.value)
    fixed = struct.pack("!HHIH", record.rtype, IN, record.ttl, len(value))
    return _pack_name(record.name) + fixed + value


def _pack_question(name, qtype, qclass):
    return _pack_name(name) + struct.pack("!HH", qtype, qclass)


def build_query(txid, name):
    flags = 0x0100  # "recursion desired", as any stub resolver sends
    return HEADER.pack(txid, flags, 1, 0, 0, 0) + _pack_question(name, A, IN)


def build_reply(txid, qname, records, rcode=0, qtype=A, qclass=IN, additional=()):
    header = HEADER.pack(txid, 0x8180 | rcode, 1, len(records), 0, len(additional))
    body = b"".join(_pack_record(r) for r in [*records, *additional])
    return header + _pack_question(qname, qtype, qclass) + body


def random_case(name):
    """Random upper and lower case. A forger who cannot see it must guess it."""
    return "".join(c.upper() if secrets.randbits(1) else c.lower() for c in name)


# ---------- reading ----------

def _unpack(layout, data, offset):
    try:
        return struct.unpack_from(layout, data, offset)
    except struct.error:
        raise WireError("packet cut short") from None


def _read_name(data, offset):
    """Return (name, offset after the name). Pointers may only go backwards."""
    labels, after, earliest, hops = [], None, offset, 0
    while True:
        size = _unpack("!B", data, offset)[0]
        if size >= 0xC0:
            target = _unpack("!H", data, offset)[0] & 0x3FFF
            if target >= earliest:  # going forwards could loop for ever
                raise WireError("bad pointer")
            hops += 1
            if hops > MAX_POINTERS:
                raise WireError("too many pointers")
            after = after or offset + 2
            offset = earliest = target
        elif size == 0:
            name = b".".join(labels).decode("ascii")
            if len(name) > 253:
                raise WireError("name too long")
            return name, after or offset + 1
        else:
            label = data[offset + 1:offset + 1 + size]
            # This also refuses a dot inside a label, which could fake a name.
            if len(label) != size or not LABEL.fullmatch(label):
                raise WireError("bad label")
            labels.append(label)
            offset += 1 + size


def _read_record(data, offset):
    name, offset = _read_name(data, offset)
    rtype, rclass, ttl, size = _unpack("!HHIH", data, offset)
    offset += 10
    end = offset + size
    if end > len(data):
        raise WireError("record cut short")
    ttl = 0 if ttl >= 2**31 else ttl  # RFC 2181: such a TTL counts as zero
    record = None
    if rclass == IN and rtype == A:
        if size != 4:
            raise WireError("bad address")
        record = Record(name, A, socket.inet_ntoa(data[offset:end]), ttl)
    elif rclass == IN and rtype == CNAME:
        record = Record(name, CNAME, _read_name(data, offset)[0], ttl)
    return record, end


def parse(data):
    """Read the question and the answer section. The rest is never trusted."""
    txid, flags, questions, answers, _, _ = _unpack("!6H", data, 0)
    if questions != 1:
        raise WireError("expected one question")
    qname, offset = _read_name(data, HEADER.size)
    qtype, qclass = _unpack("!HH", data, offset)
    offset += 4
    records = []
    for _ in range(answers):
        record, offset = _read_record(data, offset)
        if record:
            records.append(record)
    return Message(txid, bool(flags & 0x8000), flags & 0xF, qname, qtype, qclass, records,
                   bool(flags & 0x0200))


def answer_for(message, name):
    """Follow CNAMEs from the name we asked for. Return (addresses, ttl)."""
    wanted, seen, ttls = name.lower().rstrip("."), set(), []
    while wanted not in seen:
        seen.add(wanted)
        mine = [r for r in message.records if r.name.lower() == wanted]
        addresses = [r for r in mine if r.rtype == A]
        if addresses:
            ttls += [r.ttl for r in addresses]
            return tuple(sorted({r.value for r in addresses})), min(ttls)
        aliases = [r for r in mine if r.rtype == CNAME]
        if not aliases:
            break
        ttls.append(aliases[0].ttl)
        wanted = aliases[0].value.lower()
    return (), 0


# ---------- DNS over TCP: a two-byte length, then the message ----------

def send_tcp(sock, data):
    sock.sendall(struct.pack("!H", len(data)) + data)


def recv_tcp(sock, seconds):
    """Read one message. The limit covers all of it, so a slow drip also ends."""
    deadline = time.monotonic() + seconds

    def read(size):
        data = b""
        while len(data) < size:
            left = deadline - time.monotonic()
            if left <= 0:
                raise WireError("TCP reply too slow")
            sock.settimeout(left)
            chunk = sock.recv(size - len(data))
            if not chunk:
                raise WireError("TCP closed early")
            data += chunk
        return data

    return read(struct.unpack("!H", read(2))[0])
