"""Minimal PCAP reader that summarises TLS handshakes (sub-phase 1.5).

Pure Python, classic pcap only (what `tcpdump -w` writes). It reads TCP flows
to the lab ports and reports: SYN seen, ClientHello and its SNI, ServerHello,
plaintext TLS alerts, and who closed first. In TLS 1.3 everything after
ServerHello is encrypted, so a rejected certificate shows up only as a client
that stopped talking; the reader says so instead of guessing.
"""
import struct

MAGICS = {
    b"\xd4\xc3\xb2\xa1": ("<", 1e-6), b"\xa1\xb2\xc3\xd4": (">", 1e-6),
    b"\x4d\x3c\xb2\xa1": ("<", 1e-9), b"\xa1\xb2\x3c\x4d": (">", 1e-9),
}
ALERTS = {
    0: "close_notify", 10: "unexpected_message", 20: "bad_record_mac",
    40: "handshake_failure", 42: "bad_certificate", 43: "unsupported_certificate",
    44: "certificate_revoked", 45: "certificate_expired", 46: "certificate_unknown",
    47: "illegal_parameter", 48: "unknown_ca", 49: "access_denied",
    50: "decode_error", 51: "decrypt_error", 70: "protocol_version",
    71: "insufficient_security", 80: "internal_error", 90: "user_canceled",
    112: "unrecognized_name", 116: "certificate_required",
}
VERSIONS = {0x0301: "TLS1.0", 0x0302: "TLS1.1", 0x0303: "TLS1.2", 0x0304: "TLS1.3"}


def _packets(data):
    if len(data) < 24:
        raise ValueError("file too short for a pcap")
    m = MAGICS.get(data[:4])
    if not m:
        raise ValueError("not a classic pcap file (pcapng is not supported)")
    end, res = m
    linktype = struct.unpack(end + "I", data[20:24])[0]
    pos = 24
    while pos + 16 <= len(data):
        ts_s, ts_f, incl, _orig = struct.unpack(end + "IIII", data[pos:pos + 16])
        pos += 16
        pkt = data[pos:pos + incl]
        pos += incl
        yield ts_s + ts_f * res, linktype, pkt


def _tcp(linktype, pkt):
    """Returns (src_ip, sport, dst_ip, dport, flags, payload) or None."""
    if linktype == 1:
        if len(pkt) < 14:
            return None
        et, off = struct.unpack(">H", pkt[12:14])[0], 14
        if et == 0x8100 and len(pkt) >= 18:
            et, off = struct.unpack(">H", pkt[16:18])[0], 18
        if et != 0x0800:
            return None
    elif linktype == 113:
        if len(pkt) < 16 or struct.unpack(">H", pkt[14:16])[0] != 0x0800:
            return None
        off = 16
    elif linktype == 101:
        off = 0
    else:
        return None
    ip = pkt[off:]
    if len(ip) < 20 or ip[0] >> 4 != 4 or ip[9] != 6:
        return None
    ihl = (ip[0] & 0x0F) * 4
    total = min(struct.unpack(">H", ip[2:4])[0], len(ip))
    if len(ip) < ihl + 20 or total < ihl + 20:
        return None
    sport, dport = struct.unpack(">HH", ip[ihl:ihl + 4])
    doff = (ip[ihl + 12] >> 4) * 4
    flags = ip[ihl + 13]
    payload = ip[ihl + doff:total]
    src = ".".join(str(b) for b in ip[12:16])
    dst = ".".join(str(b) for b in ip[16:20])
    return src, sport, dst, dport, flags, payload


def _client_hello(msg):
    p = 2 + 32
    p += 1 + msg[p]
    p += 2 + int.from_bytes(msg[p:p + 2], "big")
    p += 1 + msg[p]
    sni, tls13 = None, False
    if p + 2 > len(msg):
        return sni, tls13
    end = min(len(msg), p + 2 + int.from_bytes(msg[p:p + 2], "big"))
    p += 2
    while p + 4 <= end:
        et = int.from_bytes(msg[p:p + 2], "big")
        el = int.from_bytes(msg[p + 2:p + 4], "big")
        data = msg[p + 4:p + 4 + el]
        p += 4 + el
        if et == 0 and len(data) >= 5:
            n = int.from_bytes(data[3:5], "big")
            sni = data[5:5 + n].decode("ascii", "replace").lower()
        elif et == 43 and data:
            vers = [data[1 + i:3 + i] for i in range(0, data[0], 2)]
            tls13 = b"\x03\x04" in vers
    return sni, tls13


def _server_hello(msg):
    version = int.from_bytes(msg[0:2], "big")
    p = 2 + 32
    p += 1 + msg[p]
    p += 3
    if p + 2 <= len(msg):
        end = min(len(msg), p + 2 + int.from_bytes(msg[p:p + 2], "big"))
        p += 2
        while p + 4 <= end:
            et = int.from_bytes(msg[p:p + 2], "big")
            el = int.from_bytes(msg[p + 2:p + 4], "big")
            data = msg[p + 4:p + 4 + el]
            p += 4 + el
            if et == 43 and data == b"\x03\x04":
                version = 0x0304
    return VERSIONS.get(version, "0x%04x" % version)


def _handshake(flow, side, body):
    pos = 0
    while pos + 4 <= len(body):
        mtype = body[pos]
        mlen = int.from_bytes(body[pos + 1:pos + 4], "big")
        msg = body[pos + 4:pos + 4 + mlen]
        if len(msg) < mlen:
            break
        if mtype == 1 and side == "client":
            flow["client_hello"] = True
            flow["sni"], flow["tls13_offered"] = _client_hello(msg)
        elif mtype == 2 and side == "server":
            flow["server_hello"] = True
            flow["tls_version"] = _server_hello(msg)
        elif mtype == 11 and side == "server":
            flow["certificate_plaintext"] = True
        pos += 4 + mlen


def _consume(flow, side, buf, ccs):
    while len(buf) >= 5:
        rtype, major = buf[0], buf[1]
        length = int.from_bytes(buf[3:5], "big")
        if rtype not in (20, 21, 22, 23) or major != 3:
            if not flow["client_hello"] and side == "client":
                flow["non_tls"] = True
            buf.clear()
            return
        if len(buf) < 5 + length:
            return
        body = bytes(buf[5:5 + length])
        del buf[:5 + length]
        flow["records_" + side] += 1
        try:
            if rtype == 20:
                ccs[side] = True
            elif rtype == 22 and not ccs[side]:
                _handshake(flow, side, body)
            elif rtype == 21 and not ccs[side] and len(body) == 2:
                flow["alerts"].append({
                    "from": side, "level": body[0], "description": body[1],
                    "name": ALERTS.get(body[1], "alert_%d" % body[1]),
                })
        except (IndexError, ValueError):
            flow["parse_errors"] += 1


def summarize_pcap(data, ports=(443, 8443)):
    """Returns a dict summary; raises ValueError for unreadable files."""
    flows, state, total = {}, {}, 0
    linktype = None
    for ts, linktype, pkt in _packets(data):
        total += 1
        t = _tcp(linktype, pkt)
        if not t:
            continue
        src, sport, dst, dport, flags, payload = t
        if dport in ports and sport not in ports:
            side, key = "client", (src, sport, dst, dport)
        elif sport in ports and dport not in ports:
            side, key = "server", (dst, dport, src, sport)
        else:
            continue
        if key not in flows:
            flows[key] = {
                "client": f"{key[0]}:{key[1]}", "server": f"{key[2]}:{key[3]}",
                "t_first": ts, "syn": False, "first_close": None,
                "client_hello": False, "sni": None, "tls13_offered": False,
                "server_hello": False, "tls_version": None,
                "certificate_plaintext": False, "alerts": [],
                "records_client": 0, "records_server": 0,
                "non_tls": False, "parse_errors": 0,
            }
            state[key] = {"client": bytearray(), "server": bytearray(),
                          "ccs": {"client": False, "server": False}}
        f = flows[key]
        if side == "client" and flags & 0x02 and not flags & 0x10:
            f["syn"] = True
        if flags & 0x05 and f["first_close"] is None:
            f["first_close"] = {"by": side, "type": "RST" if flags & 0x04 else "FIN"}
        if payload:
            st = state[key]
            st[side].extend(payload)
            _consume(f, side, st[side], st["ccs"])
    ordered = sorted(flows.values(), key=lambda x: x["t_first"])
    return {"packets": total, "linktype": linktype, "ports": list(ports), "flows": ordered}
