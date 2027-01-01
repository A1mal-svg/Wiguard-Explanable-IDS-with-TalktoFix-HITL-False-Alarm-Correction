"""Reads a Wireshark recording (.pcap / .pcapng) and turns it into connections
("flows") with WiGuard's wired features. Same maths as Step 08."""
import ipaddress
from collections import Counter, defaultdict

import numpy as np
import pandas as pd

from . import settings

FLOW_TIMEOUT_S = 120          # a flow ends after 120 s without packets (CICFlowMeter default)
MIN_PACKETS = 2               # single-packet flows have no duration/rate -> skipped
COVERED = ('TCP', 'UDP')      # the wired model only understands TCP and UDP

FLAG_BITS = {'fin': 0x01, 'syn': 0x02, 'rst': 0x04, 'psh': 0x08,
             'ack': 0x10, 'ece': 0x40, 'cwr': 0x80}


def _scapy():
    import logging
    logging.getLogger("scapy.runtime").setLevel(logging.ERROR)   # hide harmless parsing warnings
    mod = settings.import_or_install('scapy.all', 'scapy')
    if mod is None:
        raise SystemExit("❌ The 'scapy' library is needed to read recordings.")
    return mod


def read_packets(pcap_path):
    """Yield (time, src, dst, sport, dport, proto, payload_len, tcp_flags) per IPv4/IPv6 packet."""
    scapy = _scapy()
    IP, IPv6, TCP, UDP = scapy.IP, scapy.IPv6, scapy.TCP, scapy.UDP
    with scapy.PcapReader(pcap_path) as reader:          # streams: works for big files
        for pkt in reader:
            if IP in pkt:
                ip = pkt[IP]
                src, dst, proto = ip.src, ip.dst, int(ip.proto)
                ip_payload = int(ip.len) - int(ip.ihl) * 4 if ip.len is not None else len(ip.payload)
            elif IPv6 in pkt:
                ip = pkt[IPv6]
                src, dst, proto = ip.src, ip.dst, int(ip.nh)
                ip_payload = int(ip.plen) if ip.plen is not None else len(ip.payload)
            else:
                continue                                  # ARP etc. are not IP flows
            sport = dport = 0
            flags = 0
            payload = max(ip_payload, 0)
            if TCP in pkt:
                t = pkt[TCP]
                sport, dport, flags = int(t.sport), int(t.dport), int(t.flags)
                payload = max(ip_payload - int(t.dataofs) * 4, 0)
            elif UDP in pkt:
                u = pkt[UDP]
                sport, dport = int(u.sport), int(u.dport)
                payload = max(ip_payload - 8, 0)
            yield float(pkt.time), src, dst, sport, dport, proto, payload, flags


# ------------------------------------------------------------------ 2. Flows
def build_flows(packets):
    """Group packets into bidirectional flows and compute WiGuard's 14 features."""
    active, finished = {}, []

    def close(flow):
        finished.append(flow)

    for ts, src, dst, sport, dport, proto, length, flags in packets:
        a, b = (src, sport), (dst, dport)
        key = (min(a, b), max(a, b), proto)
        flow = active.get(key)
        if flow is not None and ts - flow['last'] > FLOW_TIMEOUT_S:
            close(active.pop(key))
            flow = None
        if flow is None:
            flow = {'src': src, 'sport': sport, 'dst': dst, 'dport': dport, 'proto': proto,
                    'first': ts, 'last': ts, 'lens': [], 'flags': {f: 0 for f in FLAG_BITS}}
            active[key] = flow
        flow['last'] = max(flow['last'], ts)
        flow['lens'].append(length)
        for f, bit in FLAG_BITS.items():
            if flags & bit:
                flow['flags'][f] += 1
    finished.extend(active.values())

    rows = []
    for fl in finished:
        n = len(fl['lens'])
        duration_s = fl['last'] - fl['first']
        lens = np.asarray(fl['lens'], dtype=float)
        row = {
            'src': f"{fl['src']}:{fl['sport']}", 'dst': f"{fl['dst']}:{fl['dport']}",
            'proto': {6: 'TCP', 17: 'UDP', 1: 'ICMP', 58: 'ICMPv6'}.get(fl['proto'], str(fl['proto'])),
            'packets': n,
            'flow_duration': duration_s * 1e6,                       # microseconds, like CICFlowMeter
            'rate': n / duration_s if duration_s > 0 else np.nan,    # packets per second
            'pkt_len_min': lens.min(), 'pkt_len_max': lens.max(),
            'pkt_len_avg': lens.mean(), 'pkt_len_std': lens.std(ddof=1) if n > 1 else 0.0,
            'tot_bytes': lens.sum(),
            **{f'{f}_flag_ratio': c / n for f, c in fl['flags'].items()},
            'is_tcp': float(fl['proto'] == 6),
            'is_udp': float(fl['proto'] == 17),
        }
        rows.append(row)
    return pd.DataFrame(rows)


def flows_from_recording(path):
    """Returns (usable TCP/UDP flows, number of flows that were skipped, number not covered).
    While reading, it also notes every new TCP connection attempt (SYN without ACK) for the
    device-level port-scan check; the result is in  flows.attrs['scanners']."""
    attempts = []

    def tap():
        for p in read_packets(path):
            ts, src, dst, sport, dport, proto, length, flags = p
            if proto == 6 and flags & FLAG_BITS['syn'] and not flags & FLAG_BITS['ack']:
                attempts.append((ts, src, dst, dport))
            yield p

    flows = build_flows(tap())
    cfg = settings.main().get('scan_check', {}) or {}
    scanners = find_scanners(attempts, cfg.get('window_seconds', 60), cfg.get('min_targets', 20))
    if flows.empty:
        flows.attrs['scanners'] = scanners
        return flows, 0, 0
    usable = (flows['packets'] >= MIN_PACKETS) & flows['rate'].notna()
    covered = flows['proto'].isin(COVERED)
    result = flows[usable & covered].reset_index(drop=True)
    result.attrs['scanners'] = scanners
    return result, int((~usable).sum()), int((usable & ~covered).sum())


# ------------------------------------------------------------------ 3. Device-level scan check
def _is_local(ip):
    try:
        a = ipaddress.ip_address(ip)
        return a.is_private or a.is_link_local
    except ValueError:
        return False


def _most_in_window(events, window_s):
    """events: [(time, target)] sorted by time -> most different targets inside any window."""
    best, start, counts = 0, 0, Counter()
    for t, target in events:
        counts[target] += 1
        while t - events[start][0] > window_s:
            old = events[start][1]
            counts[old] -= 1
            if counts[old] == 0:
                del counts[old]
            start += 1
        best = max(best, len(counts))
    return best


def find_scanners(attempts, window_s=60, min_targets=20):
    """attempts: [(time, src, dst, dport)] = new TCP connection attempts.
    A single knock looks harmless, so we look at each DEVICE: inside one time window, does it try
      - many different ports on ONE computer             -> PORT SCAN, or
      - the same port on many different LOCAL computers   -> NETWORK SWEEP?"""
    per_pair, per_port = defaultdict(list), defaultdict(list)
    for t, src, dst, dport in sorted(attempts):
        per_pair[(src, dst)].append((t, dport))
        if _is_local(dst):
            per_port[(src, dport)].append((t, dst))
    found = {}
    for (src, dst), ev in per_pair.items():
        n = _most_in_window(ev, window_s)
        if n >= min_targets and n > found.get(src, {}).get('targets', 0):
            found[src] = {'device': src, 'kind': 'PORT SCAN', 'targets': n,
                          'what': f"{n} different ports on {dst}"}
    for (src, port), ev in per_port.items():
        n = _most_in_window(ev, window_s)
        if n >= min_targets and n > found.get(src, {}).get('targets', 0):
            found[src] = {'device': src, 'kind': 'NETWORK SWEEP', 'targets': n,
                          'what': f"port {port} on {n} different local computers"}
    return sorted(found.values(), key=lambda r: -r['targets'])


def traffic_kind(row):
    ports = {int(str(row['dst']).rsplit(':', 1)[1]), int(str(row['src']).rsplit(':', 1)[1])}
    if 53 in ports:
        return 'DNS lookups'
    if row['proto'] == 'UDP' and 443 in ports:
        return 'QUIC (Google/YouTube)'
    if ports & {5353, 1900, 5355, 137, 138, 67, 68}:
        return 'Local device chatter'
    if row['proto'] == 'TCP' and ports & {443, 80}:
        return 'Normal web (HTTPS/HTTP)'
    return 'Other'
