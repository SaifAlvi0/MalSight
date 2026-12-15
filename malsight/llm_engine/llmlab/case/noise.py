"""Noise classification for timeline events (sub-phase 1.6b).

Rule 1, "noise/dns-svchost": Windows svchost.exe DNS lookups (port 53). These are
system resolver traffic and flood the timeline. They are hidden by default.

Safety rule: an event that mentions a host the sample references (from the static
report) is never hidden, even if svchost made the lookup. The sample may use the
system resolver, and that lookup can be the evidence you need.
"""
DNS_MARKERS = ("port 53", ":53", "dns")


def classify(event: dict, keep_hosts=()) -> str:
    detail = str(event.get("detail", ""))
    low = detail.lower()
    if any(h and h.lower() in low for h in keep_hosts):
        return ""
    is_svchost = "svchost" in low
    is_dns = event.get("kind") in ("dns-query", "network-connect") or any(m in low for m in DNS_MARKERS)
    if is_svchost and is_dns:
        return "noise/dns-svchost"
    return ""


def split(events, keep_hosts=(), show_noise=False):
    """Return (visible_events, hidden_count). Hidden events are counted, never deleted."""
    visible, hidden = [], 0
    for e in events:
        tag = classify(e, keep_hosts)
        if tag and not show_noise:
            hidden += 1
            continue
        visible.append({**e, "noise": tag})
    return visible, hidden
