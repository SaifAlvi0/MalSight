"""IP plan (1.8): turns hardcoded IP addresses found by the extractor into lab mappings.

Only global addresses are mapped. A sample that connects straight to an IP never
asks DNS, so the lab maps the IP itself: lab rewrites that destination to the
emulator (tools/ipmap.sh), and Windows gets a host route to lab (routes_add_ip.ps1),
because Windows has no gateway. The plan is plain data: set "map" to false on any
entry before a run."""
import argparse
import ipaddress
import json
from pathlib import Path

PLAN_SCHEMA = "llmlab-ip-plan/1"
NOTE = ("hardcoded address found in the sample; version strings can look like IPs, "
        "so set map to false for any that is not a real destination")


def _ipv4(text):
    ip = ipaddress.ip_address(text)
    if ip.version != 4:
        raise ValueError(f"only IPv4 is mapped in 1.8: {text}")
    return ip


def build_ip_plan(report, lab_ip):
    lab = _ipv4(lab_ip)
    entries = []
    for item in report.get("ips", []):
        if item.get("category") != "global":
            continue
        ip = _ipv4(item["value"])
        if ip == lab or not ip.is_global:
            continue
        entries.append({"ip": str(ip), "map": True,
                        "sources": sorted(item.get("sources", [])), "note": NOTE})
    entries.sort(key=lambda e: int(ipaddress.ip_address(e["ip"])))
    return {"schema": PLAN_SCHEMA, "lab_ip": str(lab), "entries": entries}


def validate_plan(plan):
    if not isinstance(plan, dict) or plan.get("schema") != PLAN_SCHEMA:
        raise ValueError("not a MalSight AI lab IP plan")
    lab = _ipv4(plan.get("lab_ip", ""))
    seen = set()
    for e in plan.get("entries", []):
        ip = _ipv4(e.get("ip", ""))
        if not ip.is_global or ip == lab:
            raise ValueError(f"entry may not be mapped: {ip}")
        if ip in seen:
            raise ValueError(f"duplicate entry: {ip}")
        seen.add(ip)
        if not isinstance(e.get("map"), bool):
            raise ValueError(f"map must be true or false: {ip}")
    return plan


def mapped_ips(plan):
    validate_plan(plan)
    return [e["ip"] for e in plan["entries"] if e["map"]]


def routes_script(plan, add=True):
    validate_plan(plan)
    lab = plan["lab_ip"]
    head = ["# MalSight AI lab 1.8: host routes so this Windows machine reaches mapped IPs via the lab.",
            "# Generated from the IP plan. Run as Administrator. Routes do not survive a reboot."]
    body = []
    for ip in mapped_ips(plan):
        if add:
            body.append(f"route add {ip} mask 255.255.255.255 {lab}")
        else:
            body.append(f"route delete {ip}")
    return "\n".join(head + body) + "\n"


def main(argv=None):
    ap = argparse.ArgumentParser(description="Build the 1.8 IP plan and Windows route scripts.")
    ap.add_argument("--report", required=True)
    ap.add_argument("--lab-ip", default="192.168.20.10")
    ap.add_argument("--out", required=True)
    ap.add_argument("--share", default="lab/share")
    a = ap.parse_args(argv)
    report = json.loads(Path(a.report).read_text(encoding="utf-8"))
    plan = validate_plan(build_ip_plan(report, a.lab_ip))
    Path(a.out).write_text(json.dumps(plan, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    share = Path(a.share)
    share.mkdir(parents=True, exist_ok=True)
    add_ps, del_ps = share / "routes_add_ip.ps1", share / "routes_del_ip.ps1"
    add_ps.write_text(routes_script(plan, True), encoding="utf-8")
    del_ps.write_text(routes_script(plan, False), encoding="utf-8")
    print(f"IP plan: {len(plan['entries'])} global address(es), {len(mapped_ips(plan))} mapped")
    for e in plan["entries"]:
        print(f"  {e['ip']:<18} map={e['map']}  sources={','.join(e['sources'])}")
    print(f"written: {a.out}, {add_ps}, {del_ps}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
