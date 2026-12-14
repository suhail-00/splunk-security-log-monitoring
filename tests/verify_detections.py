"""Re-implements the Splunk detections in Python and checks them against the sample log.
Also extracts every rex pattern from searches/detections.spl and confirms it compiles and matches.
Run:  python tests/verify_detections.py            (uses data/auth_sample.log)"""
import re, sys, collections, xml.etree.ElementTree as ET
from pathlib import Path
from datetime import datetime

root = Path(__file__).resolve().parent.parent
log = Path(sys.argv[1]) if len(sys.argv) > 1 else root / "data" / "auth_sample.log"
lines = [l for l in log.read_text().splitlines() if l.strip()]
fails = []; ok = 0
def check(name, cond, detail=""):
    global ok
    print(("PASS " if cond else "FAIL ") + name + (f"  [{detail}]" if detail else ""))
    ok += bool(cond)
    if not cond: fails.append(name)

IP = re.compile(r"from (?P<src_ip>\d+\.\d+\.\d+\.\d+)")
USER = re.compile(r"for (invalid user )?(?P<user>\S+) from")
SUDO = re.compile(r"sudo:\s+(?P<sudo_user>\S+) .*COMMAND=(?P<command>.*)")
TS = re.compile(r"^(\w{3}) +(\d{1,2}) (\d\d:\d\d:\d\d)")
def ts(l):
    m = TS.match(l); return datetime.strptime(f"2026 {m[1]} {m[2]} {m[3]}", "%Y %b %d %H:%M:%S")

failed = [l for l in lines if "Failed password" in l]
accepted = [l for l in lines if "Accepted password" in l]
sudo = [l for l in lines if "sudo" in l and "USER=root" in l]
check("total events = 313", len(lines) == 313, len(lines))
check("D1/D2 failed logins = 240", len(failed) == 240, len(failed))
by_ip = collections.Counter(IP.search(l)["src_ip"] for l in failed)
check("D2 six attacker IPs, 40 each", len(by_ip) == 6 and set(by_ip.values()) == {40}, dict(by_ip))
win = collections.Counter()
for l in failed:
    t = ts(l); win[(t.replace(minute=t.minute - t.minute % 5, second=0), IP.search(l)["src_ip"])] += 1
hit = {ip for (_, ip), c in win.items() if c >= 10}
check("D3 brute force flags all six attackers", len(hit) == 6, sorted(hit))
users = collections.Counter(USER.search(l)["user"] for l in failed)
check("D4 usernames extracted, total 240", sum(users.values()) == 240, dict(users))
stat = collections.defaultdict(lambda: [0, 0])
for l in failed + accepted:
    stat[IP.search(l)["src_ip"]][0 if "Failed" in l else 1] += 1
comp = {ip: v for ip, v in stat.items() if v[0] >= 10 and v[1] >= 1}
check("D5 exactly one compromised IP (103.253.145.12: 40 fail, 1 success)", comp == {"103.253.145.12": [40, 1]}, comp)
check("D6 twelve sudo-to-root events", len(sudo) == 12 and all(SUDO.search(l) for l in sudo), len(sudo))

# regex used inside the .spl file must compile and behave the same
spl = (root / "searches" / "detections.spl").read_text()
pats = re.findall(r'rex "([^"]+)"', spl)
check("detections.spl contains at least 5 rex patterns", len(pats) >= 5, len(pats))
for p in set(pats):
    rx = re.compile(re.sub(r"\(\?<(\w+)>", r"(?P<\1>", p))
    check(f"rex compiles and matches sample data: {p[:38]}", any(rx.search(l) for l in lines))

# dashboard XML must be well-formed and contain the expected panels
d = ET.parse(root / "dashboard" / "security_dashboard.xml").getroot()
panels = d.findall(".//panel")
check("dashboard XML well-formed, 12 panels", len(panels) == 12, len(panels))
check("dashboard has time picker token", d.find(".//input[@token='tr']") is not None)
qs = [q.text for q in d.iter("query")]
check("dashboard queries all use security_logs index", all("index=security_logs" in q for q in qs), len(qs))

print(f"\n{ok} checks passed, {len(fails)} failed")
sys.exit(1 if fails else 0)
