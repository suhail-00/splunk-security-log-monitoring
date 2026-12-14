"""Python mirror of scripts/generate_logs.ps1 so the data (and the tests) can be reproduced
without Windows. Same composition: 240 failures, 1 compromise, 60 normal logins, 12 sudo events."""
import random, sys
from datetime import datetime, timedelta

def build(seed=42, now=None):
    r = random.Random(seed); now = now or datetime.now()
    rows = []; fmt = lambda t: f"{t.strftime('%b')} {t.day} {t.strftime('%H:%M:%S')}"
    attackers = ["185.220.101.5","45.155.205.233","103.253.145.12","91.240.118.172","194.26.29.102","218.92.0.158"]
    users = ["root","admin","oracle","test","postgres","guest","pi"]
    for ip in attackers:
        start = now - timedelta(minutes=r.randint(120, 2699))
        for i in range(1, 41):
            t = start + timedelta(seconds=i * r.randint(2, 5))
            rows.append((t, f"{fmt(t)} web01 sshd[{r.randint(1000,9998)}]: Failed password for invalid user {r.choice(users)} from {ip} port {r.randint(30000,64999)} ssh2"))
    t = now - timedelta(minutes=90)
    rows.append((t, f"{fmt(t)} web01 sshd[4521]: Accepted password for admin from 103.253.145.12 port 51822 ssh2"))
    for _ in range(60):
        t = now - timedelta(minutes=r.randint(1, 2799))
        rows.append((t, f"{fmt(t)} web01 sshd[{r.randint(1000,9998)}]: Accepted password for mohammed from 192.168.1.{r.randint(10,49)} port {r.randint(30000,64999)} ssh2"))
    for _ in range(12):
        t = now - timedelta(minutes=r.randint(1, 2799))
        cmd = r.choice(["/bin/bash", "/usr/bin/apt update", "/bin/cat /etc/shadow"])
        rows.append((t, f"{fmt(t)} web01 sudo:  deploy : TTY=pts/0 ; PWD=/home/deploy ; USER=root ; COMMAND={cmd}"))
    rows.sort(key=lambda x: x[0]); return [l for _, l in rows]

if __name__ == "__main__":
    out = sys.argv[1] if len(sys.argv) > 1 else "data/auth_sample.log"
    lines = build(); open(out, "w").write("\n".join(lines) + "\n"); print(f"Wrote {len(lines)} events to {out}")
