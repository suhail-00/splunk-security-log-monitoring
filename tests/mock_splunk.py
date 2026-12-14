"""Tiny fake of the Splunk REST endpoints the PowerShell scripts use, so create_alerts.ps1,
create_dashboard.ps1 and verify_in_splunk.ps1 can be tested without Splunk.
It answers search queries by computing from the sample log (Windows counts are fixed fakes).
Usage: python tests/mock_splunk.py <auth_sample.log> [port]   then set SPLUNK_BASE=http://127.0.0.1:<port>"""
import sys, re, json, base64, urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

lines = [l for l in Path(sys.argv[1]).read_text().splitlines() if l.strip()]
port = int(sys.argv[2]) if len(sys.argv) > 2 else 8089
IP = re.compile(r"from (\d+\.\d+\.\d+\.\d+)")
failed = [l for l in lines if "Failed password" in l]
stat = {}
for l in failed + [l for l in lines if "Accepted password" in l]:
    k = IP.search(l)[1]; stat.setdefault(k, [0, 0])[0 if "Failed" in l else 1] += 1
state = {"alerts": {}, "views": {}, "log": []}

def answer(q):
    if "stats dc(src_ip)" in q: return len({IP.search(l)[1] for l in failed})
    if "successes>=1 | stats count" in q: return sum(1 for v in stat.values() if v[0] >= 10 and v[1] >= 1)
    if 'sudo "USER=root" | stats count' in q: return sum(1 for l in lines if "sudo" in l and "USER=root" in l)
    if "EventCode=4625" in q: return 28
    if "WinEventLog:Security | stats count" in q: return 120
    if '"Failed password" | stats count' in q: return len(failed)
    if "sourcetype=linux_secure | stats count" in q: return len(lines)
    return 0

class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def _send(self, code, body, ctype="application/json"):
        b = body.encode(); self.send_response(code); self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
    def _auth(self):
        a = self.headers.get("Authorization", "")
        if not a.startswith("Basic "): self._send(401, "{}"); return False
        return True
    def _form(self):
        n = int(self.headers.get("Content-Length", 0)); return dict(urllib.parse.parse_qsl(self.rfile.read(n).decode()))
    def do_GET(self):
        if self.path == '/__state': return self._send(200, json.dumps(state, default=str))
        if not self._auth(): return
        p = urllib.parse.urlparse(self.path).path; name = urllib.parse.unquote(p.rsplit("/", 1)[-1])
        if p.endswith("/server/info"): return self._send(200, json.dumps({"entry": [{"name": "server-info"}]}))
        if p.endswith("/saved/searches"): return self._send(200, json.dumps({"entry": [{"name": n} for n in state["alerts"]]}))
        if "/saved/searches/" in p: return self._send(200 if name in state["alerts"] else 404, json.dumps({"entry": [{"name": name}]}))
        if "/data/ui/views/" in p: return self._send(200 if name in state["views"] else 404, "{}")
        self._send(404, "{}")
    def do_POST(self):
        if not self._auth(): return
        p = urllib.parse.urlparse(self.path).path; f = self._form(); state["log"].append((p, f))
        if p.endswith("/search/jobs/export"):
            return self._send(200, "count\n%d\n" % answer(f["search"]), "text/csv")
        if p.endswith("/saved/searches"): state["alerts"][f["name"]] = f; return self._send(201, "{}")
        if "/saved/searches/" in p: state["alerts"][urllib.parse.unquote(p.rsplit("/", 1)[-1])].update(f); return self._send(200, "{}")
        if p.endswith("/data/ui/views"): state["views"][f["name"]] = f["eai:data"]; return self._send(201, "{}")
        if "/data/ui/views/" in p: state["views"][p.rsplit("/", 1)[-1]] = f["eai:data"]; return self._send(200, "{}")
        self._send(404, "{}")

if __name__ == "__main__":
    s = HTTPServer(("127.0.0.1", port), H)
    import threading, signal
    print("mock splunk on", port, flush=True); s.serve_forever()
