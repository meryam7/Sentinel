"""Generates the demonstration logs. Everything is synthetic and reproducible.

    python -m scripts.generate_samples --out ../samples [--days 14] [--seed 7] [--end 2026-12-20T12:00:00]

External addresses come from the ranges reserved for documentation (RFC 5737), so no real host is
implicated. labels.csv records which activity was injected; Sentinel never reads it, but
scripts.benchmark_unsupervised uses the same generator to measure detection.
"""
import argparse
import csv
import json
import math
import random
from datetime import UTC, datetime, timedelta
from pathlib import Path

USERS = ["amira", "bilal", "chen", "dora", "elias", "farah", "goran", "hana", "ivan", "julia", "karim", "lena"]
PATHS = ["/", "/login", "/dashboard", "/api/orders", "/api/orders/{n}", "/api/customers", "/products/{n}",
         "/static/app.css", "/static/app.js", "/search?q=item{n}", "/reports/monthly", "/health"]
AGENTS = ["Mozilla/5.0 (Windows NT 10.0; Win64; x64) Firefox/128.0", "Mozilla/5.0 (Macintosh) Safari/605.1.15",
          "Mozilla/5.0 (X11; Linux x86_64) Chrome/126.0"]
PROBES = ["/.env", "/wp-admin/setup-config.php", "/.git/config", "/phpmyadmin/index.php", "/../../etc/passwd",
          "/cgi-bin/test.cgi", "/actuator/env", "/server-status", "/xmlrpc.php", "/.aws/credentials"]


class Generator:
    def __init__(self, seed: int, end: datetime, days: int) -> None:
        self.r = random.Random(seed)
        self.end, self.days = end, days
        self.start = end - timedelta(days=days)
        self.auth: list[tuple[datetime, str]] = []
        self.web: list[tuple[datetime, str]] = []
        self.fw: list[tuple[datetime, str]] = []
        self.app: list[tuple[datetime, dict]] = []
        self.sso: list[tuple[datetime, dict]] = []
        self.labels: list[dict] = []
        self.home = {u: f"10.20.{i // 6}.{20 + i}" for i, u in enumerate(USERS)}

    # --- writers ---
    def ssh(self, at, ip, user, ok, known=True):
        who = user if known else f"invalid user {user}"
        verb = "Accepted publickey" if ok else "Failed password"
        self.auth.append((at, f"{at:%b} {at.day:>2} {at:%H:%M:%S} web01 sshd[{self.r.randint(900, 30000)}]: {verb} "
                              f"for {who} from {ip} port {self.r.randint(20000, 60000)} ssh2"))

    def http(self, at, ip, path, status=200, method="GET", agent=None, user="-"):
        size = self.r.randint(300, 40_000) if status == 200 else self.r.randint(120, 600)
        self.web.append((at, f'{ip} - {user} [{at:%d/%b/%Y:%H:%M:%S} +0000] "{method} {path} HTTP/1.1" {status} '
                             f'{size} "-" "{agent or self.r.choice(AGENTS)}"'))

    def block(self, at, ip, port):
        self.fw.append((at, f"{at:%b} {at.day:>2} {at:%H:%M:%S} gw01 kernel: [UFW BLOCK] IN=eth0 OUT= SRC={ip} "
                            f"DST=192.0.2.10 LEN=60 TTL=51 PROTO=TCP SPT={self.r.randint(1024, 65000)} DPT={port}"))

    def label(self, name, ip, start, end):
        self.labels.append({"scenario": name, "src_ip": ip, "start": start.isoformat(), "end": end.isoformat()})

    # --- ordinary activity ---
    def normal(self):
        r = self.r
        hour = self.start.replace(minute=0, second=0, microsecond=0)
        while hour < self.end:
            weekday = hour.weekday() < 5
            level = max(0.06, math.exp(-((hour.hour - 13) ** 2) / 22)) * (1 if weekday else 0.25)
            for user in USERS:
                if r.random() > 0.75 * level + 0.02:
                    continue
                ip = self.home[user]
                if r.random() < 0.35:
                    if r.random() < 0.12:
                        self.ssh(self.at(hour), ip, user, False)
                    self.ssh(self.at(hour), ip, user, True)
                for _ in range(r.randint(1, 22)):
                    status = r.choices([200, 304, 404, 500, 403], [90, 6, 2.5, 1, 0.5])[0]
                    self.http(self.at(hour), ip, r.choice(PATHS).format(n=r.randint(1, 400)), status, user=user)
                if r.random() < 0.3:
                    at = self.at(hour)
                    self.sso.append((at, {"timestamp": at.isoformat(), "user": user, "source_ip": ip, "action": "login",
                                          "result": "success" if r.random() > 0.06 else "failure", "country": "TN",
                                          "session_duration": r.randint(300, 9000)}))
            for _ in range(r.randint(0, int(14 * level) + 1)):
                self.http(self.at(hour), f"198.51.100.{r.randint(1, 90)}", r.choice(PATHS).format(n=r.randint(1, 400)),
                          r.choices([200, 404], [95, 5])[0])
            for _ in range(r.randint(0, 3)):
                self.block(self.at(hour), f"192.0.2.{r.randint(20, 240)}", r.choice([23, 445, 3389, 8080, 5900]))
            for _ in range(r.randint(1, 5)):
                at = self.at(hour)
                bad = r.random() < 0.05
                self.app.append((at, {"@timestamp": at.isoformat(), "level": "error" if bad else "info",
                                      "event": "payment_failed" if bad else r.choice(["order_created", "export_ready"]),
                                      "source": {"ip": self.home[r.choice(USERS)]}, "service": "orders",
                                      "message": "gateway error" if bad else "completed successfully"}))
            hour += timedelta(hours=1)

    def at(self, hour):
        return min(hour + timedelta(microseconds=self.r.randrange(3_600_000_000)), self.end)

    def moment(self, days_ago: float, hour: int):
        return (self.end - timedelta(days=days_ago)).replace(hour=hour, minute=self.r.randint(5, 30), second=0,
                                                             microsecond=0)

    # --- injected activity ---
    def brute_force(self, at, ip, tries=90, success=True):
        t = at
        for _ in range(tries):
            t += timedelta(seconds=self.r.uniform(2, 11))
            self.ssh(t, ip, "root" if self.r.random() < 0.6 else "bilal", False)
        if success:
            t += timedelta(seconds=6)
            self.ssh(t, ip, "bilal", True)
        self.label("password_guessing", ip, at, t)

    def spray(self, at, ip):
        t = at
        for name in [*USERS, "admin", "backup", "postgres", "test"]:
            for _ in range(2):
                t += timedelta(seconds=self.r.uniform(15, 40))
                self.ssh(t, ip, name, False, known=name in USERS)
        self.label("password_spray", ip, at, t)

    def probe(self, at, ip):
        t = at
        for i in range(60):
            t += timedelta(seconds=self.r.uniform(0.5, 6))
            self.http(t, ip, PROBES[i % len(PROBES)], self.r.choice([403, 404, 404]), agent="curl/8.5.0")
        self.label("path_probing", ip, at, t)

    def flood(self, at, ip):
        t = at
        for _ in range(900):
            t += timedelta(seconds=self.r.expovariate(4))
            self.http(t, ip, f"/search?q=item{self.r.randint(1, 5000)}", self.r.choices([200, 503], [80, 20])[0],
                      agent="python-requests/2.32")
        self.label("request_flood", ip, at, t)

    def port_sweep(self, at, ip):
        t = at
        for port in self.r.sample(range(1, 9000), 80):
            t += timedelta(seconds=self.r.uniform(0.2, 3))
            self.block(t, ip, port)
        self.label("port_sweep", ip, at, t)

    def travel(self, at):
        for minutes, ip, country in ((0, self.home["hana"], "TN"), (75, "203.0.113.77", "BR")):
            t = at + timedelta(minutes=minutes)
            self.sso.append((t, {"timestamp": t.isoformat(), "user": "hana", "source_ip": ip, "action": "login",
                                 "result": "success", "country": country, "session_duration": 1200}))

    def scenarios(self):
        self.brute_force(self.moment(1.2, 3), "203.0.113.24")
        self.brute_force(self.moment(5, 2), "203.0.113.130", tries=40, success=False)
        self.spray(self.moment(2, 4), "203.0.113.51")
        self.probe(self.moment(1, 9), "203.0.113.88")
        self.flood(self.moment(3, 15), "203.0.113.200")
        self.port_sweep(self.moment(2, 22), "203.0.113.9")
        self.travel(self.moment(1, 10))

    def write(self, out: Path) -> None:
        out.mkdir(parents=True, exist_ok=True)
        now_or_earlier = lambda rows: [r for t, r in sorted(rows, key=lambda x: x[0]) if t <= self.end]  # noqa: E731
        web = now_or_earlier(self.web)
        # A few broken lines, because real logs have them and the ingestion report should show it.
        junk_lines = ["-- log rotated --", '999.1.1.1 - - [bad] "GET / HTTP/1.1" 200 12', "truncated 10.2"]
        for i, junk in enumerate(junk_lines):
            web.insert(200 * (i + 1), junk)
        self._text(out / "auth.log", now_or_earlier(self.auth))
        self._text(out / "access.log", web)
        self._text(out / "firewall.log", now_or_earlier(self.fw))
        self._text(out / "application.jsonl", [json.dumps(r) for r in now_or_earlier(self.app)])
        self._csv(out / "sso_logins.csv", now_or_earlier(self.sso))
        self._csv(out / "labels.csv", self.labels)

    @staticmethod
    def _text(path: Path, lines: list[str]) -> None:
        path.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")

    @staticmethod
    def _csv(path: Path, rows: list[dict]) -> None:
        with path.open("w", encoding="utf-8", newline="") as fh:
            writer = csv.DictWriter(fh, fieldnames=list(rows[0]), lineterminator="\n")
            writer.writeheader()
            writer.writerows(rows)


def main() -> None:
    p = argparse.ArgumentParser(description="Generate synthetic demonstration logs")
    p.add_argument("--out", type=Path, default=Path("../samples"))
    p.add_argument("--days", type=int, default=14)
    p.add_argument("--seed", type=int, default=7)
    p.add_argument("--end", type=datetime.fromisoformat, default=None, help="UTC; defaults to now")
    a = p.parse_args()
    end = (a.end or datetime.now(UTC)).replace(microsecond=0)
    end = end if end.tzinfo else end.replace(tzinfo=UTC)
    g = Generator(a.seed, end, a.days)
    g.normal()
    g.scenarios()
    g.write(a.out)
    print(f"{a.out}: {len(g.auth)} auth, {len(g.web)} web, {len(g.fw)} firewall, {len(g.app)} application, "
          f"{len(g.sso)} SSO records")


if __name__ == "__main__":
    main()
