#!/usr/bin/env python3
"""Rileva possibili attacchi brute force SSH in un file auth.log."""
import argparse
import json
import re
from collections import defaultdict, deque
from datetime import datetime, timedelta

FAILED = re.compile(
    r"^(?P<ts>\w{3}\s+\d+ \d\d:\d\d:\d\d) \S+ sshd\[\d+\]: "
    r"Failed password for (?:invalid user )?(?P<user>.*) "
    r"from (?P<ip>\S+) port \d+ ssh2$"
)


def parse(line):
    """Restituisce (orario, ip, utente) oppure None se la riga non interessa."""
    match = FAILED.match(line.rstrip())
    if not match:
        return None
    # Il formato syslog non ha l'anno: ne usiamo uno bisestile fisso.
    ts = datetime.strptime("2000 " + match["ts"], "%Y %b %d %H:%M:%S")
    return ts, match["ip"], match["user"]


def detect(lines, threshold=5, window=60):
    """IP con almeno `threshold` fallimenti entro `window` secondi."""
    recent = defaultdict(deque)
    alerts = {}
    for line in lines:
        event = parse(line)
        if not event:
            continue
        ts, ip, user = event
        queue = recent[ip]
        queue.append((ts, user))
        while ts - queue[0][0] > timedelta(seconds=window):
            queue.popleft()
        if len(queue) >= threshold:
            alert = alerts.setdefault(ip, {"ip": ip, "picco": 0, "utenti": set()})
            alert["picco"] = max(alert["picco"], len(queue))
            alert["utenti"].update(u for _, u in queue)
    return [
        {**a, "utenti": sorted(a["utenti"])}
        for a in sorted(alerts.values(), key=lambda a: -a["picco"])
    ]


def positive(value):
    number = int(value)
    if number < 1:
        raise argparse.ArgumentTypeError("deve essere almeno 1")
    return number


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("logfile")
    parser.add_argument("-t", "--threshold", type=positive, default=5)
    parser.add_argument("-w", "--window", type=positive, default=60, help="secondi")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()

    with open(args.logfile, encoding="utf-8", errors="replace") as handle:
        alerts = detect(handle, args.threshold, args.window)

    if args.json:
        print(json.dumps(alerts, indent=2))
    elif not alerts:
        print("Nessun IP sospetto.")
    else:
        for a in alerts:
            # repr: i nomi utente arrivano dall'attaccante, niente sequenze di controllo
            print(f"{a['ip']}: picco di {a['picco']} fallimenti, utenti {a['utenti']!r}")


if __name__ == "__main__":
    main()
