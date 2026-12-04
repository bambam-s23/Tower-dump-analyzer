"""Generate three FICTIONAL tower-dump CSVs that exercise every forensic feature.

    python scripts/generate_forensic_sample.py      ->  data/sample/forensic_dump_1.csv .. _3.csv

All numbers / IMEIs / IMSIs are invented. Contents:
  * 3 numbers (9000000001-3) appear in all three dumps            -> multi-tower intersection
  * IMEI A is used with 3 numbers, number 9000000002 uses 2 IMEIs   -> IMEI / SIM swap
  * 9000000001 and 9000000002 travel T1>T2>T3>T4 a few minutes apart -> convoy
  * 9000000003 is busy between 01:00 and 03:00 with many SMS         -> late-night / burst pattern
  * towers carry azimuth + beamwidth                                 -> sector wedges
"""
import csv
import io
import random
from datetime import datetime, timedelta
from pathlib import Path

HEAD = ["caller", "receiver", "timestamp", "duration", "tower_id", "latitude", "longitude", "event_type",
        "imei", "imsi", "azimuth", "beamwidth", "operator", "circle"]
TOWERS = {  # id: (lat, lon, azimuth, beamwidth)
    "T1": (23.3441, 85.3096, 40, 65), "T2": (23.3560, 85.3250, 120, 65), "T3": (23.3700, 85.3000, 200, 65),
    "T4": (23.3300, 85.2900, 280, 90), "T5": (23.3850, 85.3300, 10, 65), "T6": (23.3200, 85.3300, 150, 65),
}


def luhn_imei(body14):
    total = 0
    for i, ch in enumerate(reversed(body14)):
        n = int(ch)
        if i % 2 == 0:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return body14 + str((10 - total % 10) % 10)


IMEI_A = luhn_imei("35000001000001")
IMEI_B = luhn_imei("35000002000002")
IMEI_C = luhn_imei("35000003000003")


def row(caller, receiver, ts, dur, tower, kind, imei, imsi):
    la, lo, az, bw = TOWERS[tower]
    return [caller, receiver, ts.strftime("%Y-%m-%d %H:%M:%S"), dur, tower, la, lo, kind, imei, imsi, az, bw, "", ""]


def build(seed=7):
    rnd = random.Random(seed)
    out = {}
    base = datetime(2026, 1, 10, 8, 0, 0)
    for d in (1, 2, 3):
        bg = [f"9000{d}{n:05d}" for n in range(100, 140)]               # background numbers unique to each dump
        rows = []
        day = base + timedelta(days=d - 1)
        devices = {n: (luhn_imei(f"3500009{rnd.randint(0, 9999999):07d}"), f"4040{rnd.randint(10**9, 10**10 - 1)}") for n in bg}   # one phone + SIM per number
        for _ in range(120):                                            # background traffic
            t = rnd.choice(list(TOWERS))
            caller = rnd.choice(bg)
            rows.append(row(caller, rnd.choice(bg), day + timedelta(minutes=rnd.randint(0, 900)), rnd.randint(5, 400), t,
                            rnd.choice(["Outgoing", "Incoming", "SMS"]), *devices[caller]))
        suspects = {"9000000001": (IMEI_A, "404010000000001"), "9000000002": (IMEI_A if d == 3 else IMEI_B, "404010000000002"), "9000000003": (IMEI_C, "404010000000003")}
        if d == 3:
            suspects["9000000004"] = (IMEI_A, "404010000000004")             # IMEI A now used with a 3rd number
        for n, (imei, imsi) in suspects.items():
            for _ in range(6):
                rows.append(row(n, rnd.choice(bg), day + timedelta(minutes=rnd.randint(0, 900)), rnd.randint(10, 300), rnd.choice(list(TOWERS)), "Outgoing", imei, imsi))
        if d == 1:                                                       # convoy: T1 > T2 > T3 > T4, 3-4 minutes apart
            for i, t in enumerate(["T1", "T2", "T3", "T4"]):
                when = day + timedelta(hours=10, minutes=25 * i)
                rows.append(row("9000000001", rnd.choice(bg), when, 60, t, "Outgoing", IMEI_A, "404010000000001"))
                rows.append(row("9000000002", rnd.choice(bg), when + timedelta(minutes=3), 45, t, "Outgoing", IMEI_B, "404010000000002"))
        if d == 2:                                                       # late-night SMS burst
            for i in range(40):
                rows.append(row("9000000003", rnd.choice(bg), day + timedelta(hours=17, minutes=i), 0, "T5", "SMS", IMEI_C, "404010000000003"))
            for i in range(6):
                rows.append(row("9000000003", rnd.choice(bg), day + timedelta(hours=18, minutes=10 * i), rnd.randint(20, 900), "T5", "Outgoing", IMEI_C, "404010000000003"))
        rnd.shuffle(rows)
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(HEAD)
        w.writerows(rows)
        out[f"forensic_dump_{d}.csv"] = buf.getvalue()
    return out


if __name__ == "__main__":
    dest = Path(__file__).resolve().parents[1] / "data" / "sample"
    dest.mkdir(parents=True, exist_ok=True)
    for name, text in build().items():
        (dest / name).write_text(text, encoding="utf-8", newline="")
        print("wrote", dest / name)
