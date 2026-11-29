"""Generate two synthetic CDR CSVs for local testing. All identifiers are fictional."""
import csv, random
from datetime import datetime, timedelta
from pathlib import Path
random.seed(19)
out=Path(__file__).resolve().parents[1]/"data"/"sample"
out.mkdir(parents=True,exist_ok=True)
numbers=[f"900000{n:04d}" for n in range(1,31)]
towers=[("TWR-001",23.3441,85.3096),("TWR-002",23.3560,85.3250),("TWR-003",23.3300,85.2900),("TWR-004",23.3700,85.3000)]
start=datetime(2026,1,1,8,0,0)
for file_no in (1,2):
    with (out/f"sample_cdr_{file_no}.csv").open("w",newline="",encoding="utf-8") as f:
        w=csv.writer(f);w.writerow(["caller","receiver","timestamp","duration","tower_id","latitude","longitude","event_type","ip_address"])
        for i in range(120):
            a,b=random.sample(numbers,2);t= random.choice(towers)
            dt=start+timedelta(hours=random.randrange(24),days=random.randrange(7),minutes=random.randrange(60))
            w.writerow([a,b,dt.isoformat(),random.choice([0,15,32,60,85,120,240]),t[0],t[1],t[2],random.choice(["Incoming","Outgoing","SMS"]),f"203.0.113.{random.randrange(1,255)}"])
print(f"Synthetic CSVs created in {out}")
