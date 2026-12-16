import csv
import re
import sys
from pathlib import Path
from collections import Counter, defaultdict
from statistics import mean
import math

root = Path(sys.argv[1])
rates = (1500, 4000, 8000, 10000, 11000, 12000)
expected = {f"C{s}_{r}_rep{p}" for s in range(1,5) for r in rates for p in range(1,6)}
errors = Counter()
summary = []
totals = Counter()
def check(ok, label):
    if not ok:
        errors[label] += 1
def p95(values):
    return sorted(values)[math.ceil(.95*len(values))-1] / 1000 if values else ""
check({p.stem for p in root.glob("*.csv")} == expected, "csv_set")
check({p.stem for p in root.glob("*.log")} == expected, "log_set")
schedule = [f"{s}_{r}_rep{p}" for p,s,r in (line.split() for line in (root/"schedule.tsv").read_text().splitlines())]
check(len(schedule)==120 and set(schedule)==expected, "schedule")
for run in schedule:
    scenario, rate, rep = run.split("_")
    n = int(rate)*10
    counts = Counter()
    seen = set()
    metrics = defaultdict(list)
    classes = Counter()
    with (root/(run+".csv")).open(newline="") as f:
        for row in csv.DictReader(f):
            seq = int(row["sequence_id"])
            status = row["status"]
            traffic = row["traffic_class"]
            want = {"C1":"VALID","C2":"RANDOM_INVALID","C3":"EXPENSIVE_INVALID","C4":"VALID" if seq%2==0 else "EXPENSIVE_INVALID"}[scenario]
            check(traffic==want, "traffic_class")
            check(row["run_id"]==run and row["scenario"]==scenario, "identity")
            check(seq not in seen, "duplicate")
            seen.add(seq)
            counts[status]+=1
            classes[traffic,status]+=1
            check(int(row["expected_valid"])==int(traffic=="VALID"), "expected_valid")
            t = [int(row[k]) for k in ("scheduled_arrival_ns","enqueue_attempt_ns","enqueued_ns","dequeue_ns","verification_start_ns","verification_end_ns","completion_ns")]
            q,v,s = [int(row[k]) for k in ("queue_wait_ns","verification_latency_ns","service_time_ns")]
            if status=="COMPLETED":
                check(min(t)>0 and t==sorted(t), "timestamp_order")
                check((q,v,s)==(t[3]-t[2],t[5]-t[4],t[6]-t[3]), "latency")
                check(row["actual_valid"]==row["expected_valid"], "verification")
                for k,x in (("queue",q),("verify",v),("service",s)):
                    metrics[k].append(x)
                if traffic=="VALID":
                    metrics["legitimate_response"].append(t[6]-t[0])
            elif status=="DROPPED":
                check(t[0]>0 and t[1]>=t[0] and not any(t[2:]) and (q,v,s)==(0,0,0) and row["actual_valid"]=="-1", "drop_fields")
            else:
                errors["unexpected_status"]+=1
    check(seen==set(range(n)) and sum(counts.values())==n, "coverage")
    log=(root/(run+".log")).read_text()
    def get(label):
        m=re.search(r"^"+re.escape(label)+r":\s*(\d+)",log,re.M)
        if not m:
            errors["missing_log_field"]+=1
            return -1
        return int(m.group(1))
    for label,value in (("Scheduled offered messages",n),("Completed messages",counts["COMPLETED"]),("Queue overflow drops",counts["DROPPED"]),("Valid messages completed",classes["VALID","COMPLETED"]),("Invalid messages completed",counts["COMPLETED"]-classes["VALID","COMPLETED"]),("Enqueued messages",counts["COMPLETED"]),("Unprocessed measured messages",0),("Shutdown-discarded queued messages",0)):
        check(get(label)==value,"log_accounting")
    within=get("Completions within arrival window")
    attempts=get("Producer enqueue attempts within measurement window")
    check(0<=within<=counts["COMPLETED"] and 0<=attempts<=n,"window_counts")
    rec=dict(run_id=run,scenario=scenario,rate=int(rate),rep=int(rep[3:]),offered=n,completed=counts["COMPLETED"],dropped=counts["DROPPED"],within_window=within,throughput=within/10,attempt_rate=attempts/10,backlog=get("Queued backlog at arrival-window end"),valid_completed=classes["VALID","COMPLETED"],valid_dropped=classes["VALID","DROPPED"],drop_pct=100*counts["DROPPED"]/n)
    for k in ("queue","verify","service","legitimate_response"):
        a=metrics[k]
        rec[k+"_mean_us"]=mean(a)/1000 if a else ""
        rec[k+"_p95_us"]=p95(a)
    summary.append(rec)
    totals.update(counts)
    print(run,dict(counts),flush=True)
print("TOTALS",dict(totals))
print("ERRORS",dict(errors))
if errors:
    sys.exit("AUDIT FAILED")
with (root/"run_summary.csv").open("w",newline="") as f:
    w=csv.DictWriter(f,fieldnames=list(summary[0]))
    w.writeheader()
    w.writerows(summary)
print("AUDIT PASSED")
