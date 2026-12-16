"""--capacity: the sustained events/s of this host's pipeline (step ramp)."""
import json
import time

from .measure import measure


CAP_STEPS = [250, 500, 750, 1000, 1250, 1500, 1750, 2000, 2500, 3000, 3500, 4000, 5000, 6000, 8000, 10000,
             12500, 15000, 20000, 25000, 30000, 40000, 50000]


def capacity(secs, guard, out):
    """Raise the rate of audited, written events (UDP connect, 1 event each) step by step. A step is steady when
    the rate was reached, nothing was lost, and the queue never held more than 0.1 s of events (min 200).
    A failed step is repeated once (background spikes). Capacity = the last steady step."""
    print("rate_ev_s\treached_ev_s\tbacklog_max\tlost\tauditd_cpu\tlaurel_cpu\tenrich_cpu\tsteady", flush=True)
    last = None
    r = None
    steady = False
    for r in CAP_STEPS:
        n = -(-r // 5000)  # one worker per 5 000 ops/s
        spec = "mix:" + ",".join(f"connect_udp:{r // n}" for _ in range(n))
        for attempt in (1, 2):
            res = measure(spec, 0, secs, guard)
            reached = res["ops_s"]
            steady = (res["lost"] == 0 and not res["guard_stop"] and reached >= 0.95 * r
                      and res["backlog_max"] <= max(200, r // 10))
            print(f"{r}\t{reached:.0f}\t{res['backlog_max']}\t{res['lost']}\t{res['auditd_cpu']}\t{res['laurel_cpu']}\t"
                  f"{res['enrich_cpu']}\t{'yes' if steady else 'no'}{'' if attempt == 1 else ' (retry)'}", flush=True)
            if out:
                with open(out, "a") as f:
                    f.write(json.dumps(res | {"capacity_step": r, "steady": steady}) + "\n")
            time.sleep(3)
            if steady:
                break
        if not steady:
            break
        last = r
    if last is None:
        print("CAPACITY: below 250 events/s (or the background load is already high)")
    elif steady:
        print(f"CAPACITY: at least {last} events/s (highest step tested)")
    else:
        print(f"CAPACITY: {last} events/s sustained (not steady at {r}); compare with the peak of scripts/measure.sh")
        print("Set the ceiling of this host to the lowest of several runs: sh scripts/deploy.sh --ceiling N --apply")
    return last
