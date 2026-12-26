"""Replays the plugin's jobs that are due every day, hour... with BunkerWeb's own JobScheduler, instead of waiting for them.

Fails if the pass rendered the configuration again: BunkerWeb never does it for an external plugin, so
whatever the jobs downloaded has to apply with the reload alone. Fails as well if a job did, unless it had to.

Usage: docker compose exec -T bw-scheduler python3 - {minutes,hours,days} [--later HOURS] [--offline] [--failing] < replay.py
"""

import sys
from argparse import ArgumentParser
from datetime import datetime, timedelta
from json import dumps, loads

sys.path[:0] = [f"/usr/share/bunkerweb/{path}" for path in ("scheduler", "deps/python", "utils", "db", "api")]

from API import API
from Database import Database
from JobScheduler import JobScheduler
from schedule import default_scheduler
from jobs import Job
from logger import getLogger

parser = ArgumentParser()
parser.add_argument("unit")
parser.add_argument("--later", type=int, default=0, help="move the dates of the zone AOP state back, as if that many hours had gone by")
parser.add_argument("--offline", action="store_true", help="the scheduler has lost its instances, there is nobody to deliver to")
parser.add_argument("--failing", action="store_true", help="a job has to fail")
args = parser.parse_args()

logger = getLogger("REPLAY")
db = Database(logger)
if args.later:
    job = Job(logger, "cloudflare/jobs/cf-manage-aop-certs.py", db)
    state = loads(job.get_cache("aop_zones.json"))
    for zone in state["zones"].values():
        for name in zone.keys() & {"since", "changed"}:
            zone[name] = (datetime.fromisoformat(zone[name]) - timedelta(hours=args.later)).isoformat()
    ok, message = job.cache_file("aop_zones.json", dumps(state).encode())
    if not ok:
        sys.exit(message)

renders = []
apis = [] if args.offline else [API.from_instance(instance) for instance in db.get_instances()]
runner = JobScheduler(logger, db=db, apis=apis, generate_configs=lambda: renders.append(1) or True)
runner.env = db.get_config()
runner.setup()
# BunkerWeb 1.6.17 has no scheduler of its own.
scheduler = getattr(runner, "scheduler", default_scheduler)
for job in list(scheduler.jobs):
    if job.unit == args.unit and "cloudflare" in job.job_func.args:
        job.next_run = datetime.now()
    else:
        scheduler.cancel_job(job)
success = runner.run_pending()
if renders:
    sys.exit(f"the configuration was rendered {len(renders)} time(s)")
sys.exit(0 if success != args.failing else "no job failed" if args.failing else "a job failed")
