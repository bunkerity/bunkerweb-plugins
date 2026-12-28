"""Replays the plugin's daily pass with BunkerWeb's own JobScheduler, instead of waiting for tomorrow.

Fails if the pass rendered the configuration again: BunkerWeb never does it for an external plugin, so
whatever the jobs downloaded has to apply with the reload alone. Exits 3 when a job failed.

Usage: docker compose exec -T bw-scheduler python3 - < daily.py
"""

import sys
from datetime import datetime

sys.path[:0] = [f"/usr/share/bunkerweb/{path}" for path in ("scheduler", "deps/python", "utils", "db", "api")]

from API import API
from Database import Database
from JobScheduler import JobScheduler
from schedule import default_scheduler
from logger import getLogger

logger = getLogger("DAILY-PASS")
db = Database(logger)
renders = []
runner = JobScheduler(logger, db=db, apis=[API.from_instance(instance) for instance in db.get_instances()], generate_configs=lambda: renders.append(1) or True)
runner.env = db.get_config()
runner.setup()
# BunkerWeb 1.6.17 has no scheduler of its own.
scheduler = getattr(runner, "scheduler", default_scheduler)
for job in list(scheduler.jobs):
    if job.unit == "days" and "cloudflare" in job.job_func.args:
        job.next_run = datetime.now()
    else:
        scheduler.cancel_job(job)
success = runner.run_pending()
sys.exit(f"the configuration was rendered {len(renders)} time(s)" if renders else 0 if success else 3)
