#!/usr/bin/env python3
"""End-to-end test of ml-worker, reviews by people and MOD-001, with a real PostgreSQL and
alert-engine. Flows are stored as if days had passed. Runs in a throw-away container; see
run-linux.sh.
  ml.py BIN_DIR
"""
import os
import re
import signal
import subprocess
import sys
import time

BIN = sys.argv[1]
WORK, REPO = "/tmp/ml", os.path.abspath(f"{os.path.dirname(__file__)}/../..")
PG = subprocess.run("ls -d /usr/lib/postgresql/*/bin", shell=True, capture_output=True, text=True).stdout.strip()
SENSOR = "7d9f3a52-0000-4000-8000-000000000001"
failures = []


def sh(cmd, **kw):
    p = subprocess.run(cmd, shell=True, capture_output=True, text=True, **kw)
    if p.returncode:
        raise RuntimeError(f"{cmd[:300]}\n{p.stdout}{p.stderr}")
    return p.stdout


def ok(condition, name):
    print(("ok    " if condition else "FAIL  ") + name, flush=True)
    if not condition:
        failures.append(name)


def wait_for(test, seconds=10):
    end = time.time() + seconds
    while time.time() < end:
        if test():
            return True
        time.sleep(0.05)
    return False


# ---------------------------------------------------------------- set-up

def postgres(action):
    sh(f"runuser -u postgres -- {PG}/pg_ctl -w -D {WORK}/pg -l {WORK}/sock/log -m fast "
       f"-o '-c fsync=off -c unix_socket_directories={WORK}/sock -c listen_addresses=127.0.0.1' {action}")


def sql(query, role=None):
    as_role = f"SET ROLE {role};" if role else ""
    return sh(f"psql -qAtX -v ON_ERROR_STOP=1 -h {WORK}/sock -U postgres -d ngfw", input=as_role + query).strip()


def database():
    sh(f"mkdir -p {WORK}/pg {WORK}/sock && chown postgres {WORK}/pg {WORK}/sock")
    sh(f"runuser -u postgres -- {PG}/initdb -D {WORK}/pg --auth-local=trust --auth-host=scram-sha-256")
    postgres("start")
    sh(f"psql -qX -h {WORK}/sock -U postgres -d postgres -c 'CREATE DATABASE ngfw'")
    for f in ("schema", "alerting", "model_harness", "signing", "enrolment", "alert_engine", "telemetry", "wazuh", "ml", "training", "summaries"):
        sh(f"psql -qX -v ON_ERROR_STOP=1 -h {WORK}/sock -U postgres -d ngfw -f {REPO}/db/{f}.sql")
    for role in ("ml", "alert", "api"):
        sql(f"ALTER ROLE ngfw_{role} PASSWORD '{role}-test'")
        open(f"{WORK}/{role}.password", "w").write(f"{role}-test\n")


def start(program, role, *args):
    env = {**os.environ, "DATABASE_URL": f"postgresql://ngfw_{role}@127.0.0.1/ngfw", "DATABASE_PASSWORD_FILE": f"{WORK}/{role}.password"}
    return subprocess.Popen([f"{BIN}/{program}", "run", *args], env=env, stderr=open(f"{WORK}/{program}.log", "a"))


def worker():
    return start("ml-worker", "ml", "--every", "1")


def alert_engine():
    """Only what it records matters here; its messages go nowhere."""
    rules = open(f"{REPO}/agent/rules.yaml").read().replace("evaluation_interval: 15s", "evaluation_interval: 1s")
    open(f"{WORK}/rules.yaml", "w").write(rules)
    open(f"{WORK}/to.yaml", "w").write("targets: { soc-oncall-teams: 'https://localhost:1/a', sec-lead: 'https://localhost:1/b' }")
    os.chmod(f"{WORK}/to.yaml", 0o600)
    return start("alert-engine", "alert", "--rules", f"{WORK}/rules.yaml", "--destinations", f"{WORK}/to.yaml")


def alerts(rule, text=""):
    return sql(f"SELECT context->>'title' FROM alerting.alerts WHERE rule_id = '{rule}' AND context::text LIKE '%{text}%'")


def tool(*args):
    env = {**os.environ, "DATABASE_URL": "postgresql://ngfw_api@127.0.0.1/ngfw", "DATABASE_PASSWORD_FILE": f"{WORK}/api.password"}
    p = subprocess.run([f"{BIN}/control-api", *args], capture_output=True, text=True, env=env)
    return p.returncode == 0, p.stdout + p.stderr


def log():
    return open(f"{WORK}/ml-worker.log").read()


def decide(n, verdict, hours_ago, src="10.0.0.5", direction="outbound"):
    """Stores n flows, spread over the hour that began so many full hours ago."""
    ends = f"'{src}', 1000 + i % 60000, '203.0.113.9', 443" if direction == "outbound" else f"'203.0.113.9', 443, '{src}', 1000 + i % 60000"
    sql(f"""INSERT INTO ngfw.flow_decisions (flow_started_at, flow_uid, sensor_id, sensor_group, model_version_id, community_id, direction, protocol, src_ip, src_port, dst_ip, dst_port,
          tier1_verdict, tier1_score, tier1_latency_us, final_verdict, edr_covered)
        SELECT date_trunc('hour', now(), 'UTC') - interval '{hours_ago} hours' + i * interval '1 hour' / {n + 1}, gen_random_uuid(), '{SENSOR}', 'default', model_version_id, 'c', '{direction}', 6, {ends},
               '{verdict}', 60000, 90, '{verdict}', false
        FROM generate_series(1, {n}) i, ngfw.model_versions""")


# ----------------------------------------------------------------- tests

HOURS = range(3, 13)


def sampling():
    ok(tool("cover", "--by", "jane", "10.0.0.0/24")[0] and tool("cover", "--by", "jane", "10.0.7.0/24")[0] and "done" in tool("uncover", "10.0.7.0/24")[1], "people declare which networks have endpoint agents")
    ok(not tool("cover", "--by", "jane", "10.0.0.5/24")[0] and "nothing to change" in tool("uncover", "10.9.0.0/16")[1], "a mistyped network is refused")
    for h in HOURS:
        decide(40, "malicious", h)
        decide(1000, "benign", h)
    decide(12, "malicious", 3, src="172.16.0.9")
    decide(9, "malicious", 4, src="10.0.0.6", direction="inbound")
    decide(9, "malicious", 0)
    ok(sql("SELECT src_ip, dst_ip, count(*) FROM ngfw.flow_decisions WHERE NOT edr_covered GROUP BY 1, 2") == "172.16.0.9|203.0.113.9|12", "flows are marked by the inside host, in both directions")
    global process
    process = worker()
    count = lambda: sql("SELECT count(*), count(DISTINCT date_trunc('hour', flow_started_at)) FROM ngfw.flow_decisions WHERE review_sampled")
    ok(wait_for(lambda: count() == "50|10"), "5 blocks of each hour are picked for review, none of the current hour")
    ok(sql("SELECT bool_and(edr_covered AND tier1_verdict = 'malicious') FROM ngfw.flow_decisions WHERE review_sampled") == "t", "only blocks of watched hosts")
    first, last = map(int, sql("SELECT min(extract(minute FROM flow_started_at)), max(extract(minute FROM flow_started_at)) FROM ngfw.flow_decisions WHERE review_sampled").split("|"))
    ok(first < 15 and last > 45, "from the whole hour, not just its start")
    process.kill()
    process.wait()
    process = worker()
    time.sleep(2.5)
    ok(count() == "50|10", "a restart does not pick more")


def review():
    said = tool("review")[1].splitlines()
    ids = [line[:8] for line in said]
    ok(len(set(ids)) == 50 and "10.0.0.5:" in "".join(said) and "score 0.92" in said[0], "control-api review lists them")
    bad = [["--as", "bad", ids[0]], ["--as", "harmless", "abc"], ["--as", "harmless", f"{ids[0]}, {ids[1]}"], ["--as", "harmless", f"{ids[0]},00000000"]]
    ok(not any(tool("label", "--by", "ana", *b)[0] for b in bad) and sql("SELECT count(*) FROM ngfw.flow_labels") == "0", "unclear labels are refused as a whole")
    # Hours apart, so that it is known what the estimate must be: one harmless block of 5 in one hour.
    by_hour = sql("SELECT string_agg(left(flow_uid::text, 8), ',') FROM ngfw.flow_decisions WHERE review_sampled GROUP BY date_trunc('hour', flow_started_at) ORDER BY date_trunc('hour', flow_started_at)").splitlines()
    harmless, *others = by_hour[0].split(",")
    ok("1 flows" in tool("label", "--by", "ana", "--as", "harmless", harmless)[1], "a person calls one harmless")
    ok(tool("label", "--by", "ana", "--as", "malicious", ",".join(others + by_hour[1:5]))[0], "and 24 malicious, in one command")
    ok(tool("label", "--by", "ana", "--as", "unknown", by_hour[6])[0] and len(tool("review")[1].splitlines()) == 20, "those nobody can judge leave the list too")
    return harmless, by_hour


def metrics(harmless, by_hour):
    # Four days pass.
    sql("""DO $$ DECLARE d date; BEGIN
        FOR d IN SELECT generate_series((now() AT TIME ZONE 'UTC')::date - 5, (now() AT TIME ZONE 'UTC')::date - 2, interval '1 day')::date LOOP
          EXECUTE format('CREATE TABLE IF NOT EXISTS ngfw.%I PARTITION OF ngfw.flow_decisions FOR VALUES FROM (%L) TO (%L)', 'flow_decisions_' || to_char(d, 'YYYYMMDD'), d || ' 00:00+00', (d + 1) || ' 00:00+00');
        END LOOP; END $$;
        UPDATE ngfw.flow_decisions SET flow_started_at = flow_started_at - interval '74 hours';
        UPDATE ngfw.flow_labels SET flow_started_at = flow_started_at - interval '74 hours'""")
    get = lambda c, scope="tier1_block": sql(f"SELECT {c} FROM agent.v_metrics_24h WHERE scope = '{scope}'")
    ok(wait_for(lambda: get("sample_size") == "25"), "after 72 hours the metrics of each hour are computed")
    # 5 of 30 reviews are 'unknown' and do not count. In the first hour 1 of 5 was wrong, so 35 others count as 7 more.
    estimate = lambda: get("fp, tp, fn, tn, round(false_positive_rate::numeric, 6), model_version")
    ok(wait_for(lambda: estimate() == f"1|24|0|10000|{8 / 10008:.6f}|1"), f"unreviewed blocks are estimated from the sample ({estimate()})")
    time.sleep(2.5)
    ok(not alerts("MOD-001"), "with fewer than 30 reviews MOD-001 stays silent")
    begin = time.time()
    ok(tool("label", "--by", "bob", "--as", "malicious", ",".join(by_hour[7:9]))[0] and wait_for(lambda: alerts("MOD-001", "model_version")), f"late reviews are counted, and MOD-001 fires ({time.time() - begin:.1f} s)")
    ok(sql("SELECT context->>'title' FROM alerting.alerts") .startswith("Block false-positive rate") and sql("SELECT DISTINCT role FROM alerting.outbox WHERE phase = 'initial'") == "team_lead", "for the team lead")
    ok(tool("label", "--by", "bob", "--as", "malicious", harmless)[0] and wait_for(lambda: get("fp, false_positive_rate") == "0|0"), "a corrected review corrects the rate")
    sql("DELETE FROM alerting.outbox; DELETE FROM alerting.alerts")
    time.sleep(2.5)
    ok(not alerts("MOD-001"), "and MOD-001 no longer fires")
    flow = sql("SELECT flow_started_at, flow_uid FROM ngfw.flow_decisions WHERE tier1_verdict = 'benign' ORDER BY flow_started_at DESC LIMIT 1").replace("|", "', '")
    sql(f"INSERT INTO ngfw.flow_labels (flow_started_at, flow_uid, source, source_ref, is_malicious, created_by) VALUES ('{flow}', 'edr', 'wazuh:1', true, 'wazuh')")
    ok(wait_for(lambda: get("fn", "tier1_detect") == "1"), "an attack that Wazuh reports late counts as missed")
    ok(sql("SELECT count(*) FROM ngfw.job_queue") == "0", "no request is left")


def races():
    """A label that is stored while its hour is computed."""
    hour, uid = sql("SELECT date_trunc('hour', flow_started_at, 'UTC'), flow_uid FROM ngfw.flow_decisions WHERE tier1_verdict = 'benign' ORDER BY flow_started_at LIMIT 1").split("|")
    process.send_signal(signal.SIGSTOP)
    slow = subprocess.Popen(["psql", "-qX", "-h", f"{WORK}/sock", "-U", "postgres", "-d", "ngfw", "-c",
                             f"BEGIN; INSERT INTO ngfw.flow_labels SELECT flow_started_at, flow_uid, 'edr', 'wazuh:2', 1, true, 'wazuh' FROM ngfw.flow_decisions WHERE flow_uid = '{uid}'; SELECT pg_sleep(1.5); COMMIT"], stdout=subprocess.DEVNULL)
    time.sleep(0.5)
    sql(f"SELECT ngfw.compute_metrics('{hour}')", "ngfw_ml")
    slow.wait()
    ok(sql(f"SELECT fn FROM ngfw.classification_metrics WHERE bucket_start = '{hour}' AND scope = 'tier1_block'") == "1", "a label is not missed if it is stored at the same time")
    process.send_signal(signal.SIGCONT)


def trouble():
    global process
    sql("INSERT INTO ngfw.job_queue (topic, dedup_key, payload) VALUES ('metrics.refresh', 'old', jsonb_build_object('bucket', now() - interval '20 days'))")
    ok(wait_for(lambda: "too late for old" in log() and sql("SELECT count(*) FROM ngfw.job_queue") == "0"), "a label for deleted flows changes nothing and blocks nothing")
    before = sql("SELECT sum(tp), sum(fp), sum(tn), sum(fn) FROM ngfw.classification_metrics")
    sql("UPDATE ngfw.ml_hours SET computed_at = NULL")
    ok(wait_for(lambda: int(sql("SELECT count(*) FROM ngfw.ml_hours WHERE computed_at IS NOT NULL")) >= 10 and sql("SELECT count(*) FROM ngfw.due_hours() WHERE task = 'compute'") == "0") and sql("SELECT sum(tp), sum(fp), sum(tn), sum(fn) FROM ngfw.classification_metrics") == before, "computing again changes nothing")
    postgres("stop")
    time.sleep(1.5)
    postgres("start")
    decide(9, "malicious", 20)
    sql("DELETE FROM ngfw.ml_hours WHERE bucket_start = date_trunc('hour', now(), 'UTC') - interval '20 hours'")  # it was empty until now
    ok(wait_for(lambda: tool("review")[1].count("\n") == 15), "it recovers from a database restart")
    process.send_signal(signal.SIGTERM)
    ok(process.wait(5) == 0, "SIGTERM stops ml-worker")
    process = worker()


def load():
    begin = time.time()
    decide(200_000, "benign", 80)
    stored = time.time()
    hour = "date_trunc('hour', now(), 'UTC') - interval '80 hours'"
    sql(f"SELECT ngfw.compute_metrics({hour})", "ngfw_ml")
    ok(time.time() - stored < 20, f"an hour with 200,000 flows: stored in {stored - begin:.1f} s, computed in {time.time() - stored:.1f} s")


def permissions():
    denied = 0
    for role, statement in (("ml", "INSERT INTO ngfw.flow_labels DEFAULT VALUES"), ("ml", "UPDATE ngfw.model_versions SET status = 'active'"), ("ml", "INSERT INTO ngfw.covered_networks VALUES ('::/0', 'x')"),
                            ("ml", "SELECT ngfw.review_flows('{}', true, 'x')"), ("ml", "UPDATE ngfw.classification_metrics SET fp = 0"), ("gateway", "SELECT ngfw.review_flows('{}', true, 'x')")):
        try:
            sql(statement, f"ngfw_{role}")
        except RuntimeError as e:
            denied += "permission denied" in str(e)
    ok(denied == 6, "ml-worker's role can neither label flows, activate models nor write metrics by hand")


try:
    sh(f"mkdir -p {WORK}")
    database()
    sql(f"""INSERT INTO ngfw.sensors (sensor_id, name, sensor_group, arch, backend, cert_sha256, last_seen_at) VALUES ('{SENSOR}', 'gateway', 'default', 'x', 'ebpf', sha256('x'), now());
        INSERT INTO ngfw.model_versions (version, status, artifact_path, artifact_bytes, artifact_sha256, feature_schema, threshold_low, threshold_high,
          training_data_from, training_data_to, training_rows, golden_dataset_id, shadow_status, approved_by, approved_at)
        VALUES ('1', 'approved', 'm', 1, sha256('m'), 1, 1, 2, now() - interval '1 day', now(), 1, 'g', 'bootstrap', 'lead', now())""")
    engine = alert_engine()
    sampling()
    metrics(*review())
    races()
    trouble()
    load()
    permissions()
    ok(process.poll() is None and engine.poll() is None and "panicked" not in log(), "no panic")
except Exception as e:
    failures.append("crashed")
    print(f"FAIL  {type(e).__name__}: {e}")
if failures:
    print("--- ml-worker.log\n" + log()[-2500:])
print(f"\n{len(failures)} failed" if failures else "\nall passed")
sys.stdout.flush()
os._exit(bool(failures))
