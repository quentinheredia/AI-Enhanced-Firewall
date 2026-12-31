#!/usr/bin/env python3
"""End-to-end test of training: feature vectors to training data, a candidate, its test, the
comparison on live flows, and approval, with a real PostgreSQL and signer. Runs in a
throw-away container; see run-linux.sh.
  train.py BIN_DIR
"""
import json
import os
import random
import re
import struct
import subprocess
import sys
import time
import uuid

BIN = sys.argv[1]
WORK, REPO = "/tmp/train", os.path.abspath(f"{os.path.dirname(__file__)}/../..")
PG = subprocess.run("ls -d /usr/lib/postgresql/*/bin", shell=True, capture_output=True, text=True).stdout.strip()
SENSOR = "7d9f3a52-0000-4000-8000-000000000001"
NOW = time.time()
DAY = 86400
MISSING = -2**31
failures = []
random.seed(5)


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
    for role in ("ml", "api", "signer"):
        sql(f"ALTER ROLE ngfw_{role} PASSWORD '{role}-test'")
        open(f"{WORK}/{role}.password", "w").write(f"{role}-test\n")


def start(program, role, *args):
    env = {**os.environ, "DATABASE_URL": f"postgresql://ngfw_{role}@127.0.0.1/ngfw", "DATABASE_PASSWORD_FILE": f"{WORK}/{role}.password"}
    return subprocess.Popen([f"{BIN}/{program}", "run", *args], env=env, stderr=open(f"{WORK}/{program}.log", "a"))


def tool(*args):
    env = {**os.environ, "DATABASE_URL": "postgresql://ngfw_api@127.0.0.1/ngfw", "DATABASE_PASSWORD_FILE": f"{WORK}/api.password"}
    p = subprocess.run([f"{BIN}/control-api", *args], capture_output=True, text=True, env=env)
    return p.returncode == 0, p.stdout + p.stderr


def worker(*gate, key=True):
    training = ["--key", f"{WORK}/ml-worker.secret", "--key-id", "ml-worker", "--models", f"{WORK}/models"] if key else []
    return start("ml-worker", "ml", "--every", "1", *training, *gate)


def restart(*args, **kw):
    global process
    process.kill()
    process.wait()
    process = worker(*args, **kw)


def log():
    return open(f"{WORK}/ml-worker.log").read()


def vector(malicious, checkpoint=1):
    """Attacks are regular, small and to a rare JA4; nothing alone gives them away."""
    x = [MISSING] * 32
    x[0], x[1], x[3], x[4] = 6, random.choice([443, 443, 80, 8080]), 0, random.randrange(1024)
    x[7], x[8] = checkpoint, checkpoint - 1
    x[9] = random.randrange(60, 2000) * checkpoint
    if checkpoint > 1:
        x[15] = random.randrange(100, 900_000)
        x[16] = random.randrange(0, 50) if malicious else random.randrange(40, 90_000)
        x[26] = random.choice([700, 701]) if malicious else random.randrange(1024)
    x[31] = checkpoint
    return x


def vectors(malicious):
    return [vector(malicious, c) for c in random.choice([(1, 4), (1, 4, 8), (1, 4, 8, 16)])]


def packed(xs):
    return b"".join(struct.pack("<32i", *x) for x in xs).hex()


def bulk(days, harmless, malicious, group="default", mixed=False):
    """Training data as harvest_hour leaves it, for each of these days before today."""
    today = NOW // DAY * DAY
    rows, labels = [], []
    for day in days:
        for i in range(harmless + malicious):
            bad = i >= harmless
            at, uid = f"{today - day * DAY + random.random() * DAY * 0.99:.6f}", str(uuid.uuid4())
            looks = random.random() < 0.5 if mixed else bad
            rows.append(f"{at}\t{uid}\t{group}\t{packed(vectors(looks))}\t{'f' if bad else 't'}")
            if bad:
                labels.append(f"{at}\t{uid}")
    script = "CREATE TEMP TABLE r (at float8, uid uuid, g text, f text, silent boolean); COPY r FROM stdin;\n" + "\n".join(rows) + "\n\\.\n"
    script += "INSERT INTO ngfw.training_flows SELECT to_timestamp(at), uid, g, decode(f, 'hex'), 1, silent FROM r;"
    script += "CREATE TEMP TABLE l (at float8, uid uuid); COPY l FROM stdin;\n" + "\n".join(labels) + "\n\\.\n"
    script += "INSERT INTO ngfw.flow_labels (flow_started_at, flow_uid, source, source_ref, is_malicious, created_by) SELECT to_timestamp(at), uid, 'dpi', 'x', true, 'x' FROM l;"
    sql(script)


def report(n, src="10.0.0.5", age_h=0.0, verdict=None, malicious=False, model=None, uid=None):
    """Flows as control-api hands them to the database. Returns their IDs."""
    flows = [{"uid": uid or str(uuid.uuid4()), "community_id": "c", "direction": "outbound", "protocol": 6, "src_ip": src, "src_port": 1000 + i % 60000, "dst_ip": "203.0.113.9", "dst_port": 443,
              "verdict": verdict, "score": 9, "latency_us": 9, "model": model, "ended": True, "bytes_out": 1, "bytes_in": 1, "packets_out": 1, "packets_in": 1,
              "age_s": age_h * 3600, "idle_s": 0, "vectors": None if uid else packed(vectors(malicious))} for i in range(n)]
    sql(f"SELECT ngfw.ingest_flows('{SENSOR}', $j${json.dumps(flows)}$j$)", "ngfw_gateway")
    return [f["uid"] for f in flows]


def result():
    return sql("SELECT result FROM ngfw.training_runs ORDER BY requested_at DESC LIMIT 1")


def train(group="default", seconds=60):
    ok_, said = tool("train", "--by", "jane", "--group", group)
    if not ok_ or "asked for" not in said:
        return said
    wait_for(result, seconds)
    return result()


def get(columns, where="sensor_group <> 'small'"):
    return sql(f"SELECT {columns} FROM ngfw.model_versions WHERE {where} ORDER BY created_at DESC LIMIT 1")


# ----------------------------------------------------------------- tests

def collecting():
    sql("""DO $$ DECLARE d date; BEGIN
        FOR d IN SELECT generate_series((now() AT TIME ZONE 'UTC')::date - 7, (now() AT TIME ZONE 'UTC')::date - 2, interval '1 day')::date LOOP
          EXECUTE format('CREATE TABLE IF NOT EXISTS ngfw.%I PARTITION OF ngfw.flow_decisions FOR VALUES FROM (%L) TO (%L)', 'flow_decisions_' || to_char(d, 'YYYYMMDD'), d || ' 00:00+00', (d + 1) || ' 00:00+00');
        END LOOP; END $$""")
    tool("cover", "--by", "jane", "10.0.0.0/24")
    # In the middle of an hour, so that all flows of one call belong to it.
    old = 80 + (NOW % 3600 - 1800) / 3600
    silent = report(1500, age_h=old)
    report(20, src="172.16.0.9", age_h=old)
    found = report(5, src="172.16.0.9", age_h=old, malicious=True)
    late = report(1, src="172.16.0.8", age_h=old)
    ok(sql("SELECT count(*), count(tier1_verdict), min(octet_length(features)), max(octet_length(features)) FROM ngfw.flow_decisions") == "1526|0|256|512", "flows are stored with their vectors, also without a model")
    label = lambda uids: sql(f"INSERT INTO ngfw.flow_labels (flow_started_at, flow_uid, source, source_ref, is_malicious, created_by) SELECT flow_started_at, flow_uid, 'dpi', 'x', true, 'x' FROM ngfw.flow_decisions WHERE flow_uid::text = ANY ('{{{','.join(uids)}}}')")
    label(found)
    global process
    process = worker()
    kept = lambda: sql("SELECT count(*), count(*) FILTER (WHERE silent), round(sum(weight) FILTER (WHERE silent)) FROM ngfw.training_flows")
    ok(wait_for(lambda: kept() == "1005|1000|1500"), "after 73 hours all labelled flows are kept, and a sample of 1,000 silent ones that stands for all")
    label(late)
    label([silent[0]])
    ok(sql(f"SELECT count(*) FROM ngfw.training_flows WHERE flow_uid IN ('{late[0]}', '{silent[0]}')") == "2", "a label that comes later still brings its flow")
    ok(wait_for(lambda: sql("SELECT count(*) FROM ngfw.job_queue") == "0") and sql("SELECT count(*) FROM ngfw.classification_metrics") == "0", "without a model there are no metrics, and no error")
    ok("error" not in log(), "ml-worker reports no error")
    model = "ab" * 32
    sql(f"INSERT INTO ngfw.model_versions (version, sensor_group, artifact_path, artifact_bytes, artifact_sha256, feature_schema, threshold_low, threshold_high, training_data_from, training_data_to, training_rows, golden_dataset_id) VALUES ('x', 'default', 'm', 1, '\\x{model}', 1, 1, 2, now() - interval '1 day', now(), 1, 'g')")
    uid = report(1, verdict="benign", model=model)[0]
    report(1, uid=uid)
    ok(sql(f"SELECT tier1_verdict, features IS NOT NULL FROM ngfw.flow_decisions WHERE flow_uid = '{uid}'") == "benign|t", "a flow keeps its verdict and vectors if the model stops, or its sensor is older")
    sql("DELETE FROM ngfw.flow_labels; DELETE FROM ngfw.training_flows; DELETE FROM ngfw.flow_decisions; DELETE FROM ngfw.model_versions")


def first_model():
    said = train()
    ok("not enough data: 0 harmless" in said, "without data, training says what is missing")
    bulk(range(4, 10), 12000, 60)
    restart(key=False)
    ok("without --key" in train(), "without a key ml-worker does not train")
    restart()
    bulk(range(4, 8), 3000, 60, group="small")
    said = train("small")
    ok("waits for approval. It can only suspect" in said, "a small network gets a model that may only suspect, and is told so")
    begin = time.time()
    said = train()
    ok("passed its test and waits for approval" in said, f"a model is trained from 72,000 flows ({time.time() - begin:.0f} s): {said}")
    m = json.loads(get("jsonb_build_object('t', manifest->'thresholds'->'default', 'q', golden_metrics->'candidate', 'low', threshold_low, 'high', threshold_high, 'rows', training_rows)"))
    q = m["q"]
    ok(q["recall"] >= 0.95 and q["blocked_harmless_upper"] <= 1e-4 and q["escalated_harmless"] <= 0.02, f"it finds {q['recall']:.0%} of the attacks on days it has not seen, and hardly blocks anything else")
    ok(q["harmless"] == 36000 and q["malicious"] == 180 and m["rows"] == 36180, "tested on whole later days")
    ok(m["t"]["drop"] < 1 and get("status, shadow_status, approved_by IS NULL, signature IS NULL") == "candidate|bootstrap|t|t", "it may block, but is neither approved nor signed")
    said = tool("models")[1]
    ok("candidate, shadow bootstrap" in said and "test: finds" in said and "by jane" in said, "control-api models shows it")
    ok(sql("SELECT count(*) FROM ngfw.signed_bundles WHERE kind = 'model'") == "0", "nothing is released without a person")
    sql("UPDATE ngfw.model_versions SET status = 'approved', approved_by = 'lead', approved_at = now() WHERE status = 'candidate' AND sensor_group = 'default'", "ngfw_api")
    ok(wait_for(lambda: get("signing_key_id") == "rel"), "the signer accepts its file: " + sql("SELECT string_agg(error, ';') FROM ngfw.signing_errors"))
    sql("SELECT ngfw.activate_model(model_version_id, 'lead') FROM ngfw.model_versions WHERE status = 'approved'", "ngfw_api")
    ok(wait_for(lambda: sql("SELECT count(*) FROM ngfw.signed_bundles WHERE kind = 'model'") == "1"), "and releases it once activated")


def second_model():
    active = get("model_version_id", "status = 'active'")
    said = train()
    ok("now compared with the active model" in said and get("status, shadow_status") == "shadow|running", "the next model is compared on live flows")
    ok("not approved" in refused("UPDATE ngfw.model_versions SET status = 'approved', approved_by = 'x', approved_at = now() WHERE status = 'shadow'") , "until then the database refuses its approval")
    older = get("version")
    said = train()
    ok(get("status, status_reason", f"version = '{older}'").startswith("rejected|replaced by") and get("status") == "shadow", "a newer candidate replaces it")
    # It began 6 days ago.
    sql("UPDATE ngfw.model_versions SET shadow_started_at = now() - interval '6 days' WHERE status = 'shadow'")
    hour = 0.5 - (NOW % 3600) / 3600
    for h in (2, 3, 26, 50):
        report(290, age_h=h + 1 - hour)
        report(10, age_h=h + 1 - hour, malicious=True)
    sql("BEGIN; DELETE FROM ngfw.shadow_hours; DELETE FROM ngfw.shadow_comparisons; COMMIT")
    restart("--shadow-days", "5", "--shadow-flows", "1201", "--shadow-malicious", "30")
    ok(wait_for(lambda: get("shadow_flows") == "1200"), "it judges every live flow, hour by hour")
    said = tool("models")[1]
    ok("waits: 1200 of 1201 flows" in said and "waits: 6" not in said, "and says what is still missing")
    row = sql("SELECT sum(evaluated), sum(confusion[1][1] + confusion[2][2] + confusion[3][3]) > 1150, bool_and(candidate_p99_us BETWEEN 1 AND 500) FROM ngfw.shadow_comparisons")
    ok(row == "1200|t|t", f"both models mostly agree ({row})")
    restart("--shadow-days", "5", "--shadow-flows", "1200", "--shadow-malicious", "30")
    sql("BEGIN; DELETE FROM ngfw.shadow_hours WHERE bucket_start >= now() - interval '4 hours'; DELETE FROM ngfw.shadow_comparisons WHERE window_start >= now() - interval '4 hours'; COMMIT")
    ok(wait_for(lambda: get("shadow_status") == "passed"), f"with enough flows and attacks it passes: {get('shadow_status, status_reason, shadow_metrics')[:600]}")
    ok(get("status, approved_by IS NULL") == "shadow|t" and get("model_version_id", "status = 'active'") == active, "the active model stays until a person decides")
    sql("UPDATE ngfw.model_versions SET status = 'approved', approved_by = 'lead', approved_at = now() WHERE status = 'shadow'", "ngfw_api")
    ok(wait_for(lambda: get("signing_key_id") == "rel"), "it can be approved")


def refused(statement, role="ngfw_api"):
    try:
        sql(statement, role)
    except RuntimeError as e:
        return "not approved: " + str(e)
    return ""


def trouble():
    train()
    ok(get("status") == "shadow", "a third candidate starts")
    sql("SELECT ngfw.activate_model(model_version_id, 'lead') FROM ngfw.model_versions WHERE status = 'approved'", "ngfw_api")
    sql("UPDATE ngfw.model_versions SET shadow_started_at = now() - interval '1 day' WHERE status = 'shadow'")
    ok(wait_for(lambda: get("status, status_reason").startswith("rejected|the active model changed")), "it ends if the active model changes meanwhile")

    bulk(range(4, 8), 2000, 60, group="lab", mixed=True)
    said = train("lab")
    ok("failed its test: finds only" in said and get("status, sensor_group") == "rejected|lab", f"a model that cannot tell them apart is rejected: {said}")
    ok(json.loads(get("manifest->'thresholds'"))["default"]["drop"] == "never", "and may never block, because 30,000 harmless flows are needed to prove that this is safe")

    tool("train", "--by", "jane")
    ok(wait_for(lambda: log().count('"training"') > log().count('"trained"') + log().count('"not_trained"')), "training begins")
    restart()
    ok(wait_for(result, 60) and "passed" in result(), "killed in the middle, it begins again")
    file = get("artifact_path", "status = 'active'")
    sh(f"cp {WORK}/models/{file} {WORK}/good && head -c 5000 {WORK}/good > {WORK}/models/{file}")
    ok("cannot compare with the active model" in train(), "a damaged file of the active model is reported")
    sh(f"cp {WORK}/good {WORK}/models/{file}")
    ok(not os.path.exists(f"{WORK}/models/x") and not [f for f in os.listdir(f"{WORK}/models") if f.endswith(".part")], "no half-written file is left")


def permissions():
    denied = [refused(s, f"ngfw_{r}") for r, s in (
        ("ml", "INSERT INTO ngfw.training_runs (sensor_group, requested_by) VALUES ('default', 'ml')"), ("ml", "UPDATE ngfw.model_versions SET status = 'approved'"),
        ("ml", "SELECT ngfw.activate_model(gen_random_uuid(), 'x')"), ("ml", "INSERT INTO ngfw.training_flows DEFAULT VALUES"), ("ml", "INSERT INTO ngfw.flow_labels DEFAULT VALUES"),
        ("api", "UPDATE ngfw.training_runs SET result = 'x'"), ("api", "INSERT INTO ngfw.training_flows DEFAULT VALUES"), ("gateway", "SELECT * FROM ngfw.training_flows"))]
    ok(all("permission denied" in d for d in denied), "ml-worker can neither start a training by itself, approve or activate models, nor invent data")


try:
    sh(f"mkdir -p {WORK}/models {WORK}/publisher && {BIN}/signer keygen --key-id ml-worker {WORK} && {BIN}/signer keygen --key-id rel {WORK} && mv {WORK}/ml-worker.pub {WORK}/publisher")
    database()
    sql(f"INSERT INTO ngfw.sensors (sensor_id, name, sensor_group, arch, backend, cert_sha256, last_seen_at) VALUES ('{SENSOR}', 'gateway', 'default', 'x', 'ebpf', sha256('x'), now())")
    signer = start("signer", "signer", "--key", f"{WORK}/rel.secret", "--key-id", "rel", "--publishers", f"{WORK}/publisher", "--models", f"{WORK}/models")
    for test in (collecting, first_model, second_model, trouble, permissions):
        test()
    ok(process.poll() is None and signer.poll() is None and "panicked" not in log(), "no panic")
except Exception as e:
    failures.append("crashed")
    print(f"FAIL  {type(e).__name__}: {e}")
if failures:
    print("--- ml-worker.log\n" + log()[-3500:])
print(f"\n{len(failures)} failed" if failures else "\nall passed")
sys.stdout.flush()
os._exit(bool(failures))
