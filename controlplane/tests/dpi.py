#!/usr/bin/env python3
"""End-to-end test of dpi-worker and the DET rules: a real PostgreSQL and alert-engine, with
log files written as Suricata 8 writes them. Runs in a throw-away container; see run-linux.sh.
  dpi.py BIN_DIR
"""
import datetime
import json
import os
import signal
import subprocess
import sys
import threading
import time
import uuid

BIN = sys.argv[1]
WORK, REPO = "/tmp/dpi", os.path.abspath(f"{os.path.dirname(__file__)}/../..")
PG = subprocess.run("ls -d /usr/lib/postgresql/*/bin", shell=True, capture_output=True, text=True).stdout.strip()
SENSOR = "7d9f3a52-0000-4000-8000-000000000001"
MODEL = "ab" * 32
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
    sh(f"mkdir -p {WORK}/pg {WORK}/sock {WORK}/eve && chown postgres {WORK}/pg {WORK}/sock")
    sh(f"runuser -u postgres -- {PG}/initdb -D {WORK}/pg --auth-local=trust --auth-host=scram-sha-256")
    postgres("start")
    sh(f"psql -qX -h {WORK}/sock -U postgres -d postgres -c 'CREATE DATABASE ngfw'")
    for f in ("schema", "alerting", "model_harness", "signing", "enrolment", "alert_engine", "telemetry", "wazuh", "ml", "training", "summaries"):
        sh(f"psql -qX -v ON_ERROR_STOP=1 -h {WORK}/sock -U postgres -d ngfw -f {REPO}/db/{f}.sql")
    for role in ("dpi", "alert"):
        sql(f"ALTER ROLE ngfw_{role} PASSWORD '{role}-test'")
        open(f"{WORK}/{role}.password", "w").write(f"{role}-test\n")


def start(program, role, *args):
    env = {**os.environ, "DATABASE_URL": f"postgresql://ngfw_{role}@127.0.0.1/ngfw", "DATABASE_PASSWORD_FILE": f"{WORK}/{role}.password"}
    return subprocess.Popen([f"{BIN}/{program}", "run", *args], env=env, stderr=open(f"{WORK}/{program}.log", "a"))


def worker():
    return start("dpi-worker", "dpi", "--sensor", "gateway", "--eve", f"{WORK}/eve", "--flow-wait", "3", "--down-after", "6")


def alert_engine():
    """Only what it records matters here; its messages go nowhere."""
    rules = open(f"{REPO}/agent/rules.yaml").read().replace("evaluation_interval: 15s", "evaluation_interval: 1s")
    open(f"{WORK}/rules.yaml", "w").write(rules)
    open(f"{WORK}/to.yaml", "w").write("targets: { soc-oncall-teams: 'https://localhost:1/a', sec-lead: 'https://localhost:1/b' }")
    os.chmod(f"{WORK}/to.yaml", 0o600)
    return start("alert-engine", "alert", "--rules", f"{WORK}/rules.yaml", "--destinations", f"{WORK}/to.yaml")


# --------------------------------------------------------------- helpers

class Flow:
    ports = iter(range(20000, 60000))

    def __init__(self, verdict="suspicious", src="192.168.1.5", dst="203.0.113.7", port=80, age=1.0):
        self.id, self.src, self.sport, self.dst, self.port, self.verdict = str(uuid.uuid4()), src, next(Flow.ports), dst, port, verdict
        self.start = time.time() - age

    def row(self, ended=False, **kw):
        now = time.time()
        return {"uid": self.id, "community_id": "1:x", "direction": "outbound", "protocol": 6, "src_ip": self.src, "src_port": self.sport, "dst_ip": self.dst, "dst_port": self.port,
                "verdict": self.verdict, "score": {"benign": 100, "suspicious": 40000, "malicious": 65000}.get(self.verdict, 0), "latency_us": 90,
                "model": MODEL if self.verdict else None, "ended": ended, "bytes_out": 100, "bytes_in": 200, "packets_out": 3, "packets_in": 4,
                "age_s": now - self.start, "idle_s": 0, **kw}

    def report(self, **kw):
        report(self.row(**kw))
        return self

    def eve(self, kind, back=False, **kw):
        a, b = {"src_ip": self.src, "src_port": self.sport}, {"src_ip": self.dst, "src_port": self.port}
        src, dst = (b, a) if back else (a, b)
        flow = {"start": stamp(self.start), "src_ip": self.src, "dest_ip": self.dst, "src_port": self.sport, "dest_port": self.port, "bytes_toserver": 100, "bytes_toclient": 200}
        flow.update(kw.pop("flow", {}))
        return {"timestamp": stamp(), "flow_id": int(self.id[:8], 16), "event_type": kind, **src, "dest_ip": dst["src_ip"], "dest_port": dst["src_port"], "proto": "TCP",
                "community_id": "1:y", "app_proto": "http", "flow": flow, **kw}

    def alert(self, sid=1, severity=1, **kw):
        return self.eve("alert", alert={"action": "allowed", "gid": 1, "signature_id": sid, "rev": 1, "signature": f"rule {sid}", "category": "A Network Trojan was detected",
                                        "severity": severity}, **kw)

    def end(self, **kw):
        return self.eve("flow", **kw)

    def get(self, columns="dpi_status"):
        return sql(f"SELECT {columns} FROM ngfw.suspicious_events WHERE src_port = {self.sport}")


def stamp(t=None):
    return datetime.datetime.fromtimestamp(t or time.time(), datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f+0000")


def report(*rows):
    sql(f"SELECT ngfw.ingest_flows('{SENSOR}', '{json.dumps(rows)}')", "ngfw_gateway")


hour = 0
packets = [0, 0]
beating, rules = threading.Event(), 9
lock = threading.Lock()


def write(*records):
    """Appends to the current file. Text is written as it is."""
    with lock, open(f"{WORK}/eve/eve-20261230-{hour:02}0000.json", "a") as f:
        f.write("".join(r if isinstance(r, str) else json.dumps(r) + "\n" for r in records))


def stats(more=1000, drops=0):
    packets[0] += more
    packets[1] += drops
    write({"timestamp": stamp(), "event_type": "stats", "stats": {"capture": {"kernel_packets": packets[0], "kernel_drops": packets[1]},
                                                                  "detect": {"engines": [{"id": 0, "rules_loaded": rules}]}}})


def beat():
    """Suricata shows every second that it is alive, unless a test stops that."""
    while beating.wait():
        stats()
        time.sleep(1)


def alerts(rule, text=""):
    return sql(f"SELECT context->>'title' FROM alerting.alerts WHERE rule_id = '{rule}' AND context::text LIKE '%{text}%'")


# ----------------------------------------------------------------- tests

def threats():
    seen, undecided, harmless, blocked = Flow().report(), Flow(None, dst="203.0.113.8").report(), Flow("benign", dst="203.0.113.9").report(), Flow("malicious", dst="203.0.113.10").report(ended=True)
    ok(seen.get() == "pending" and undecided.get() == harmless.get() == "", "only the suspicious flow waits for DPI")
    begin = time.time()
    write(seen.alert(back=True, tls={"sni": "bad\0.example", "ja4": "t13d"}), seen.alert(), seen.alert(2, 3), undecided.alert(), harmless.alert(), blocked.alert())
    ok(wait_for(lambda: seen.get() == undecided.get() == harmless.get() == "malicious"), f"a match makes the flow malicious, whatever Tier 1 said ({time.time() - begin:.1f} s)")
    ok(seen.get("jsonb_path_query_array(dpi_findings, '$[*].sid'), sni, ja4, src_ip") == "[1, 2]|bad.example|t13d|192.168.1.5", "each rule is listed once, serious ones first, with the server name")
    ok(undecided.get("tier1_verdict IS NULL AND model_version_id IS NULL") == "t" and harmless.get("tier1_verdict, model_version_id IS NOT NULL") == "benign|t", "with Tier 1's opinion, if it had one")
    ok(sql("SELECT count(*) FROM ngfw.flow_labels WHERE source = 'dpi' AND is_malicious") == "4", "the label is stored for training")
    ok(wait_for(lambda: all(alerts("DET-001", f"203.0.113.{n}") for n in (7, 8, 9))), f"DET-001 fires for all three ({time.time() - begin:.1f} s)")
    ok("rule 1" in sql("SELECT context FROM alerting.alerts WHERE rule_id = 'DET-001' LIMIT 1"), "and names the rule that matched")
    time.sleep(1.5)
    ok(not alerts("DET-001", "203.0.113.10"), "but not for what Tier 1 had blocked")

    minor, late, never = Flow("benign", dst="203.0.113.20").report(), Flow(dst="203.0.113.21"), Flow(dst="203.0.113.22")
    write(minor.alert(5, 3), late.alert(), never.alert())
    time.sleep(1)
    ok(late.get() == "", "an alert waits for its flow")
    late.report()
    ok(wait_for(lambda: late.get("dpi_status, tier1_verdict, flow_uid") == f"malicious|suspicious|{late.id}"), "and joins it when it is reported")
    ok(wait_for(lambda: never.get("dpi_status, direction, community_id") == "malicious|outbound|1:y"), "if it never is, the alert is stored without it")
    ok(minor.get() == "", "a minor match on a harmless flow is not an event")
    # The same port again, much later.
    old = Flow(dst="203.0.113.23", age=500)
    old.report(ended=True, idle_s=400)
    new = Flow(dst="203.0.113.23")
    new.sport = old.sport
    write(new.alert())
    time.sleep(1)
    new.report()
    ok(wait_for(lambda: new.get("dpi_status, flow_uid = '%s'" % new.id).splitlines().count("malicious|t") == 1), "a reused port does not lead to the old flow")


def endings():
    plain, tls, huge, matched = (Flow().report() for _ in range(4))
    write(matched.alert(7, 3), plain.end(), tls.end(app_proto="tls"), huge.end(flow={"bytes_toclient": 10**6}), matched.end(flow={"alerted": True}))
    ok(wait_for(lambda: "pending" not in (plain.get(), tls.get(), huge.get(), matched.get())), "the end of a flow settles its event")
    ok([f.get() for f in (plain, tls, huge, matched)] == ["clean", "inconclusive", "inconclusive", "inconclusive"], "clean only if all of it was readable and nothing matched")
    write(plain.alert(8))
    ok(wait_for(lambda: plain.get() == "malicious"), "a late match still counts")
    global rules
    rules = 0
    time.sleep(1.5)
    f = Flow().report()
    write(f.end())
    ok(wait_for(lambda: f.get() == "inconclusive") and "no_rules" in open(f"{WORK}/dpi-worker.log").read(), "without rules nothing is called clean, and the log warns")
    rules = 9


def trouble():
    global process, hour
    bad = Flow()
    before = Flow().report()
    write("not json\n", "\n", '{"timestamp":"x"}\n', json.dumps({**bad.alert(), "timestamp": "whenever"}) + "\n", {**bad.alert(), "src_ip": "nonsense"}, before.alert())
    ok(wait_for(lambda: before.get() == "malicious"), "broken records are skipped, and the next one is read")
    ok("record_skipped" in open(f"{WORK}/dpi-worker.log").read(), "also those that only the database refuses")
    f, g = Flow().report(), Flow().report()
    whole = json.dumps(f.alert()) + "\n"
    beating.clear()
    time.sleep(1.1)
    write(whole[:100])
    time.sleep(1)
    write(whole[100:], json.dumps(g.alert())[:50])
    ok(wait_for(lambda: f.get() == "malicious"), "a half-written line is completed later")
    hour += 1
    beating.set()
    h = Flow().report()
    write(h.alert())
    ok(wait_for(lambda: h.get() == "malicious"), "the next hour's file is read, although the last one ends in half a line")

    count = lambda: sql("SELECT count(*), sum(jsonb_array_length(dpi_findings)) FROM ngfw.suspicious_events")
    waiting = Flow(dst="203.0.113.30")
    write(waiting.alert())
    time.sleep(1)
    process.kill()
    process.wait()
    missed = Flow().report()
    write(missed.alert())
    waiting.report()
    process = worker()
    ok(wait_for(lambda: missed.get() == "malicious" and waiting.get("flow_uid") == waiting.id), "killed: what it missed, and what still waited, is read afterwards")
    total = count()
    process.send_signal(signal.SIGTERM)
    ok(process.wait(5) == 0, "SIGTERM stops dpi-worker")
    sql("UPDATE ngfw.dpi_workers SET file = '', position = 0")
    process = worker()
    last = Flow().report()
    write(last.alert())
    ok(wait_for(lambda: last.get() == "malicious"), "reading everything again works")
    n, findings = map(int, total.split("|"))
    ok(count() == f"{n + 1}|{findings + 1}", "and adds nothing twice")

    postgres("stop")
    f = Flow()
    write(f.alert())
    postgres("start")
    ok(sql("SELECT count(*) FROM ngfw.active_connections") is not None and wait_for(lambda: f.get() == "malicious", 15), "it recovers from a database restart")

    for path in ("eve-20261229-000000.json", "eve-20261229-010000.json"):
        open(f"{WORK}/eve/{path}", "w").write("{}\n")
    os.utime(f"{WORK}/eve/eve-20261229-000000.json", (1, 1))
    ok(wait_for(lambda: not os.path.exists(f"{WORK}/eve/eve-20261229-000000.json")) and os.path.exists(f"{WORK}/eve/eve-20261229-010000.json"), "files are deleted a day after they were read")


def health():
    beating.clear()
    time.sleep(1.1)
    f = Flow().report()
    stats(more=1000, drops=20)
    ok(wait_for(lambda: sql("SELECT level FROM ngfw.dpi_workers") == "2") and not alerts("SYS-004"), "a few lost packets change the level, but alert nobody")
    ok(f.get() == "pending", "and DPI goes on")
    stats(more=1000, drops=100)
    ok(wait_for(lambda: alerts("SYS-004")) and "dropped 10.0%" in sql("SELECT context FROM alerting.alerts WHERE rule_id = 'SYS-004'"), "SYS-004 fires when Suricata loses 10% of the packets")
    ok(wait_for(lambda: f.get() == "shed"), "events it could not inspect are marked")
    time.sleep(6)
    sql("DELETE FROM alerting.outbox; DELETE FROM alerting.alerts WHERE rule_id = 'SYS-004'; DELETE FROM ngfw.sensor_events; UPDATE ngfw.dpi_workers SET level = 0")
    ok(wait_for(lambda: "no sign of life" in sql("SELECT max(context::text) FROM alerting.alerts WHERE rule_id = 'SYS-004'"), 14), "and when Suricata is silent")


def telemetry_rules():
    report(*[Flow("malicious", src="192.168.1.66", dst=f"198.51.100.{i}").row(ended=True) for i in range(49)])
    time.sleep(2.2)
    ok(not alerts("DET-003"), "49 blocked flows are not yet an alert")
    report(Flow("malicious", src="192.168.1.66").row(ended=True))
    ok(wait_for(lambda: "192.168.1.66" in alerts("DET-003")), "DET-003 fires at 50 blocked flows from one host")
    long, short, over = (Flow(dst=f"198.51.100.{n}", age=a) for n, a in ((200, 3700), (201, 3000), (202, 3700)))
    long.report(), short.report(), over.report(ended=True)
    ok(wait_for(lambda: "198.51.100.200" in alerts("DET-004")), "DET-004 fires for a suspicious connection that has lasted an hour")
    ok(not alerts("DET-004", "198.51.100.201") and not alerts("DET-004", "198.51.100.202"), "not for a shorter one, nor for one that ended")
    old = Flow(age=10 * 86400).report()
    ok(old.get() == "pending" and sql(f"SELECT count(*) FROM ngfw.flow_decisions WHERE flow_uid = '{old.id}'") == "0", "a flow older than all partitions does not break its batch")
    sql("UPDATE ngfw.active_connections SET ended_at = now() - interval '11 minutes' WHERE ended_at IS NOT NULL")
    sql("SELECT ngfw.maintain_telemetry()", "ngfw_gateway")
    ok(sql("SELECT count(*) FILTER (WHERE ended_at IS NOT NULL), count(*) > 0 FROM ngfw.active_connections") == "0|t", "maintenance removes connections that ended")


def endpoint_alerts():
    sql("INSERT INTO ngfw.wazuh_tokens (name, token_sha256, created_by) VALUES ('w', sha256('t'), 'x')")
    number = iter(range(10**6))

    def wazuh(f, disposition="true_positive", ago=0, **kw):
        a = {"kind": "edr", "key": f"key-{next(number):08}", "id": f"wz/{next(number)}", "disposition": disposition, "severity": 80, "observed": stamp(time.time() - ago), "host_ip": f.src, "host_port": f.sport,
             "remote_ip": f.dst, "remote_port": f.port, "protocol": 6, "mitre": ["T1071"], "raw": {"rule": "known C2 (rule 100200, level 12)", "agent": "pc-1"}, **kw}
        sql(f"SELECT ngfw.receive_wazuh_alert(sha256('t'), '{json.dumps(a)}')", "ngfw_gateway")
        return lambda: sql(f"SELECT match_quality FROM ngfw.edr_siem_correlations WHERE idempotency_key = '{a['key']}'")

    def again():
        sql("UPDATE ngfw.edr_siem_correlations SET tried_at = now() - interval '1 hour'")
        sql("SELECT ngfw.rematch_correlations()", "ngfw_gateway")

    n = iter(range(1, 200))
    flow = lambda verdict="benign", **kw: Flow(verdict, dst=f"192.0.2.{next(n)}", **kw)
    seen, late, known, minor, weak = flow().report(), flow(), flow("suspicious").report(), flow().report(), flow().report()
    q = [wazuh(seen), wazuh(late), wazuh(known), wazuh(minor, "unconfirmed"), wazuh(weak, host_port=None)]
    ok([x() for x in q] == ["five_tuple", "none", "five_tuple", "five_tuple", "host_remote"], "alerts are matched to the flow, or at least to the hosts")
    begin = time.time()
    ok(wait_for(lambda: alerts("DET-002", seen.dst)), f"DET-002 fires for a flow that Tier 1 called benign ({time.time() - begin:.1f} s)")
    context = sql("SELECT context, severity FROM alerting.alerts WHERE rule_id = 'DET-002'")
    ok("known C2" in context and "pc-1" in context and context.endswith("critical"), "and names Wazuh's rule and the endpoint")
    late.report()
    again()
    ok(q[1]() == "five_tuple" and wait_for(lambda: alerts("DET-002", late.dst)), "also if the flow is reported after the alert")
    time.sleep(1.5)
    ok(not any(alerts("DET-002", f.dst) for f in (known, minor, weak)), "not for flows Tier 1 suspected, low levels, or a match without ports")

    old = flow(age=900).report(ended=True, idle_s=600)
    new = Flow("benign", dst=old.dst)
    new.sport = old.sport
    w = wazuh(new)
    first = w()
    new.report()
    again()
    labelled = sql(f"SELECT flow_uid FROM ngfw.flow_labels JOIN ngfw.flow_decisions USING (flow_started_at, flow_uid) WHERE dst_ip = '{old.dst}'")
    ok((first, w(), labelled) == ("host_remote", "five_tuple", new.id), "a reused port does not lead to the old flow")
    inbound = flow()
    report({**inbound.row(), "direction": "inbound", "src_ip": inbound.dst, "src_port": inbound.port, "dst_ip": inbound.src, "dst_port": inbound.sport})
    ok(wazuh(inbound)() == "five_tuple", "connections from outside are matched too")
    ok(sql("SELECT ngfw.receive_wazuh_alert(sha256('no'), '{}') IS NULL", "ngfw_gateway") == "t", "the database checks the token as well")

    # Two hosts with very many flows, and as many alerts as one token may send in an hour.
    sql(f"""INSERT INTO ngfw.flow_decisions (flow_started_at, flow_uid, sensor_id, sensor_group, model_version_id, community_id, direction, protocol, src_ip, src_port, dst_ip, dst_port,
          tier1_verdict, tier1_score, tier1_latency_us, final_verdict, edr_covered)
        SELECT now() - i * interval '100 ms', gen_random_uuid(), '{SENSOR}', 'default', model_version_id, 'c', 'outbound', 6, '192.168.1.99', 1024 + i % 60000, '192.0.2.250', 22, 'benign', 1, 1, 'benign', false
        FROM generate_series(1, 20000) i, ngfw.model_versions;
        INSERT INTO ngfw.edr_siem_correlations (source, source_kind, idempotency_key, external_alert_id, disposition, severity, observed_at, host_ip, host_port, remote_ip, remote_port, protocol, raw_payload, tried_at)
        SELECT 'wazuh', 'siem', 'many-' || i + 10000, i, 'true_positive', 80, now(), '192.168.1.99', 500, '192.0.2.250', 22, 6, '{{}}', now() - interval '1 hour' FROM generate_series(1, 6000) i;
        ANALYZE ngfw.flow_decisions; ANALYZE ngfw.edr_siem_correlations""")
    begin = time.time()
    sql("SELECT ngfw.rematch_correlations()", "ngfw_gateway")
    took = time.time() - begin
    ok(took < 8, f"one round of matching stays short under load ({took:.1f} s)")
    sql("DELETE FROM ngfw.edr_siem_correlations WHERE idempotency_key LIKE 'many-%'; DELETE FROM ngfw.flow_decisions WHERE src_ip = '192.168.1.99'")


def load():
    flows = [Flow("benign", dst=f"100.64.{i // 250}.{i % 250}") for i in range(5000)]
    begin = time.time()
    for i in range(0, 5000, 400):
        report(*[f.row() for f in flows[i:i + 400]])
    stored = time.time()
    ok(stored - begin < 20, f"5,000 flows are stored ({stored - begin:.1f} s)")
    write(*[f.alert() for f in flows for _ in range(5)])
    count = lambda: sql("SELECT count(*) FROM ngfw.suspicious_events WHERE dst_ip << '100.64.0.0/16' AND dpi_status = 'malicious'")
    stored = time.time()
    ok(wait_for(lambda: count() == "5000", 40), f"25,000 alerts on them are processed ({time.time() - stored:.1f} s)")


def permissions():
    denied = 0
    for statement in ("INSERT INTO ngfw.acls (name, priority, action, created_by, updated_by) VALUES ('x', 1, 'allow', 'x', 'x')", "UPDATE ngfw.suspicious_events SET dpi_status = 'clean'",
                      "UPDATE ngfw.suspicious_events SET triage_status = 'open'", "SELECT cert_sha256 FROM ngfw.sensors", f"SELECT ngfw.ingest_flows('{SENSOR}', '[]')"):
        try:
            sql(statement, "ngfw_dpi")
        except RuntimeError as e:
            denied += "permission denied" in str(e)
    ok(denied == 5, "dpi-worker's role can change neither rules, triage nor flows")


try:
    sh(f"mkdir -p {WORK}")
    database()
    process = worker()
    ok(wait_for(lambda: "no sensor named" in open(f"{WORK}/dpi-worker.log").read()), "it waits until its sensor has enrolled")
    sql(f"""INSERT INTO ngfw.sensors (sensor_id, name, sensor_group, arch, backend, cert_sha256, last_seen_at) VALUES ('{SENSOR}', 'gateway', 'default', 'x', 'ebpf', sha256('x'), now());
        INSERT INTO ngfw.model_versions (version, status, artifact_path, artifact_bytes, artifact_sha256, feature_schema, threshold_low, threshold_high,
          training_data_from, training_data_to, training_rows, golden_dataset_id, shadow_status, approved_by, approved_at)
        VALUES ('1', 'approved', 'm', 1, '\\x{MODEL}', 1, 1, 2, now() - interval '1 day', now(), 1, 'g', 'bootstrap', 'lead', now())""")
    engine = alert_engine()
    beating.set()
    threading.Thread(target=beat, daemon=True).start()
    ok(wait_for(lambda: "running" in open(f"{WORK}/dpi-worker.log").read()), "then it starts by itself")
    for test in (threats, endings, trouble, telemetry_rules, endpoint_alerts, load, health, permissions):
        sql("UPDATE ngfw.sensors SET last_seen_at = now()")
        test()
    ok(process.poll() is None and engine.poll() is None and "panicked" not in open(f"{WORK}/dpi-worker.log").read(), "no panic")
except Exception as e:
    failures.append("crashed")
    print(f"FAIL  {type(e).__name__}: {e}")
if failures:
    for name in ("dpi-worker", "alert-engine"):
        log = [line for line in open(f"{WORK}/{name}.log") if "message_" not in line and '"threat"' not in line]
        print(f"--- {name}.log\n" + "".join(log)[-2500:])
print(f"\n{len(failures)} failed" if failures else "\nall passed")
sys.stdout.flush()
os._exit(bool(failures))
