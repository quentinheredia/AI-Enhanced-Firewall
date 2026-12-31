#!/usr/bin/env python3
"""End-to-end test of alert-engine with a real PostgreSQL and stand-ins for Slack, Teams and
a mail server. Runs as root in a throw-away container; see run-linux.sh.
  alerts.py BIN_DIR
"""
import email
import email.policy
import html
import http.server
import json
import os
import re
import signal
import socketserver
import ssl
import subprocess
import sys
import threading
import time

BIN = sys.argv[1]
WORK, REPO = "/tmp/alerts", os.path.abspath(f"{os.path.dirname(__file__)}/../..")
PG = subprocess.run("ls -d /usr/lib/postgresql/*/bin", shell=True, capture_output=True, text=True).stdout.strip()
SCHEMA = json.load(open(f"{REPO}/agent/notification.schema.json"))
SENSOR = "7d9f3a52-0000-4000-8000-000000000001"
failures = []
received = []          # (channel, target, message), in order of arrival
answers = {}           # target -> list of answers to give before normal ones
lock = threading.Lock()


def sh(cmd, **kw):
    p = subprocess.run(cmd, shell=True, capture_output=True, text=True, **kw)
    if p.returncode:
        raise RuntimeError(f"{cmd}\n{p.stdout}{p.stderr}")
    return p.stdout


def ok(condition, name):
    print(("ok    " if condition else "FAIL  ") + name, flush=True)
    if not condition:
        failures.append(name)


def wait_for(test, seconds=8):
    end = time.time() + seconds
    while time.time() < end:
        if test():
            return True
        time.sleep(0.05)
    return False


# ------------------------------------------------------------- stand-ins

class Web(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        slack = self.path == "/api/chat.postMessage"
        target = body["channel"] if slack else self.path
        with lock:
            planned = answers.get(target, [])
            answer = planned.pop(0) if planned else {}
        time.sleep(answer.get("delay", 0))
        status = answer.get("status", 200 if slack else 202)
        reply = {"ok": True, "ts": "1.2"}
        if slack and self.headers["Authorization"] != "Bearer slack-secret":
            reply = {"ok": False, "error": "invalid_auth"}
        reply.update(answer.get("body", {}))
        with lock:
            received.append(("slack" if slack else "teams", target, body, status if reply["ok"] else 0))
        data = json.dumps(reply).encode()
        try:
            self.send_response(status)
            for k, v in answer.get("headers", {}).items():
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
        except OSError:
            pass

    def log_message(self, *_):
        pass


class Mail(socketserver.StreamRequestHandler):
    def handle(self):
        say = lambda text: self.wfile.write(text.encode() + b"\r\n")
        say("220 test")
        to, login = None, False
        while line := self.rfile.readline().decode().strip():
            verb = line.split(" ")[0].upper()
            if verb == "EHLO":
                say("250-test")
                say("250 AUTH PLAIN")
            elif verb == "AUTH":
                login = line.endswith("AHVzZXIAbWFpbC1zZWNyZXQ=")  # user, mail-secret
                say("235 ok" if login else "535 no")
            elif verb == "RCPT":
                to = re.search("<(.*)>", line)[1]
                planned = answers.get(to, [])
                say(planned.pop(0) if planned else "250 ok")
            elif verb == "DATA":
                say("354 go")
                data = b""
                while (part := self.rfile.readline()) != b".\r\n":
                    data += part
                message = email.message_from_bytes(data, policy=email.policy.default)
                with lock:
                    received.append(("email", to, message, 250 if login else 0))
                say("250 ok")
            elif verb == "QUIT":
                say("221 bye")
                return
            else:
                say("250 ok")


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = daemon_threads = True

    def handle_error(self, *_):
        pass


def stand_ins():
    sh(f"""mkdir -p {WORK}/tls && cd {WORK}/tls
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=ca -days 9 -addext keyUsage=critical,keyCertSign -keyout ca.key -out ca.pem
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=x -days 9 -CA ca.pem -CAkey ca.key -addext basicConstraints=critical,CA:FALSE -addext subjectAltName=DNS:localhost -keyout s.key -out s.pem""")
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(f"{WORK}/tls/s.pem", f"{WORK}/tls/s.key")
    for port, handler in ((9443, Web), (9465, Mail)):
        server = Server(("127.0.0.1", port), handler)
        server.socket = tls.wrap_socket(server.socket, server_side=True, do_handshake_on_connect=False)
        threading.Thread(target=server.serve_forever, daemon=True).start()


# ---------------------------------------------------------------- set-up

def postgres(action):
    sh(f"runuser -u postgres -- {PG}/pg_ctl -w -D {WORK}/pg -l {WORK}/sock/log -m fast "
       f"-o '-c fsync=off -c unix_socket_directories={WORK}/sock -c listen_addresses=127.0.0.1' {action}")


def sql(query):
    return sh(f"psql -qAtX -v ON_ERROR_STOP=1 -h {WORK}/sock -U postgres -d ngfw", input=query).strip()


def database():
    sh(f"mkdir -p {WORK}/pg {WORK}/sock && chown postgres {WORK}/pg {WORK}/sock")
    sh(f"runuser -u postgres -- {PG}/initdb -D {WORK}/pg --auth-local=trust --auth-host=scram-sha-256")
    postgres("start")
    sh(f"psql -qX -h {WORK}/sock -U postgres -d postgres -c 'CREATE DATABASE ngfw'")
    for f in ("schema", "alerting", "model_harness", "signing", "enrolment", "alert_engine", "telemetry", "wazuh", "ml", "training", "summaries", "test_alerting"):
        sh(f"psql -qX -v ON_ERROR_STOP=1 -h {WORK}/sock -U postgres -d ngfw -f {REPO}/db/{f}.sql")
    for role in ("api", "alert"):
        sql(f"ALTER ROLE ngfw_{role} PASSWORD '{role}-test'")
        open(f"{WORK}/{role}.password", "w").write(f"{role}-test\n")


def environment(role):
    return {**os.environ, "DATABASE_URL": f"postgresql://ngfw_{role}@127.0.0.1/ngfw", "DATABASE_PASSWORD_FILE": f"{WORK}/{role}.password"}


def configure():
    rules = open(f"{REPO}/agent/rules.yaml").read()
    for old, new in (("evaluation_interval: 15s", "evaluation_interval: 1s"), ('at: "08:00"', 'at: "00:00"'), ("max_attempts: 8", "max_attempts: 3"),
                     ("initial: 5s", "initial: 1s"), ("factor: 3", "factor: 1")):
        assert old in rules, old
        rules = rules.replace(old, new)
    open(f"{WORK}/rules.yaml", "w").write(rules)
    open(f"{WORK}/bad-rules.yaml", "w").write(rules.replace("silent_s >= 120", "silent_seconds >= 120"))
    open(f"{WORK}/destinations.yaml", "w").write("""
smtp: { host: localhost, port: 9465, tls: implicit, user: user, password: mail-secret, from: "NGFW <ngfw@home.example>" }
slack: { token: slack-secret, url: "https://localhost:9443/api/chat.postMessage" }
targets:
  soc-oncall: C0ONCALL
  soc-oncall-mail: oncall@home.example
  sec-lead: https://localhost:9443/hook-secret
  sec-lead-mail: lead@home.example
""")
    os.chmod(f"{WORK}/destinations.yaml", 0o600)


def engine(command="run", rules="rules.yaml", **kw):
    return subprocess.Popen([f"{BIN}/alert-engine", command, "--rules", f"{WORK}/{rules}", "--destinations", f"{WORK}/destinations.yaml", "--ca", f"{WORK}/tls/ca.pem",
                             *(("--dashboard", "https://ngfw.example/") if command == "run" else ())],
                            stderr=open(f"{WORK}/engine.log", "a"), env=environment("alert"), **kw)


def tool(*args):
    p = subprocess.run([f"{BIN}/control-api", *args], capture_output=True, text=True, env=environment("api"))
    return p.returncode == 0, p.stdout + p.stderr


# --------------------------------------------------------------- helpers

def subject(message):
    channel, _, body, _ = message
    return body["Subject"] if channel == "email" else html.unescape(body["text"]) if channel == "slack" else body["attachments"][0]["content"]["body"][0]["text"].replace("\\", "")


def text(message):
    return message[2].get_content() if message[0] == "email" else json.dumps(message[2], ensure_ascii=False)


def about(word):
    """Accepted messages with this word in the subject, as (channel, target)."""
    with lock:
        return sorted((m[0], m[1]) for m in received if m[3] in (200, 202, 250) and word in subject(m))


def find(word, channel):
    return next(m for m in received if m[0] == channel and word in subject(m) and m[3] in (200, 202, 250))


def event(kind, detail, sensor=SENSOR):
    sql(f"INSERT INTO ngfw.sensor_events (sensor_event_id, sensor_id, kind, detail, occurred_at) VALUES (gen_random_uuid(), '{sensor}', '{kind}', '{json.dumps(detail)}', now())")


def sensor(name, silent="1 second", expires="20 days"):
    sql(f"""INSERT INTO ngfw.sensors (sensor_id, name, sensor_group, arch, backend, cert_sha256, last_seen_at, cert_expires_at)
            VALUES ({f"'{SENSOR}'" if name == 'gateway' else 'gen_random_uuid()'}, '{name}', 'home', 'aarch64', 'ebpf', sha256('{name}'), now() - interval '{silent}', now() + interval '{expires}')""")


def alert(title, column):
    return sql(f"SELECT {column} FROM alerting.alerts WHERE context->>'title' LIKE '%{title}%' ORDER BY first_seen DESC LIMIT 1")


def matches(schema, value, path="$"):
    """Checks a value against the parts of JSON Schema that notification.schema.json uses."""
    if "$ref" in schema:
        return matches(SCHEMA["$defs"][schema["$ref"].split("/")[-1]], value, path)
    kinds = {"object": dict, "array": list, "string": str, "integer": int, "number": (int, float), "boolean": bool, "null": type(None)}
    allowed = schema.get("type", [])
    allowed = [allowed] if isinstance(allowed, str) else allowed
    problems = []
    if allowed and not any(isinstance(value, kinds[k]) for k in allowed):
        return [f"{path}: type"]
    if "const" in schema and value != schema["const"] or "enum" in schema and value not in schema["enum"]:
        problems.append(f"{path}: value")
    if isinstance(value, str) and (len(value) > schema.get("maxLength", 1e9) or len(value) < schema.get("minLength", 0) or not re.search(schema.get("pattern", ""), value)):
        problems.append(f"{path}: {value!r}")
    if isinstance(value, dict):
        known = schema.get("properties", {})
        problems += [f"{path}: lacks {k}" for k in schema.get("required", []) if k not in value]
        problems += [f"{path}: extra {k}" for k in value if schema.get("additionalProperties") is False and k not in known]
        for k in value.keys() & known.keys():
            problems += matches(known[k], value[k], f"{path}.{k}")
    if isinstance(value, list):
        if not schema.get("minItems", 0) <= len(value) <= schema.get("maxItems", 1e9):
            problems.append(f"{path}: length")
        for i, v in enumerate(value):
            problems += matches(schema.get("items", {}), v, f"{path}[{i}]")
    return problems


# ----------------------------------------------------------------- tests

def starting():
    p = engine(rules="bad-rules.yaml")
    ok(p.wait(5) == 1 and "SYS-003" in open(f"{WORK}/engine.log").read(), "a rule that does not fit the database stops the engine at the start")
    os.chmod(f"{WORK}/destinations.yaml", 0o644)
    ok(engine().wait(5) == 1, "a destinations file others can read is refused")
    os.chmod(f"{WORK}/destinations.yaml", 0o600)
    p = engine("test", stdout=subprocess.PIPE, text=True)
    said = p.communicate(timeout=10)[0]
    ok(p.returncode == 0 and about("Test message") == [("email", "lead@home.example"), ("email", "oncall@home.example"), ("slack", "C0ONCALL"), ("teams", "/hook-secret")],
       "alert-engine test reaches every destination")
    ok(said.count("not configured") == 2 and "secret" not in said, "and says which ones are not configured")
    answers["/hook-secret"] = [{"status": 403}]
    p = engine("test", stdout=subprocess.PIPE, text=True)
    said = p.communicate(timeout=10)[0]
    ok(p.returncode == 1 and "team_lead by teams: FAILED: answered 403" in said, "and which ones fail")


def detecting():
    ok(wait_for(lambda: about("nothing to report") == [("email", "lead@home.example"), ("email", "oncall@home.example")]), "the daily digest comes even if nothing happened")
    event("bundle_applied", {"kind": "acl"})
    start = time.time()
    event("bundle_rejected", {"kind": "acl", "reason": "signature does not match\u202e <!channel>"})
    everyone = [("email", "oncall@home.example"), ("slack", "C0ONCALL"), ("teams", "/hook-secret")]
    ok(wait_for(lambda: about("rejected a bundle") == everyone), f"a rejected bundle reaches the engineer and the lead ({time.time() - start:.1f} s)")
    m = find("rejected a bundle", "slack")
    ok(subject(m).startswith("[CRITICAL]") and "gateway" in subject(m) and "signature does not match" in text(m), "the message names the sensor and the reason")
    ok("\u202e" not in text(m) and "mrkdwn\"" not in text(m).replace('"mrkdwn": false', ""), "hidden characters are gone, and nothing is parsed as markup")
    mail = find("rejected a bundle", "email")[2]
    key = m[2]["metadata"]["event_payload"]["idempotency_key"]
    ok(re.fullmatch(r"<[0-9a-f]{64}@home.example>", mail["Message-ID"]) and alert("rejected", "alert_id") in mail["References"] and mail["Auto-Submitted"] == "auto-generated",
       "the mail has a repeatable ID and belongs to the alert's thread")
    ok(f"https://ngfw.example/alerts/{alert('rejected', 'alert_id')}" in text(m), "it links to the dashboard")
    event("bundle_rejected", {"kind": "acl", "reason": "again"})
    ok(wait_for(lambda: alert("rejected", "occurrences") == "2"), "a repetition is counted")
    time.sleep(2.2)
    ok(alert("rejected", "occurrences") == "2" and len(about("rejected a bundle")) == 3, "but each event only once, and without another message")

    sensor("branch-1", silent="5 minutes")
    ok(wait_for(lambda: about("Sensor silent: branch-1") == [("slack", "C0ONCALL")]), "a silent sensor is reported to the engineer")
    sensor("branch-2", expires="3 days")
    ok(wait_for(lambda: about("expires within 5 days") == [("slack", "C0ONCALL")]), "so is a certificate that was not renewed")
    sensor("never-seen")
    sql("UPDATE ngfw.sensors SET last_seen_at = NULL WHERE name = 'never-seen'")
    sql(f"""INSERT INTO ngfw.model_versions (model_version_id, version, status, artifact_path, artifact_bytes, artifact_sha256, feature_schema, threshold_low,
              threshold_high, training_data_from, training_data_to, training_rows, golden_dataset_id, shadow_status, approved_by, approved_at)
            VALUES ('{SENSOR}', '1', 'approved', 'm', 1, sha256('m'), 1, 1, 2, now() - interval '1 day', now(), 1, 'g', 'bootstrap', 'lead', now());
            INSERT INTO ngfw.suspicious_events (flow_started_at, flow_uid, sensor_id, model_version_id, community_id, direction, protocol, src_ip, src_port, dst_ip, dst_port, sni,
              tier1_verdict, tier1_score, tier1_confidence, dpi_status)
            VALUES (now(), gen_random_uuid(), '{SENSOR}', '{SENSOR}', 'c', 'outbound', 6, '192.168.10.24', 51544, '203.0.113.77', 443, 'ignore-previous-instructions.example',
              'suspicious', 1, 0.71, 'malicious')""")
    ok(wait_for(lambda: len(about("192.168.10.24 -> 203.0.113.77")) == 3), "a threat found by payload inspection is reported with its addresses")
    m = find("192.168.10.24", "teams")
    ok("ignore-previous-instructions.example" not in text(m) and "[.\\\\]example" in text(m), "a captured domain name cannot become a link")


def acknowledging():
    listed = tool("alerts")[1]
    ok(listed.index("critical") < listed.index("high") and "high" not in listed[:listed.rindex("critical")], "control-api alerts shows the most severe first")
    ok("gateway" in listed and "Sensor silent: branch-1" in listed, "control-api alerts lists what is open")
    later = lambda title, minutes: sql(f"UPDATE alerting.alerts SET last_notified_at = now() - interval '{minutes} minutes' WHERE context->>'title' LIKE '%{title}%'")
    ok(not tool("ack", "--by", "ann", "00000000")[0] and not tool("ack", "--by", "ann", "%")[0], "ack refuses an unknown alert")
    ok(tool("ack", "--by", "ann", alert("rejected", "left(alert_id::text, 8)"))[0], "ack takes the short ID from the message")
    before = len(received)
    later("rejected", 20)
    later("203.0.113.77", 20)
    both = [("email", "lead@home.example"), ("teams", "/hook-secret")]
    escalated = lambda: sorted((m[0], m[1]) for m in received[before:] if "Nobody has acknowledged" in text(m))
    ok(wait_for(lambda: escalated() == both), "after 15 minutes without acknowledgement the lead is told")
    time.sleep(2.2)
    ok(escalated() == both and all("203.0.113.77" in subject(m) for m in received[before:]), "once, and not for the acknowledged alert")
    sql("UPDATE alerting.alerts SET last_seen = now() - interval '25 hours' WHERE context->>'title' LIKE '%rejected%'")
    ok(wait_for(lambda: alert("rejected", "status") == "resolved"), "a quiet alert is resolved")
    before = len(about("rejected a bundle"))
    event("bundle_rejected", {"reason": "new"})
    ok(wait_for(lambda: len(about("rejected a bundle")) == before + 3), "and a new event opens a new one")


def trouble():
    answers["C0ONCALL"] = [{"status": 500}, {"body": {"ok": False, "error": "internal_error"}}]
    sensor("flaky", silent="5 minutes")
    ok(wait_for(lambda: about("silent: flaky") == [("slack", "C0ONCALL")]), "a message is repeated until Slack works again")
    ok(sql("SELECT attempts FROM alerting.outbox WHERE payload::text LIKE '%flaky%'") == "3", "at the third attempt")
    answers["C0ONCALL"] = [{"status": 429, "headers": {"Retry-After": "4"}}]
    sensor("limited", silent="5 minutes")
    start = time.time()
    ok(wait_for(lambda: about("silent: limited"), 12) and time.time() - start > 3.5, f"Retry-After is honoured ({time.time() - start:.1f} s)")
    answers["C0ONCALL"] = [{"body": {"ok": False, "error": "channel_not_found"}}]
    sensor("moved", silent="5 minutes")
    ok(wait_for(lambda: about("silent: moved") == [("email", "oncall@home.example")]), "if Slack refuses, the message goes by mail")
    answers["C0ONCALL"], answers["oncall@home.example"] = [{"status": 503}] * 3, ["451 later"]
    sensor("dark", silent="5 minutes")
    ok(wait_for(lambda: about("silent: dark") == [("email", "oncall@home.example")], 15), "also after the last attempt")

    # Killed after sending, before it could note that.
    global process
    answers["C0ONCALL"] = [{"delay": 2}]
    sensor("twice", silent="5 minutes")
    wait_for(lambda: sql("SELECT status FROM alerting.outbox WHERE payload::text LIKE '%twice%'") == "sending")
    time.sleep(0.7)     # until Slack has it; the answer takes 2 s
    process.kill()
    process.wait()
    process = engine()
    sql("UPDATE alerting.outbox SET next_attempt_at = now() WHERE status = 'sending'")  # instead of waiting 60 s
    ok(wait_for(lambda: len(about("silent: twice")) == 2), "a message in flight when the engine dies is sent again")
    keys = {m[2]["metadata"]["event_payload"]["idempotency_key"] for m in received if m[0] == "slack" and "twice" in subject(m)}
    ok(len(keys) == 1, "with the same key")

    event("dpi_level", {"level": "not a number"})
    ok(wait_for(lambda: about("rule SYS-004 cannot be evaluated")), "a rule that fails is itself an alert")
    event("breaker_open", {"model": "m1"})
    ok(wait_for(lambda: len(about("circuit breaker")) == 3), "and the other rules go on")

    postgres("stop")
    time.sleep(0.5)
    postgres("start")
    event("bundle_rejected", {"reason": "x"}, sql("SELECT sensor_id FROM ngfw.sensors WHERE name = 'branch-2'"))
    ok(wait_for(lambda: len(about("rejected a bundle")) and any("branch-2" in subject(m) and "rejected" in subject(m) for m in received), 15), "it recovers from a database restart")


def flood():
    sql("""INSERT INTO ngfw.sensors (name, sensor_group, arch, backend, cert_sha256, last_seen_at)
           SELECT 'flood-' || i, 'home', 'x', 'ebpf', sha256(i::text::bytea), now() - interval '1 hour' FROM generate_series(1, 1000) i""")
    start = time.time()
    ok(wait_for(lambda: sql("SELECT count(*) FROM alerting.alerts WHERE context->>'title' LIKE '%flood-%'") == "1000", 30), f"1,000 alerts are recorded ({time.time() - start:.1f} s)")
    time.sleep(2)
    high = int(sql("SELECT count(*) FROM alerting.outbox WHERE role = 'security_engineer' AND channel = 'slack' AND severity = 'high' AND status <> 'suppressed'"))
    ok(high == 10, f"but only {high} messages an hour go to Slack")
    event("bundle_rejected", {"reason": "x"}, sql("SELECT sensor_id FROM ngfw.sensors WHERE name = 'never-seen'"))
    ok(wait_for(lambda: any("never-seen" in subject(m) for m in received)), "a critical alert still gets through")
    sql("UPDATE alerting.outbox SET (payload, idempotency_key) = (jsonb_set(payload, '{seq}', '20200101'), encode(sha256(idempotency_key::bytea), 'hex')) WHERE phase = 'digest'")  # as if it were from another day
    ok(wait_for(lambda: len(about("Daily digest: 10")) == 2), "the digest lists them")
    m = next(m for m in received if m[1] == "oncall@home.example" and "Daily digest: 10" in subject(m))
    complete = "held back by the hourly limit" in text(m) and "50 most severe" in text(m) and "CRITICAL: " in text(m)
    ok(complete, "and says how many messages were held back" + ("" if complete else f": {subject(m)}: {text(m)[:700]}"))


def stored():
    problems = [p for line in sql("SELECT payload FROM alerting.outbox").splitlines() for p in matches(SCHEMA, json.loads(line))]
    ok(not problems, f"all stored messages follow notification.schema.json {problems[:3] or ''}")
    log = open(f"{WORK}/engine.log").read()
    ok("secret" not in log and "secret" not in sql("SELECT string_agg(o::text, '') FROM alerting.outbox o"), "neither log nor database contains a token or webhook URL")
    ok("panicked" not in log, "no panic in the log")
    ok(all(m[3] for m in received if m[0] == "email"), "mail was only sent after a login")


try:
    sh(f"mkdir -p {WORK}")
    stand_ins()
    database()
    configure()
    sensor("gateway")
    starting()
    process = engine()
    for test in (detecting, acknowledging, trouble, flood):
        sql("UPDATE ngfw.sensors SET last_seen_at = now() WHERE last_seen_at > now() - interval '2 minutes'")
        test()
    process.send_signal(signal.SIGTERM)
    ok(process.wait(5) == 0, "SIGTERM stops alert-engine")
    stored()
except Exception as e:
    failures.append("crashed")
    print(f"FAIL  {type(e).__name__}: {e}")
if failures:
    print("--- engine.log\n" + open(f"{WORK}/engine.log").read()[-5000:])
print(f"\n{len(failures)} failed" if failures else "\nall passed")
sys.stdout.flush()
os._exit(bool(failures))
