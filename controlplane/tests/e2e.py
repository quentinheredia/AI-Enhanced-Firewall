#!/usr/bin/env python3
"""End-to-end test: control-api and signer with a real PostgreSQL and a real sensord.

Runs as root in a throw-away privileged container; see run-linux.sh.
  e2e.py CONTROL_API_BIN_DIR SENSORD_BIN_DIR
"""
import concurrent.futures
import hashlib
import hmac
import http.client
import io
import json
import os
import signal
import socket
import ssl
import subprocess
import sys
import tarfile
import threading
import time
import uuid

API, SENSOR = sys.argv[1:]
WORK, REPO = "/tmp/cp", os.path.abspath(f"{os.path.dirname(__file__)}/../..")
PG = subprocess.run("ls -d /usr/lib/postgresql/*/bin", shell=True, capture_output=True, text=True).stdout.strip()
SENSOR_ID = "7d9f3a52-0000-4000-8000-000000000001"
CROWD = 100
failures, sequence = [], 0


def sh(cmd, **kw):
    p = subprocess.run(cmd, shell=True, capture_output=True, text=True, **kw)
    if p.returncode:
        raise RuntimeError(f"{cmd}\n{p.stdout}{p.stderr}")
    return p.stdout


def ok(condition, name):
    print(("ok    " if condition else "FAIL  ") + name, flush=True)
    if not condition:
        failures.append(name)


def wait_for(test, seconds=10):
    end = time.time() + seconds
    while time.time() < end:
        try:
            if test():
                return True
        except (RuntimeError, ValueError, OSError):
            pass
        time.sleep(0.05)
    return False


# ---------------------------------------------------------------- the set-up

def postgres(action):
    sh(f"runuser -u postgres -- {PG}/pg_ctl -w -D {WORK}/pg -l {WORK}/sock/log -m fast "
       f"-o '-c fsync=off -c unix_socket_directories={WORK}/sock -c listen_addresses=127.0.0.1' {action}")


def sql(query, db="ngfw"):
    return sh(f"psql -qAtX -v ON_ERROR_STOP=1 -h {WORK}/sock -U postgres -d {db}", input=query).strip()


def database():
    sh(f"mkdir -p {WORK}/pg {WORK}/sock && chown postgres {WORK}/pg {WORK}/sock")
    sh(f"runuser -u postgres -- {PG}/initdb -D {WORK}/pg --auth-local=trust --auth-host=scram-sha-256")
    postgres("start")
    schema = " ".join(f"-f {REPO}/db/{f}.sql" for f in ("schema", "alerting", "model_harness", "signing", "enrolment", "alert_engine", "telemetry", "wazuh", "ml", "training", "summaries"))
    tests = " ".join(f"-f {REPO}/db/test_{f}.sql" for f in ("schema", "alerting", "model_harness"))
    psql = f"psql -qX -v ON_ERROR_STOP=1 -h {WORK}/sock -U postgres"
    sh(f"{psql} -d postgres -c 'CREATE DATABASE ngfw' -c 'CREATE DATABASE scratch'")
    sh(f"{psql} -d ngfw {schema}")
    sh(f"{psql} -d scratch {schema} {tests}")
    for role in ("api", "signer", "gateway"):
        sql(f"ALTER ROLE ngfw_{role} PASSWORD '{role}-test'")
        open(f"{WORK}/{role}.password", "w").write(f"{role}-test\n")


def certificate(name, san, usage, ca="ca", dates="-days 9"):
    sh(f"""cd {WORK}/tls
    printf 'authorityKeyIdentifier=keyid\\nsubjectAltName={san}\\nextendedKeyUsage={usage}' > {name}.ext
    openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN={name} -keyout {name}.key -out {name}.csr
    openssl x509 -req -in {name}.csr -CA {ca}.pem -CAkey {ca}.key {dates} -extfile {name}.ext -out {name}.pem""")


def sensor_certificate(name, sensor_id, ca="ca"):
    certificate(name, f"URI:spiffe://ngfw/sensor/{sensor_id}", "clientAuth", ca)


def pki():
    os.makedirs(f"{WORK}/tls")
    for ca in ("ca", "other-ca"):
        sh(f"cd {WORK}/tls && openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN={ca} -days 9 -addext keyUsage=critical,keyCertSign,cRLSign -keyout {ca}.key -out {ca}.pem")
    # Sensors and servers know only the root; the signer issues with the intermediate.
    sh(f"""cd {WORK}/tls && openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=issuing -keyout issuing.key -out issuing.csr
    printf 'basicConstraints=critical,CA:TRUE,pathlen:0\\nkeyUsage=critical,keyCertSign,cRLSign\\nsubjectKeyIdentifier=hash\\nauthorityKeyIdentifier=keyid' > issuing.ext
    openssl x509 -req -in issuing.csr -CA ca.pem -CAkey ca.key -days 90 -extfile issuing.ext -out issuing.pem""")
    certificate("server", "IP:127.0.0.1", "serverAuth")
    certificate("nameless", "DNS:sensor", "clientAuth")
    sensor_certificate("sensor", SENSOR_ID)
    sensor_certificate("renewed", SENSOR_ID)
    sensor_certificate("stranger", SENSOR_ID, "other-ca")
    sensor_certificate("probe", uuid.uuid4())
    sensor_certificate("branch", uuid.uuid4())
    sensor_certificate("unregistered", uuid.uuid4())
    with concurrent.futures.ThreadPoolExecutor(8) as pool:
        list(pool.map(lambda i: sensor_certificate(f"crowd{i}", uuid.uuid4()), range(CROWD)))


def environment(role):
    return {**os.environ, "DATABASE_URL": f"postgresql://ngfw_{role}@127.0.0.1/ngfw",
            "DATABASE_PASSWORD_FILE": f"{WORK}/{role}.password"}


def tool(*args, role="api"):
    """Runs an operator command. Returns whether it worked, and what it said."""
    p = subprocess.run([f"{API}/control-api", *args], capture_output=True, text=True, env=environment(role))
    return p.returncode == 0, p.stdout + p.stderr


def register(cert, name, group="default"):
    return tool("register", "--name", name, "--arch", "x86_64", "--backend", "ebpf", "--group", group, f"{WORK}/tls/{cert}.pem")


def serve():
    p = subprocess.Popen([f"{API}/control-api", "serve", "--cert", f"{WORK}/tls/server.pem", "--key", f"{WORK}/tls/server.key",
                          "--client-ca", f"{WORK}/tls/ca.pem", "--listen", "127.0.0.1:8443"],
                         stderr=open(f"{WORK}/api.log", "a"), env=environment("gateway"))
    if not wait_for(lambda: socket.create_connection(("127.0.0.1", 8443), 1).close() is None):
        sys.exit("control-api did not start:\n" + open(f"{WORK}/api.log").read())
    return p


def bundle(kind, *args):
    """Makes a signed bundle with the next sequence. Returns its file and what fw-dev printed."""
    global sequence
    sequence += 1
    path = f"{WORK}/{kind}-{sequence}.bundle"
    said = sh(" ".join([f"{SENSOR}/fw-dev", kind, f"{WORK}/keys", str(sequence), *args, path]))
    return path, said.strip()


def policy(*rules):
    json.dump({"version": 1, "fail_closed": False, "thresholds": None, "rules": list(rules)}, open(f"{WORK}/p.json", "w"))
    return bundle("policy", f"{WORK}/p.json")[0]


def publish(path, role="signer"):
    return tool("publish", "--keys", f"{WORK}/keys/release", "--by", "test", path, role=role)


# ----------------------------------------------------------- a sensor by hand

class Peer:
    def __init__(self, cert, tls12=False):
        c = ssl.create_default_context(cafile=f"{WORK}/tls/ca.pem")
        if tls12:
            c.maximum_version = ssl.TLSVersion.TLSv1_2
        if cert:
            c.load_cert_chain(f"{WORK}/tls/{cert}.pem", f"{WORK}/tls/{cert}.key")
        self.http = http.client.HTTPSConnection("127.0.0.1", 8443, context=c, timeout=25)

    def ask(self, method, path, body=None):
        self.http.request(method, path, body)
        r = self.http.getresponse()
        return r.status, r.read()

    def poll(self, acl=0, model=0, wait=0, refused=()):
        return self.ask("GET", f"/v1/bundles?acl_after={acl}&model_after={model}&wait={wait}" + ("&refused=" + ",".join(refused) if refused else ""))

    def report(self, *events):
        return self.ask("POST", "/v1/events", json.dumps(events))


def refused_at_connect(cert, **kw):
    try:
        Peer(cert, **kw).poll()
    except (OSError, http.client.HTTPException):
        return True
    return False


def event(kind="bundle_applied", at=None, **detail):
    return {"sensor_event_id": str(uuid.uuid4()), "kind": kind, "occurred_at_unix": int(time.time()) if at is None else at, "detail": detail}


# ------------------------------------------------------------------ the tests

def access():
    ok(register("probe", "probe")[0], "a sensor is registered by its certificate")
    ok(not register("nameless", "x")[0], "a certificate without a sensor name cannot be registered")
    ok(Peer("probe").poll()[0] == 204, "a registered sensor is answered")
    ok(Peer("unregistered").poll()[0] == 403, "a certificate from our CA that nobody registered gets 403")
    ok(Peer("unregistered").report(event())[0] == 403, "and cannot store events")
    # A connection each: the server may close one after refusing it unread.
    ok(Peer(None).poll()[0] == 401 and Peer(None).report(event())[0] == 401 and Peer(None).ask("POST", "/v1/renew", "{}")[0] == 401, "no client certificate: 401")
    ok(refused_at_connect("stranger"), "certificate from another CA: refused")
    ok(refused_at_connect("server"), "server certificate used as a client: refused")
    ok(refused_at_connect("nameless"), "certificate without a sensor name: refused")
    ok(refused_at_connect("probe", tls12=True), "TLS 1.2: refused")
    p = Peer("probe")
    ok(p.ask("GET", "/v1/other")[0] == 404 and p.ask("DELETE", "/v1/events")[0] == 404, "unknown endpoints: 404")
    ok(p.ask("GET", "/v1/bundles?acl_after=x&model_after=0")[0] == 400, "malformed query: 400, connection stays usable")


def publishing():
    good = policy()
    damaged = f"{WORK}/damaged"
    data = bytearray(open(good, "rb").read())
    data[tarfile.open(good).getmembers()[1].offset_data] ^= 1
    open(damaged, "wb").write(data)
    ok("signature" in publish(damaged)[1], "publish refuses a bundle with a bad signature")
    ok("permission denied" in publish(good, role="api")[1], "the API's own role cannot publish")
    ok(sql("SELECT count(*) FROM ngfw.signed_bundles") == "0", "nothing was stored so far")
    worked, said = publish(good)
    ok(worked, f"publish stores a good bundle ({said.strip()})")
    ok("replay" in publish(good)[1], "publish refuses an old sequence")
    status, body = Peer("probe").poll()
    ok(status == 200 and body == open(good, "rb").read(), "the sensor gets exactly the published bytes")
    path, artifact = bundle("model", "4444", "8443")
    ok("no approved model" in publish(path)[1], "publish refuses a model that nobody approved")
    sql(f"""INSERT INTO ngfw.model_versions (version, status, artifact_path, artifact_bytes, artifact_sha256, feature_schema, threshold_low,
              threshold_high, training_data_from, training_data_to, training_rows, golden_dataset_id, shadow_status, approved_by, approved_at)
            VALUES ('1', 'approved', 'm', 1, '\\x{artifact}', 1, 1, 2, now() - interval '1 day', now(), 1, 'g', 'bootstrap', 'lead', now())""")
    ok(publish(path)[0], "an approved model is published")
    status, body = Peer("probe").poll(acl=sequence)
    ok(status == 200 and body == open(path, "rb").read(), "a sensor with the newest policy gets the model")


def polling():
    p = Peer("probe")
    newest = sequence
    start = time.time()
    ok(p.poll(newest, newest, wait=1)[0] == 204 and 0.9 < time.time() - start < 1.5, "nothing new: held for the requested time, then 204")
    before, after = policy(), policy()
    publish(before)
    publish(after)
    digest = [hashlib.sha256(open(f, "rb").read()).hexdigest() for f in (after, before)]
    ok(p.poll(newest, newest)[1] == open(after, "rb").read(), "of two new policies, only the newest is sent")
    ok(p.poll(newest, newest, refused=digest[:1])[1] == open(before, "rb").read(), "if the sensor refused it, the one before is sent")
    ok(p.poll(newest, newest, refused=digest)[0] == 204, "if it refused both, neither is sent again")
    ok(sql("SELECT acl_sequence, model_sequence, now() - last_seen_at < interval '5 s' FROM ngfw.sensors WHERE name = 'probe'") == f"{newest}|{newest}|t",
       "the database shows what the sensor enforces and when it was seen")
    register("branch", "branch", "branch-office")
    ok(Peer("branch").poll()[0] == 204, "a sensor of another group gets nothing")

    old = Peer("probe")
    result = []
    def wait_on_old():
        try:
            result.append(old.poll(sequence, sequence, wait=10)[0])
        except (OSError, http.client.HTTPException):
            result.append("closed")
    t = threading.Thread(target=wait_on_old)
    t.start()
    time.sleep(0.3)
    Peer("probe").poll(sequence, sequence)
    t.join(3)
    ok(result == ["closed"], "a new connection replaces the sensor's old one")


def reports():
    p, e = Peer("probe"), event(message="hello")
    count = lambda: int(sql("SELECT count(*) FROM ngfw.sensor_events"))
    ok(p.report(e)[0] == 204 and p.report(e, event("bundle_rejected"))[0] == 204 and count() == 2, "events are stored, repeated ones only once")
    ok(sql("SELECT detail->>'message', s.name FROM ngfw.sensor_events JOIN ngfw.sensors s USING (sensor_id) WHERE kind = 'bundle_applied'") == "hello|probe",
       "with the sensor from the certificate")
    bad = [event("made_up"), event(at=2**60), event(x="y" * 5000), event(x="nul \0"), {"kind": "bundle_applied"}]
    ok([p.report(b)[0] for b in bad] == [400] * 5 and count() == 2, "unknown kinds, impossible times, huge or unstorable details: 400")
    ok(p.ask("POST", "/v1/events", b"[" + b" " * 300_000)[0] == 400, "a body over the limit: 400")
    p = Peer("probe")
    statuses = [p.report(*[event() for _ in range(100)])[0] for _ in range(7)]
    ok(statuses[:5] == [204] * 5 and statuses[-1] == 429 and count() <= 602, "one sensor cannot flood the database")


def flows():
    p = Peer("probe")
    flow = {"uid": str(uuid.uuid4()), "direction": "outbound", "protocol": 6, "src_ip": "10.1.0.2", "src_port": 5555, "dst_ip": "10.2.0.2", "dst_port": 8080,
            "verdict": "suspicious", "score": 32768, "latency_us": 90, "model": "ab" * 32, "ended": False, "bytes_out": 10, "bytes_in": 20,
            "packets_out": 1, "packets_in": 2, "age_s": 30.5, "idle_s": 0}
    send = lambda peer, *flows: peer.ask("POST", "/v1/telemetry", json.dumps(flows))[0]
    ok(send(p, flow) == 204 and send(p, {**flow, "bytes_out": 99, "age_s": 31}) == 204, "flow reports are accepted")
    ok(sql("SELECT s.name, community_id, bytes_out, round(extract(epoch FROM now() - started_at)) BETWEEN 30 AND 32 FROM ngfw.active_connections JOIN ngfw.sensors s USING (sensor_id)")
       == "probe|1:LqvAOdfYi+QtXD+xaALev1kr/8Q=|99|t", "and stored once per flow, with the community ID that Suricata computes")
    ok(sql("SELECT count(*), max(tier1_confidence), max(dpi_status::text) FROM ngfw.suspicious_events") == "1|0.5|pending", "a suspicious flow becomes an event that waits for DPI")
    ok([send(p, {**flow, k: v}) for k, v in (("score", 70000), ("src_ip", "::1"), ("verdict", "x"), ("age_s", -1))] == [400] * 4 and send(p, *[flow] * 501) == 400, "impossible reports: 400")
    ok(send(Peer("unregistered"), flow) == 403 and send(Peer(None), flow) == 401, "strangers cannot report")
    ok(sql("SELECT count(*) FROM pg_inherits WHERE inhparent = 'ngfw.flow_decisions'::regclass") >= "4", "partitions exist for the days ahead")


def wazuh():
    """The integration script as a Wazuh manager would call it, and the endpoint by hand."""
    worked, said = tool("wazuh-token", "--name", "main", "--by", "jane")
    token = said.split()[0]
    ok(worked and len(token) == 64 and token not in sql("SELECT wazuh_tokens::text FROM ngfw.wazuh_tokens"), "a token for Wazuh is made, and only its hash is stored")
    home = f"{WORK}/ossec"
    sh(f"mkdir -p {home}/integrations {home}/etc && cp {REPO}/deploy/wazuh/custom-ngfw {home}/integrations && cp {WORK}/tls/ca.pem {home}/etc/ngfw-ca.pem")
    open(f"{home}/etc/ngfw-token", "w").write(token + "\n")
    url = "https://127.0.0.1:8443/v1/webhooks/wazuh"

    def script(file, url=url):
        # Wazuh passes an empty API key, and its redirection as plain arguments.
        p = subprocess.run(["python3", f"{home}/integrations/custom-ngfw", file, "", url, "", "", "10", "3", ">", "/dev/null", "2>&1"], capture_output=True, text=True)
        return p.returncode, p.stdout + p.stderr

    def alert(number, port, level=12, **more):
        return {"timestamp": time.strftime("%Y-%m-%dT%H:%M:%S.000+0000", time.gmtime()), "id": f"1798624805.{number}", "manager": {"name": "wz"}, "agent": {"id": "001", "name": "pc-1", "ip": "10.1.0.2"},
                "rule": {"level": level, "id": "100200", "description": "Connection to a known C2 server", "mitre": {"id": ["T1071"]}}, "full_log": "secret command line",
                "data": {"win": {"eventdata": {"sourceIp": "10.1.0.2", "sourcePort": str(port), "destinationIp": "10.2.0.2", "destinationPort": "443", "protocol": "tcp",
                                               "utcTime": time.strftime("%Y-%m-%d %H:%M:%S.000", time.gmtime())}}}, **more}

    def deliver(a):
        open(f"{WORK}/alert.json", "w").write(a if isinstance(a, str) else json.dumps(a))
        return script(f"{WORK}/alert.json")

    ok(script("test") == (0, "ok\n"), "custom-ngfw test confirms connection and token")
    ok(deliver(alert(1, 6001))[0] == 0 and deliver(alert(1, 6001))[0] == 0, "an alert is accepted, also twice")
    get = lambda columns: sql(f"SELECT {columns} FROM ngfw.edr_siem_correlations")
    ok(get("host_ip, host_port, remote_ip, remote_port, protocol, disposition, severity, mitre_techniques, match_quality")
       == "10.1.0.2|6001|10.2.0.2|443|6|true_positive|80|{T1071}|none", "stored once, with its connection")
    ok("secret" not in get("edr_siem_correlations::text"), "without the full log")
    ok(deliver({**alert(2, 1), "data": {}})[0] == 0 and get("count(*)") == "1", "an alert without a connection is accepted but not stored")

    # The sensor reports the harmless flow later than Wazuh. It needs a model to have an opinion.
    model = sql("SELECT encode(artifact_sha256, 'hex') FROM ngfw.model_versions WHERE sensor_group = 'default' LIMIT 1")
    flow = {"uid": str(uuid.uuid4()), "direction": "outbound", "protocol": 6, "src_ip": "10.1.0.2", "src_port": 6001, "dst_ip": "10.2.0.2", "dst_port": 443, "verdict": "benign", "score": 9,
            "latency_us": 90, "model": model, "ended": False, "bytes_out": 1, "bytes_in": 1, "packets_out": 1, "packets_in": 1, "age_s": 3, "idle_s": 0}
    ok(Peer("probe").ask("POST", "/v1/telemetry", json.dumps([flow]))[0] == 204 and get("match_quality") == "none", "its flow is reported later")
    ok(wait_for(lambda: get("match_quality") == "five_tuple", 25), "control-api then finds it")
    ok(sql("SELECT tier1_verdict, endpoint, endpoint_rule FROM agent.v_correlations") == "benign|pc-1|Connection to a known C2 server (rule 100200, level 12)", "and the alert rules see both")
    sql("DELETE FROM ngfw.flow_labels; DELETE FROM ngfw.flow_decisions")

    # Refusals.
    def ask(secret, body=None, method="POST"):
        p = Peer(None)
        p.http.request(method, "/v1/webhooks/wazuh", body, {"Authorization": secret} if secret else {})
        return p.http.getresponse().status
    body = json.dumps(alert(3, 6002))
    ok([ask(s, body) for s in (None, "Bearer", "Bearer " + "0" * 64, token, f"Bearer {token[:-1]}")] == [401] * 5, "no token or a wrong one: 401")
    good = f"Bearer {token}"
    ok([ask(good, b) for b in ("{}", "[", '{"rule":{"level":"x"}}', json.dumps({**alert(4, 1), "timestamp": "now", "data": {"srcip": "10.2.0.2"}}), json.dumps({**alert(4, 1), "timestamp": "9", "data": {"srcip": "10.2.0.2"}}), " " * 300_000)] == [400] * 6, "malformed alerts: 400")
    ok(deliver({**alert(5, 6003), "agent": {"name": "nul \0", "ip": "10.1.0.2"}})[0] == 0, "odd characters do not lose an alert")
    ok(Peer("probe").ask("POST", "/v1/webhooks/wazuh", body)[0] == 401, "a sensor's certificate is no token")
    code, said = deliver("alertdate='x'")
    ok(code == 1 and "alert_format" in said, "the script explains the wrong alert_format")
    ok("https" in script(f"{WORK}/alert.json", "http://127.0.0.1/")[1], "and never sends the token without TLS")
    sh(f"cp {WORK}/tls/other-ca.pem {home}/etc/ngfw-ca.pem")
    ok("CERTIFICATE_VERIFY_FAILED" in script("test")[1], "or to a server that it cannot verify")
    sh(f"cp {WORK}/tls/ca.pem {home}/etc/ngfw-ca.pem")
    # An outage: refused at first, then up again.
    global api
    api.terminate()
    api.wait()
    with concurrent.futures.ThreadPoolExecutor(1) as pool:
        late = pool.submit(deliver, alert(6, 6004))
        time.sleep(1.5)
        api = serve()
        ok(late.result()[0] == 0 and get("count(*)") == "3", "the script tries again while control-api restarts")
    ok(tool("wazuh-token", "--name", "main", "--by", "jane")[0] and "401" in script("test")[1], "a new token replaces the old one")
    sql("DELETE FROM ngfw.edr_siem_correlations")
    ok("permission denied" in fails("SET ROLE ngfw_gateway; SELECT * FROM ngfw.wazuh_tokens") and "permission denied" in fails("SET ROLE ngfw_gateway; INSERT INTO ngfw.flow_labels DEFAULT VALUES")
       and "permission denied" in fails("SET ROLE ngfw_api; SELECT token_sha256 FROM ngfw.wazuh_tokens"), "control-api's role can neither read tokens nor write labels")
    ok(token not in open(f"{WORK}/api.log").read(), "the token is not in the log")


def crowd():
    """Many sensors wait; one bundle is published."""
    for i in range(CROWD):
        sql(f"INSERT INTO ngfw.sensors (sensor_id, name, arch, backend, cert_sha256) VALUES "
            f"('{sh(f'openssl x509 -in {WORK}/tls/crowd{i}.pem -noout -ext subjectAltName').strip()[-36:]}', 'crowd{i}', 'x', 'ebpf', "
            f"'\\x{hashlib.sha256(ssl.PEM_cert_to_DER_cert(open(f'{WORK}/tls/crowd{i}.pem').read())).hexdigest()}')")
    newest, path = sequence, policy(*[{"id": f"rule-{i}", "action": "deny", "protocol": 6, "dst_ports": [i, i]} for i in range(1, 1001)])
    data = open(path, "rb").read()
    peers = [Peer(f"crowd{i}") for i in range(CROWD)]
    for p in peers:
        p.poll(newest, newest)
    with concurrent.futures.ThreadPoolExecutor(CROWD) as pool:
        waiting = [pool.submit(lambda p: (p.poll(newest, newest, wait=15), time.time()), p) for p in peers]
        time.sleep(1)
        ok(publish(path)[0], "a policy is published while sensors wait")
        start = float(sql("SELECT extract(epoch FROM max(created_at)) FROM ngfw.signed_bundles"))
        results = [f.result() for f in waiting]
    last = max(t for _, t in results) - start
    ok(all(r == (200, data) for r, _ in results) and last < 2, f"{CROWD} waiting sensors have it {last * 1000:.0f} ms after it was stored ({len(data) // 1024} KB each)")


def sensord(*options):
    """Starts sensord in a clean state. Returns the process and a function for its stats."""
    sh(f"rm -rf {WORK}/state")
    s = subprocess.Popen([f"{SENSOR}/sensord", "--lan", "lan0", "--state", f"{WORK}/state", "--socket", f"{WORK}/run/s.sock",
                          "--control-url", "https://127.0.0.1:8443", *options], stderr=open(f"{WORK}/sensord.log", "a"))
    return s, lambda: json.loads(sh(f"{SENSOR}/ngfwctl stats --socket {WORK}/run/s.sock"))


def real_sensor():
    sh("ip link add lan0 type veth peer name lan1 && ip link set lan0 up && ip link set lan1 up && mount -t bpf bpf /sys/fs/bpf")
    os.makedirs(f"{WORK}/run")
    os.makedirs(f"{WORK}/sensor-tls")
    sh(f"cp {WORK}/tls/ca.pem {WORK}/tls/sensor.pem {WORK}/tls/sensor.key {WORK}/sensor-tls && chmod 600 {WORK}/sensor-tls/sensor.key")
    sh(f"mkdir {WORK}/branch-tls && cp {WORK}/tls/ca.pem {WORK}/branch-tls && cp {WORK}/tls/branch.pem {WORK}/branch-tls/sensor.pem && cp {WORK}/tls/branch.key {WORK}/branch-tls/sensor.key")
    ok(register("renewed", "router")[0] and register("sensor", "router")[0], "registering again replaces the certificate")
    ok(Peer("renewed").poll()[0] == 403, "the replaced certificate no longer works")
    s, stats = sensord("--keys", f"{WORK}/keys", "--tls", f"{WORK}/sensor-tls")
    rows = lambda kind: int(sql(f"SELECT count(*) FROM agent.v_sensor_events WHERE sensor_id = '{SENSOR_ID}' AND kind = '{kind}'"))
    wanted = sql("SELECT max(sequence) FILTER (WHERE kind = 'acl'), max(sequence) FILTER (WHERE kind = 'model') FROM ngfw.signed_bundles")
    ok(wait_for(lambda: f"{stats()['policy_sequence']}|{stats()['model_sequence']}" == wanted), "a real sensord gets the newest policy and model")
    ok(wait_for(lambda: rows("bundle_applied") == 2), "its reports reach the alerting view")
    ok(wait_for(lambda: sql("SELECT acl_sequence, model_sequence FROM ngfw.sensors WHERE name = 'router'") == wanted), "its sequences reach the database")

    # Somebody with full access to the database, but without the signing key.
    path = policy({"id": "x", "action": "allow"})
    publish(path)
    ok(wait_for(lambda: stats()["policy_sequence"] == sequence), "a new policy arrives while it waits")
    sql(f"""INSERT INTO ngfw.signed_bundles (kind, sensor_group, sequence, manifest, payload, payload_sha256, signature, signing_key_id, requested_by)
            SELECT kind, sensor_group, sequence + 1, convert_to(replace(convert_from(manifest, 'UTF8'), '"sequence":{sequence}', '"sequence":{sequence + 1}'), 'UTF8'),
                   payload, payload_sha256, signature, signing_key_id, 'attacker' FROM ngfw.signed_bundles WHERE kind = 'acl' AND sequence = {sequence}""")
    ok(wait_for(lambda: rows("bundle_rejected") == 1) and stats()["policy_sequence"] == sequence, "a bundle forged in the database is refused and reported")
    sql("DELETE FROM ngfw.signed_bundles WHERE requested_by = 'attacker'")

    # Database outage.
    postgres("stop")
    probe = Peer("probe")
    ok(probe.poll()[0] == 503 and probe.report(event())[0] == 503, "database down: 503")
    ok(wait_for(lambda: stats()["policy_sequence"] == sequence), "sensord keeps enforcing")
    postgres("start")
    ok(wait_for(lambda: Peer("probe").poll(sequence, sequence)[0] == 204), "database back: control-api recovers by itself")
    ok(wait_for(lambda: stats()["control_plane"]["connected"], 20), "and so does sensord")
    publish(policy())
    ok(wait_for(lambda: stats()["policy_sequence"] == sequence), "bundles are announced again")

    # Revocation, while the sensor waits.
    sql("UPDATE ngfw.sensors SET revoked_at = now() WHERE name = 'router'")
    enforced = sequence
    publish(policy())
    ok(wait_for(lambda: "403" in (stats()["control_plane"]["error"] or "")), "a revoked sensor is refused, even in the middle of a wait")
    ok(stats()["policy_sequence"] == enforced, "it gets no more bundles, and keeps the last one")
    ok("revoked" in register("sensor", "router")[1], "registering does not undo a revocation")
    s.terminate()
    s.wait()
    sh(f"{SENSOR}/sensord detach")


def run_signer(key_id, *options, db=f"postgresql://ngfw_signer@/ngfw?host={WORK}/sock"):
    return subprocess.Popen([f"{API}/signer", "run", "--key", f"{WORK}/signing/{key_id}.secret", "--key-id", key_id,
                             "--publishers", f"{WORK}/keys/publisher", "--models", f"{WORK}/models", *options],
                            stderr=open(f"{WORK}/signer.log", "a"), env={**os.environ, "DATABASE_URL": db})


def add_model(version, *match, group="signed", status="approved"):
    """Trains nothing: makes a .fwmodel file and its approved row. Returns its ID."""
    path, artifact = bundle("model", *match)
    archive = tarfile.open(path).extractfile("payload.bin").read()
    open(f"{WORK}/models/{version}.fwmodel", "wb").write(archive)
    manifest = tarfile.open(fileobj=io.BytesIO(archive)).extractfile("manifest.json").read().decode()
    approval = "'bootstrap', 'lead', now()" if version == "m1" else "'passed', 'lead', now()"
    return sql(f"""INSERT INTO ngfw.model_versions (sensor_group, version, status, artifact_path, artifact_bytes, artifact_sha256, manifest, feature_schema,
              threshold_low, threshold_high, training_data_from, training_data_to, training_rows, golden_dataset_id, shadow_status, approved_by, approved_at)
            VALUES ('{group}', '{version}', '{status}', '{version}.fwmodel', 1, '\\x{artifact}', '{manifest}', 1, 1, 2, now() - interval '1 day', now(), 1, 'g', {approval})
            RETURNING model_version_id""")


def signing():
    os.makedirs(f"{WORK}/signing/release")
    os.makedirs(f"{WORK}/models")
    keygen = lambda key_id: subprocess.run([f"{API}/signer", "keygen", "--key-id", key_id, f"{WORK}/signing"], capture_output=True).returncode == 0
    ok(keygen("k1") and keygen("k2") and not keygen("k1"), "keygen makes keys and never overwrites one")
    ok(os.stat(f"{WORK}/signing/k1.secret").st_mode & 0o777 == 0o600, "the secret key is private")
    os.chmod(f"{WORK}/signing/k2.secret", 0o644)
    ok(run_signer("k2").wait(5) == 1, "a signing key others can read is refused")
    os.chmod(f"{WORK}/signing/k2.secret", 0o600)
    sh(f"cp {WORK}/signing/k1.pub {WORK}/signing/release; cp -r {WORK}/keys/publisher {WORK}/signing/publisher")

    group = "signed"
    register("branch", "branch", group)
    signer = run_signer("k1")
    s, stats = sensord("--keys", f"{WORK}/signing", "--group", group, "--tls", f"{WORK}/branch-tls")
    ids = lambda: [r["id"] for r in stats()["rules"]]
    bundles = lambda kind="acl": int(sql(f"SELECT count(*) FROM ngfw.signed_bundles WHERE sensor_group = '{group}' AND kind = '{kind}'"))
    latest = lambda: json.loads(sql(f"SELECT convert_from(payload, 'UTF8') FROM ngfw.signed_bundles WHERE sensor_group = '{group}' AND kind = 'acl' ORDER BY sequence DESC LIMIT 1"))
    error = lambda subject: sql(f"SELECT error FROM ngfw.signing_errors WHERE subject = '{subject}'")
    as_api = lambda query: sql(f"SET ROLE ngfw_api; SET search_path = ngfw; {query}")
    add = lambda name, priority, columns="", values="": as_api(
        f"INSERT INTO acls (sensor_group, name, priority, created_by, updated_by{columns}) VALUES ('{group}', '{name}', {priority}, 'ann', 'ann'{values}) RETURNING acl_id")
    default = "default-deny-inbound"

    # Policies.
    ok(wait_for(lambda: ids() == [default]), "a group without rules gets a policy that denies inbound")
    start = time.time()
    web = add("web", 20, ", action, direction, protocol, dst_net, dst_ports", ", 'deny', 'outbound', 6, '10.9.0.0/16', '[80,90)'")
    ok(wait_for(lambda: ids() == [web, default]), f"a rule added to acls is enforced by sensord ({time.time() - start:.1f} s)")
    ok(latest()["rules"][0] == {"id": web, "action": "deny", "direction": "outbound", "protocol": 6, "src_net": None, "dst_net": "10.9.0.0/16", "src_ports": None, "dst_ports": [80, 89]},
       "all its fields survive")
    ok(sql(f"SELECT requested_by FROM ngfw.signed_bundles WHERE sensor_group = '{group}' ORDER BY sequence DESC LIMIT 1") == "ann", "the bundle names who changed it")
    first = add("first", 10, ", action", ", 'allow'")
    temporary = add("temporary", 5, ", action, expires_at", ", 'allow', now() + interval '3 s'")
    ok(wait_for(lambda: ids() == [temporary, first, web, default]), "rules are ordered by priority")
    ok(wait_for(lambda: ids() == [first, web, default], 8), "a rule that expires leaves by itself")
    as_api(f"UPDATE acls SET enabled = false, updated_by = 'bob' WHERE acl_id = '{first}'")
    ok(wait_for(lambda: ids() == [web, default]), "a disabled rule leaves")
    count = bundles()
    as_api(f"UPDATE acls SET comment = 'x', updated_by = 'bob' WHERE acl_id = '{web}'")
    time.sleep(1.5)
    ok(bundles() == count, "a change that sensors would not notice signs nothing")
    side = add("side", 30, ", action, direction", ", 'deny', 'lateral'")
    ok(wait_for(lambda: "lateral" in error(f"acl:{group}")) and ids() == [web, default], "a rule sensors cannot express is reported; the last policy stays")
    as_api(f"UPDATE acls SET direction = 'inbound', updated_by = 'bob' WHERE acl_id = '{side}'")
    ok(wait_for(lambda: ids() == [web, side, default] and not error(f"acl:{group}")), "once corrected, it is signed and the error goes away")
    as_api(f"INSERT INTO group_settings (sensor_group, deny_inbound, fail_closed, updated_by) VALUES ('{group}', false, true, 'ann')")
    ok(wait_for(lambda: ids() == [web, side]) and latest()["fail_closed"], "group settings are applied")
    as_api(f"UPDATE group_settings SET (deny_inbound, fail_closed) = (true, false)")
    wait_for(lambda: ids() == [web, side, default])

    # Models.
    sequence_of = lambda: stats()["model_sequence"]
    signed = lambda m: sql(f"SELECT signing_key_id FROM ngfw.model_versions WHERE model_version_id = '{m}'") == "k1"
    activate = lambda m: as_api(f"SELECT activate_model('{m}', 'lead')")
    candidate = add_model("m0", "1", "2", status="candidate")
    m1 = add_model("m1", "4444", "8443")
    ok(wait_for(lambda: signed(m1)) and bundles("model") == 0, "an approved model is signed off, but not released before it is activated")
    activate(m1)
    ok(wait_for(lambda: sequence_of() > 0), "activated, it is loaded by sensord")
    one = sequence_of()
    ok(not signed(candidate), "a model nobody approved is left alone")
    as_api(f"SELECT set_thresholds('{group}', 30000, 63000, 'ann')")
    ok(wait_for(lambda: (latest()["thresholds"] or {}).get("drop_q16") == 63000 and stats()["policy_sequence"] > 0), "thresholds travel in the policy")
    m2 = add_model("m2", "5555", "8443")
    wait_for(lambda: signed(m2))
    good = open(f"{WORK}/models/m2.fwmodel", "rb").read()
    bundle_path, _ = bundle("model", "6666", "8443")
    open(f"{WORK}/models/m2.fwmodel", "wb").write(tarfile.open(bundle_path).extractfile("payload.bin").read())
    activate(m2)
    ok(wait_for(lambda: "approved version" in error(f"model:{group}")) and sequence_of() == one, "a model file replaced after approval is refused, although its publisher signed it")
    ok(wait_for(lambda: latest()["thresholds"] is None), "thresholds of the old model are not applied to the new one")
    os.remove(f"{WORK}/models/m2.fwmodel")
    os.symlink(f"{WORK}/signing/k1.secret", f"{WORK}/models/m2.fwmodel")
    as_api(f"UPDATE model_versions SET status_reason = 'retry' WHERE model_version_id = '{m2}'")
    sql("SELECT pg_notify('ngfw_sign', '')")
    ok(wait_for(lambda: "not a file in the model directory" in error(f"model:{group}")), "a link out of the model directory is refused")
    os.remove(f"{WORK}/models/m2.fwmodel")
    open(f"{WORK}/models/m2.fwmodel", "wb").write(good)
    sql("SELECT pg_notify('ngfw_sign', '')")
    ok(wait_for(lambda: sequence_of() > one and not error(f"model:{group}")), "the approved file is released")
    two = sequence_of()
    as_api(f"SELECT rollback_model('{group}', 'lead', 'too many blocks')")
    ok(wait_for(lambda: sequence_of() > two) and "port-test" in open(f"{WORK}/sensord.log").read(), "rollback releases the old model again under a new number")
    ok(wait_for(lambda: (latest()["thresholds"] or {}).get("drop_q16") == 63000), "and its thresholds return")
    ok("permission denied" in fails("SET ROLE ngfw_signer; UPDATE ngfw.acls SET enabled = false"), "the signer cannot change rules")
    ok("permission denied" in fails("SET ROLE ngfw_signer; UPDATE ngfw.model_versions SET status = 'approved'"), "nor approve models")
    ok("permission denied" in fails("SET ROLE ngfw_api; DELETE FROM ngfw.signing_errors"), "the API cannot hide signing errors")

    denied = ["INSERT INTO ngfw.acls DEFAULT VALUES", "UPDATE ngfw.model_versions SET status = 'approved'", "UPDATE ngfw.sensors SET cert_sha256 = ''",
              "INSERT INTO ngfw.signed_bundles DEFAULT VALUES", "INSERT INTO ngfw.group_settings DEFAULT VALUES", "SELECT * FROM ngfw.flow_decisions"]
    ok(all("permission denied" in fails(f"SET ROLE ngfw_gateway; {q}") for q in denied), "the role that faces sensors can change neither rules, models nor sensors")

    # Trouble.
    postgres("stop")
    time.sleep(1)
    postgres("start")
    late = add("late", 40, ", action", ", 'inspect'")
    ok(wait_for(lambda: late in ids(), 20), "after a database restart, changes are signed again")
    sql(f"""INSERT INTO ngfw.signed_bundles (kind, sensor_group, sequence, manifest, payload, payload_sha256, signature, signing_key_id, requested_by)
            SELECT kind, sensor_group, sequence + 5, manifest, 'x', sha256('x'), sha512('x'), signing_key_id, 'attacker'
            FROM ngfw.signed_bundles WHERE sensor_group = '{group}' AND kind = 'acl' ORDER BY sequence DESC LIMIT 1""")
    forged = int(sql("SELECT sequence FROM ngfw.signed_bundles WHERE requested_by = 'attacker'"))
    sql("SELECT pg_notify('ngfw_sign', '')")
    ok(wait_for(lambda: stats()["policy_sequence"] > forged), "a forged bundle is superseded by a genuine one")
    signer.send_signal(signal.SIGTERM)
    ok(signer.wait(5) == 0, "SIGTERM stops the signer")
    as_api(f"DELETE FROM acls WHERE acl_id = '{late}'")
    before = bundles(), bundles("model")
    signer = run_signer("k2")
    ok(wait_for(lambda: bundles() > before[0] and bundles("model") > before[1]), "a new signing key signs policy and model again")
    ok(late not in str(latest()), "and what changed while the signer was off is included")
    signer.kill()
    signer.wait()
    s.terminate()
    s.wait()
    sh(f"{SENSOR}/sensord detach")


class Request:
    """A certificate request made with openssl, so that it checks the program's own code."""
    def __init__(self, name):
        self.key = f"{WORK}/enrol/{name}.key"
        sh(f"mkdir -p {WORK}/enrol; openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out {self.key}")
        self.point = subprocess.run(f"openssl pkey -in {self.key} -pubout -outform DER | tail -c 65", shell=True, capture_output=True, check=True).stdout

    def body(self, authority, proof):
        message = b"ngfw-certificate-request-v1\0" + authority + self.point
        return json.dumps({"public_key": self.point.hex(), "signature": sign(self.key, message), "proof": proof(message)})

    def with_token(self, token, mac_token=None):
        half = lambda label, t: hashlib.sha256(label + bytes.fromhex(t)).digest()
        token_id = half(b"ngfw-token-id\0", token)
        mac = lambda m: hmac.new(half(b"ngfw-token-mac\0", mac_token or token), m, "sha256").hexdigest()
        return self.body(token_id, lambda m: {"token": {"id": token_id.hex(), "mac": mac(m)}})

    def with_certificate(self, name, key=None):
        """`name` is a certificate in the tls directory; its key signs unless another is given."""
        der = ssl.PEM_cert_to_DER_cert(open(f"{WORK}/tls/{name}.pem").read().split("-----END")[0] + "-----END CERTIFICATE-----\n")
        return self.body(hashlib.sha256(der).digest(), lambda m: {"certificate": {"der": der.hex(), "signature": sign(key or f"{WORK}/tls/{name}.key", m)}})

    def save(self, pem, name):
        """Keeps an issued certificate so that Peer(name) can use it."""
        open(f"{WORK}/tls/{name}.pem", "wb").write(pem)
        sh(f"cp {self.key} {WORK}/tls/{name}.key")


def sign(key, message):
    return subprocess.run(["openssl", "dgst", "-sha256", "-sign", key], input=message, capture_output=True, check=True).stdout.hex()


def token(name, group="signed"):
    p = subprocess.run([f"{API}/control-api", "token", "--name", name, "--arch", "x86_64", "--backend", "ebpf", "--group", group, "--by", "ann"],
                       capture_output=True, text=True, env=environment("api"))
    return p.stdout.strip()


def works(name):
    try:
        return Peer(name).report()[0]
    except (OSError, http.client.HTTPException):
        return None


def enrolment():
    ca = ("--ca-cert", f"{WORK}/tls/issuing.pem", "--ca-key", f"{WORK}/tls/issuing.key")
    ok(run_signer("k2", *ca[:2], "--ca-key", f"{WORK}/tls/other-ca.key").wait(5) == 1, "a CA key that does not fit its certificate is refused")
    signer = run_signer("k2", *ca)
    sh(f"cp {WORK}/signing/k2.pub {WORK}/signing/release")
    home = f"{WORK}/new-tls"
    sh(f"mkdir {home} && cp {WORK}/tls/ca.pem {home}")

    def enroll(secret, directory=home):
        open(f"{WORK}/token", "w").write(secret + "\n")
        p = subprocess.run([f"{SENSOR}/sensord", "enroll", "--control-url", "https://127.0.0.1:8443", "--token-file", f"{WORK}/token",
                            "--tls", directory, "--state", f"{WORK}/state"], capture_output=True, text=True)
        return p.returncode == 0, p.stderr
    row = lambda name, columns: sql(f"SELECT {columns} FROM ngfw.sensors WHERE name = '{name}'")

    # First certificate.
    secret = token("fresh")
    ok(len(secret) == 64 and secret not in sql("SELECT string_agg(t::text, ' ') FROM ngfw.enrolment_tokens t"), "a token is made; the database does not contain it")
    ok("does not match" in Peer(None).ask("POST", "/v1/enroll", Request("thief").with_token(secret, "00" * 32))[1].decode(), "knowing a token's ID is not enough")
    ok(Peer(None).ask("POST", "/v1/enroll", Request("thief").with_token("11" * 32))[0] == 403, "an invented token gets 403")
    start = time.time()
    worked, said = enroll(secret)
    ok(worked, f"sensord enrols with the token ({time.time() - start:.1f} s)")
    if not worked:
        print(said)
    text = sh(f"openssl x509 -in {home}/sensor.pem -noout -text")
    ok(f"URI:spiffe://ngfw/sensor/{row('fresh', 'sensor_id')}" in text and "TLS Web Client Authentication" in text and "CA:TRUE" not in text
       and "OK" in sh(f"openssl verify -purpose sslclient -x509_strict -CAfile {WORK}/tls/ca.pem -untrusted {WORK}/tls/issuing.pem {home}/sensor.pem"),
       "openssl agrees that the certificate is right")
    ok(row("fresh", "sensor_group, round(extract(epoch FROM cert_expires_at - now()) / 86400)") == "signed|30", "the sensor is registered, and valid for 30 days")
    ok(os.stat(f"{home}/sensor.key").st_mode & 0o777 == 0o600 and sorted(os.listdir(home)) == ["ca.pem", "sensor.key", "sensor.pem"], "its key is private and nothing is left over")
    ok("already used" in Peer(None).ask("POST", "/v1/enroll", Request("thief").with_token(secret))[1].decode(), "the token does not work a second time")
    os.rename(f"{home}/sensor.key", f"{home}/sensor.key.new")
    os.remove(f"{home}/sensor.pem")
    ok(enroll(secret)[0], "unless the same sensor asks again, because the answer was lost")
    open(f"{WORK}/tls/lost.pem", "w").write(open(f"{home}/sensor.pem").read())
    sh(f"cp {home}/sensor.key {WORK}/tls/lost.key")
    ok(enroll(token("fresh"))[0] and works("lost") == 403 and row("fresh", "count(*)") == "1", "a new token for the same name replaces the certificate")
    late = token("late")
    sql("UPDATE ngfw.enrolment_tokens SET (created_at, expires_at) = (now() - interval '16 min', now() - interval '1 min') WHERE name = 'late'")
    ok(not enroll(late, f"{WORK}/new-tls")[0], "an expired token is refused")
    ok(token("router") == "", "no token for a revoked sensor")
    ok("permission denied" in fails("SET ROLE ngfw_gateway; SELECT mac_key FROM ngfw.enrolment_tokens")
       and "permission denied" in fails("SET ROLE ngfw_gateway; UPDATE ngfw.certificate_requests SET certificate = 'x'"), "the role that faces sensors cannot read tokens or answer requests")

    # Renewal, seen from outside.
    sensor_certificate("due", uuid.uuid4())
    register("due", "due", "signed")
    a, b = Request("a"), Request("b")
    peer = Peer("due")
    ok("current key" in peer.ask("POST", "/v1/renew", a.with_certificate("due", a.key))[1].decode(), "a request without the current key is refused, even over its connection")
    stolen = json.loads(a.with_certificate("due"))
    stolen["public_key"] = b.point.hex()
    ok("new key" in peer.ask("POST", "/v1/renew", json.dumps(stolen))[1].decode(), "a request for another key is refused")
    status, pem = peer.ask("POST", "/v1/renew", a.with_certificate("due"))
    a.save(pem, "due-a")
    status_b, pem = peer.ask("POST", "/v1/renew", b.with_certificate("due"))
    b.save(pem, "due-b")
    ok((status, status_b) == (200, 200) and works("due") == 204, "after renewal the old certificate still works, so a lost answer does no harm")
    ok(works("due-b") == 204 and works("due") == 403 and works("due-a") == 403, "the first use of the new one ends the others")
    p = Peer("due-b")
    ok([p.ask("POST", "/v1/renew", "{}")[0], p.ask("POST", "/v1/renew", Request("c").with_token(secret))[0]] == [400, 400], "malformed renewals: 400")
    ok(p.ask("POST", "/v1/renew", a.with_certificate("due-b"))[0] == 200 and p.ask("POST", "/v1/renew", a.with_certificate("due-b"))[0] == 429, "more than 5 requests in an hour: 429")

    # Renewal by sensord. Its certificate is 25 of 30 days old.
    day = lambda n: time.strftime("%Y%m%d%H%M%SZ", time.gmtime(time.time() + n * 86400))
    certificate("aged", f"URI:spiffe://ngfw/sensor/{uuid.uuid4()}", "clientAuth", dates=f"-not_before {day(-25)} -not_after {day(5)}")
    register("aged", "aged", "signed")
    ok(sql("SELECT cert_days_left FROM agent.v_sensors WHERE name = 'aged'") == "4", "the alerting view shows a certificate that is about to expire")
    aged = f"{WORK}/aged-tls"
    sh(f"mkdir {aged} && cp {WORK}/tls/ca.pem {aged} && cp {WORK}/tls/aged.pem {aged}/sensor.pem && cp {WORK}/tls/aged.key {aged}/sensor.key")
    s, stats = sensord("--keys", f"{WORK}/signing", "--group", "signed", "--tls", aged)
    # null until sensord has read its certificate
    days = lambda: round(((stats()["control_plane"]["certificate_expires_unix"] or 0) - time.time()) / 86400)
    ok(wait_for(lambda: days() == 30) and works("aged") == 403, "a running sensord renews an old certificate by itself")
    ok(open(f"{aged}/sensor.key").read() != open(f"{WORK}/tls/aged.key").read() and sorted(os.listdir(aged)) == ["ca.pem", "sensor.key", "sensor.pem"], "with a new key")
    ok(wait_for(lambda: stats()["policy_sequence"] > 0 and stats()["control_plane"]["connected"]), "and still gets its bundles")
    s.kill()
    s.wait()
    keep = open(f"{aged}/sensor.pem").read()
    sh(f"cp {WORK}/tls/stranger.pem {aged}/sensor.pem.new && cp {WORK}/tls/stranger.key {aged}/sensor.key.new")
    s, stats = sensord("--keys", f"{WORK}/signing", "--group", "signed", "--tls", aged)
    ok(wait_for(lambda: stats()["policy_sequence"] > 0, 25) and open(f"{aged}/sensor.pem").read() == keep and not os.path.exists(f"{aged}/sensor.pem.new"),
       "a new certificate that is refused is given up; the old one stays")

    # Strangers and an absent signer.
    crowd = [socket.create_connection(("127.0.0.1", 8443)) for _ in range(5)]
    c = ssl.create_default_context(cafile=f"{WORK}/tls/ca.pem")
    crowd += [c.wrap_socket(socket.create_connection(("127.0.0.1", 8443)), server_hostname="127.0.0.1") for _ in range(40)]
    ok(works("due-b") == 204, "45 idle strangers do not keep a sensor out")
    for x in crowd:
        x.close()
    signer.kill()
    signer.wait()
    alone = token("alone")
    start = time.time()
    status = Peer(None).ask("POST", "/v1/enroll", Request("alone").with_token(alone))[0]
    ok(status == 503 and time.time() - start < 22, "signer absent: 503 after 20 s")
    signer = run_signer("k2")
    ok("issues no certificates" in Peer(None).ask("POST", "/v1/enroll", Request("alone").with_token(alone))[1].decode(), "a signer without a CA says so")
    signer.kill()
    signer.wait()
    s.terminate()
    s.wait()
    sh(f"{SENSOR}/sensord detach")


def fails(query):
    try:
        return sql(query)
    except RuntimeError as e:
        return str(e)


try:
    os.makedirs(WORK)
    sh(f"{SENSOR}/fw-dev keygen {WORK}/keys")
    with concurrent.futures.ThreadPoolExecutor(2) as setup:
        for job in [setup.submit(database), setup.submit(pki)]:
            job.result()
    print("ok    SQL schema tests on this PostgreSQL")
    api = serve()
    for test in (access, publishing, polling, reports, flows, wazuh, crowd, real_sensor, signing, enrolment):
        test()
    api.send_signal(signal.SIGTERM)
    ok(api.wait(5) == 0, "SIGTERM stops control-api")
    ok("panicked" not in open(f"{WORK}/api.log").read() + open(f"{WORK}/signer.log").read(), "no panic in the logs")
except Exception as e:
    failures.append("crashed")
    print(f"FAIL  {type(e).__name__}: {e}")
if failures:
    for log in ("api.log", "sensord.log", "signer.log"):
        if os.path.exists(f"{WORK}/{log}"):
            print(f"--- {log}\n" + open(f"{WORK}/{log}").read()[-2500:])
print(f"\n{len(failures)} failed" if failures else "\nall passed")
sys.exit(bool(failures))
