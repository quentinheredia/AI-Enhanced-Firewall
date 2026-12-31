#!/usr/bin/env python3
"""Runs the whole Compose stack and sends real traffic through it. Started by run.sh.

    ns cli (10.1.0.2) -- lan0 [this host routes; the stack runs here] wan0 -- ns srv (10.2.0.2)
"""
import concurrent.futures
import http.server
import json
import os
import re
import ssl
import subprocess
import sys
import threading
import time

SRC, DEPLOY = "/src", "/work/deploy"
SERVER = """
import socket, threading, sys
def echo(c):
    try:
        while (d := c.recv(4096)): c.sendall(d)
    except OSError: pass
def serve(p):
    s = socket.create_server(("", p))
    while True: threading.Thread(target=echo, args=(s.accept()[0],), daemon=True).start()
for p in map(int, sys.argv[1:]): threading.Thread(target=serve, args=(p,)).start()
"""
CLIENT = """
import socket, sys
try:
    s = socket.create_connection((sys.argv[1], int(sys.argv[2])), timeout=0.7)
    for i in range(8):
        s.sendall(sys.argv[3].encode().ljust(100, b"x"))
        if not s.recv(4096): sys.exit(1)
except OSError: sys.exit(1)
"""
failures = []
posted = []     # what the stand-in for a Teams webhook received
asked = []      # and the one for the Claude API


def sh(command, check=True, timeout=120):
    p = subprocess.run(["bash", "-ec", command], cwd=DEPLOY if os.path.isdir(DEPLOY) else "/", capture_output=True, text=True, timeout=timeout,
                       env={**os.environ, "USER": "tester"})
    if check and p.returncode:
        raise RuntimeError(f"{command[:200]}\n[...]\n{p.stdout[-2000:]}{p.stderr[-4000:]}")
    return p.stdout.strip()


def ok(condition, name):
    print(("ok    " if condition else "FAIL  ") + name, flush=True)
    if not condition:
        failures.append(name)


def wait_for(test, seconds=15):
    end = time.time() + seconds
    while time.time() < end:
        try:
            if test():
                return True
        except (RuntimeError, ValueError, KeyError):
            pass
        time.sleep(0.2)
    return False


def documented(name):
    """The commands of a marked block in README.md."""
    return re.search(rf"<!-- {name}:.*?-->\n```bash\n(.*?)```", open(f"{DEPLOY}/README.md").read(), re.S)[1]


def talk(port=8080, text="x", ns="cli", host="10.2.0.2"):
    return subprocess.run(["ip", "netns", "exec", ns, "python3", "-c", CLIENT, host, str(port), text]).returncode == 0


def sql(query):
    return sh(f"docker compose exec -T postgres sh -c 'PGPASSWORD=$(cat /run/secrets/pg_superuser_password) psql -qAtX -v ON_ERROR_STOP=1 -U postgres ngfw' <<'END'\n{query}\nEND")


def stats():
    return json.loads(sh("docker compose exec -T sensord ngfwctl stats --json"))


def eve():
    return [json.loads(line) for line in sh("docker compose exec -T suricata sh -c 'cat /var/log/suricata/eve-*.json'").splitlines() if line.endswith("}")]


def network():
    for ns, near, net in (("cli", "lan0", "10.1.0"), ("srv", "wan0", "10.2.0")):
        sh(f"""ip netns add {ns}; ip link add {near} type veth peer name eth0 netns {ns}
        ip addr add {net}.1/24 dev {near}; ip link set {near} up
        ip -n {ns} addr add {net}.2/24 dev eth0; ip -n {ns} link set lo up; ip -n {ns} link set eth0 up
        ip -n {ns} route add default via {net}.1""")
    for ns in ("cli", "srv"):
        subprocess.Popen(["ip", "netns", "exec", ns, "python3", "-c", SERVER, "8080", "25", "4444", "8443"])
    sh("ip addr add 192.0.2.10/32 dev lo")


SUMMARY = {"headline": "HOST_1 sends data that matches a test signature", "summary": "HOST_1 contacted REMOTE_1.", "correlations": [],
           "suggested_checks": ["Find the program on HOST_1."], "unknowns": [], "injection_suspected": False}


class Webhook(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"])).decode()
        if self.path.startswith("/v1/messages"):
            asked.append(body)
            reply = json.dumps({"id": "msg_1", "type": "message", "role": "assistant", "model": "claude-opus-5-6", "stop_reason": "end_turn", "stop_sequence": None,
                                "content": [{"type": "text", "text": json.dumps(SUMMARY)}], "usage": {"input_tokens": 1, "output_tokens": 1}}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(reply)))
            self.end_headers()
            self.wfile.write(reply)
            return
        posted.append((self.path, body))
        self.send_response(202)
        self.end_headers()

    def log_message(self, *_):
        pass


def webhook():
    """Alerts go to a server on this host, whose CA the container is made to trust."""
    sh("""openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=hook -days 9 -CA root-ca/ca.pem -CAkey root-ca/root.key \\
        -addext basicConstraints=critical,CA:FALSE -addext subjectAltName=IP:192.0.2.10 -keyout /work/hook.key -out /work/hook.pem""")
    server = http.server.ThreadingHTTPServer(("192.0.2.10", 9443), Webhook)
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain("/work/hook.pem", "/work/hook.key")
    server.socket = tls.wrap_socket(server.socket, server_side=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    threading.Thread(target=http.server.ThreadingHTTPServer(("192.0.2.10", 9080), Webhook).serve_forever, daemon=True).start()
    open(f"{DEPLOY}/secrets/alert_destinations", "w").write("targets: { soc-oncall-teams: 'https://192.0.2.10:9443/oncall', sec-lead: 'https://192.0.2.10:9443/lead' }")
    open(f"{DEPLOY}/docker-compose.override.yml", "w").write(
        "services: { alert-engine: { volumes: ['./root-ca/ca.pem:/etc/ssl/certs/ca-certificates.crt:ro'] }, summarizer: { environment: { ANTHROPIC_BASE_URL: 'http://192.0.2.10:9080' } } }")


def main():
    # What an earlier run left on this inner host. Its containers restart with Docker.
    sh("docker ps -aq | xargs -r docker rm -f; docker volume ls -q | xargs -r docker volume rm; rm -rf /work")
    sh(f"mkdir /work && cp -r {SRC}/deploy {SRC}/db {SRC}/agent /work && cd /work/deploy && rm -rf keys secrets models root-ca .env")
    network()
    said = sh("LAN_IF=lan0 WAN_IF=wan0 ./host-setup.sh 2>&1")
    ok("host ready" in said and "FORWARD policy" not in said, "host-setup.sh prepares the host")
    ok(sh("for i in $(seq 30); do LAN_IF=lan0 WAN_IF=wan0 ./host-setup.sh 2>&1; done").count("host ready") == 30, "and can run again, 30 times")
    sh("iptables -P FORWARD DROP")
    ok("FORWARD policy is DROP" in sh("LAN_IF=lan0 WAN_IF=wan0 ./host-setup.sh 2>&1"), "it warns if Docker would drop routed traffic")
    sh("iptables -P FORWARD ACCEPT")
    ok(wait_for(lambda: talk() and talk(ns="srv", host="10.1.0.2")), "traffic is routed in both directions before the stack runs")

    start = time.time()
    # Images were built outside; everything else runs as documented.
    sh(documented("setup").replace("docker compose build\n", ""))
    ok(True, "the documented setup commands work")
    webhook()
    sh(documented("start"), timeout=170)
    ok(True, f"the documented start commands work ({time.time() - start:.0f} s with setup)")
    running = lambda: {c["Service"]: (c["State"], c["Health"], c["RunningFor"]) for c in map(json.loads, sh("docker compose ps -a --format json").splitlines())}
    ok(set(running()) == {"sensord", "suricata", "postgres", "control-api", "signer", "alert-engine", "dpi-worker", "ml-worker"}, "the eight services run, and the optional one does not")
    restarts = lambda: sh("docker inspect -f '{{.Name}} {{.RestartCount}}' $(docker compose ps -aq)")
    ok(re.findall(r" [1-9]", restarts()) == [], "none of them needed a restart")

    # Policy.
    ok(wait_for(lambda: stats()["policy_sequence"] > 0 and stats()["control_plane"]["connected"]), "sensord enrolled and got its first signed policy")
    ok(talk() and not talk(ns="srv", host="10.1.0.2"), "outbound passes, inbound is denied")
    ok(talk(25), "port 25 is open")
    sql("INSERT INTO ngfw.acls (name, priority, action, direction, protocol, dst_ports, created_by, updated_by) VALUES ('no-smtp', 100, 'deny', 'outbound', 6, '[25,26)', 'jane', 'jane')")
    start = time.time()
    ok(wait_for(lambda: not talk(25)) and talk(), f"a rule added to the database blocks it ({time.time() - start:.1f} s with the test connection)")
    ok(wait_for(lambda: sql("SELECT count(*) > 0 FROM ngfw.sensor_events WHERE kind = 'bundle_applied'") == "t"), "sensord's report arrives in the database")
    s = stats()
    ok(s["realtime"] not in (False, None, "off"), f"the decision thread has real-time priority ({s['realtime']})")

    # Model.
    sh("mkdir -p /work/dev")
    dev = "docker run --rm --network none -v /dev-tools:/dev-tools:ro -v /work/dev:/work/dev --entrypoint /dev-tools/debug/fw-dev ngfw/signer:dev"
    sh(f"{dev} keygen /work/dev/keys && cp /work/dev/keys/publisher/*.pub keys/bundle-pub/publisher/ && docker compose restart signer sensord")
    artifact = sh(f"{dev} model /work/dev/keys 1 4444 8443 /work/dev/m.bundle")
    sh("cd /work/dev && tar xf m.bundle payload.bin && cp payload.bin /work/deploy/models/m1.fwmodel && tar xf payload.bin manifest.json")
    manifest = open("/work/dev/manifest.json").read()
    model = sql(f"""INSERT INTO ngfw.model_versions (version, status, artifact_path, artifact_bytes, artifact_sha256, manifest, feature_schema,
            threshold_low, threshold_high, training_data_from, training_data_to, training_rows, golden_dataset_id, shadow_status, approved_by, approved_at)
        VALUES ('m1', 'approved', 'm1.fwmodel', 1, '\\x{artifact}', '{manifest}', 1, 1, 2, now() - interval '1 day', now(), 1, 'g', 'bootstrap', 'lead', now())
        RETURNING model_version_id""")
    ok(wait_for(lambda: sql("SELECT signing_key_id FROM ngfw.model_versions") == "rel-2026-a"), "an approved model is signed")
    sql(f"SELECT ngfw.activate_model('{model}', 'jane')")
    ok(wait_for(lambda: stats()["model_sequence"] > 0), "and, once activated, runs in sensord")
    ok(wait_for(lambda: not talk(4444)) and talk(), "it blocks the connections it judges malicious, and no others")

    # Alerts, from a forged bundle to somebody's screen.
    said = sh("docker compose run --rm -T alert-engine test --rules /etc/ngfw/rules.yaml --destinations /run/secrets/alert_destinations")
    ok(said.count(": sent") == 2 and len(posted) >= 2, "alert-engine test reaches both destinations")
    start = time.time()
    sql("""INSERT INTO ngfw.signed_bundles (kind, sensor_group, sequence, manifest, payload, payload_sha256, signature, signing_key_id, requested_by)
        SELECT kind, sensor_group, sequence + 5, manifest, 'x', sha256('x'), sha512('x'), signing_key_id, 'attacker'
        FROM ngfw.signed_bundles WHERE kind = 'acl' ORDER BY sequence DESC LIMIT 1""")
    paths = lambda: {path for path, body in posted if "rejected a bundle" in body and "gateway" in body}
    ok(wait_for(lambda: paths() == {"/oncall", "/lead"}, 40), f"a forged bundle is rejected by sensord, and people are told ({time.time() - start:.0f} s)")
    alert = re.search("([0-9a-f]{8}) +critical", sh("docker compose run --rm -T admin alerts"))
    ok(alert and "acknowledged" in sh(f"docker compose run --rm -T admin ack --by jane {alert[1]}"), "the alert can be listed and acknowledged")

    # DPI. The model finds port 8443 suspicious; of harmless connections only the start is mirrored.
    open(f"{DEPLOY}/suricata/rules/test.rules", "w").write('alert tcp any any -> any 8443 (msg:"stack test"; flow:to_server; content:"EVIL-MARKER"; classtype:trojan-activity; sid:1000001; rev:1;)\n')
    sh("docker compose restart suricata")
    ok(wait_for(lambda: talk(8443, "EVIL-MARKER") and [e for e in eve() if e["event_type"] == "alert"], 30), "Suricata raises an alert for mirrored traffic")
    alerts = [e for e in eve() if e["event_type"] == "alert"]
    ok(alerts and alerts[0]["src_ip"] == "10.1.0.2" and "community_id" in alerts[0], "with the right addresses and a community ID")
    ok(sh("docker compose exec -T suricata sh -c 'grep ^Uid: /proc/1/status'").split()[1] != "0", "and does not run as root")

    sh("docker compose run --rm -T admin cover --by jane 10.1.0.0/24")

    # Detections, from packets to somebody's screen.
    told = lambda *words: [body for path, body in posted if all(w in body for w in words)]
    start = time.time()
    ok(wait_for(lambda: told("Payload-confirmed threat", "10.1.0.2"), 50), f"DET-001: people hear of the connection that Suricata found ({time.time() - start:.0f} s)")
    ok("stack test" in told("Payload-confirmed threat")[0] and "suspicious" in told("Payload-confirmed threat")[0], "with the name of the rule and Tier 1's opinion")
    ok(sql("SELECT DISTINCT d.tier1_verdict FROM ngfw.flow_decisions d WHERE dst_port = 8080 UNION SELECT 'malicious' FROM ngfw.flow_decisions WHERE dst_port = 4444 AND flow_ended_at IS NOT NULL ORDER BY 1") == "benign\nmalicious",
       "harmless and blocked connections are recorded as well")
    held = subprocess.Popen(["ip", "netns", "exec", "cli", "python3", "-c", "import socket, time\ns = socket.create_connection(('10.2.0.2', 8443))\nwhile 1: s.sendall(b'x' * 100); s.recv(4096); time.sleep(0.5)"])
    with concurrent.futures.ThreadPoolExecutor(10) as pool:
        ok(not any(pool.map(lambda _: talk(4444), range(55))), "55 connections are blocked")
    start = time.time()
    ok(wait_for(lambda: told("Many blocked flows", "10.1.0.2"), 50), f"DET-003: people hear of the host that made them ({time.time() - start:.0f} s)")
    ok(wait_for(lambda: sql("UPDATE ngfw.active_connections SET started_at = started_at - interval '1 hour' WHERE dst_port = 8443 AND ended_at IS NULL AND verdict = 'suspicious' RETURNING 1")), "a suspicious connection stays open (made an hour older here)")
    ok(wait_for(lambda: told("Long-lived suspicious", "10.2.0.2"), 50), "DET-004: people hear of it")
    held.kill()
    ok(wait_for(lambda: sql("SELECT count(*) FROM ngfw.active_connections WHERE dst_port = 8443 AND ended_at IS NULL") == "0", 30), "its end is noticed")

    # Wazuh's integration script, as its manager calls it, about a connection that is just being made.
    sh("mkdir -p /work/ossec/integrations /work/ossec/etc && cp wazuh/custom-ngfw /work/ossec/integrations && cp root-ca/ca.pem /work/ossec/etc/ngfw-ca.pem")
    sh("docker compose run --rm -T admin wazuh-token --name main --by jane > /work/ossec/etc/ngfw-token")
    held = subprocess.Popen(["ip", "netns", "exec", "cli", "python3", "-c", "import socket, time\ns = socket.create_connection(('10.2.0.2', 8080))\nprint(s.getsockname()[1], flush=True)\nwhile 1: s.sendall(b'x' * 100); s.recv(4096); time.sleep(0.5)"], stdout=subprocess.PIPE, text=True)
    now = time.gmtime()
    json.dump({"timestamp": time.strftime("%Y-%m-%dT%H:%M:%S.000+0000", now), "id": "1798624805.1", "manager": {"name": "wz"}, "agent": {"id": "001", "name": "pc-1", "ip": "10.1.0.2"},
               "rule": {"level": 12, "id": "100200", "description": "Connection to a known C2 server"},
               "data": {"win": {"eventdata": {"sourceIp": "10.1.0.2", "sourcePort": held.stdout.readline().strip(), "destinationIp": "10.2.0.2", "destinationPort": "8080", "protocol": "tcp",
                                              "utcTime": time.strftime("%Y-%m-%d %H:%M:%S.000", now)}}}}, open("/work/wazuh.json", "w"))
    start = time.time()
    sh("python3 /work/ossec/integrations/custom-ngfw /work/wazuh.json '' https://192.0.2.10:8443/v1/webhooks/wazuh")
    ok(wait_for(lambda: told("Endpoint alert on a flow", "known C2", "pc-1"), 60), f"DET-002: people hear of what Wazuh saw and Tier 1 missed ({time.time() - start:.0f} s)")
    held.kill()
    ok(stats()["telemetry"]["lost"] == 0, "no flow report was lost")

    # AI-written summaries, which are off until somebody wants them.
    ok(not asked, "nothing has been sent to the Claude API")
    sh("umask 077 && echo sk-test > secrets/llm_api_key")
    ok("written by claude-opus-5-6" in sh(documented("summaries")), "the documented commands turn on summaries")
    sh("ip -n srv addr add 10.2.0.3/24 dev eth0")
    start = time.time()
    ok(wait_for(lambda: talk(8443, "EVIL-MARKER", host="10.2.0.3") and told("Payload-confirmed threat", "10.2.0.3"), 50), "the next alert is sent as before")
    ok(wait_for(lambda: told("10.1.0.2 sends data that matches", "text written by AI", "10.2.0.3"), 40), f"its summary follows ({time.time() - start:.0f} s)")
    ok(len(asked) > 1 and "10.1.0.2" not in asked[-1] and "10.2.0.3" not in asked[-1] and "stack test" in asked[-1], "the request had the signature, but no address")
    joined = lambda service: set(json.loads(sh(f"docker inspect -f '{{{{json .NetworkSettings.Networks}}}}' $(docker compose ps -q {service})")))
    ok(joined("summarizer") == {"ngfw_llm"} and not any("ngfw_llm" in joined(s) for s in ("postgres", "control-api", "alert-engine")), "the summarizer shares no network with another service")

    # Model quality. The blocks above are moved to several past hours, and after the review four days back.
    sql("""DO $$ DECLARE d date; BEGIN
        FOR d IN SELECT generate_series((now() AT TIME ZONE 'UTC')::date - 5, (now() AT TIME ZONE 'UTC')::date - 2, interval '1 day')::date LOOP
          EXECUTE format('CREATE TABLE IF NOT EXISTS ngfw.%I PARTITION OF ngfw.flow_decisions FOR VALUES FROM (%L) TO (%L)', 'flow_decisions_' || to_char(d, 'YYYYMMDD'), d || ' 00:00+00', (d + 1) || ' 00:00+00');
        END LOOP; END $$;
        UPDATE ngfw.flow_decisions SET flow_started_at = flow_started_at - (3 + src_port / 2 % 10) * interval '1 hour' WHERE dst_port = 4444 AND flow_ended_at IS NOT NULL;
        DELETE FROM ngfw.ml_hours""")   # these hours were empty until now
    sh("docker compose restart ml-worker")
    review = lambda: re.findall("^([0-9a-f]{8})  .*:4444", sh("docker compose run --rm -T admin review"), re.M)
    ok(wait_for(lambda: len(review()) >= 30, 30), "ml-worker picks blocked connections, and people can list them")
    ok("labelled" in sh(f"docker compose run --rm -T admin label --by jane --as harmless {','.join(review())}") and not review(), "a person calls them harmless")
    sql("""UPDATE ngfw.flow_decisions SET flow_started_at = flow_started_at - interval '74 hours' WHERE review_sampled;
           UPDATE ngfw.flow_labels SET flow_started_at = flow_started_at - interval '74 hours' WHERE source = 'hitl';
           DELETE FROM ngfw.ml_hours""")
    sh("docker compose restart ml-worker")
    ok(wait_for(lambda: told("Block false-positive rate", "m1"), 60), "MOD-001: people hear that the model blocks too much")

    # Training, from what the sensor reported. Here port 8443 is the attack and 4444 is harmless: the
    # opposite of m1, so that it shows which model is at work.
    ok(sql("SELECT count(*) > 50, bool_and(get_byte(features, 4) + 256 * get_byte(features, 5) = dst_port) FROM ngfw.flow_decisions WHERE features IS NOT NULL") == "t|t", "flows are stored with the features the model saw")
    sql("""CREATE TEMP TABLE seen AS SELECT features, dst_port = 8443 AS bad, row_number() OVER (PARTITION BY dst_port = 8443) - 1 AS n, count(*) OVER (PARTITION BY dst_port = 8443) AS of
             FROM ngfw.flow_decisions WHERE features IS NOT NULL AND dst_port IN (4444, 8080, 8443);
        CREATE TEMP TABLE made AS SELECT date_trunc('day', now(), 'UTC') - d * interval '1 day' + i * interval '1 second' AS at, gen_random_uuid() AS uid, i <= 60 AS bad, i
             FROM generate_series(4, 9) d, generate_series(1, 18060) i;
        INSERT INTO ngfw.training_flows SELECT at, uid, 'default', features, 1, NOT bad FROM made JOIN seen USING (bad) WHERE n = i % of;
        INSERT INTO ngfw.flow_labels (flow_started_at, flow_uid, source, source_ref, is_malicious, created_by) SELECT at, uid, 'dpi', 'x', true, 'x' FROM made WHERE bad""")
    sh("docker compose run --rm -T admin train --by jane")
    result = lambda: sql("SELECT result FROM ngfw.training_runs")
    start = time.time()
    ok(wait_for(result, 100) and "now compared with the active model" in result(), f"a model is trained on request ({time.time() - start:.0f} s): {result()}")
    ok("shadow running" in sh("docker compose run --rm -T admin models"), "and people see that it is being compared")
    ok(not talk(4444) and talk(8443), "which changes nothing yet")
    # The comparison takes a week; controlplane/tests/train.py tests it.
    sql("""UPDATE ngfw.model_versions SET shadow_status = 'passed' WHERE status = 'shadow';
        UPDATE ngfw.model_versions SET status = 'approved', approved_by = 'jane', approved_at = now() WHERE status = 'shadow'""")
    ok(wait_for(lambda: sql("SELECT signing_key_id FROM ngfw.model_versions WHERE status = 'approved'") == "rel-2026-a"), "the signer accepts what ml-worker has built")
    sql("SELECT ngfw.activate_model(model_version_id, 'jane') FROM ngfw.model_versions WHERE status = 'approved'")
    ok(wait_for(lambda: talk(4444) and not talk(8443)) and talk(), "sensord runs it: it blocks what it learned to block, and nothing else")

    # Isolation.
    networks = lambda service: sh(f"docker inspect -f '{{{{.HostConfig.NetworkMode}}}}' $(docker compose ps -q {service})")
    ok(networks("signer") == networks("dpi-worker") == networks("ml-worker") == "none", "the signer, dpi-worker and ml-worker have no network")
    listening = {line.split()[3] for line in sh("ss -Htln '( sport = :8443 or sport = :5432 )'").splitlines()}
    ok(listening == {"127.0.0.1:8443", "192.0.2.10:8443"}, "only port 8443 is published, on two addresses")

    # Failures.
    sh("docker compose stop control-api postgres signer suricata alert-engine dpi-worker ml-worker summarizer")
    ok(talk() and not talk(25), "with everything but sensord stopped, traffic flows and rules hold")
    start = time.time()
    sh("docker compose stop sensord")
    ok(time.time() - start < 5, "sensord stops promptly")
    ok(talk() and not talk(25), "with sensord stopped too, the kernel still enforces the rules")
    sh("docker compose up -d --wait", timeout=170)
    ok(wait_for(lambda: stats()["control_plane"]["connected"], 60) and not talk(25) and talk(), "after a start, everything is back")
    sql("DELETE FROM ngfw.acls")
    ok(wait_for(lambda: talk(25), 60), "and a change arrives again")
    sh("docker compose kill && docker compose up -d --wait", timeout=170)
    ok(wait_for(lambda: stats()["control_plane"]["connected"], 60), "it also recovers when all containers are killed")
    log = sh("docker compose logs --no-color")
    ok("panicked" not in log, "no panic in the logs")
    ok(re.findall(r" [1-9]", restarts()) == [], "still no unexpected restart")
    sh("docker compose stop sensord && docker compose run --rm --no-deps sensord detach")
    ok(talk(ns="srv", host="10.1.0.2"), "detach ends the filtering")


try:
    main()
except (RuntimeError, subprocess.TimeoutExpired) as e:
    ok(False, str(e))
if failures:
    for service in ("postgres", "control-api", "signer", "alert-engine", "dpi-worker", "ml-worker", "summarizer", "sensord", "suricata"):
        print(f"--- {service}\n" + sh(f"docker compose logs --no-color --no-log-prefix --tail 25 {service} 2>&1", check=False))
print(f"\n{len(failures)} failed" if failures else "\nall passed")
os._exit(bool(failures))
