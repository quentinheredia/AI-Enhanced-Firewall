#!/usr/bin/env python3
"""Runs the whole Compose stack and sends real traffic through it. Started by run.sh.

    ns cli (10.1.0.2) -- lan0 [this host routes; the stack runs here] wan0 -- ns srv (10.2.0.2)
"""
import json
import os
import re
import subprocess
import sys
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
    return [json.loads(line) for line in sh("docker compose exec -T suricata cat /var/log/suricata/eve.json").splitlines()]


def network():
    for ns, near, net in (("cli", "lan0", "10.1.0"), ("srv", "wan0", "10.2.0")):
        sh(f"""ip netns add {ns}; ip link add {near} type veth peer name eth0 netns {ns}
        ip addr add {net}.1/24 dev {near}; ip link set {near} up
        ip -n {ns} addr add {net}.2/24 dev eth0; ip -n {ns} link set lo up; ip -n {ns} link set eth0 up
        ip -n {ns} route add default via {net}.1""")
    for ns in ("cli", "srv"):
        subprocess.Popen(["ip", "netns", "exec", ns, "python3", "-c", SERVER, "8080", "25", "4444", "8443"])
    sh("ip addr add 192.0.2.10/32 dev lo")


def main():
    # What an earlier run left on this inner host. Its containers restart with Docker.
    sh("docker ps -aq | xargs -r docker rm -f; docker volume ls -q | xargs -r docker volume rm; rm -rf /work")
    sh(f"mkdir /work && cp -r {SRC}/deploy {SRC}/db /work && cd /work/deploy && rm -rf keys secrets models root-ca .env")
    network()
    said = sh("LAN_IF=lan0 WAN_IF=wan0 ./host-setup.sh 2>&1")
    ok("host ready" in said and "FORWARD policy" not in said, "host-setup.sh prepares the host")
    ok("host ready" in sh("LAN_IF=lan0 WAN_IF=wan0 ./host-setup.sh 2>&1"), "and can run again")
    ok(wait_for(lambda: talk() and talk(ns="srv", host="10.1.0.2")), "traffic is routed in both directions before the stack runs")

    start = time.time()
    # Images were built outside; everything else runs as documented.
    sh(documented("setup").replace("docker compose build\n", ""))
    ok(True, "the documented setup commands work")
    sh(documented("start"), timeout=170)
    ok(True, f"the documented start commands work ({time.time() - start:.0f} s with setup)")
    running = lambda: {c["Service"]: (c["State"], c["Health"], c["RunningFor"]) for c in map(json.loads, sh("docker compose ps -a --format json").splitlines())}
    ok(set(running()) == {"sensord", "suricata", "postgres", "control-api", "signer"}, "the five services that exist run")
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

    # DPI. The model finds port 8443 suspicious; of harmless connections only the start is mirrored.
    open(f"{DEPLOY}/suricata/rules/test.rules", "w").write('alert tcp any any -> any 8443 (msg:"stack test"; flow:to_server; content:"EVIL-MARKER"; sid:1000001; rev:1;)\n')
    sh("docker compose restart suricata")
    ok(wait_for(lambda: talk(8443, "EVIL-MARKER") and [e for e in eve() if e["event_type"] == "alert"], 30), "Suricata raises an alert for mirrored traffic")
    alerts = [e for e in eve() if e["event_type"] == "alert"]
    ok(alerts and alerts[0]["src_ip"] == "10.1.0.2" and "community_id" in alerts[0], "with the right addresses and a community ID")
    ok(sh("docker compose exec -T suricata sh -c 'grep ^Uid: /proc/1/status'").split()[1] != "0", "and does not run as root")

    # Isolation.
    networks = lambda service: sh(f"docker inspect -f '{{{{.HostConfig.NetworkMode}}}}' $(docker compose ps -q {service})")
    ok(networks("signer") == "none", "the signer has no network")
    listening = {line.split()[3] for line in sh("ss -Htln '( sport = :8443 or sport = :5432 )'").splitlines()}
    ok(listening == {"127.0.0.1:8443", "192.0.2.10:8443"}, "only port 8443 is published, on two addresses")

    # Failures.
    sh("docker compose stop control-api postgres signer suricata")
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
    for service in ("postgres", "control-api", "signer", "sensord", "suricata"):
        print(f"--- {service}\n" + sh(f"docker compose logs --no-color --no-log-prefix --tail 25 {service} 2>&1", check=False))
print(f"\n{len(failures)} failed" if failures else "\nall passed")
os._exit(bool(failures))
