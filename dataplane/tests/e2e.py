#!/usr/bin/env python3
"""End-to-end test of sensord with real packets.

Runs as root in a throw-away privileged container (see run-linux.sh). Topology:

    ns cli (10.1.0.2) -- lan0 [this namespace routes, sensord on lan0] wan0 -- ns srv (10.2.0.2)
"""
import json
import os
import signal
import subprocess
import sys
import tarfile
import time

BIN = sys.argv[1]
WORK = "/tmp/ngfw-e2e"
INBOX = f"{WORK}/state/inbox"
SERVER = """
import socket, threading, sys
def echo(c):
    try:
        while (d := c.recv(4096)): c.sendall(d)
    except OSError: pass
def serve(p):
    s = socket.create_server(("::", p), family=socket.AF_INET6, dualstack_ipv6=True)
    while True: threading.Thread(target=echo, args=(s.accept()[0],), daemon=True).start()
for p in map(int, sys.argv[1:]): threading.Thread(target=serve, args=(p,)).start()
"""
CLIENT = """
import socket, sys
try:
    s = socket.create_connection((sys.argv[1], int(sys.argv[2])), timeout=0.7)
    for i in range(int(sys.argv[3])):
        s.sendall(b"x" * 100)
        if not s.recv(4096): sys.exit(1)
except OSError: sys.exit(1)
"""
UDP_SERVER = """
import socket
s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM); s.bind(("::", 7000))
while True:
    d, a = s.recvfrom(65535); s.sendto(b"y" * int(d), a)
"""
UDP_CLIENT = """
import socket, sys
s = socket.socket(socket.AF_INET6 if ":" in sys.argv[1] else socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(0.7); s.connect((sys.argv[1], int(sys.argv[2]))); s.send(sys.argv[3].encode().zfill(int(sys.argv[4])))
try: print(len(s.recv(65535)))
except ConnectionRefusedError: print("refused")
except OSError: print("lost")
"""
# A TCP segment cut off after 10 bytes, then a later fragment that has no first fragment.
RAW = r"""
import socket, struct
a = socket.inet_aton
s = socket.socket(socket.AF_INET, socket.SOCK_RAW, 6); s.sendto(b"x" * 10, ("10.2.0.2", 0))
s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
s.sendto(struct.pack("!BBHHHBBH", 0x45, 0, 84, 0x1234, 16, 64, 17, 0) + a("10.1.0.2") + a("10.2.0.2") + b"y" * 64, ("10.2.0.2", 0))
"""
# Receives anything on 7443 (QUIC clients keep trying); answers DNS on 53 with our own server's
# addresses; "unsolicited" sends an answer nobody asked for.
DNS_SERVER = r"""
import socket, struct, threading
A = b"\xc0\x0c\0\x01\0\x01\0\0\0\x3c\0\x04" + socket.inet_aton("10.2.0.2")
AAAA = b"\xc0\x0c\0\x1c\0\x01\0\0\0\x3c\0\x10" + socket.inet_pton(socket.AF_INET6, "fd02::2")
sink = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); sink.bind(("", 7443))
threading.Thread(target=lambda: [sink.recv(4096) for _ in iter(int, 1)], daemon=True).start()
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("", 53))
while True:
    q, a = s.recvfrom(4096)
    reply = lambda record: q[:2] + b"\x81\x80\0\x01\0\x01\0\0\0\0" + q[12:] + record
    if b"unsolicited" in q: s.sendto(reply(AAAA), ("10.1.0.2", 9999))
    s.sendto(reply(A), a)
"""
DNS_CLIENT = r"""
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(1); s.connect(("10.2.0.2", 53))
s.send(b"\x12\x34\1\0\0\1\0\0\0\0\0\0" + bytes([len(sys.argv[1])]) + sys.argv[1].encode() + b"\3com\0\0\1\0\1"); s.recv(4096)
"""
TLS_CLIENT = """
import socket, ssl, sys, time
name, curve, rounds, hold = sys.argv[1], sys.argv[2], int(sys.argv[3]), float(sys.argv[4])
c = ssl.create_default_context(); c.check_hostname = False; c.verify_mode = ssl.CERT_NONE
c.set_alpn_protocols(["h2", "http/1.1"])
if curve != "default": c.set_ecdh_curve(curve)
try:
    s = c.wrap_socket(socket.create_connection(("10.2.0.2", 443), timeout=0.7), server_hostname=name)
    print(s.getsockname()[1], flush=True)
    for i in range(rounds):
        s.sendall(b"hello\\n")
        if not s.recv(4096): sys.exit(1)
    time.sleep(hold)
except OSError: sys.exit(1)
"""
failures, sequence, daemons = [], 0, []


def inside(ns, code, *args):
    return subprocess.run(["ip", "netns", "exec", ns, "python3", "-c", code, *map(str, args)],
                          capture_output=True, text=True, check=True).stdout.strip()


def udp(host, port, answer, question=4):
    """Sends `question` bytes that ask for `answer` bytes."""
    return inside("cli", UDP_CLIENT, host, port, answer, question)


def sh(cmd):
    return subprocess.run(cmd, shell=True, check=True, capture_output=True, text=True).stdout


def ok(condition, name):
    print(("ok    " if condition else "FAIL  ") + name, flush=True)
    if not condition:
        failures.append(name)


def talk(port, ns="cli", host="10.2.0.2", rounds=6):
    return subprocess.run(["ip", "netns", "exec", ns, "python3", "-c", CLIENT, host, str(port), str(rounds)]).returncode == 0


def ctl(*args):
    return sh(f"{BIN}/ngfwctl {' '.join(args)} --socket {WORK}/run/s.sock")


def stats():
    return json.loads(ctl("stats"))


def wait_for(test, seconds=5):
    end = time.time() + seconds
    while time.time() < end:
        try:
            if test():
                return True
        except (subprocess.CalledProcessError, ValueError):
            pass
        time.sleep(0.05)
    return False


def start(*options):
    log = open(f"{WORK}/log", "a")
    p = subprocess.Popen([f"{BIN}/sensord", "--lan", "lan0", "--mirror", "dpi0", "--keys", f"{WORK}/keys",
                          "--state", f"{WORK}/state", "--socket", f"{WORK}/run/s.sock", *options], stderr=log)
    if not wait_for(lambda: p.poll() is not None or stats()) or p.poll() is not None:
        sys.exit("sensord did not start:\n" + open(f"{WORK}/log").read())
    return p


def deliver(path):
    os.rename(path, f"{INBOX}/{sequence:04}.bundle")
    wait_for(lambda: not any(f.endswith(".bundle") for f in os.listdir(INBOX)))


def policy(rules, fail_closed=False, thresholds=None):
    global sequence
    sequence += 1
    json.dump({"version": 1, "fail_closed": fail_closed, "thresholds": thresholds, "rules": rules}, open(f"{WORK}/p.json", "w"))
    sh(f"{BIN}/fw-dev policy {WORK}/keys {sequence} {WORK}/p.json {WORK}/b")
    deliver(f"{WORK}/b")


def model(drop, escalate):
    global sequence
    sequence += 1
    sha = sh(f"{BIN}/fw-dev model {WORK}/keys {sequence} {drop} {escalate} {WORK}/b").strip()
    deliver(f"{WORK}/b")
    return sha


def spawn(ns, *command):
    return subprocess.Popen(["ip", "netns", "exec", ns, *command], stdin=subprocess.DEVNULL,
                            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)


def tls(name, curve="default", rounds=10):
    p = spawn("cli", "python3", "-c", TLS_CLIENT, name, curve, str(rounds), "0")
    p.communicate()
    return p.returncode == 0


def flows():
    """Feature vectors by (protocol, client port, server port)."""
    rows = map(json.loads, ctl("features").splitlines())
    return {(r["protocol"], r["src_port"], r["dst_port"]): r["features"] | {"dst_ip": r["dst_ip"]} for r in rows}


def bucket(text):
    h = 0xcbf29ce484222325
    for b in text.encode():
        h = (h ^ b) * 0x100000001b3 % 2**64
    return h % 4096


def handshakes(p):
    """TLS, QUIC and DNS inputs. Returns the running sensord."""
    sh(f"openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=t -keyout {WORK}/k -out {WORK}/c")
    server = ("openssl", "s_server", "-quiet", "-rev", "-accept", "443", "-cert", f"{WORK}/c", "-key", f"{WORK}/k",
              "-alpn", "h2")
    daemons.append(spawn("srv", *server))
    daemons.append(spawn("srv", "python3", "-c", DNS_SERVER))
    policy([{"id": "dns", "action": "allow", "protocol": 17, "dst_ports": [53, 53]}])
    wait_for(lambda: tls("warm-up.example"))
    ctl("stats --reset")
    dump = spawn("cli", "tcpdump", "-U", "-i", "e0", "-w", f"{WORK}/pcap", "tcp port 443 or udp port 7443")
    time.sleep(0.7)

    # The same hellos, read by sensord and by tshark.
    ok(tls("small.example.com", "prime256v1") and tls("post-quantum.example.com"), "TLS connections pass")
    for name in ("quic.example.com", "a-longer-quic-name.example.com"):
        q = spawn("cli", "openssl", "s_client", "-quic", "-alpn", "h3", "-servername", name, "-connect", "10.2.0.2:7443")
        time.sleep(1.2)
        q.kill()
    seen = flows()
    dump.terminate()
    dump.wait()
    fields = ["tcp.srcport", "udp.srcport", "tls.handshake.ja4", "tls.handshake.extensions_server_name", "tls.handshake.length"]
    lines = sh(f"tshark -r {WORK}/pcap -d udp.port==7443,quic -Y tls.handshake.type==1 -T fields -E occurrence=f "
               + " ".join("-e " + f for f in fields)).splitlines()
    checked = {}
    for tcp, udp_port, ja4, name, length in (line.split("\t") for line in lines):
        f = seen.get((6, int(tcp), 443) if tcp else (17, int(udp_port), 7443), {})
        same = (f.get("JA4_BUCKET"), f.get("SNI_LEN"), f.get("TLS_FLAGS")) == (bucket(ja4), len(name), 9 if tcp else 11)
        checked[name] = same
        ok(same, f"{name}: {length}-byte hello agrees with tshark ({ja4})" + ("" if same else f" {f}"))
    ok(len(checked) == 4, f"tshark saw all four hellos ({len(checked)})")

    print("info  decisions during handshakes, quiet machine:", latency()[1])
    p.kill()
    p.wait()
    p = start("--no-realtime")
    ok(not stats()["realtime"], "--no-realtime is respected")
    print("info  all cores busy, normal priority:   ", busy_hellos(p)[1])
    p.kill()
    p.wait()
    p = start()
    p99, text = busy_hellos(p)
    print("info  all cores busy, real-time priority:", text)
    ok(stats()["realtime"] and p99 < 2000, "with real-time priority, p99 stays under 2 ms on a fully loaded machine")

    ok(talk(80) and any(f["TLS_FLAGS"] == 0 and "JA4_BUCKET" not in f for f in flows().values()
                        if f.get("DST_PORT") == 80 and "TLS_FLAGS" in f), "plain TCP is known not to be TLS")

    ok(not any("DNS_AGE_MS" in f for f in flows().values()), "no DNS age before the first answer")
    inside("cli", DNS_CLIENT, "unsolicited")
    time.sleep(0.5)
    ok(talk(4567) and talk(4567, host="fd02::2"), "connections after a DNS answer pass")
    new = {f["dst_ip"]: f.get("DNS_AGE_MS") for f in flows().values() if f.get("DST_PORT") == 4567}
    ok(500 <= (new["10.2.0.2"] or 0) < 3000, f"DNS age is measured, also when an ACL allows DNS ({new['10.2.0.2']} ms)")
    ok(new["fd02::2"] is None, "an answer nobody asked for is ignored")

    model("SNI_LEN:24", "SNI_LEN:17")
    ok(tls("small.example.com", "prime256v1", 30) and not tls("post-quantum.example.com", rounds=30),
       "a model that reads the server name cuts off the right connection")

    s = stats()
    ok(s["captures"] > 0 and s["captures_lost"] == 0 and s["map_errors"] == 0, "no handshake was lost")

    # A live connection keeps its inputs across a crash. The server handles one connection at
    # a time and still waits for the one that was cut off, so it needs a new process.
    daemons[-2].kill()
    daemons[-2].wait()
    daemons.append(spawn("srv", *server))
    time.sleep(0.3)
    live = spawn("cli", "python3", "-c", TLS_CLIENT, "small.example.com", "default", "5", "8")
    port = int(live.stdout.readline())
    time.sleep(0.3)
    before = flows()[6, port, 443]
    p.kill()
    p.wait()
    p = start()
    after = flows()[6, port, 443]
    names = ("TLS_FLAGS", "JA4_BUCKET", "SNI_LEN", "SNI_ENTROPY_Q8")
    ok(before["SNI_LEN"] == 17 and all(before[n] == after[n] for n in names) and "DNS_AGE_MS" in after,
       "TLS and DNS inputs of a live connection survive a restart")
    live.kill()

    # Upgrade from a version with another map layout.
    policy([{"id": "no-smtp", "action": "deny", "protocol": 6, "dst_ports": [25, 25]}])
    p.kill()
    p.wait()
    os.rename("/sys/fs/bpf/ngfw/v2", "/sys/fs/bpf/ngfw/v1")
    probe = spawn("cli", "python3", "-c", "import socket,sys,time\nend=time.time()+3\nwhile time.time()<end:\n"
                  " s=socket.socket(); s.settimeout(0.02)\n if s.connect_ex(('10.2.0.2',25))==0: sys.exit(1)\n s.close()")
    p = start()
    ok(os.listdir("/sys/fs/bpf/ngfw") == ["v2"] and not talk(25) and talk(80), "an older map layout is replaced")
    ok(probe.wait() == 0, "a blocked port never opens during the replacement")
    policy([])
    return p


def latency():
    s = stats()
    counts = s["tier1_latency_us"]
    total, seen, p99 = sum(c for _, c in counts), 0, None
    for upper, c in counts:
        seen += c
        p99 = p99 or (upper if seen >= 0.99 * total else None)
    late = sum(c for upper, c in counts if upper > 2000)
    return p99, f"{total} decisions, p99 <= {p99} us, {late} over 2 ms"


def busy_hellos(sensor):
    """60 connections with two-packet hellos while every core they may use is busy. Everything
    is confined to 4 cores: loading all of them would measure how the host schedules the VM."""
    every, few = os.sched_getaffinity(0), set(range(4))
    for thread in os.listdir(f"/proc/{sensor.pid}/task"):
        os.sched_setaffinity(int(thread), few)
    os.sched_setaffinity(0, few)
    ctl("stats --reset")
    busy = [subprocess.Popen(["timeout", "20", "sh", "-c", "while :; do :; done"]) for _ in range(2 * len(few))]
    ports = [spawn("cli", "python3", "-c", TLS_CLIENT, "busy.example.com", "default", "1", "0").communicate()[0] for _ in range(60)]
    for b in busy:
        b.kill()
    os.sched_setaffinity(0, every)
    seen = flows()
    good = sum(p != "" and seen[6, int(p), 443].get("SNI_LEN") == 16 for p in ports)
    ok(good == 60, f"two-packet hellos on a fully loaded machine: {good} of 60 read")
    return latency()


def make_pki(tls):
    """Our CA with a server and a sensor certificate, and a stranger's CA with the same names."""
    sh(f"""mkdir -p {tls} {tls}/other
    printf 'subjectAltName=IP:10.1.0.2\nextendedKeyUsage=serverAuth' > {tls}/server.ext
    printf 'subjectAltName=URI:spiffe://ngfw/sensor/7d9f3a52-0000-4000-8000-000000000001\nextendedKeyUsage=clientAuth' > {tls}/sensor.ext
    for d in {tls} {tls}/other; do
      openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=test-ca -days 9 -keyout $d/ca.key -out $d/ca.pem
      for n in server sensor; do
        openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=$n -keyout $d/$n.key -out $d/$n.csr
        openssl x509 -req -in $d/$n.csr -CA $d/ca.pem -CAkey $d/ca.key -days 9 -extfile {tls}/$n.ext -out $d/$n.pem
      done
    done""")


def delivery(p):
    """The mTLS client, with the control plane on the LAN side."""
    global sequence
    tls, url = f"{WORK}/tls", "https://10.1.0.2:8443"
    make_pki(tls)
    os.makedirs(f"{WORK}/offers")
    requests = f"{WORK}/requests"
    open(requests, "w").close()

    def serve(cert="server", key="server", *modes):
        daemons.append(spawn("cli", "python3", "/src/dataplane/tests/control_plane.py", WORK, f"{tls}/{cert}.pem", f"{tls}/{key}.key", *modes))
        time.sleep(0.4)
        return daemons[-1]

    def seen(kind=None):
        rows = [json.loads(line) for line in open(requests)]
        return [e for r in rows for e in r.get("events", []) if e["kind"] == kind] if kind else rows

    def offer(command, damage=False):
        global sequence
        sequence += 1
        kind = "acl" if command[0] == "policy" else "model"
        sh(" ".join([f"{BIN}/fw-dev", command[0], f"{WORK}/keys", str(sequence), *command[1:], f"{WORK}/b"]))
        if damage:
            data = bytearray(open(f"{WORK}/b", "rb").read())
            data[tarfile.open(f"{WORK}/b").getmembers()[2].offset_data + 20] ^= 1
            open(f"{WORK}/b", "wb").write(data)
        os.rename(f"{WORK}/b", f"{WORK}/offers/{kind}-{sequence}")

    def rules(*rules):
        json.dump({"version": 1, "fail_closed": False, "thresholds": None, "rules": list(rules)}, open(f"{WORK}/p.json", "w"))
        return ["policy", f"{WORK}/p.json"]

    def again(*options):
        p.kill()
        p.wait()
        return start(*options)

    connected = lambda: stats()["control_plane"]["connected"]
    deny_in = {"id": "no-in", "action": "deny", "direction": "inbound"}
    deny_25 = {"id": "no-smtp", "action": "deny", "protocol": 6, "dst_ports": [25, 25]}
    online = ("--control-url", url, "--tls", tls)

    # A new sensor: no bundles, bootstrap policy.
    p.kill()
    p.wait()
    sh(f"{BIN}/sensord detach; rm {WORK}/state/acl.* {WORK}/state/model.*")
    server = serve()
    p = start(*online)
    ok(wait_for(connected), "a new sensor reaches a control plane on the LAN although inbound is denied")
    ok(not talk(8443, "srv", "10.1.0.2", 1), "nobody else gets through that exception")
    offered = time.time()
    offer(rules(deny_25, deny_in))
    ok(wait_for(lambda: stats()["policy_sequence"] == sequence), f"a policy arrives by long-poll ({time.time() - offered:.2f} s)")
    ok(not talk(25) and talk(80) and stats()["rules"][0]["hit_packets"] > 0, "it is enforced, and hits are counted for the right rule")
    ok(wait_for(lambda: seen("bundle_applied")), "the sensor reports it")
    first = seen()[0]
    ok(first["from"] == ["spiffe://ngfw/sensor/7d9f3a52-0000-4000-8000-000000000001"] and first["tls"] == "TLSv1.3",
       "the server knows the sensor by its certificate, over TLS 1.3")
    offer(["model", "4444", "8443"])
    ok(wait_for(lambda: stats()["model_sequence"] == sequence) and not talk(4444, rounds=20), "a model arrives and is enforced")
    talk(8443, rounds=5), talk(80, rounds=5)
    flows = lambda port: [f for r in seen() for f in r.get("flows", []) if f["dst_port"] == port and f["model"]]
    ok(wait_for(lambda: flows(4444) and flows(8443) and flows(80), 20), "flows are reported")
    f = flows(4444)[0]
    ok(all(x[1] == 4444 and x[0] == 6 for x in f["features"]) and f["features"][0][31] == 1, "with what the model saw, from the first packet on")
    ok((f["verdict"], f["ended"], f["src_ip"], f["dst_ip"], f["direction"]) == ("malicious", True, "10.1.0.2", "10.2.0.2", "outbound"), "a blocked one, with addresses and direction")
    ok(flows(8443)[0]["verdict"] == "suspicious" and flows(8443)[0]["model"] == stats()["model_sha256"], "a suspicious one, with the model that judged it")
    harmless = {}
    for f in flows(80):
        harmless.setdefault(f["uid"], []).append(f)
    f = next((r for r in harmless.values() if r[-1]["ended"]), [{}])
    ok(len(f) == 1 and f[0]["verdict"] == "benign" and f[0]["bytes_out"] > 500 and f[0]["age_s"] < 20, "a harmless one once, when it ended, with its final counts")

    # A compromised control plane.
    good = stats()
    offer(rules(), damage=True)
    ok(wait_for(lambda: seen("bundle_rejected")) and stats()["epoch"] == good["epoch"], "a tampered bundle is refused and reported")
    time.sleep(1)
    served = [r["sha256"] for r in seen() if "sha256" in r]
    ok(len(served) == len(set(served)) and connected(), "a refused bundle is not fetched again, and the connection stays up")
    offer(rules(deny_25))
    ok(wait_for(lambda: stats()["policy_sequence"] == sequence), "a good bundle after a bad one is applied")
    server.kill()
    server.wait()
    server = serve("server", "server", "stubborn")
    offer(rules(), damage=True)
    wait_for(lambda: len(seen("bundle_rejected")) == 2, 15)
    before = len(seen())
    time.sleep(5)
    ok(len(seen("bundle_rejected")) == 2 and len(seen()) - before < 8, f"a server that keeps offering it is backed off ({len(seen()) - before} requests in 5 s)")

    # Outage.
    server.kill()
    server.wait()
    os.remove(f"{WORK}/offers/acl-{sequence}")
    ok(wait_for(lambda: not connected()) and not talk(25) and talk(80), "control plane down: enforcement continues")
    offer(rules(deny_25, deny_in))
    server = serve()
    ok(wait_for(lambda: stats()["policy_sequence"] == sequence, 30), "it reconnects by itself and catches up")
    server.kill()
    server.wait()

    # Impostors. Each has something to offer and must not even see a request.
    offer(rules())
    for name, why, *args in (("a server from another CA", "invalid peer certificate", "other/server", "other/server"),
                             ("a sensor certificate used as a server", "certificate", "sensor", "sensor"),
                             ("a server without TLS 1.3", "ProtocolVersion", "server", "server", "tls12")):
        server = serve(*args)
        count = len(seen())
        p = again(*online)
        found = wait_for(lambda: why in (stats()["control_plane"]["error"] or ""))
        ok(found and len(seen()) == count, f"{name} is refused ({stats()['control_plane']['error']})")
        server.kill()
        server.wait()
    server = serve()
    sh(f"cp -r {tls} {WORK}/stranger; cp {tls}/other/sensor.* {WORK}/stranger/")
    count = len(seen())
    p = again("--control-url", url, "--tls", f"{WORK}/stranger")
    ok(wait_for(lambda: stats()["control_plane"]["error"]) and len(seen()) == count, "the server refuses a sensor from another CA")
    os.chmod(f"{WORK}/stranger/sensor.key", 0o644)
    p = again("--control-url", url, "--tls", f"{WORK}/stranger")
    ok(wait_for(lambda: "0600" in (stats()["control_plane"]["error"] or "")), "a private key others can read is refused")
    ok(not talk(25) and stats()["policy_sequence"] == sequence - 1, "none of this changed the policy")
    p = again(*online)
    ok(wait_for(lambda: stats()["policy_sequence"] == sequence) and talk(25), "the real control plane is accepted again")
    ok(int(open(f"{WORK}/state/clock").read()) > 1_700_000_000, "a good time is saved for devices without a clock")
    server.kill()
    return p


def log_has(text):
    return text in open(f"{WORK}/log").read()


def setup():
    os.makedirs(WORK)
    sh("mountpoint -q /sys/fs/bpf || mount -t bpf bpf /sys/fs/bpf")
    sh(f"{BIN}/fw-dev keygen {WORK}/keys")
    for ns, dev, net in (("cli", "lan0", 1), ("srv", "wan0", 2)):
        sh(f"""ip netns add {ns}
        ip link add {dev} type veth peer name e0 netns {ns}
        ip addr add 10.{net}.0.1/24 dev {dev}; ip -6 addr add fd0{net}::1/64 dev {dev} nodad; ip link set {dev} up
        ip -n {ns} addr add 10.{net}.0.2/24 dev e0; ip -n {ns} -6 addr add fd0{net}::2/64 dev e0 nodad
        ip -n {ns} link set e0 up; ip -n {ns} link set lo up
        ip -n {ns} route add default via 10.{net}.0.1; ip -n {ns} -6 route add default via fd0{net}::1""")
    sh("ip link add dpi0 type veth peer name dpi1; ip link set dpi0 up; ip link set dpi1 up")
    sh("sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1 kernel.bpf_stats_enabled=1")
    for ns, ports in (("srv", "80 25 4444 8443 5555 4567"), ("cli", "9000")):
        daemons.append(subprocess.Popen(["ip", "netns", "exec", ns, "python3", "-c", SERVER, *ports.split()]))
    daemons.append(subprocess.Popen(["ip", "netns", "exec", "srv", "python3", "-c", UDP_SERVER]))
    wait_for(lambda: talk(80, rounds=1) and talk(80, host="fd02::2", rounds=1) and udp("10.2.0.2", 7000, 9) == "9")


def main():
    setup()
    ok(talk(80) and talk(9000, "srv", "10.1.0.2"), "lab forwards in both directions without sensord")
    ok(talk(80, host="fd02::2") and talk(9000, "srv", "fd01::2"), "the same over IPv6")

    p = start()
    ok(talk(80), "bootstrap: outbound allowed")
    ok(not talk(9000, "srv", "10.1.0.2"), "bootstrap: inbound denied")
    ok(talk(80, host="fd02::2"), "bootstrap: IPv6 outbound allowed")
    ok(not talk(9000, "srv", "fd01::2"), "bootstrap: IPv6 inbound denied")
    for host in ("10.2.0.2", "fd02::2"):
        ok(udp(host, 7000, 100) == "100", f"UDP answer passes ({host})")
        ok(udp(host, 7000, 5000) == "5000", f"small question, fragmented answer ({host})")
        ok(udp(host, 7000, 9, 4000) == "9", f"fragmented question ({host})")
        ok(udp(host, 7001, 10) == "refused", f"ICMP error about our own flow passes ({host})")
    before = stats()
    inside("cli", RAW)
    ok(stats()["drop_malformed"] - before["drop_malformed"] == 2, "truncated segment and orphan fragment are dropped")
    ok(stats()["undecided"] > 0 and stats()["decisions"] == 0, "without a model, events get the baseline")

    policy([{"id": "no-smtp", "action": "deny", "protocol": 6, "dst_net": "10.2.0.0/16", "dst_ports": [25, 25]},
            {"id": "in-9000", "action": "allow", "direction": "inbound", "protocol": 6, "dst_ports": [9000, 9000]},
            {"id": "no-in", "action": "deny", "direction": "inbound"}])
    ok(not talk(25) and talk(80), "ACL blocks one port only")
    ok(talk(9000, "srv", "10.1.0.2"), "first match wins: inbound port allowed before the general deny")
    ok(talk(25, host="fd02::2"), "an IPv4 rule does not match IPv6")
    hits = {r["id"]: r["hit_packets"] for r in stats()["rules"]}
    ok(hits["no-smtp"] >= 1 and hits["in-9000"] >= 5, f"hit counters {hits}")

    sha = model(4444, 8443)
    sh(f"{BIN}/ngfwctl stats --reset --socket {WORK}/run/s.sock")
    before = int(open("/sys/class/net/dpi1/statistics/rx_packets").read())
    ok(talk(8443, rounds=30), "suspicious flow is not delayed or dropped")
    mirrored = int(open("/sys/class/net/dpi1/statistics/rx_packets").read()) - before
    ok(mirrored > 50, f"suspicious flow is mirrored to DPI in full ({mirrored} packets)")
    before += mirrored
    ok(talk(80, rounds=100), "benign flow passes")
    mirrored = int(open("/sys/class/net/dpi1/statistics/rx_packets").read()) - before
    ok(mirrored < 20, f"benign flow is mirrored only until decided ({mirrored} of about 200 packets)")
    ok(not talk(4444, rounds=20), "malicious flow is cut off")
    rows = [r.split(",") for r in ctl("flows").splitlines()[1:]]
    seen = {(r[4], r[5]) for r in rows}
    ok({("4444", "malicious"), ("8443", "suspicious"), ("80", "benign")} <= seen, "ngfwctl flows shows the verdicts")

    epoch = stats()["epoch"]
    policy([], thresholds={"model_sha256": sha, "escalate_q16": 10000, "drop_q16": 30000})
    ok(not talk(8443, rounds=20), "new thresholds turn escalate into drop without a new model")
    policy([])
    ok(stats()["epoch"] == epoch + 2 and talk(8443), "defaults return for new flows")

    now = stats()
    good = open(f"{WORK}/state/acl.current", "rb").read()
    sh(f"{BIN}/fw-dev policy {WORK}/keys {sequence + 1} {WORK}/p.json {WORK}/next")
    fresh = open(f"{WORK}/next", "rb").read()
    members = tarfile.open(f"{WORK}/next").getmembers()
    for member in (members[0], members[2]):  # manifest.json, payload.bin
        bad = bytearray(fresh)
        bad[member.offset_data + 20] ^= 1
        open(f"{WORK}/b", "wb").write(bad)
        deliver(f"{WORK}/b")
    open(f"{WORK}/b", "wb").write(good)
    deliver(f"{WORK}/b")
    after = stats()
    ok(after["epoch"] == now["epoch"] and log_has("replay") and log_has("does not match any pinned key")
       and log_has("payload does not match"),
       "tampered and replayed bundles are refused and change nothing")

    model(5555, 8443)
    ok(talk(4444) and not talk(5555, rounds=20), "model hot swap changes verdicts and lifts old blocks")

    # Crash: the kernel keeps enforcing.
    policy([{"id": "no-smtp", "action": "deny", "protocol": 6, "dst_ports": [25, 25]}])
    p.send_signal(signal.SIGKILL)
    p.wait()
    time.sleep(1.2)
    ok(not talk(25), "sensord killed: ACLs still enforced")
    ok(talk(80), "sensord killed: open zone lets new flows pass")

    # Takeover while traffic flows.
    ping = subprocess.Popen("ip netns exec cli ping -q -i 0.005 -c 500 10.2.0.2", shell=True, stdout=subprocess.PIPE, text=True)
    p = start()
    ok(" 0% packet loss" in ping.communicate()[0], "restart takes over without losing a packet")
    s = stats()
    ok(s["model_sequence"] > 0 and s["policy_sequence"] == sequence, "restart restores policy and model")
    ok(not talk(25) and not talk(5555, rounds=20), "restored policy and model are enforced")

    policy([{"id": "web", "action": "allow", "protocol": 6, "dst_ports": [80, 80]}], fail_closed=True)
    ok(talk(80) and talk(4444), "closed zone: allowed and benign flows pass while sensord runs")
    p.send_signal(signal.SIGSTOP)
    time.sleep(1.2)
    ok(talk(80) and not talk(4444), "closed zone, sensord hung: only explicit allow passes")
    p.send_signal(signal.SIGKILL)
    p.wait()
    ok(talk(80) and not talk(4444), "closed zone, sensord killed: only explicit allow passes")

    p = start()
    policy([])
    sh(f"{BIN}/ngfwctl stats --reset --socket {WORK}/run/s.sock")
    load = "import socket\nfor i in range(3000):\n s=socket.create_connection(('10.2.0.2',80));s.sendall(b'x');s.recv(9);s.close()"
    subprocess.run(["ip", "netns", "exec", "cli", "python3", "-c", load], check=True)
    time.sleep(0.3)
    s = stats()
    total, seen, p99 = sum(c for _, c in s["tier1_latency_us"]), 0, None
    for upper, c in s["tier1_latency_us"]:
        seen += c
        if p99 is None and seen >= 0.99 * total:
            p99 = upper
    ok(s["checkpoints"] >= 9000 and s["decisions"] == s["checkpoints"] and not s["events_lost"] + s["map_errors"],
       f"every checkpoint decided ({s['decisions']} of {s['checkpoints']})")
    print(f"info  3000 connections: Tier 1 p99 <= {p99} us, XDP mean {s['xdp_run_time_ns'] / max(1, s['xdp_run_cnt']):.0f} ns per packet")
    ok(p99 < 2000, "Tier 1 p99 under 2 ms in this lab")

    sh(f"{BIN}/ngfwctl stats --reset --socket {WORK}/run/s.sock")
    talk(80, rounds=20000)
    s = stats()
    print(f"info  one long benign flow: XDP mean {s['xdp_run_time_ns'] / max(1, s['xdp_run_cnt']):.0f} ns per packet")

    p = handshakes(p)
    p = delivery(p)
    p.terminate()
    p.wait()
    sh(f"{BIN}/sensord detach")
    ok(wait_for(lambda: talk(25)) and "xdp" not in sh("ip link show lan0"), "detach removes everything")


try:
    main()
finally:
    for d in daemons:
        d.kill()
    if failures:
        print(open(f"{WORK}/log").read()[-3000:])
print(f"\n{len(failures)} failed" if failures else "\nall passed")
sys.exit(bool(failures))
