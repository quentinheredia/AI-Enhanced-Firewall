# Run the stack on one host

Compose starts the parts that exist: `sensord`, `suricata`, `postgres`, `control-api`, `signer`, `alert-engine`, `dpi-worker` and `ml-worker`. `summarizer` is [optional](#ai-written-summaries). `modeld` is designed but not written.

You need a dedicated Linux router with kernel 6.6 or later, Docker with Compose, `ethtool`, and OpenSSL 3. `sensord` runs on CPUs 2 and 3 and Suricata on 4 to 7; on a smaller machine set `SENSOR_CPUS` and `DPI_CPUS`.

Run everything as root in this directory.

## 1. Prepare the host

Docker drops routed traffic unless `/etc/docker/daemon.json` contains `"ip-forward-no-drop": true`. Set it and reboot. Then:

```bash
LAN_IF=lan0 WAN_IF=wan0 ./host-setup.sh
```

**Run it again after every boot.** Until then `sensord` cannot start and **nothing is filtered**.

## 2. Settings, passwords and keys

`MGMT_IP` is the address on which other sensors reach the control plane.

<!-- setup: deploy/test/stack.py runs this block -->
```bash
cat > .env <<END
LAN_IF=lan0
WAN_IF=wan0
MGMT_IP=192.0.2.10
SIGNING_KEY_ID=rel-2026-a
END
umask 077
mkdir -p root-ca secrets models keys/api-tls keys/issuing-ca keys/sensor-tls keys/bundle-pub/release keys/bundle-pub/publisher
for name in pg_superuser api_db gateway_db signer_db alert_db dpi_db ml_db; do openssl rand -hex 32 > secrets/${name}_password; done
chgrp 999 secrets/*_password && chmod 640 secrets/*_password   # group of postgres in its container

P256="-newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes"
CA="-CA root-ca/ca.pem -CAkey root-ca/root.key"
openssl req -x509 $P256 -subj "/CN=NGFW root" -days 3650 -addext keyUsage=critical,keyCertSign,cRLSign -keyout root-ca/root.key -out root-ca/ca.pem
openssl req -x509 $P256 -subj "/CN=NGFW issuing" -days 1825 $CA -addext basicConstraints=critical,CA:TRUE,pathlen:0 -addext keyUsage=critical,keyCertSign,cRLSign -keyout secrets/issuing_ca_key -out keys/issuing-ca/issuing.pem
openssl req -x509 $P256 -subj "/CN=control-api" -days 365 $CA -addext basicConstraints=critical,CA:FALSE -addext extendedKeyUsage=serverAuth -addext subjectAltName=IP:127.0.0.1,IP:192.0.2.10 -keyout secrets/api_tls_key -out keys/api-tls/server.pem
cp root-ca/ca.pem keys/api-tls/
cp root-ca/ca.pem keys/sensor-tls/

cat > secrets/alert_destinations <<END
smtp: { host: mail.example, port: 465, tls: implicit, user: ngfw, password: change-me, from: "NGFW alerts <ngfw@mail.example>" }
targets:
  soc-oncall-mail: you@mail.example
  sec-lead-mail: you@mail.example
END

docker compose build
docker run --rm --network none -v "$PWD/root-ca:/out" ngfw/signer:dev keygen --key-id rel-2026-a /out
mv root-ca/rel-2026-a.secret secrets/bundle_signing_key
mv root-ca/rel-2026-a.pub keys/bundle-pub/release/
docker run --rm --network none -v "$PWD/root-ca:/out" ngfw/signer:dev keygen --key-id ml-worker /out
mv root-ca/ml-worker.secret secrets/ml_worker_key
mv root-ca/ml-worker.pub keys/bundle-pub/publisher/
```

**Edit `secrets/alert_destinations`:** it says where alerts go. [Slack and Teams](../controlplane/README.md#alerts) work too.

Move `root-ca/` to a machine that stays offline, with a copy of `secrets/bundle_signing_key`. **Whoever has the signing key controls every sensor.** What the keys are for: [control plane](../controlplane/README.md#certificates).

## 3. Start

The control plane first, then the sensor with a one-time token:

<!-- start: deploy/test/stack.py runs this block -->
```bash
docker compose up -d --wait postgres control-api signer
docker compose run --rm -T admin token --name gateway --arch "$(uname -m)" --backend ebpf --by "$USER" > keys/sensor-tls/token
docker compose run --rm --no-deps sensord enroll --control-url https://127.0.0.1:8443 --token-file /etc/ngfw/tls/token
rm keys/sensor-tls/token
docker compose up -d --wait
```

Check that alerts reach you:

```bash
docker compose run --rm alert-engine test --rules /etc/ngfw/rules.yaml --destinations /run/secrets/alert_destinations
```

## Operate

| Task | How |
|---|---|
| Change rules, release models | [Control plane](../controlplane/README.md#change-the-policy). SQL: `docker compose exec postgres psql -U postgres ngfw`. Model files go to `models/`, their authors' public keys to `keys/bundle-pub/publisher/` |
| See what the sensor does | `docker compose exec sensord ngfwctl stats --json` |
| See and take alerts | `docker compose run --rm admin alerts`, then `docker compose run --rm admin ack --by YOU ID` |
| Suricata rules | Put `*.rules` files in `suricata/rules/`, then `docker compose restart suricata`. **None are included, and without them no threat is found in payloads.** Which of them [cause an alert](../controlplane/README.md#deep-packet-inspection) depends on their severity. With a Tier 1 model active, Suricata sees connections in full only if the model finds them suspicious; of the others it sees the first packets |
| Suspicious flows | `ngfw.suspicious_events`; what Suricata found is in `dpi_findings`. Its own files are in the volume `eve` for a day |
| Alerts from Wazuh | [Set up Wazuh](../controlplane/README.md#wazuh). Token: `docker compose run --rm -T admin wazuh-token --name wazuh-1 --by YOU`. Address: `https://MGMT_IP:8443/v1/webhooks/wazuh`, CA: `keys/api-tls/ca.pem`. `WAZUH_LEVEL` in `.env` sets the level |
| Review blocks, for `MOD-001` | [How it works](../controlplane/README.md#model-quality). `docker compose run --rm admin cover --by YOU 192.168.1.0/24` once, then regularly `admin review` and `admin label`. `REVIEW_SAMPLE` in `.env` sets how many per hour |
| Train a model on your own flows | [How it works](../controlplane/README.md#train-a-model). `docker compose run --rm admin train --by YOU`, then `admin models`. `SHADOW_DAYS`, `SHADOW_FLOWS`, `SHADOW_MALICIOUS` and `SHADOW_DISAGREEMENT` in `.env` set what a candidate must show |
| Another sensor name than `gateway` | Set `SENSOR_NAME` in `.env`, so that `dpi-worker` finds it |
| Stop filtering | `docker compose stop sensord` is **not** enough, the kernel goes on: then also `docker compose run --rm --no-deps sensord detach` |

## AI-written summaries

Off by default, because **they send data about your network to Anthropic**. With them, alerts about connections (`DET-*`) say in plain words what happened and what to check. Whether there is an alert, how severe it is and who gets it never depends on them.

| | |
|---|---|
| Sent | Rule, severity, times, ports, byte counts, verdicts, and the names of Suricata and Wazuh rules. At most ten connections per alert |
| Never sent | IP addresses, domains, names of sensors and computers, packets, your notes. The model sees `HOST_1`, `REMOTE_1` and `DOMAIN_1` instead. **Other names inside a Wazuh rule text, such as user names, are not recognised and are sent** |
| Cost | About $0.04 per summary with Claude Opus 5.6, and at most 400 a day (`summaries` in [rules.yaml](../agent/rules.yaml)), so about $17 a day, or $37 if every text had full length |
| Retention | Claude Opus 5.6 needs an organization with 30-day data retention. With zero data retention, set `SUMMARY_MODEL=claude-opus-5-5` in `.env` |

Create an API key in the [Claude Console](https://platform.claude.com/), and set a spending limit there. Put the key into `secrets/llm_api_key`, mode 0600:

```bash
(umask 077 && cat > secrets/llm_api_key)   # paste the key, then Enter and Ctrl-D
```

Then turn the summaries on. The last command writes one about a made-up alert:

<!-- summaries: deploy/test/stack.py runs this block -->
```bash
echo COMPOSE_PROFILES=ai >> .env
docker compose up -d --wait
docker compose run --rm -T summarizer test --key-file /run/secrets/llm_api_key
```

To turn them off, run `docker compose stop summarizer` and remove `COMPOSE_PROFILES=ai`. What was asked and why a text was not used is in `alerting.summaries`. [How it works](../docs/05-reporting-agent.md).

## Test

```bash
./test/run.sh
```

Runs this page's commands and then real traffic through the whole stack, in a Docker host of its own inside a privileged container. Nothing on your machine's Docker is touched except the images `ngfw/*:dev` and `ngfw-stack-test`, and the volume `ngfw-stack-test`.
