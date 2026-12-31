# Control plane

| Program | Task |
|---|---|
| `signer` | Turns the `acls` table and activated models into signed bundles, and issues sensor certificates. The only holder of both keys; needs no network |
| `alert-engine` | Evaluates [rules.yaml](../agent/rules.yaml) and tells people by mail, Slack and Teams |
| `dpi-worker` | Reads what Suricata found and connects it with the flows that sensors report. Needs no network |
| `ml-worker` | Measures the quality of the active model from labels, and picks blocked flows for people to review. Trains new models on request. Needs no network |
| `control-api` | Delivers the bundles to sensors and stores the events and flows they report, over mutual TLS 1.3. Takes alerts from Wazuh |

`control-api serve` has no signing key and a database role that cannot write rules or models. Whoever takes it over can withhold bundles, but not change a sensor's policy.

## Set up

1. **Database:** apply `db/schema.sql`, `db/alerting.sql`, `db/model_harness.sql`, `db/signing.sql`, `db/enrolment.sql`, `db/alert_engine.sql`, `db/telemetry.sql`, `db/wazuh.sql`, `db/ml.sql`, `db/training.sql` and `db/summaries.sql`, in this order, to an empty PostgreSQL 16 or later. Give `ngfw_api`, `ngfw_gateway`, `ngfw_signer`, `ngfw_alert`, `ngfw_dpi` and `ngfw_ml` passwords. For a database created earlier, add `announce_bundle()` and its trigger from `db/schema.sql`, then apply those of the last eight files that are missing. **Apply `db/training.sql` before you start the new `control-api`,** or it stores no features.
2. **Certificate authority and server certificate:** see [Certificates](#certificates).
3. **Make the signing key.** Copy `rel-2026-a.pub` to `<keys>/release/` on every sensor. Back up `rel-2026-a.secret` offline: whoever has it controls every sensor.

```bash
signer keygen --key-id rel-2026-a keys/
```

4. **Run the signer**, on a machine that sensors cannot reach. `--publishers` holds the public keys of model authors, `--models` the `.fwmodel` files:

```bash
signer run --key rel-2026-a.secret --key-id rel-2026-a --publishers publisher/ --models models/ --ca-cert issuing.pem --ca-key issuing.key
```

5. **Run control-api:**

```bash
control-api serve --cert server.pem --key server.key --client-ca ca.pem --listen 0.0.0.0:8443
```

All commands read `DATABASE_URL`, such as `postgresql://ngfw_gateway@postgres/ngfw`, and optionally the password from `DATABASE_PASSWORD_FILE`. Roles: `ngfw_gateway` for `serve`, `ngfw_api` for the commands of people, `ngfw_alert` for `alert-engine`, `ngfw_signer` for `signer` and `publish`. The database connection is not encrypted, so keep it on one host or an internal network.

6. **Enrol the sensors**, as described next.

## Certificates

Make the root on a machine that stays offline, and from it the issuing certificate for the signer and the server certificate for control-api. Use OpenSSL 3; the `openssl` that ships with macOS makes certificates that are refused.

```bash
P256="-newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes"
openssl req -x509 $P256 -subj "/CN=NGFW root" -days 3650 -addext keyUsage=critical,keyCertSign,cRLSign -keyout root.key -out ca.pem
openssl req -x509 $P256 -subj "/CN=NGFW issuing" -days 1825 -CA ca.pem -CAkey root.key -addext basicConstraints=critical,CA:TRUE,pathlen:0 -addext keyUsage=critical,keyCertSign,cRLSign -keyout issuing.key -out issuing.pem
openssl req -x509 $P256 -subj "/CN=control-api" -days 365 -CA ca.pem -CAkey root.key -addext basicConstraints=critical,CA:FALSE -addext extendedKeyUsage=serverAuth -addext subjectAltName=DNS:control.example,IP:192.0.2.10 -keyout server.key -out server.pem
```

`ca.pem` goes to control-api (`--client-ca`) and to every sensor; it is what a new sensor recognises the control plane by. `root.key` stays offline.

**Enrol a sensor.** On the control plane, make a token. It works once, for 15 minutes:

```bash
control-api token --name branch-1 --arch aarch64 --backend ebpf --group default --by jane
```

On the sensor, with `ca.pem` in `/etc/ngfw/tls` and the token in a file:

```bash
sensord enroll --control-url https://control.example:8443 --token-file token
```

* The sensor makes its own key, which never leaves it. The token is not sent either, only a proof of it.
* Certificates last 30 days. `sensord` renews them from day 20, with a new key. If that keeps failing, alert rule `SYS-005` fires 5 days before the end.
* If a certificate expired or was lost, make a new token with the **same name**. The old certificate then ends.
* The issuing certificate and the server certificate are not renewed automatically. Sensor certificates never outlive the issuing one.
* Without `--ca-cert`, the signer issues nothing. You can then make sensor certificates by hand (usage `clientAuth`, exactly one URI name `spiffe://ngfw/sensor/<uuid>`) and add them with `register`:

```bash
control-api register --name branch-1 --arch aarch64 --backend ebpf --group default sensor.pem
```

## Change the policy

Change the tables; sensors follow in about half a second.

```sql
INSERT INTO ngfw.acls (name, priority, action, direction, protocol, dst_ports, created_by, updated_by)
VALUES ('no-smtp', 100, 'deny', 'outbound', 6, '[25,26)', 'jane', 'jane');
```

* The lowest `priority` number is checked first. `expires_at` removes a rule by itself, but a sensor that is offline then keeps it until it reconnects.
* **Inbound is denied by default:** the signer adds a last rule that denies inbound connections. Rules that allow some come before it. To turn it off, or to close the zone, use `ngfw.group_settings` (`deny_inbound`, `fail_closed`).
* A group has at most 1,023 rules, including the default one. Direction `lateral` is not supported by sensors.
* **Look at `ngfw.signing_errors` after a change.** One rule that cannot be signed holds back the whole policy of its group, because leaving it out could open what it was meant to close. The last policy stays in force.

## Release a model

1. Put the `.fwmodel` file in the model directory. Register it in `model_versions` with `artifact_path`, the `artifact_sha256` of its `model.fwt`, and its complete `manifest`.
2. Approve it: `status`, `approved_by` and `approved_at`. The signer checks the file like a sensor would and signs the approval.
3. `SELECT ngfw.activate_model('<id>', 'jane')` releases it to the whole group. `ngfw.rollback_model()` releases the previous one again.

A file that no longer matches the approved manifest is refused.

## Alerts

`alert-engine` checks the rules in [rules.yaml](../agent/rules.yaml) every 15 s. Who hears of what is described in the [design](../docs/05-reporting-agent.md#routing). Its database role reads redacted views and cannot change the firewall.

Addresses and passwords are in a separate file with mode 0600. Leave out what you do not use; a missing channel is replaced by another one of the same person. The names are those in `rules.yaml`:

```yaml
smtp: { host: mail.example, port: 465, tls: implicit, user: ngfw, password: "...", from: "NGFW alerts <ngfw@mail.example>" }
slack: { token: xoxb-... }          # a bot with the scope chat:write, invited to the channel
targets:
  soc-oncall: C0123456789           # Slack channel ID
  soc-oncall-mail: oncall@mail.example
  sec-lead: https://...             # Teams: URL of a "Workflows" webhook
  sec-lead-mail: lead@mail.example
```

`tls` is `implicit` (port 465), `starttls` (port 587) or `none`, which refuses passwords. For servers with a private CA, pass a PEM file with `--ca`.

```bash
alert-engine test --rules agent/rules.yaml --destinations destinations.yaml
alert-engine run --rules agent/rules.yaml --destinations destinations.yaml
control-api alerts
control-api ack --by jane 7d9f1c52
```

* `test` sends a message to every destination. `run` refuses to start if a rule does not fit the database.
* **Take an alert with `ack`**, using the ID in the message. Otherwise the lead is told after 15 minutes (critical) or an hour (high), and reminders follow while the problem lasts.
* **The daily digest comes even if nothing happened.** If it is missing, alerting is broken: nothing else reports a stopped engine or database.
* Alerts resolve by themselves after some hours without a new event. Nobody is told that a problem has ended.
* Messages contain internal addresses and sensor names, which Slack, Teams and your mail provider can then read.
* With `--summarizer SOCKET`, [AI-written texts](../deploy/README.md#ai-written-summaries) for alerts about flows are used if `summarizer run` listens there. Critical alerts never wait for them, others at most 30 s.
* A crash during delivery can produce one duplicate, with the same message number.

**Which rules can fire today:** `SYS-001` (bundle rejected), `SYS-002` (model stopped by its circuit breaker), `SYS-003` (sensor silent), `SYS-004` (DPI not inspecting), `SYS-005` (certificate expiring), and `SYS-000`, which reports a rule that fails. Of the detections:

| Rule | Needs |
|---|---|
| `DET-001`: DPI found a threat that Tier 1 had not blocked | Suricata rules. No model |
| `DET-003`: many blocked connections from one host | An active model. Connections refused by an ACL do not count |
| `DET-004`: suspicious connection for over an hour | An active model |
| `DET-002`: endpoint alert on a flow that Tier 1 called benign | An active model, and [Wazuh](#wazuh) |

`MOD-001`, a model that blocks too much, needs an active model and [reviews by people](#model-quality). `MOD-002` counts suspicious events that nobody has triaged; for that there is only SQL so far.

## Wazuh

`DET-002` needs alerts from a Wazuh 4 manager. Other products are not supported.

1. On the control plane, make a token. It is valid until you replace it, by running this again, or revoke it:

```bash
control-api wazuh-token --name wazuh-1 --by jane
```

2. On the Wazuh manager, put the token into `/var/ossec/etc/ngfw-token` and the control plane's `ca.pem` into `/var/ossec/etc/ngfw-ca.pem`. Copy [custom-ngfw](../deploy/wazuh/custom-ngfw) to `/var/ossec/integrations/`, then:

```bash
cd /var/ossec && chown root:wazuh etc/ngfw-token etc/ngfw-ca.pem integrations/custom-ngfw && chmod 640 etc/ngfw-token etc/ngfw-ca.pem && chmod 750 integrations/custom-ngfw
```

3. Check the connection and the token:

```bash
/var/ossec/integrations/custom-ngfw test "" https://control.example:8443/v1/webhooks/wazuh
```

4. Add this to `/var/ossec/etc/ossec.conf` and restart the manager:

```xml
<integration>
  <name>custom-ngfw</name>
  <hook_url>https://control.example:8443/v1/webhooks/wazuh</hook_url>
  <level>12</level>
  <alert_format>json</alert_format>
</integration>
```

**Few of Wazuh's own rules lead to `DET-002`.** An alert must be of level 12 or higher, and name both addresses, both ports and the protocol. Most network rules have a lower level, so raise those you trust with a rule of your own. This one is for Sysmon on Windows and your own list of bad addresses:

```xml
<group name="ngfw,">
  <rule id="100200" level="12">
    <if_group>sysmon_event3</if_group>
    <list field="win.eventdata.destinationIp" lookup="address_match_key">etc/lists/bad-addresses</list>
    <description>Connection to a known bad address $(win.eventdata.destinationIp)</description>
  </rule>
</group>
```

The list needs lines such as `203.0.113.7:`, and `<list>etc/lists/bad-addresses</list>` under `<ruleset>` in `ossec.conf`.

| Alert | What happens |
|---|---|
| Level 12 or higher, addresses, ports and protocol fit a flow | The flow is labelled malicious; `DET-002` fires if Tier 1 had called it benign |
| Lower level | Stored without a label. `--wazuh-level` changes the limit |
| Only the addresses fit, as with failed logins | Stored for review (`match_quality = 'host_remote'` in `ngfw.edr_siem_correlations`); nobody is told |
| No second address, as with most file and process alerts | Accepted, but not stored |

* It understands the fields of Sysmon (event 3), Windows event 5156, Suricata, and Wazuh's own `srcip`, `srcport`, `dstip`, `dstport` and `protocol`.
* **Wazuh and the sensor must see the same addresses.** Behind another NAT nothing matches. Clocks may differ by up to 5 minutes.
* Sensors report harmless flows after about 10 s, so `DET-002` usually takes 15 to 40 s. An alert waits up to an hour for its flow.
* **Guard the token:** whoever has it can raise false alarms and wrongly label flows, which later training would use. It cannot change rules or read anything. To revoke it: `UPDATE ngfw.wazuh_tokens SET revoked_at = now() WHERE name = '...'`.
* Only the rule, the endpoint's name, the program and the connection are stored; the full log stays in Wazuh.
* If control-api is unreachable, the script tries for about 20 to 45 s, then the alert is lost here and Wazuh notes an error in `ossec.log`. Other integrations wait meanwhile.

## Model quality

`MOD-001` fires if the model blocks more than 0.02% of the harmless flows. No program can tell whether a block was right, because a blocked flow never reaches its target. So people review a random sample, and the rest is estimated from it.

```bash
ml-worker run
```

1. **Declare which networks have endpoint agents** such as Wazuh's. Only flows of these hosts count, from then on; without this there are no metrics at all. `uncover` ends it:

```bash
control-api cover --by jane 192.168.1.0/24
```

2. **Review the sample every day.** For each hour, `ml-worker` picks up to 5 blocked flows; `--sample` changes that:

```bash
control-api review
control-api label --by jane --as harmless 7d9f1c52,0a1b2c3d
```

`--as` is `malicious`, `harmless` or `unknown`. A later opinion replaces an earlier one.

* **`MOD-001` needs at least 30 reviews of one day's flows**, not counting `unknown`. With 5 per hour, blocks must occur in 6 or more hours of that day. With fewer reviews it stays silent, **which does not mean that the model is good.**
* **It comes 3 to 4 days late.** Metrics are computed 73 hours after an hour begins, because labels arrive late. For a sudden flood of blocks, watch `DET-003`.
* **Review all that is listed, not just the easy ones**, or the estimate is wrong. Labels that arrive after 4 days still correct the metrics, but not the alert.
* Harmless flows of declared hosts count as right if nobody reports them within 72 hours. So declare only hosts whose agent really runs.
* The metrics are in `ngfw.classification_metrics`, by hour; `agent.v_metrics_24h` has the latest complete day.
* If `ml-worker` stops for more than 3 days, the hours in between have no sample. Neither have hours that a sensor reports more than 15 minutes late. Nothing reports that it has stopped.
* To go back to the previous model: `SELECT ngfw.rollback_model('default', 'jane', 'blocks too much')`.

## Train a model

Sensors report what the model saw at each decision about a flow: 32 numbers such as port, packet sizes, timing and TLS properties. `ml-worker` learns from these numbers and the labels. **It trains only when a person asks, and only a person can approve the result.**

```bash
signer keygen --key-id ml-worker keys/
ml-worker run --key ml-worker.secret --key-id ml-worker --models models/
control-api train --by jane
control-api models
```

Give `ml-worker.pub` to the signer (`--publishers`) and to every sensor (`publisher/`), and restart them. `--models` is the signer's model directory.

**What it learns from:**

* *Malicious:* flows labelled by Suricata, Wazuh or people.
* *Harmless:* flows labelled so, and flows of [declared hosts](#model-quality) that passed and that nobody reported within 72 hours. **Without `control-api cover` there are none.** Of each hour, 1,000 random ones are kept.
* Blocked flows without a label are never used, or the model would learn from its own opinion.
* This also works before there is a model. The data stays for 90 days and contains no addresses.

**What happens:**

1. **Training** on the older days. The latest days are held back as a test. It needs at least 1,000 harmless flows on each side, 50 malicious ones for training and 20 for the test, on different days.
2. **Test.** The model must find 90% of the malicious flows, and no fewer than the active model. The thresholds are chosen so that it suspects about 1% of the harmless flows.
3. **Blocking has to be proven safe:** at most 1 in 10,000 harmless flows, with 95% certainty. That takes 30,000 harmless flows in the test. **With fewer, the model only suspects and never blocks.**
4. **Comparison** with the active model on live flows, without effect on them: 7 days, 1 million flows, 200 malicious ones, at most 2% judged differently. The first model of a group skips this, because there is nothing to compare it with.
5. **Approval** by a person, as under [Release a model](#release-a-model), steps 2 and 3. The file is already registered.

`control-api models` shows the results and what a candidate still waits for. A new candidate replaces the last one that was not approved. If the active model changes during the comparison, the candidate is rejected.

* **A small network may never reach these numbers.** `--shadow-days`, `--shadow-flows`, `--shadow-malicious` and `--shadow-disagreement` change them; the values used are stored with the model. Lower numbers prove less.
* One training uses at most 400,000 flows, labelled ones first. That took 20 s and 850 MB on an Apple M2 Pro.
* A better model than a bad one judges many flows differently. Then raise `--shadow-disagreement`.
* **The model is only as good as the labels.** It learns what Suricata's rules and your endpoint agents already find, and may recognise it earlier or in encrypted flows. Whoever can forge labels can mislead it.
* The test cannot see harmless flows that the active model blocked and nobody reviewed.

## Deep packet inspection

```bash
dpi-worker run --sensor gateway --eve /var/log/suricata
```

`--sensor` names the sensor whose traffic Suricata sees; both must run on the same machine. In [suricata.yaml](../deploy/suricata/suricata.yaml), the file names, `alert`, `flow` and `stats` matter.

* **Only Suricata rules of severity 1 count as proof**, for example `classtype:trojan-activity` or `priority:1`. A rule with neither has severity 3. Others only add information to flows that are already suspicious. `--malicious-severity 2` includes the next level.
* An event in `ngfw.suspicious_events` ends as `malicious`; `clean` (all of it was readable, and no rule matched); `inconclusive` (encrypted, too long, or no rules loaded); or `shed` (DPI was not working).
* A match on a flow that no sensor reports is stored after 20 s without Tier 1's opinion. It is never dropped.
* **`SYS-004`** fires when Suricata loses 5% of its packets, or shows no sign of life for 2 minutes. Loading many rules can take that long; `--down-after` changes it. If `dpi-worker` itself stops, nothing reports that.
* `dpi-worker` deletes Suricata's files after a day, or earlier beyond 2 GB, but never one it has not read. **While it is stopped, they pile up.**
* It remembers its place in the database, so a restart loses nothing and stores nothing twice.

## Change the signing key

1. Make a new key, and add its `.pub` to every sensor. Restart `sensord` there; enforcement continues meanwhile.
2. Restart the signer with the new key. It signs every policy and active model again.
3. Remove the old `.pub` from the sensors.

## Publish a bundle by hand

```bash
control-api publish --keys release-keys/ --by "Jane Doe" policy.bundle
```

For a bundle that was signed elsewhere, if you run no signer: a running signer replaces a policy that differs from its tables. `publish` refuses a bad signature, an old sequence, a policy that does not parse, and a model whose artifact is not approved.

## Operate

| Task | How |
|---|---|
| Replace a certificate | Make a `token` with the same name and enrol again |
| See when certificates expire | `cert_expires_at` in `ngfw.sensors`; empty for sensors registered before `db/enrolment.sql` |
| Revoke a sensor | `UPDATE ngfw.sensors SET revoked_at = now() WHERE name = '...'`. It keeps enforcing its last bundles |
| See what sensors enforce | `acl_sequence`, `model_sequence` and `last_seen_at` in `ngfw.sensors` |
| See rejected bundles | `ngfw.sensor_events` |
| See changes that are not in force | `ngfw.signing_errors` |
| See who changed a policy | `requested_by` in `ngfw.signed_bundles`; details in `ngfw.acl_audit` |
| Change the server certificate | Replace the files and restart; sensors reconnect by themselves |

## Behaviour to know about

* The protocol is described under [bundle delivery](../dataplane/README.md#bundle-delivery).
* A sensor gets only the newest bundle of each kind for its group. If it refused that one, it gets the one before, if that is still newer than its own.
* The signer checks everything again every 30 s, and whenever a rule expires. Sequence numbers start from the time, so they keep rising after a database restore.
* Old bundles are never deleted from `signed_bundles`.
* Shadow bundles are never made or sent, because `sensord` cannot use them. Candidates are compared in `ml-worker` instead.
* Each certificate has one live connection; a new one closes the old. Connections end after 12 hours so that certificate expiry takes effect.
* Clients without a certificate can only enrol or, with a token, deliver Wazuh alerts: at most 32 at a time, for at most 60 s each. A sensor can ask for 5 certificates per hour, a token for 20.
* Limits: 256 handshakes at a time, 100 events per request, 600 events and 3 million flows per sensor and hour, 6,000 alerts per Wazuh token and hour (kept in memory, so a restart resets it). Whatever exceeds them is lost.
* **Flows:** every connection gets a row in `flow_decisions`, about 700 bytes with its features, kept for 7 days. `active_connections` holds the open ones.
* While PostgreSQL is down, sensors get 503 and retry. Their enforcement is not affected.

## Test

```bash
cargo test && ./run-linux.sh
```

`run-linux.sh` runs the SQL tests, all programs, PostgreSQL, stand-ins for the Claude API, Slack, Teams and a mail server, and a real `sensord` in a privileged container with its own network.

## Not built yet

Canary releases, training on data from outside such as recorded attacks, webhooks for products other than Wazuh, and the dashboard API. Of DPI: blocking a flow, storing its packets, and mirroring less when Suricata cannot keep up.
