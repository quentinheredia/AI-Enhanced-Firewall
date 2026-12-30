# Control plane

| Program | Task |
|---|---|
| `signer` | Turns the `acls` table and activated models into signed bundles, and issues sensor certificates. The only holder of both keys; needs no network |
| `control-api` | Delivers the bundles to sensors and stores the events they report, over mutual TLS 1.3 |

`control-api serve` has no signing key and a database role that cannot write rules or models. Whoever takes it over can withhold bundles, but not change a sensor's policy.

## Set up

1. **Database:** apply `db/schema.sql`, `db/alerting.sql`, `db/model_harness.sql`, `db/signing.sql` and `db/enrolment.sql`, in this order, to an empty PostgreSQL 16 or later. Give `ngfw_api`, `ngfw_gateway` and `ngfw_signer` passwords. For a database created earlier, add `announce_bundle()` and its trigger from `db/schema.sql`, then apply `db/signing.sql` and `db/enrolment.sql`.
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

All commands read `DATABASE_URL`, such as `postgresql://ngfw_gateway@postgres/ngfw`, and optionally the password from `DATABASE_PASSWORD_FILE`. Roles: `ngfw_gateway` for `serve`, `ngfw_api` for `register` and `token`, `ngfw_signer` for `signer` and `publish`. The database connection is not encrypted, so keep it on one host or an internal network.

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
* Shadow bundles are never made or sent, because `sensord` cannot use them yet.
* Each certificate has one live connection; a new one closes the old. Connections end after 12 hours so that certificate expiry takes effect.
* Clients without a certificate can only enrol: at most 32 at a time, for at most 60 s each. A sensor can ask for 5 certificates per hour, a token for 20.
* Limits: 256 handshakes at a time, 100 events per request, 600 events per sensor and hour (kept in memory, so a restart resets it). Further events that hour are lost.
* While PostgreSQL is down, sensors get 503 and retry. Their enforcement is not affected.

## Test

```bash
cargo test && ./run-linux.sh
```

`run-linux.sh` runs the SQL tests, both programs, PostgreSQL and a real `sensord` in a privileged container with its own network.

## Not built yet

Shadow and canary releases, telemetry, DPI flow verdicts, webhooks, and the dashboard API.
