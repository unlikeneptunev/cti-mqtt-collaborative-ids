# Collaborative Intrusion Detection over MQTT

Three branch servers detect SSH brute force locally, report to a central CTI server over MQTT, and block the same attacker across the whole network. Built and tested in a GNS3 simulation as an individual project in the ICN lab internship at University of Brawijaya.

Everything here runs inside a simulation. It is a study project, not production software.

## Problem

A company has a head office (HQ) and two branches, each with an internal server managed over SSH. When the HQ server is hit by repeated SSH logins from one IP, the branch servers never find out, so the same IP is free to start guessing passwords on them. Every server defends alone.

## How it works

Each server runs a detection agent that reads the `sshd` log. Five failed logins from one IP inside 60 seconds raise an alert. The agent blocks the IP locally, then publishes a report to the broker. A validator on the CTI server checks the report and republishes the accepted ones, and every agent applies the block to its own firewall.

```
attacker -> Server-A  : failed SSH logins
Server-A              : detect, block locally, publish cti/raw/agent-a
CTI-Server            : check source, format, allowlist, duplicate
CTI-Server            : publish cti/validated
Server-B, Server-C    : apply block (nftables set with timeout)
Server-A              : skip, already blocked
```

Topics follow the direction of data. Agents write to `cti/raw/<account>`, only the `cti` account writes to `cti/validated`, and the monitoring account reads everything. Broker ACLs enforce this.

## Design decisions

- **MQTT over HTTP.** A block order must reach every site at once. Polling gives an attacker the whole poll interval, and webhooks need an inbound port on every branch behind NAT. With MQTT each agent holds one outbound connection and is pushed the event.
- **Topic suffix as identity.** The broker does not tell a subscriber who published, and the `origin` field is only a claim. The ACL binds each account to one raw topic, so the validator trusts the topic suffix and requires `origin` to match.
- **The validator republishes a clean message.** Only the six known fields are rebuilt, so extra fields an attacker adds never spread.
- **Reject with TCP reset, port 22 only.** The attacker sees an immediate `Connection refused`. MQTT and other services keep working.
- **nftables set with timeout.** The kernel removes each element when its TTL ends, so blocks expire without cleanup code.
- **JSONL logs.** Every pipeline stage appends one timestamped line, and a corrupted line does not damage the rest.

## Repository layout

```
server/    agent.py (detection and applier), fw.nft, start.sh
cti/       validator.py, allowlist.txt, mosquitto.conf, acl, start.sh
monitor/   monitor.py, start.sh
client/    bf.sh (brute force test), typo.sh (normal user with typos)
inet/      start.sh for the simulated internet node
demo.sh    runs the whole flow in seven stages from the host
```

## Message format

```json
{"id":"agent-a-1763000000-1","origin":"agent-a","type":"ssh_bruteforce","src_ip":"10.10.31.11","ts":1763000000.123,"ttl":120}
```

`ttl` is 10 to 3600 seconds, `ts` must be within 300 seconds of the validator clock, and payloads over 512 bytes are rejected.

## Validation

Nine scenarios, each with the expected result written before running it: local detection and block, validation, distribution, SSH refused at the other servers, normal users raising no alert, malformed messages, unauthorized senders, infrastructure addresses on the allowlist, and block expiry. All nine passed.

In one observed event the blocks landed 45.8 ms (Server-B) and 89.6 ms (Server-C) after detection. This was measured on one host with a shared clock, so it shows the pipeline is fast, not how it behaves over a real WAN.

## Running it

The topology (15 nodes: three Cisco 3725 routers, three IOU L2 switches, nine Alpine Docker nodes, one internet simulator) was built in GNS3 on Linux. Cisco and IOU images are licensed and are not included.

Each node needs a `lab.conf` in `/opt/icn`:

```
NAME=agent-a
BROKER=10.10.10.20
TTL=120
PASSWORD=<MQTT_PASSWORD>
```

`NAME` is `agent-a`, `agent-b` or `agent-c` on the servers, `cti` on the CTI server and `monitor` on the monitoring server. Create the accounts with `mosquitto_passwd -b /opt/icn/passwd <account> <password>`.

The server and client scripts read the test account password from `SSH_PASS`. In GNS3 set it in the Environment field of the Docker template.

## Differences from the tested version

The code that ran in the lab had the test account password written directly into `server/start.sh` and `client/typo.sh`. In this repository those two lines read `SSH_PASS` instead, and both scripts stop with a message if it is empty. Nothing else in the logic changed. Configuration files holding passwords are left out on purpose.

## Limitations

- MQTT runs without TLS, so account passwords cross the lab network in clear text.
- Detection is rule based and only recognizes SSH brute force.
- The CTI server is a single point of failure for distribution. Local blocking keeps working if it stops.
- Deduplication lives in process memory, and the blocklist is cleared whenever a node restarts.
- Timing comes from a handful of observations on one host, not repeated measurements.
- Dual uplink failover was not retested by cutting a link in the final version.

## Future work

TLS on the broker, mapping reports to STIX 2.1, a failover retest, and blocks that persist across restarts.
