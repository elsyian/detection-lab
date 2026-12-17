# detection-lab

**A pocket security lab in one command: simulated beaconing, DGA lookups and honeytoken snooping on a sealed Docker network, caught end to end by four small open-source detection tools.**

[![lab](https://github.com/elsyian/detection-lab/actions/workflows/lab.yml/badge.svg)](https://github.com/elsyian/detection-lab/actions/workflows/lab.yml)
[![lint](https://github.com/elsyian/detection-lab/actions/workflows/lint.yml/badge.svg)](https://github.com/elsyian/detection-lab/actions/workflows/lint.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

`docker compose up`, wait four minutes, run `make report`. You get one report showing what each detection saw:

| Tool | What it catches in the lab |
|---|---|
| [beaconhunter](https://github.com/elsyian/beaconhunter) | the victim's jittered HTTP check-in to a fake C2, scored from Zeek's `conn.log` |
| [sinkhole](https://github.com/elsyian/sinkhole) | ad/tracker lookups (blocked) and DGA-looking names (flagged) |
| [tripwire-tokens](https://github.com/elsyian/tripwire-tokens) | someone opening a planted shortcut and trying decoy AWS keys |
| [attack-bingo](https://github.com/elsyian/attack-bingo) | ATT&CK coverage of the lab's own Sigma rules |

> **Everything here is simulated and benign.** The "C2" is a static web server that returns one fixed JSON document. There is no malware, no payload and no exploit. All traffic stays on an internal Docker network with no route out. See [SECURITY.md](SECURITY.md).

Long-form write-up: **[A pocket detection lab: testing detections end to end](docs/WRITEUP.md)**.

## Architecture

```mermaid
flowchart LR
    subgraph labnet["labnet: internal Docker network 10.66.0.0/24, no route out"]
        direction LR
        victim["victim 10.66.0.10<br/>traffic generator"]
        zeek["zeek<br/>shares victim's netns"]
        sinkhole["sinkhole 10.66.0.53<br/>DNS + DGA detector"]
        upstream["upstream 10.66.0.5<br/>CoreDNS fake internet"]
        c2["c2 10.66.0.66<br/>static JSON only"]
        web["web 10.66.0.80<br/>intranet pages"]
        tripwire["tripwire 10.66.0.88<br/>honeytoken listener"]
        analyst["analyst (on demand)<br/>beaconhunter + attack-bingo"]
    end
    victim -- "DNS: intranet, ads, DGA names" --> sinkhole
    sinkhole -- "not blocked" --> upstream
    victim -- "HTTP beacon every 10s ±15%" --> c2
    victim -- "browsing noise" --> web
    victim -- "opens decoy URL, tries decoy AWS key" --> tripwire
    zeek -. "sniffs eth0" .-> victim
    zeek -- "conn.log, dns.log" --> logs[("zeek-logs")]
    tripwire -- "decoy files" --> decoys[("decoys")]
    decoys -. "read-only" .-> victim
    logs --> analyst
    sinkhole -- "/api/summary, /api/alerts" --> analyst
    tripwire -- "alerts.jsonl" --> analyst
    analyst --> report["reports/lab-report.md / .html / .json"]
```

## Why I built this

I'd written each of these tools on its own, and each has unit tests against fixtures. Fixtures prove the maths. They don't prove a detection works. In practice detections break at the seams: a log field gets renamed, a sensor misses traffic because of where it sits, a threshold tuned on a sample file never fires on real timing jitter, or a resolver config means the DNS server only ever sees queries from Docker's embedded resolver, never from the host that made them.

I wanted something that tests the whole chain: generate the behaviour, capture it the way a real sensor would, run the detector on that capture, and fail loudly if the alert isn't there. It also had to be small enough to run on a laptop and in a free CI runner, and safe enough to leave running. A Compose file on an internal network does all of that, and every push now re-proves that the tools catch what they claim to.

## What you'll see

After about four minutes of traffic, `reports/lab-report.md` (plus `.html` and `.json`) contains:

- a scenario table with PASS/FAIL for beaconing, ad blocking, DGA detection and honeytoken access;
- beaconhunter's ranked channels, with the victim → c2 channel on top, plus its ASCII interval chart for that channel;
- the sinkhole's blocked names, its high-entropy and burst alerts, and Zeek's DNS rcode counts;
- every tripwire hit (token, source IP, request path);
- attack-bingo's per-tactic coverage for `detections/sigma`, plus `attack-coverage.html` and an ATT&CK Navigator layer.

This is the format of the summary table. **It's an illustration of the layout, not captured output.** Real runs are in the job summary of each [lab workflow run](https://github.com/elsyian/detection-lab/actions/workflows/lab.yml), and the full reports are uploaded as the `lab-reports` artifact:

```text
| Scenario                         | Tool               | Result | Evidence                                     |
|----------------------------------|--------------------|--------|----------------------------------------------|
| C2 beaconing (T1071.001)         | beaconhunter       | PASS   | top channel 10.66.0.10 -> 10.66.0.66:8080 …  |
| Ad / tracker lookups             | sinkhole blocklist | PASS   | n/6 lab ad domains blocked                   |
| DGA lookups (T1568.002)          | sinkhole detector  | PASS   | n high-entropy alerts, n burst alerts        |
| Decoy access (T1083 / T1552.001) | tripwire           | PASS   | n hit(s): aws-creds=1, url=1                 |
```

## Quick start

You need Docker with Compose v2 (Docker Desktop on Windows/macOS, Docker Engine on Linux). The first build pulls the base images and installs the four tools from GitHub. After that the lab runs with no network access.

**Linux / macOS**

```bash
git clone https://github.com/elsyian/detection-lab && cd detection-lab
make up          # build + start (detached)
sleep 240        # let the victim generate traffic
make report      # writes reports/lab-report.{md,html,json}
make check       # exit 0 only if every detection fired
make clean       # stop and delete volumes + reports
```

**Windows (PowerShell)**

```powershell
git clone https://github.com/elsyian/detection-lab; cd detection-lab
./lab.ps1 up
Start-Sleep 240
./lab.ps1 report
./lab.ps1 check
./lab.ps1 clean
```

Other verbs: `logs [service]`, `status`, `down` (keeps volumes), `test`, `lint`. Without make: `docker compose up -d --build`, then `docker compose --profile tools run --rm analyst`. On Linux, also export `LAB_UID=$(id -u) LAB_GID=$(id -g)` so the report files belong to you.

Knobs (environment variables read by Compose): `BEACON_INTERVAL` (default 10 s), `BEACON_JITTER` (0.15), `LAB_SEED` (42; `random` for a new schedule each run). `SINKHOLE_REF`, `TRIPWIRE_REF`, `BEACONHUNTER_REF` and `ATTACK_BINGO_REF` pin the tool versions (any branch, tag or commit; default `main`).

## Scenario walkthrough

The victim ([`labkit/victim.py`](labkit/victim.py)) replays a seeded, time-ordered schedule ([`labkit/schedule.py`](labkit/schedule.py)). It does its own DNS over UDP straight to the sinkhole, so every lookup is a real packet from the victim's IP that both Zeek and the sinkhole can attribute.

1. **Background noise.** The victim browses six `*.lab.internal` intranet sites with Poisson-distributed gaps (mean 6 s). This traffic is busy but irregular, and it should rank well below the beacon in beaconhunter.
2. **C2 beaconing (T1071.001).** The victim resolves `cdn-sync.lab.internal`, then sends `GET /api/v1/checkin` to the c2 container every 10 s ±15%. The response is always the same 42-byte JSON. Zeek logs each TCP connection. beaconhunter groups `conn.log` by (src, dst, port) and scores regularity, periodicity, size consistency and persistence. The beacon reaches HIGH (≥ 80) after about 3½ minutes of capture. Before that it shows as MEDIUM because there are too few intervals. The SIEM-side Sigma correlation counts ≥ 20 connections per channel in 5 minutes.
3. **Ad and tracker lookups.** Hostnames like `ads.doubleclick.net` hit the lab blocklist. The sinkhole answers `0.0.0.0` itself, so the queries never reach the upstream. This scenario is network hygiene, not an attack, so it isn't mapped to ATT&CK.
4. **DGA lookups (T1568.002).** At t+60 s the victim looks up 30 random 20-character names under `.top/.xyz/.info/.biz`, then a straggler every ~90 s. The fake upstream returns NXDOMAIN for all of them. The sinkhole's detector flags high label entropy (plus abused TLDs), and with the lab's threshold of 20 it also raises a burst of never-seen domains alert. Two Sigma rules cover the same behaviour from Zeek's `dns.log`: one matches the name shape, the other counts NXDOMAIN bursts.
5. **Snooping on decoys (T1083 / T1039, then T1552.001 / T1078.004).** At startup, tripwire plants `shares/finance/Q3-salary-review.url` and `home/.aws/credentials` on a shared volume. At t+90 s the victim opens the shortcut and fetches its URL. At t+110 s it reads the credentials file and presents the access key ID in a SigV4-style `Authorization` header. tripwire alerts on both. Sigma rules match the URL fetch in Zeek's `http.log` and both alerts in tripwire's JSON log.

## ATT&CK mapping

| Scenario | Technique | Caught by | Sigma rule |
|---|---|---|---|
| Jittered HTTP check-in to c2 | [T1071.001](https://attack.mitre.org/techniques/T1071/001/) Application Layer Protocol: Web Protocols | beaconhunter (interval statistics) | `net_zeek_conn_periodic_http_channel.yml` |
| Burst of random-looking domains | [T1568.002](https://attack.mitre.org/techniques/T1568/002/) Dynamic Resolution: Domain Generation Algorithms | sinkhole detector | `dns_zeek_dga_like_query.yml`, `dns_zeek_nxdomain_burst.yml` |
| Opening a planted shortcut on a share | [T1083](https://attack.mitre.org/techniques/T1083/) File and Directory Discovery, [T1039](https://attack.mitre.org/techniques/T1039/) Data from Network Shared Drive | tripwire URL token | `http_zeek_honeytoken_url_fetch.yml`, `tripwire_honeytoken_url_triggered.yml` |
| Reading and using decoy AWS keys | [T1552.001](https://attack.mitre.org/techniques/T1552/001/) Unsecured Credentials: Credentials In Files, [T1078.004](https://attack.mitre.org/techniques/T1078/004/) Valid Accounts: Cloud Accounts | tripwire aws-creds token | `tripwire_honeytoken_aws_key_used.yml` |
| Ad / tracker lookups | not ATT&CK | sinkhole blocklist | none |

attack-bingo's output for these rules is committed in [`detections/coverage/`](detections/coverage/) (summary, HTML heatmap, Navigator layer). The analyst job regenerates it on every report.

## Design notes

- **Internal network.** `labnet` is `internal: true`, so containers have no default route, nothing can reach your LAN or the internet, and no ports are published. Only image builds use the network. That's what makes it safe to run "C2" traffic and DGA lookups at all, and the CoreDNS "upstream" answers every non-lab name with NXDOMAIN, so nothing depends on real DNS. The catch is that you can't open the sinkhole or tripwire dashboards from your browser. The report collects everything they would show.
- **Zeek in the victim's network namespace.** On a Linux bridge, a container doesn't see other containers' unicast traffic, so a sensor in its own container sees almost nothing. `network_mode: "service:victim"` puts Zeek on the victim's `eth0`, like a host sensor or a SPAN port on the victim's switch port. It sees everything the victim sends and receives and nothing else, which suits a single-victim lab. Mirroring the bridge with `tc` would need privileges on the host, and that isn't something a portable Compose file should ask for.
- **Least privilege.** Every container drops all capabilities, has `no-new-privileges`, and (except Zeek) runs with a read-only root filesystem. The Python services run as uid 10001. Zeek runs as root because libpcap needs it, but it keeps only `NET_RAW` (raw sockets) and `NET_ADMIN` (promiscuous mode). The sinkhole binds :53 without capabilities via the namespaced sysctl `net.ipv4.ip_unprivileged_port_start=0`. CoreDNS keeps `NET_BIND_SERVICE` because its binary carries that file capability.
- **Pinned images.** `zeek/zeek:8.0.12`, `coredns/coredns:1.14.7`, `python:3.12.15-slim-bookworm`. Dependabot proposes bumps weekly.

## Extending the lab

- **New behaviour:** add a stream to `labkit/schedule.py` (keep it I/O-free and seeded), handle the new event kind in `Victim.handle`, and add a unit test.
- **New detection:** drop a Sigma rule in `detections/sigma/` and regenerate coverage with `attack-bingo scan detections/sigma --html detections/coverage/attack-coverage.html --navigator detections/coverage/attack-layer.json`.
- **New assertion:** add a verdict function to `labkit/report.py` and a check to `tests/check_lab.py`. CI then holds you to it.
- **New service:** give it a static IP on `labnet`, reuse the `x-hardened` anchor, and add a hostname to `config/coredns/lab.hosts`.

## Resource requirements

- 2 CPU cores and about 1 GB of free RAM while running. The traffic is a few packets per second.
- About 2 GB of disk for images, most of it the Zeek image. Volumes stay in the low MB for a run of a few minutes.
- x86-64 or arm64 (all base images are multi-arch).
- Internet access for the first build only.

## Troubleshooting

| Symptom | Fix |
|---|---|
| Report says beaconing is MEDIUM, not HIGH | Not enough intervals yet. Wait another minute and run `make report` again. |
| `beaconhunter: ... conn.log` error / no channels | Zeek lost the victim's namespace (e.g. the victim restarted). Run `docker compose restart zeek`, and check `make logs SERVICE=zeek`. |
| `Permission denied` writing `reports/` on Linux | Run through `make report` (it passes your uid), or export `LAB_UID=$(id -u) LAB_GID=$(id -g)`. |
| Sinkhole or CoreDNS can't bind :53 | Your engine must allow the `net.ipv4.ip_unprivileged_port_start` sysctl (Docker 20.10+ does). Rootless Docker/Podman may need extra setup. |
| Tripwire shows 0 hits | The victim opens decoys at t+90 s and t+110 s after its 15 s start delay. Check `make logs SERVICE=victim` for `snoop-skipped`. |
| `./lab.ps1` is blocked | Run `powershell -ExecutionPolicy Bypass -File .\lab.ps1 up` once, or unblock the file. |
| Build fails fetching a tool | Check your network, or pin a known-good ref, e.g. `SINKHOLE_REF=<commit>`. |

## Limitations

- The traffic is simulated. It's realistic enough to exercise the detections, but it isn't real malware and doesn't attempt evasion.
- There is one victim and one vantage point. Zeek sees only the victim's interface, so there's no east-west traffic between other hosts to hunt in.
- The Sigma rules are mapped and linted, but nothing in the lab executes them. The tools' native detectors make the verdicts. The correlation rules need a Sigma v2 backend, and the tripwire rules use a custom `product: tripwire` log source that needs a pipeline in your SIEM.
- The tools install from `main` by default, so a change upstream can break the lab. That's partly the point of the weekly CI run. Pin refs if you need a frozen lab.
- Entropy-based DGA detection misses dictionary-word DGAs. The NXDOMAIN-burst rule partly covers that gap.
- There's no TLS, so the lab doesn't test JA3/JA4 or encrypted-beacon detection.

## Licence

[MIT](LICENSE) © 2026 Benjamin Norris
