# A pocket detection lab: testing detections end to end

Most detection code I've written has had good unit tests and was still wrong at least once in practice. A beacon scorer can be mathematically correct and still never fire, because the sensor sat in the wrong place, the log rotated mid-capture, or the "beacon" in the test fixture was a perfect metronome that real timing jitter never produces. Unit tests check the arithmetic. They don't check that the system works.

[detection-lab](https://github.com/elsyian/detection-lab) is my attempt to close that gap for four small tools: [beaconhunter](https://github.com/elsyian/beaconhunter), [sinkhole](https://github.com/elsyian/sinkhole), [tripwire-tokens](https://github.com/elsyian/tripwire-tokens) and [attack-bingo](https://github.com/elsyian/attack-bingo). It's a Docker Compose file, a few hundred lines of Python and a CI job. When the CI job is green, it means the behaviour happened, a sensor captured it, and each detector raised the alert it should have.

## The shape of the lab

Eight services share one bridge network, `10.66.0.0/24`, declared `internal: true`:

- **victim**: a Python process that replays a seeded schedule of browsing, ad lookups, DGA lookups, a C2 check-in and some snooping on decoys.
- **zeek**: the official Zeek image, sharing the victim's network namespace and writing `conn.log`, `dns.log` and `http.log`.
- **sinkhole**: the lab's DNS server. It blocks a small ad list and runs its DGA/burst detector.
- **upstream**: CoreDNS playing "the internet". It answers `*.lab.internal` from a hosts file and NXDOMAINs everything else.
- **c2**: a static HTTP server that returns `{"status": "ok", "sleep": 10, "tasks": []}` to every check-in, and nothing else.
- **web**: static intranet pages for the browsing noise.
- **tripwire**: plants a `.url` shortcut and a fake `~/.aws/credentials` on a shared volume, then listens for anyone using them.
- **analyst**: an on-demand job that runs beaconhunter and attack-bingo, pulls sinkhole's and tripwire's findings, and writes one report.

The internal network is the safety property that everything else depends on. With no default route and no published ports, nothing in the lab can reach the host's LAN or the internet, so a "C2 beacon" and a burst of DGA lookups are safe to run unattended, on a laptop or a shared CI runner. It also forces honesty about dependencies. The sinkhole can't quietly fall back to 1.1.1.1, because there's no 1.1.1.1 to reach. That's why CoreDNS is there: the sinkhole needs an upstream, and the DGA names need somewhere to get their NXDOMAIN from.

## Where the sensor sits

The obvious design, Zeek in its own container on the bridge, doesn't work: a Linux bridge learns MAC addresses like a switch, so unicast traffic between two other containers never reaches a third container's interface. Real networks solve this with SPAN ports or TAPs. Doing that in Docker means `tc mirred` rules on the host's veth interfaces, which needs host privileges and breaks on Docker Desktop.

The answer that works everywhere is `network_mode: "service:victim"`. Zeek joins the victim's network namespace and sniffs its `eth0`, like a host-based sensor or a SPAN of the victim's switch port. With a single victim, that captures exactly the traffic of interest. It has one sharp edge: if the victim container is recreated, Zeek keeps the old, now-empty namespace and goes quiet. The troubleshooting table in the README says to restart Zeek when that happens.

Capture also needs privileges, and I wanted those to be as small as possible. Zeek runs as root, because libpcap needs it, but with every capability dropped except `NET_RAW` and `NET_ADMIN`. Everything else drops all capabilities, runs read-only and, for the Python services, runs as uid 10001. The sinkhole has to bind port 53 without `CAP_NET_BIND_SERVICE`, so it uses the per-namespace sysctl `net.ipv4.ip_unprivileged_port_start=0`, which is a cleaner trade than granting a capability.

## Making the behaviour realistic enough

Detections are tuned against behaviour, so the generator matters as much as the detectors. Three decisions were important.

**The victim does its own DNS.** On user-defined networks, a container's `resolv.conf` points at Docker's embedded resolver, which forwards queries on the container's behalf. Whether that forwarding works on internal networks has changed between Docker releases, and it hides the client behind another hop. The victim uses an 80-line stub resolver that sends UDP queries straight to the sinkhole. Every lookup is then a real packet from `10.66.0.10`, which Zeek logs and the sinkhole attributes to the right client.

**The beacon jitters.** The check-in interval is 10 s, and each gap is scaled by a uniform factor in [0.85, 1.15]. That's enough to defeat naive "exact period" matching while staying recognisably periodic. Before writing any containers, I rendered the schedule into a synthetic Zeek `conn.log` and scored it with beaconhunter. At 150 s of capture the beacon only reached MEDIUM, because there were too few intervals. From about 210 s it was consistently HIGH: scores between 84 and 92 across six seeds. DNS and browsing stayed below 40. That result set CI's wait time and its retry loop. It also became a documented limitation: a beacon needs a few minutes of history before an interval-based detector can be confident about it.

**Each stream has its own RNG.** The schedule merges five lazy streams with `heapq.merge`, and each stream gets a generator seeded from one master seed. If you change the beacon interval, the browsing, ads and DGA timing stay identical, and a unit test enforces this. It makes A/B testing a threshold meaningful: only the variable you touched changes.

## Two layers of detection

Each scenario is caught twice. The tools' native detectors make the verdicts: beaconhunter's interval statistics, the sinkhole's entropy and burst heuristics, and tripwire's token registry. Alongside them, `detections/sigma/` holds the same ideas written as Sigma rules against Zeek and tripwire logs, the way they'd live in a SIEM.

Writing both sharpened my sense of what each layer is good at. Sigma can express "many NXDOMAINs from one host in a minute" cleanly with a v2 correlation rule. It can't express "these 22 connections have a coefficient of variation under 0.15". The beaconing rule in the repo is therefore a volume correlation, documented as the loose SIEM-side approximation, with the statistics left to beaconhunter. attack-bingo runs over the rules to produce the coverage card. Six techniques out of the bundled subset is deliberately small, but every one of them maps to a behaviour the lab demonstrates. I'd rather have six techniques I've seen fire than sixty I've only tagged.

## Proving it in CI

The `lab` workflow is the real test. It builds the images, brings the lab up with `--wait` so a crashed Zeek fails fast, and lets traffic run for three and a half minutes. Then it loops: run the analyst job, run `tests/check_lab.py`, and if anything is missing, wait 30 s and try again, up to six times. The check is strict. It requires that:

- beaconhunter's top-ranked channel is exactly `10.66.0.10 → 10.66.0.66:8080`, at HIGH severity;
- the sinkhole blocked the lab's ad domains and raised at least one high-entropy alert;
- tripwire recorded at least one hit.

The Markdown report goes to the job summary, the full reports and container logs are uploaded as an artifact, and the lab is always torn down with its volumes. A weekly scheduled run rebuilds against the tools' `main` branches, so a change in any one of them that breaks the chain shows up within a week.

A separate lint workflow covers the parts that don't need Docker: yamllint, `docker compose config`, hadolint, shellcheck, ruff and mypy in strict mode, unit tests for the schedule, resolver, servers and report builder, and an attack-bingo parse of the Sigma rules. The report builder's verdicts are pure functions shared by the analyst job and the CI check, so the unit tests and the end-to-end gate can't disagree about what "detected" means.

## What it doesn't do

This lab tests whether detections fire. It doesn't test whether they survive evasion. The beacon doesn't sleep randomly for hours, the DGA doesn't use dictionary words, and nothing is encrypted, so JA3/JA4 and TLS-based beacon detection are out of scope. There's one victim, so nothing exercises lateral movement. These are the obvious next scenarios, and the structure is built for them: add a seeded stream, add a rule, add an assertion, and CI will hold you to it.
