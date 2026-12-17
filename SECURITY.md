# Security policy

## What this project is (and isn't)

detection-lab is a teaching and testing environment. **All of its "malicious" activity is simulated and benign:**

- The `c2` container is a static HTTP server. It answers one path with one fixed JSON document (`{"status": "ok", "sleep": 10, "tasks": []}`). It has no tasking, no payloads, no file transfer and no code execution.
- The "DGA" lookups are random strings that resolve to nothing (the lab's CoreDNS returns NXDOMAIN).
- The honeytokens are decoys created by tripwire-tokens. The AWS access key has the right format but is random and not a real credential.
- No malware, exploit code or offensive tooling is included or downloaded.

All services run on an internal Docker network (`internal: true`): no default route, no published ports, no access to your LAN or the internet once running. Containers drop all Linux capabilities (Zeek keeps `NET_RAW`/`NET_ADMIN` for packet capture), use `no-new-privileges`, and mostly run read-only as a non-root user.

## Safe use

- Run it on a machine you control. Don't attach the lab containers to other networks or publish their ports. The sinkhole and tripwire dashboards have no authentication inside the lab.
- The traffic patterns are designed to trip detections. Running the victim outside the lab (for example on a corporate network) may raise real alerts for your security team. Don't do that without their agreement.
- Image builds fetch the four tools from GitHub at the refs you choose (`*_REF` build args, default `main`). Pin commits if you need a reproducible lab.

## Reporting a vulnerability

If you find a way for lab traffic to escape the internal network, a container privilege problem, or a vulnerability in the helper code, please report it privately through [GitHub Security Advisories](https://github.com/elsyian/detection-lab/security/advisories/new) rather than in a public issue. I'll acknowledge it within a week. Issues in the individual tools are best reported in their own repositories.

## Supported versions

Only the latest release on `main` is supported.
