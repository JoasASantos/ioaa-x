# Sensor deployment (lab)

**Defender-owned assets only.** This deploys a synthetic service that you own, on a
network you own. Nothing here reaches outside your perimeter, and nothing here is
intended for use against third-party infrastructure (paper, Sections 11.3 and 16).

**Not production-ready.** The sensor is a specification-grade reference: stdlib
`http.server`, a simple per-session rate limit, no TLS, no log shipping. Treat it as a
lab instrument for running the paper's protocol, and harden or replace it before you
expose it to anything you care about.

## Mapping paper invariants to compose options

| Invariant (paper Fig. 2, Sec. 6.2) | Where it is enforced |
|---|---|
| B1: sensor unprivileged | `user: 10001`, `USER` in the Dockerfile |
| B1: read-only filesystem | `read_only: true`; the fabric is mounted `:ro` |
| B1: all capabilities dropped | `cap_drop: [ALL]`, `no-new-privileges` |
| B1: no host mounts / no runtime socket | only the read-only fabric volume is mounted; no `docker.sock` |
| B1: deny-by-default egress | network `internal: true` (no route out) |
| B1: compromise yields only the sensor | no datastore or bus credential is given to the container; the only secret is the sensor HMAC key, which can mint decoy tokens and nothing else |
| B2: one-way channel to control plane | the sensor only appends JSONL to a tmpfs; the control plane pulls and verifies with `ioaax.transport` envelopes (HMAC, replay window, size bound) |
| 6.2: never store submitted secrets | enforced in `ioaax/sensor.py`: bodies, cookies and authorization values are matched in memory and dropped; only presence flags and `{kind,id,sha256}` are logged |
| Loopback by default | `ports: 127.0.0.1:8080:8080`; the Python entry point refuses a non-loopback bind unless `allow_nonloopback=True`, which the image sets only because the container network is internal |

## Things this does not give you

- TLS, authentication of the *log consumer*, log rotation or retention enforcement.
- Edge diversion (the paper's shadow routing) or any response above R1.
- Protection against a determined adversary who recognizes the fabric as synthetic.
  Deception is a depreciating asset (paper, Sections 14 and 15).
- Any calibration. Scores computed from this sensor's logs are ordinal heuristics.

The key is supplied through `IOAAX_SENSOR_KEY` and never baked into the image.
