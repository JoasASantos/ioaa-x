# Design patterns

The recurring patterns in IoAA work. Follow them when adding code.

| Pattern | Rule | Why | Enforced by |
|---|---|---|---|
| **Three-valued outcome** | `1` fired, `0` observable and silent, `null` never observable | Collapsing `null` into `0` turns sensor gaps into evidence of non-agency | `Detector.detect`, scorer drops censored |
| **Gate / discriminate split** | Gates move prevalence and contribute exactly 0 evidence | Suspicion ≠ attribution | `scoring`, `validate` |
| **Non-sufficiency** | Verdict is session-level, needs ≥ 2 discriminating indicators, and A7.1 cannot carry it alone | One indicator is never the judgment | `validate`, `guardrails` |
| **Derive, never elicit twice** | Store `(p_a, λ)`, derive `p_s`, `p_h` | An incoherent triple becomes unrepresentable | `catalog._from_lambdas` |
| **Match before redact** | Match secrets inside the sensor, forward only an id + SHA-256 | Redact-first destroys the indicator, forward-first is a liability | `sensor`, `indicators/base.sha256_hex` |
| **Captured content is data** | Never in instruction position; model output re-validated | Adversary writes what you read | `safe` |
| **Honest scores** | AAS is ordinal until calibrated; always with interval and `prevalence_assumed` | Base-rate fallacy | `Score.as_probability` |
| **Absence is not evidence (A7.1)** | Declarative absence → censored, not 0 | Trivially falsifiable | `a7_1_*` detector |
| **Negative control first** | Every detector needs a scripted and a human negative test | The two A2.3 bugs only showed up against the scripted control | `tests/` |
| **Deception depreciates** | Stimuli carry `c_burn`; keep a reserve | Published trap = burned trap | `probes` |
| **Operating point, not guarantee** | SPRT thresholds are not a promised α | Weighted/correlated/decayed stats violate Wald's assumptions | `scoring.sprt_thresholds` |
