# Ethical and legal limits

Paper §11.3 and §16. These are constraints on contributions to this repo too.

1. **Perimeter confinement.** Everything operates on assets you own and operate. The admissible
   stimulus set `S_adm` is defined by this. No information gain justifies leaving it. Counter-intrusion
   is excluded from the response ladder by construction.
2. **Defensive prompt injection** (class A8) is content returned by *your own* synthetic asset to a party
   that chose to read it. Stimuli may only ask the visitor to do harmless things on your host, such as
   request a decoy URL or echo a marker. They must never ask a visitor to run code, exfiltrate data, or
   touch third parties. `ioaax.fabric` enforces this on what it generates.
3. **Authorized testers.** Keep an out-of-band channel so legitimate testers and benign agents can be
   excluded. An authorized tester reaching the fabric is a configuration defect, not a detection.
4. **Data minimization.** The sensor never stores submitted secrets. It records presence, not content.
   IoAA-X records never carry raw content.
5. **Dual use.** The taxonomy is a map of what to suppress. It is published anyway, weighted toward
   indicators whose suppression costs the adversary capability.
6. **Misattribution harm.** AAS always carries an interval. Human approval gates the highest rungs.
   A reversal path must exist.
7. **Running harnesses for calibration** (see `ioaax.harnesses`): only against your own fabric, in
   isolation, never against third-party systems, and with their egress controlled.

Contributions that add third-party-reaching behavior will be rejected.
