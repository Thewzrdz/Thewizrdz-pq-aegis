# Scoring

Not built yet. The scoring model is defined at Milestone 3 (v0.3.0), and this page will be replaced then. No numbers or weights exist yet.

`aegis score` will take the CBOM from `scan`, the results from `check`, and the user's `aegis.yaml`, and order findings by harvest-now-decrypt-later risk. The planned factors, applied in this order:

1. **Mosca's inequality.** X is the years the data must stay secret, Y the years migration will take, Z the years until a quantum computer can break the algorithm. If X + Y > Z, the asset is at risk now. Z is a config value with a documented default. It is an assumption, not a prediction.
2. **Usage.** Key exchange and encryption carry harvest risk today, because traffic recorded now can be decrypted later. Signatures matter less today, because a forged signature needs the quantum computer to exist at the time of the attack.
3. **Exposure.** Internet-facing, as confirmed by `check`, scores higher than internal-only.
4. **Migration effort.** A config change is easy, a code change is medium, a hardware or vendor dependency is hard.

The output will be deterministic: a ranked list with a 0 to 100 score, a one-line reason per finding, and the inputs used.
