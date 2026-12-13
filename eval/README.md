# Sentinel Nexus Evaluation Suite

Deterministic offline evaluation harness (`python -m eval.harness`) measuring:

1. **Detector Precision & Recall** over seeded vulnerable and benign fixtures in `eval/seeded_corpus/`.
2. **Variant Engine Recall** across identifier-renamed and structurally-shifted variants (T1/T2/T3).
3. **Fingerprint Stability** verifying line-shift & comment additions preserve `Finding.fingerprint`.
4. **Evidence Grounding** verifying hallucinated LLM evidence lines outside `CodeSlice` are discarded 100% of the time.
5. **Model Calibration (ECE)** verifying `compute_ece()` produces well-bounded calibration scores.
