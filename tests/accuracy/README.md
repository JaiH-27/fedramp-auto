# Control mapping evaluation fixtures

These are small, isolated, reviewable resource cases for measuring mapper
behavior at the **NIST control** level. They are not compliance determinations.

## Schema

Each JSON case has a stable `id`, a minimal `resource_type` and `attributes`
object, `expected_controls`, and label metadata:

- `review_status`: `provisional` until a knowledgeable human reviews the
  expected controls; only `reviewed` cases count toward precision/recall.
- `label_basis`: why the label was selected and what evidence supports it.
- `reviewed_by` and `reviewed_on`: required when changing status to `reviewed`.

The current cases are **provisional snapshots** based on the repository's
existing static rule rationale. They are useful for catching accidental rule
changes, but agreement with them is not a validated accuracy score. Have the
labels reviewed before treating precision/recall as meaningful.

## Evaluation

Run `python -m tests.accuracy.evaluate` for per-control TP/FP/FN and micro
precision/recall on reviewed labels. If there are no reviewed labels, it will
say that gold metrics are unavailable and show only provisional snapshot
agreement. The standard test suite checks exact per-case mapper outputs and
never calls Ollama.

An LLM fallback evaluation is intentionally out of scope until the cases have
reviewed labels. Any future model evaluation must be explicitly invoked, use a
pinned model, and remain optional; normal CI must not need Ollama or network
access.
