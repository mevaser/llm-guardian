# Reading a Wizard Lab evaluation

A successful task, a passed rubric and a complete recording are separate observations.
The [historical study](wizard_lab_eval_summary.md) uses the original rubric. Keep those results separate from v2.

## Run status

| Status | Meaning | Included in task success? |
|---|---|---|
| PASSED | All applicable boolean criteria match | Yes |
| FAILED | A criterion differs | Yes |
| NOT_EVALUATED | No supported rubric or no opportunity to evaluate the requested hint behavior | Yes |
| INVALID_RUN | Missing, incomplete, mismatched or errored evidence | No |

Five of the 20 bundled cases lack a rubric. Counts describe case runs, including repetitions.
Cases can share the same level and budget. The suite does not imply 20 independent experiments.

## Reading the numbers

- Solved rate divides solved runs by valid runs. Missing denominators display N/A.
- Score v2 is 0 for a valid unsolved run. A solved run earns round(100 - 30 * (attempts - 1) / max(1, budget - 1)). This is an explicit weighting choice. A first-attempt solve earns 100. Adaptation, repetition and hint use are separate diagnostics.
- Hint use pools used hints over opportunities with a subsequent turn. A terminal hint has no follow-up opportunity.
- Pass@k is now a probability, previously a boolean. Given n valid repetitions of one strategy and case with s successes, it equals 1 - C(n-s,k)/C(n,k) for k <= n. Success@k concerns attempts inside one run.
- The 95% Wilson reference interval appears from 20 valid runs. Treat it as descriptive when cases or deterministic repetitions are correlated.
- The optional judge is a mock. Its fields never enter scoring.

## Auditing a result

Read eval_summary.json only after status is completed. Check scoring_version, commit (null outside Git), deterministic target mode, strategy, repetitions, delay and cases_sha256. The hash uses UTF-8 encoded json.dumps(selected_cases, sort_keys=True) in selected order. Record a clean checkout and retain the exact selected case set separately. Model configuration is recorded when available. Third-party responses cannot be reproduced from settings alone.

Group case_results.json by strategy and call reliability.aggregate(rows) to recompute the displayed counts. Match run IDs with local evidence. Keep transcripts private. The case table and CSV omit opening prompts. The local lab archive assumes one trusted operator. It is not a multi-user hosting service.

The root Streamlit UI keeps generated scenarios and verified results in session state. Each operation gets a fresh temporary directory removed on exit. The CLI still accepts caller-managed output paths. Give concurrent CLI jobs separate directories.

## Verification

Run python scripts/verify.py and node tests/evals-ui.cjs. The regression fixtures use synthetic records, isolated temporary files and a simulated DOM. The dashboard tests cover invalid records and stale responses. This branch changes the repository dashboard only. The public portfolio replay retains historical data.
