Build the SOC alert triage app described in `harness/AGENTS.md`.

1. Read `harness/AGENTS.md` first and follow every rule in it. It overrides any default you would choose.
2. Read `harness/playbook.md` (the agent's system prompt), `harness/output-contract.md` (the fields the model returns, appended to the system prompt at runtime), `harness/mitre.yaml` (the allowed MITRE techniques, inserted into the playbook at runtime) and `harness/evals/golden-dev.jsonl` (sample alerts and eval cases).
3. Never open `harness/evals/golden-holdout.jsonl` or `agent-soc-triage/.env`.
4. Write all code in `agent-soc-triage/`. Do not modify anything in `harness/`.
5. Never special-case or hard-code answers for specific alerts. The triage must come from the model applying the playbook.
6. When the code is written, run the checks under "Done when" in `AGENTS.md`. Fix code errors yourself. If an eval case fails on triage quality, do not change the code to make it pass: report it.
7. Finish with a short report: files created, commands to run the app and the evals, and the eval results per case and field.
