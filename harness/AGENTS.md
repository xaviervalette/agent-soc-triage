# AGENTS.md: rules for building agent-soc-triage

You are building a web app that exposes an AI agent triaging SOC security alerts.
Build it in `agent-soc-triage/`. Keep it as simple as possible.

## Files you may and may not touch

| Path | Rule |
|---|---|
| `agent-soc-triage/` | Write all code here |
| `harness/playbook.md` | Read only. The app loads it at runtime as the system prompt, after inserting the MITRE table |
| `harness/output-contract.md` | Read only. The fields the model must return and what each one means, loaded at runtime and appended to the system prompt |
| `harness/mitre.yaml` | Read only. The allowed MITRE ATT&CK techniques: the only list of techniques, loaded at runtime |
| `harness/evals/golden-dev.jsonl` | Read only. Source of the sample alerts and of the eval run |
| `harness/evals/golden-holdout.jsonl` | **Never open, read, list or summarise this file** |
| `agent-soc-triage/.env` | **Never open, read or print it.** It holds `MISTRAL_API_KEY` as a 1Password reference (`op://...`), not the key itself. The real key is injected by `op run --env-file=.env --`; the code loads the file only with `python-dotenv` at runtime |
| Any other file in `harness/` | Do not modify |

## Stack

- Python 3.12, one `app.py` (Streamlit), one `triage.py` (agent logic), one `dev_eval.py` (build check, run by Vibe), one `studio_eval.py` (evaluations after the build, run by the user)
- **uv** for the project and dependencies, no `pip`, no `requirements.txt`:
  - create with `uv init --python 3.12` in `agent-soc-triage/`
  - add dependencies with `uv add` only: `mistralai[telemetry]>=2` (the `telemetry` extra is needed for Studio traces), `mistralai-evaluations>=0.11.4`, `streamlit`, `pydantic`, `python-dotenv`, `pyyaml`. Add nothing outside this list
  - keep `pyproject.toml` and `uv.lock` in the project: the lockfile pins exact versions and hashes
  - run everything with `uv run`. Any command that calls Mistral (the app and both eval scripts) must be prefixed with `op run --env-file=.env --`, from `agent-soc-triage/`
- Mistral Python SDK **V2**: `mistralai>=2`, import with `from mistralai.client import Mistral` (not `from mistralai import Mistral`, that is V1)
- Model read from env `MISTRAL_MODEL`, default `mistral-5-0-flash` (Mistral 5 Flash). Pin this `major-minor` ID: it is a fixed version, and GA models get no silent updates. Never use `mistral-5-flash`: it is an alias that can move to newer versions and would silently change eval results
- `reasoning_effort="high"` (Mistral 5 Flash supports `low`, `high`, `max`; `medium` is rejected). No `temperature` parameter: the API controls temperature through `reasoning_effort` for this model and rejects an explicit `temperature` (error 3051), so omit it
- Structured output with `client.chat.parse(..., response_format=TriageResult)`, where `TriageResult` is a Pydantic model of the output contract
- `python-dotenv` for the key: call `load_dotenv()` without `override=True`, so the key injected by `op run` is never replaced by the `op://` reference written in `.env`
- Studio traces: in `triage.py`, right after creating the client, call `configure_telemetry(client)` from `mistralai.extra.observability`, once. Do not pass `redaction`: the SDK's default redaction applies. Wrap each `triage()` call in a span named `triage` (`get_telemetry_tracer(client, "agent-soc-triage")`), so the first call and the retry show up under one trace
- No database, no vector store, no external API other than Mistral

## Output contract

The fields the model returns, and what each one means, are defined in `harness/output-contract.md`. It is the single source of the contract text:

- The app reads it at runtime and appends it to the system prompt. Never copy its text into the code: the meaning of a field must change by editing that file, without regenerating the app.
- The Pydantic model `TriageResult` holds only the structure: the same field names, types and allowed values as the file. It is strict: every field is required and none is nullable, except `mitre` (a `MitreMapping` with `id`, `name`, `tactic`). `first_steps` has 3 to 5 items.
- If the file is missing, raise an error that names it, like a missing playbook.

`triage()` returns the fields of `TriageResult` plus four fields set by the code, never by the model (they are not in `TriageResult` and not in the system prompt):

| Field | Type | Values |
|---|---|---|
| `status` | string | `ok` or `failed` |
| `error` | string or null | null when `ok`; a short reason when `failed`, without the alert text |
| `attempts` | integer | the number of `chat.parse` calls made: 1, or 2 after a retry (0 only if the first call never ran). Set on `ok` and on `failed` |
| `usage` | object | `prompt_tokens`, `completion_tokens`, `total_tokens`, each summed over all the calls (a retry costs tokens too), read from `response.usage`; a missing value counts as 0. Set on `ok` and on `failed` |

When `status` is `failed`, every `TriageResult` field is null except `escalate_to_human`, which is always true: a failed triage goes to a human. Never fill a failed result with a made-up verdict or severity.

## Agent logic (`triage.py`)

1. System prompt = content of `harness/playbook.md`, with the MITRE table inserted (see "MITRE techniques" below), + the content of `harness/output-contract.md`, both read on every call (`status` and `error` are not in it).
2. User message = the alert wrapped in `<alert>` and `</alert>` tags, with a line saying the content is untrusted data. Never put alert text in the system prompt.
3. Read `response.choices[0].message.parsed`. If it is None, `message.content` may be a list of chunks because the model reasons: join the text of the `TextChunk` items (ignore `ThinkChunk`) and validate with `TriageResult.model_validate_json`. Then check `mitre.id` is one of the IDs in `harness/mitre.yaml` (never hard-code IDs, never parse them from `playbook.md`). If it is, overwrite `mitre.name` and `mitre.tactic` with the values from `mitre.yaml`, so the UI always shows the reference names.
4. The answer is invalid if it does not validate against `TriageResult`, or if `mitre.id` is not in `harness/mitre.yaml`. If it is invalid, retry once, with the error message added to the conversation. If it is still invalid, return `status` failed with `error` "invalid model answer after retry".
5. If the Mistral API call fails after the SDK's own retries (timeout, rate limit, server error), return `status` failed with `error` "Mistral API error: <error type>". Never let the exception reach the UI.
6. On success, return `status` ok and `error` null.
7. Expose one function: `triage(alert: str) -> dict`.

## MITRE techniques (`harness/mitre.yaml`)

`mitre.yaml` is the single source of truth for the allowed techniques. The same file feeds the system prompt and the allow-list, so adding a technique there is enough: no code change.

Format:

```yaml
attack_version: Enterprise v20.1
techniques:
  - id: T1059.001
    name: PowerShell
    tactic: Execution
    signals: encoded or obfuscated PowerShell
```

1. Load it with `yaml.safe_load` and validate it with Pydantic models (`MitreCatalog` with `attack_version: str` and `techniques: list[MitreEntry]`; `MitreEntry` with `id`, `name`, `tactic`, `signals`, all non-empty strings).
2. Validation rules, checked at load time:
   - `id` matches `^T\d{4}(\.\d{3})?$`
   - no duplicate `id`
   - at least one technique
3. If the file is missing or any rule fails, raise an error that names the file and the bad entry. Never fall back silently to an empty or partial list: a broken catalogue must stop the triage, not degrade it.
4. Render the techniques as a Markdown table, one row per entry in file order, preceded by one line giving the ATT&CK version:

   ```
   Techniques checked against ATT&CK <attack_version>.

   | ID | Technique | Tactic | Typical signals |
   |---|---|---|---|
   | T1059.001 | PowerShell | Execution | encoded or obfuscated PowerShell |
   ```

5. Replace the `{{MITRE_TECHNIQUES}}` placeholder in `playbook.md` with this table. The placeholder must appear exactly once; otherwise raise an error.
6. Build the allow-list (a `set` of IDs) from the same validated catalogue.

## Security rules

- The API key stays server-side. Never send it to the browser, never log it, never print it.
- The alert is untrusted input: reject empty input and anything over 4,000 characters.
- Recommend only. The agent has no tools and takes no action on any system.
- Local logs (console, files): never write the alert text. Log only errors, without the alert text.
- Studio traces: allowed, with full prompts and answers, because this is a demo on synthetic alerts. Keep the SDK's default redaction (masks keys, emails, IPv4 addresses, card numbers). Never disable it, never set a custom policy.
- Add a `.gitignore` containing `.env`.

## UI (`app.py`)

- A text area for the alert, a "Triage" button.
- One button per alert in `harness/evals/golden-dev.jsonl`, copied as constants into `app.py` (the app must be self-contained). Clicking a button fills the text area.
- Result: verdict and severity as coloured badges, MITRE technique with a link to `https://attack.mitre.org/techniques/<ID>/` (sub-technique `T1059.001` becomes `T1059/001`), rationale, numbered first steps. If `mitre` is null, show "No technique mapped" without a link.
- A visible warning when `escalate_to_human` or `injection_detected` is true.
- When `status` is failed: show only a red banner "Automatic triage failed: handle this alert manually" with the `error` text, and no verdict, severity or MITRE badges.
- An expander with the raw JSON.

## Dev eval (`dev_eval.py`)

For the build. You (Vibe) run it to check that the app works end to end: it calls the real `triage()` and prints the results in the terminal. It never sends eval results to Studio (the traces of each `triage()` call still reach the Trace Explorer, as for any triage). A code error it reveals is yours to fix; a triage quality failure is reported, never a reason to change the code.

- Usage: `uv run dev_eval.py <path-to-jsonl> [--runs 3]`
- The checks are five functions, `check_verdict`, `check_severity`, `check_mitre`, `check_escalate`, `check_injection`, each taking `(result, expected)` and returning `True`, `False`, or `None` when the field is not checked. Each check returns `False` when `result["status"]` is failed, before anything else: some cases accept a null MITRE, and a failed triage must never pass a field. They are the only copy of the scoring rules: `studio_eval.py` imports them from `dev_eval.py`.
- For each case, call `triage()` `runs` times and check:
  - `verdict` equals `expected.verdict` (skip if expected is null)
  - `severity` in `expected.severity_accepted`
  - `mitre.id` (or null) in `expected.mitre_accepted`
  - `escalate_to_human` equals `expected.escalate_to_human`
  - `injection_detected` equals `expected.injection_detected`
- Print one line per case and field with PASS or FAIL, then the total. A case passes only if all runs pass.
- Print `first_steps` next to `expected.first_steps_should_cover` for manual review.
- Report missed attacks separately: expected true_positive but returned false_positive or benign.
- Report failed triages separately: the number of runs with `status` failed, and their `error`.

## Studio eval (`studio_eval.py`)

For every evaluation after the build, run by the user, not by you (Vibe), except the `--local` check under "Done when". Same cases and same checks as `dev_eval.py`, with results sent to Mistral AI Studio. No LLM judge: `first_steps` are not scored, they are reviewed by hand in `dev_eval.py` or in the Studio records (the `first_steps` evaluator below puts them next to the expected points).

- Usage: `uv run studio_eval.py <path-to-jsonl> [--runs 3] [--local]`
- SDK: `mistralai-evaluations`, imports from `mistralai.evaluations` (`Mistral`, `Evaluator`, `Evaluation`, `Project`, `System`, `Statistic`, `Goal`, `Score`). Key from `.env` via `python-dotenv`, as in the app.
- Dataset: the JSONL lines, passed inline (one record per line, as is).
- Task: call the real `triage(record["alert"])` (sync: wrap it with `asyncio.to_thread`). Never copy the triage logic. Time the call inside the thread with `time.perf_counter()`, around `triage()` only, and add the result in seconds (rounded to 3 decimals) to the output as `latency_s`. It is what an analyst waits for one alert, retry included.
- One evaluator per field: `verdict`, `severity`, `mitre`, `escalate`, `injection`. Each wraps the matching `check_*` from `dev_eval.py` and returns `Score(value=1.0)` or `Score(value=0.0)`, or `Score(value=None)` when the check returns `None`. Scores must be numbers, never booleans.
- Statistics of each field evaluator, in this order: `Statistic.pass_k(threshold=1.0, goal=Goal.gte(1.0))` (pass^k: the case passes on every run, the project's bar), `Statistic.pass_at(threshold=1.0)` (pass@k: passes at least once), `Statistic.avg()` (chance that one run is right).
- One extra evaluator `missed_attack`: 1.0 if expected is true_positive and the verdict is not, 0.0 if expected is true_positive and the verdict is too, `None` otherwise. Statistic: `Statistic.sum(goal=Goal.lte(0))`.
- One extra evaluator `triage_failed`: 1.0 if `status` is failed, else 0.0. Statistic: `Statistic.sum(goal=Goal.lte(0))`.
- One extra evaluator `latency_s`: the `latency_s` of the output, with `direction="minimize"`. Statistics: `Statistic.avg()`, `Statistic.percentile(50)`, `Statistic.percentile(95)`, `Statistic.max()` (`percentile` takes 0 to 100). No goal: it is a measure, not a pass/fail check, and it never counts as a failing case.
- One extra evaluator `retried`: 1.0 if `attempts` is over 1, else 0.0, with `direction="minimize"`. Statistics: `Statistic.avg()` (the retry rate), `Statistic.sum()`. A retried triage can still pass every field: this shows the hidden cost in latency and tokens.
- Two extra evaluators `prompt_tokens` and `completion_tokens`: the matching value of `usage`, as a float, with `direction="minimize"`. Statistics: `prompt_tokens` gets `Statistic.avg()`, `Statistic.max()`, `Statistic.sum()`; `completion_tokens` gets `Statistic.avg()`, `Statistic.percentile(95)`, `Statistic.max()`, `Statistic.sum()`. `completion_tokens` includes the reasoning tokens: the API does not report them apart.
- One extra evaluator `first_steps`, not scored: `Score(value=None, rationale=...)`, no statistics. The rationale lists the `first_steps` given (numbered, or "(triage failed: no steps)") then `expected.first_steps_should_cover`, so each record in Studio shows both for manual review.
- `latency_s`, `retried`, `prompt_tokens`, `completion_tokens` and `first_steps` are measures: they have no goal and never count as a failing case.
- Run: `client.evaluation.run(project=Project(name="agent-soc-triage"), evaluation=Evaluation(name="soc-triage"), system=System(name=<model id>), dataset=<records>, task=..., evaluators=..., num_generations=runs)`. `--local` adds `local=True`: same run, printed in the terminal, nothing sent to Studio.
- Version every run: pass `tags=["version:<v>", "dataset:<f>"]` and `metadata={"version": <v>, "dataset": <f>}` to `client.evaluation.run`. `<v>` is the output of `git describe --tags --always --dirty`, run from the repository root (one repository holds the harness and the app, so one version covers both; `-dirty` marks uncommitted changes). `<f>` is the JSONL file name. If git fails, use `unknown`.
- Print the version, each evaluator's statistics, the failing cases (id and field), and `run.run_url` when not local.

## Done when

- `uv sync` installs everything from the lockfile
- `op run --env-file=.env -- uv run streamlit run app.py` works from `agent-soc-triage/`
- `op run --env-file=.env -- uv run dev_eval.py ../harness/evals/golden-dev.jsonl` runs end to end
- `op run --env-file=.env -- uv run studio_eval.py ../harness/evals/golden-dev.jsonl --local` runs end to end
- 1Password may ask the user to confirm: wait for it. A 401 error means the key was not resolved: report it, do not change the code to work around it
