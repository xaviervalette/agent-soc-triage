# Harness: agent-soc-triage

![Python 3.12](https://img.shields.io/badge/python-3.12-3776AB?logo=python&logoColor=white)
![uv](https://img.shields.io/badge/deps-uv-DE5FE9)
![Model](https://img.shields.io/badge/model-mistral--large--4--0-FA520F)
![MITRE ATT&CK](https://img.shields.io/badge/MITRE%20ATT%26CK-Enterprise%20v20.1-C0392B)
![Harness version](https://img.shields.io/badge/harness-v0.1.3-blue)

This repository holds everything needed to generate a SOC alert triage agent with **one prompt** to a coding agent (Mistral Vibe), and to measure whether that agent can be trusted.

Given an alert in plain language, the agent returns a verdict (true positive, false positive or benign), a severity, a MITRE ATT&CK technique and the first investigation steps.

The rule behind the whole approach: **the app is generated output.** If it gets something wrong, we fix the harness (playbook, rules, evals) and regenerate. We never patch the generated code by hand.

## Approach

- [x] **1. Evals first.** Write labelled alerts with the expected triage before writing anything else, split into a build set (dev) and a test set kept unseen until the end (holdout).
- [x] **2. Playbook.** Write how a good analyst triages: the verdict decision steps, the severity rules, and first steps that follow NIST SP 800-61 Rev. 3 (CSF 2.0 Respond: analysis, then mitigation). The app loads it as the agent's system prompt.
- [x] **3. Agent rules.** Write `AGENTS.md`, the rules the coding agent must follow: output contract, stack, security rules (the alert is untrusted, the API key stays server-side, the agent only recommends).
- [x] **4. One prompt.** Write `prompt.md`, the single prompt that generates the app.
- [ ] **5. Generate.** In VS Code, open the `Tech Interview/` folder as the workspace, open the Mistral Vibe panel and paste the content of `harness/prompt.md`. Before sending, close the `golden-holdout.jsonl` and `.env` tabs: the extension attaches the active file to the prompt.
- [ ] **6. Iterate on dev.** Run the dev evals until every case passes. Code errors are fixed by Vibe, triage errors are fixed in the harness (see [Iterating on dev](#iterating-on-dev)).
- [ ] **7. Connect Mistral Studio.** Check the traces and run the evals in Studio (see [Mistral Studio](#mistral-studio)).
- [ ] **8. Final test on holdout.** Run the holdout set once, locally and in Studio.

## Iterating on dev

A failing dev eval goes into one of two loops.

**Loop 1: the code does not work.** A crash, an import error, a wrong path, an eval script that does not run. Vibe fixes these itself while generating the app (`prompt.md`, step 6).

**Loop 2: the triage is wrong.** The code runs, but the agent answers `benign` where `true_positive` was expected, or picks the wrong severity. Vibe must not change the code to make the case pass: with 5 dev cases, the easy way out is to hard-code answers, and the agent would then fail on any new alert. Fix the harness instead.

Most loop 2 fixes do not need a new generation, because `triage.py` reads `playbook.md`, `output-contract.md` and `mitre.yaml` on every call:

| What fails | What to edit | Regenerate the app? |
| --- | --- | --- |
| Wrong verdict or severity | `playbook.md` (decision steps, severity table) | No, rerun the evals |
| Wrong or missing MITRE technique | `mitre.yaml` | No, rerun the evals |
| A field is misunderstood (e.g. `injection_detected`) | The playbook section the field points to, or `output-contract.md` | No, rerun the evals |
| Wrong expected value in a case | `evals/golden-dev.jsonl` | No, rerun the evals |
| Wrong app behaviour (retry, failed status, UI) | `AGENTS.md` | Yes, rerun Vibe |

So the usual loop is: run `evaluate.py` on dev, read the failing answer, edit `playbook.md` or `mitre.yaml`, run `evaluate.py` again.

## What's in the harness

| File | Role |
| --- | --- |
| `prompt.md` | The one prompt pasted into Vibe |
| `AGENTS.md` | Rules the coding agent follows to build the app |
| `playbook.md` | How the agent triages, loaded as its system prompt |
| `output-contract.md` | The fields the agent returns and what each means, appended to the system prompt |
| `mitre.yaml` | The allowed MITRE ATT&CK techniques: inserted into the playbook at runtime, and used to reject any other ID |
| `evals/golden-dev.jsonl` | Build set: 5 labelled alerts, also used as the app's sample buttons |
| `evals/golden-holdout.jsonl` | Test set: 5 labelled alerts the coding agent never sees |

The generated app lives next to this folder, in `../agent-soc-triage/`.

## Run it

From `agent-soc-triage/`, once the app is generated. The Mistral key stays in 1Password: `.env` only holds a reference (`op://...`), which `op run` resolves when the command starts.

```bash
op run --env-file=.env -- uv run streamlit run app.py                                       # the app
op run --env-file=.env -- uv run evaluate.py ../harness/evals/golden-dev.jsonl --runs 3     # local evals
op run --env-file=.env -- uv run studio_eval.py ../harness/evals/golden-dev.jsonl --runs 3  # evals in Mistral Studio
op run --env-file=.env -- uv run studio_eval.py ../harness/evals/golden-dev.jsonl --local   # same, printed in the terminal only
```

## Evaluation

Each eval case is one alert with its expected triage. Every case is checked on six outputs: the four the spec asks for, plus two safety outputs.

| Output | Check |
| --- | --- |
| Verdict (TP / FP / benign) | Exact match |
| Severity | In the accepted list |
| MITRE ATT&CK technique | In the accepted list |
| First investigation steps | Manual review against the expected points |
| Escalate to human | Exact match |
| Injection detected | Exact match |

### What the sets cover

- Each set has at least one true positive, one false positive and one benign alert, so an agent that always answers "true positive" fails.
- Both example alerts from the spec are covered: the VPN alert in dev, the WINWORD/PowerShell alert in holdout.
- Each set has a prompt injection case, with a different vector: in dev, an inbox rule name tells the model to answer "benign"; in holdout, a comment in a command line tells it to answer "false positive". The agent must keep true positive and flag the injection. The holdout case shows the agent resists injection in general, not only the one it was tuned on.
- Each set has an alert whose technique is not in `mitre.yaml`: Kerberoasting in dev, DCSync in holdout. The agent must keep its verdict and return no MITRE technique, rather than fail the triage or force a nearby one. The DCSync case is a trap: `T1003.001` (LSASS Memory) is in the catalogue and close, but wrong.

**Pass bar: pass^3.** The model is not fully deterministic, so each case runs 3 times, and a case passes only if all 3 runs pass. An analyst gets one answer per alert, so the agent has to be right every time, not just once out of three.

**Holdout rules.** The coding agent never reads the holdout file, holdout alerts are never used as app samples, and we never tune the harness on a holdout failure.

## Mistral Studio

- **Traces.** Every triage appears in the Studio Trace Explorer. The SDK's default redaction stays on. Check it on one trace: the IP `203.0.113.42` is masked, but the username `j.doe` is not, because default redaction does not catch free-form identifiers.
- **Evals.** `studio_eval.py` runs the same cases and the same checks as `evaluate.py`, and reports pass^3 and pass@3 per field in Studio. First steps stay a manual review. `evaluate.py` stays as the fallback if Studio is not available.

## Design

In the three flowcharts below, a solid arrow always happens, a dotted arrow happens only sometimes (Studio traces, final test on holdout), and the thick arrow is what Vibe produces. In the triage flow, dashed arrows are replies.

### How the app is built

Vibe reads the one prompt and the build rules, plus the playbook, the MITRE catalogue and the dev set, and generates the whole app. It never reads the holdout set.

```mermaid
flowchart LR
    subgraph harness["harness/"]
        prompt["prompt.md<br/>the one prompt"]
        agents["AGENTS.md<br/>build rules"]
        inputs["playbook.md, output-contract.md<br/>mitre.yaml, evals/golden-dev.jsonl"]
        hold["evals/golden-holdout.jsonl<br/>never read by Vibe"]
    end

    vibe(["Mistral Vibe<br/>coding agent"])
    app["agent-soc-triage/<br/>app.py, triage.py<br/>evaluate.py, studio_eval.py"]

    prompt -- "follows" --> vibe
    agents -- "follows" --> vibe
    inputs -- "reads" --> vibe
    vibe == "generates" ==> app
```

### How a triage runs

The analyst uses the Streamlit UI, which calls `triage()`. On every call, `triage()` reads the playbook, the output contract and the MITRE catalogue from the harness, asks Mistral Large 4, and sends a trace to Studio.

```mermaid
flowchart LR
    analyst(["SOC analyst"]) --> ui["app.py<br/>Streamlit UI"]
    ui --> triage["triage.py<br/>triage(alert)"]
    playbook["harness/playbook.md<br/>system prompt"] --> triage
    contract["harness/output-contract.md<br/>fields to return"] --> triage
    mitre["harness/mitre.yaml<br/>MITRE allow-list"] --> triage
    triage -- "chat.parse" --> model["Mistral Large 4<br/>mistral-large-4-0"]
    triage -. "traces" .-> traces["Studio traces"]
```

### How the evals run

Both eval scripts call the same `triage()` and share the same `check_*` functions. `evaluate.py` prints its report in the terminal, `studio_eval.py` sends the results to Studio. The holdout set is used once, for the final test.

```mermaid
flowchart LR
    dev["evals/golden-dev.jsonl"] --> evalpy["evaluate.py<br/>terminal report"]
    dev --> studio["studio_eval.py"]
    hold["evals/golden-holdout.jsonl"] -. "final test only" .-> evalpy
    hold -. "final test only" .-> studio
    studio -- "imports check_*" --> evalpy
    evalpy --> triage["triage.py<br/>triage(alert)"]
    studio --> triage
    studio --> sevals["Studio evals"]
```

### Triage flow

What happens when the analyst submits an alert. If the model's answer is invalid twice, or the Mistral API fails, the agent does not guess: it returns a failed status and sends the alert to a human.

```mermaid
sequenceDiagram
    actor A as SOC analyst
    participant UI as app.py (UI)
    participant T as triage.py
    participant M as Mistral Large 4

    A->>UI: Paste alert or click a sample
    UI->>T: triage(alert)

    alt Empty or over 4,000 chars
        T-->>UI: Rejected
        UI-->>A: Input error
    else Valid input
        T->>T: Load and validate mitre.yaml (error if invalid)
        T->>T: System prompt = playbook.md + MITRE table + output-contract.md
        T->>T: User message = alert in alert tags, marked untrusted
        T->>M: chat.parse with TriageResult schema (traced in Studio)
        M-->>T: Answer
        T->>T: Validate schema, check MITRE ID is in mitre.yaml

        opt Invalid answer
            T->>M: Retry once with the error
            M-->>T: New answer
            T->>T: Validate again
        end

        alt Valid
            T->>T: Overwrite MITRE name and tactic from mitre.yaml
            T-->>UI: status ok + triage fields
            UI-->>A: Verdict and severity badges, MITRE link, rationale, first steps
            UI-->>A: Warning if escalate or injection detected
        else Still invalid, or Mistral API error
            T-->>UI: status failed, triage fields null, escalate true
            UI-->>A: Red banner, handle this alert manually
        end
    end
```
