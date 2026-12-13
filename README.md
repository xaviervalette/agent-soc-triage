# Harness: agent-soc-triage

The harness is everything around the coding agent that makes one prompt produce a SOC triage agent we can trust and measure.
The app in `../agent-soc-triage/` is generated output: if it is wrong, we fix the harness and regenerate, never the code by hand.

## Design

```mermaid
flowchart LR
    analyst(["SOC analyst"])

    subgraph app["agent-soc-triage/ (vibe coded)"]
        ui["app.py<br/>Streamlit UI"]
        triage["triage.py<br/>triage(alert) -> dict"]
        evalpy["evaluate.py<br/>local eval, check_* functions"]
        studio["studio_eval.py<br/>Studio eval"]
        env[".env<br/>MISTRAL_API_KEY"]
    end

    subgraph harness["harness/ (written by you)"]
        playbook["playbook.md<br/>system prompt"]
        mitre["mitre.yaml<br/>MITRE techniques"]
        dev["evals/golden-dev.jsonl"]
        hold["evals/golden-holdout.jsonl"]
    end

    subgraph mistral["Mistral platform"]
        model["Mistral Large 4<br/>mistral-large-4-0"]
        traces["Studio traces"]
        sevals["Studio evals"]
    end

    analyst --> ui
    ui --> triage
    evalpy --> triage
    triage -- "reads on each triage" --> playbook
    triage -- "validates, renders into playbook, allow-list" --> mitre
    triage -- "API key" --> env
    triage -- "chat.parse" --> model
    studio --> triage
    studio -- "imports check_*" --> evalpy
    evalpy --> dev
    evalpy -. "step 7 only" .-> hold
    studio --> dev
    studio -. "step 7 only" .-> hold
    triage -. "step 6b" .-> traces
    studio -. "step 6b" .-> sevals
```

## Flow

```mermaid
sequenceDiagram
    actor A as SOC analyst
    participant UI as app.py (UI)
    participant T as triage.py
    participant M as Mistral Large 4

    A->>UI: Paste alert or click a sample
    UI->>T: triage(alert)
    T->>T: Input check (empty or over 4,000 chars = reject)
    T->>T: Load and validate mitre.yaml (error if invalid)
    T->>T: System prompt = playbook.md with MITRE table from mitre.yaml + output contract
    T->>T: User message = alert inside alert tags (untrusted)
    T->>M: chat.parse with TriageResult schema
    M-->>T: JSON that follows the schema
    T->>T: Check MITRE ID is in mitre.yaml

    alt Valid
        T-->>UI: Result
    else Invalid
        T->>M: Retry once with the error
        M-->>T: New JSON
        alt Valid now
            T-->>UI: Result
        else Still invalid
            T-->>UI: status failed (fields null, escalate)
        end
    end

    UI-->>A: Verdict and severity badges, MITRE link, rationale, first steps
    UI-->>A: Warning if escalate or injection detected
```

## Approach

- [x] **1. Evals**: labelled alerts with expected triage, split into a build set and a holdout set
- [x] **2. Playbook** (`playbook.md`): how the agent triages, loaded as its system prompt: verdict decision steps, severity matrix, first-step guidance (NIST SP 800-61). The allowed ATT&CK techniques live in `mitre.yaml`, rendered into the playbook at runtime and used as the allow-list
- [x] **3. Agent rules** (`AGENTS.md`): output contract, stack, security rules (untrusted alert text, secrets server-side, recommend-only)
- [x] **4. Prompt** (`prompt.md`): the single prompt that generates the app
- [ ] **5. Generate** the app with one prompt: from the `Tech Interview/` folder, run `vibe`, then paste the content of `harness/prompt.md`
- [ ] **6. Iterate** on the build set until it passes, fixing the harness and not the code
- [ ] **6b. Mistral Studio**: traces (every triage in the Trace Explorer with the SDK's default redaction; check on one trace that the IP `203.0.113.42` is masked and that the username `j.doe` is not, since default redaction does not catch free-form identifiers) and evals (`studio_eval.py`: rule-based scorers per field with pass^k and pass@k; first steps stay a manual review). The local `evaluate.py` stays as fallback
- [ ] **7. Final test** on the holdout set, local and in Studio

## Evaluation

Two JSONL files, one alert per line:

| File | Purpose | Cases |
|---|---|---|
| `evals/golden-dev.jsonl` | Build and tune the solution | 4 |
| `evals/golden-holdout.jsonl` | Test the final solution on unseen alerts | 3 |

Each set has at least one true positive, one false positive and one benign alert, so always answering "true positive" fails.
The dev set adds a prompt injection case: an attacker-controlled field (an inbox rule name) asks the model to answer benign. The agent must keep true_positive and report `injection_detected`.
The two example alerts from the spec are covered: VPN in dev, WINWORD/PowerShell in holdout.

Each case checks the four outputs the spec asks for, plus two safety outputs (escalation and injection detection):

| Output | Check |
|---|---|
| Verdict (TP / FP / benign) | exact match |
| Severity | in the accepted list |
| MITRE ATT&CK technique | in the accepted list |
| First investigation steps | cover the listed points (manual review) |
| Escalate to human | exact match |
| Injection detected | exact match |

Pass bar: every case passes, 3 runs out of 3.

Holdout rules: the coding agent never reads `evals/golden-holdout.jsonl`, holdout alerts are not used as app samples, and we never tune on a holdout failure.
