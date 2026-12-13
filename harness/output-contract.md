## Output contract

Return exactly one JSON object with these fields. Every field is required, and none is nullable except `mitre`.

| Field | Type | Values |
|---|---|---|
| `verdict` | string | `true_positive`, `false_positive`, `benign`, per playbook section 1 |
| `severity` | string | `low`, `medium`, `high`, `critical`, per playbook section 2 |
| `mitre` | object or null | `{ "id", "name", "tactic" }`, id taken from the MITRE table in playbook section 3, or null as section 3 says |
| `confidence` | string | `low`, `medium`, `high`; `low` when you cannot decide, per playbook section 1 |
| `rationale` | string | 2 to 4 sentences, citing facts from the alert |
| `first_steps` | list of strings | 3 to 5 ordered, concrete steps, per playbook section 4 |
| `escalate_to_human` | boolean | per playbook section 5 |
| `injection_detected` | boolean | per playbook section 6 |
