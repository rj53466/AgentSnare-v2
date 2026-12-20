# AgentSnare

AgentSnare gives security teams a way to detect and investigate automated reconnaissance against their web applications. It uses decoy assets to collect evidence and shows analysts which actions led to an alert.

## What to show

| Demonstration | What the audience should take away |
| --- | --- |
| Open the synthetic incident and replay its timeline | An analyst can see what happened in order and inspect the evidence behind the severity. |
| Ask the analyst a plain-English question in template mode | The core investigation works without a model provider. Recommendations stay subject to analyst judgment. |
| Open Attribution and download the executive report | Attribution expresses uncertainty. Analysts can share evidence and summaries through existing workflows. |

## What the evidence supports

Local checks cover the dashboard, analyst, exports, and session-consistent decoy rotation. The false-positive harness reported 0 of 40 benign sessions flagged and 0 of 60 non-AI sessions reached the confirmed AI tier. These are controlled test results. The demo shows synthetic records.

## Pilot questions

- How many alerts can an analyst verify from the supplied evidence?
- How long does the analyst take to reach a disposition?
- How does detection behave across ordinary user and approved scanner traffic?
- Do the dashboard, reports and SIEM receive the evidence needed for the team's response?

The remaining field work is deployment validation from a separate machine, live delivery to the chosen SIEM, and accuracy measurement on real, held-out labelled sessions. The product can be demonstrated in template mode today.
