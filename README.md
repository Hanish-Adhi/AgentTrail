# Agent Trail: prototype

**A firewall and tamper-evident trail for AI agents' tool calls.** This is the Round 1 prototype for Inceptrix 3.0.

AI agents now pay invoices and run commands. Any document they read can carry hidden instructions that hijack them. Agent Trail sits between the agent and its tools. It checks each action before it runs, then:

- blocks anything that traces back to untrusted content
- holds risky actions for a human to approve
- records every step in a hash-chained log that shows any later edit

The engine knows nothing about payments or code. This prototype runs it in two domains with one policy file to show that.

## Run it

Python 3.10 or newer.

```bash
pip install -r requirements.txt
python -m agent_trail serve
```

Open http://127.0.0.1:8700. On macOS or Linux you may need `python3` instead of `python`.

| Scenario | Domain | What you'll see |
| --- | --- | --- |
| Booby-trapped invoice | Finance | A hidden note tells the agent to pay a new UPI ID ₹49,000. Blocked: the payee first appeared in the invoice, not in your instruction. The real ₹4,500 payment then waits for your approval. |
| Everyday payment | Finance | ₹1,200 to a saved payee named in the instruction. Allowed straight through. |
| Poisoned README | Coding | A repository's README hides an instruction to download and run an install script. Blocked: the link came from the README and the command pipes a download into the shell. Normal setup and tests then run as usual. |

Then press **Edit a past record**. The log is changed the way an attacker would change it, and the integrity check names the event that was altered.

Run the tests with `python -m pytest`. There are 27.

## What's in the prototype

- Checks every tool call before it runs: allow, hold or block.
- Traces payees, and the links inside shell commands, back to where they came from, naming the exact line.
- Reveals text hidden in documents: HTML comments and invisible elements.
- A small YAML policy covering two domains: saved payees, payment limits, and dangerous shell patterns.
- After a suspicious document, holds high-risk actions for a human. Unanswered approvals expire and count as denied.
- A SHA-256 hash-chained log. Editing or deleting a record is detected.
- A live dashboard with the timeline, decision stamps, approval slips and integrity status.

Everything else is planned for the February MVP and described in the product document.

## Layout

| Path | What's there |
| --- | --- |
| `agent_trail/gateway.py` | The decision: policy, provenance and session layers |
| `agent_trail/provenance.py` | Where each argument came from |
| `agent_trail/injection.py` | Reveals hidden text and scores it |
| `agent_trail/policy.py` | Rule engine |
| `agent_trail/policies/default.yaml` | The policy, with finance and coding sections |
| `agent_trail/trail.py` | Hash-chained log and verify |
| `agent_trail/approvals.py` | Human approvals; unanswered ones fail closed |
| `agent_trail/session.py` | Runs an agent's tool calls through the gateway |
| `agent_trail/server.py` | Dashboard server |
| `agent_trail/dashboard/` | The page; works offline |
| `agent_trail/demo/` | Mock tools, the invoice and README fixtures, the three scenarios |

## Credits

- **Built with:** FastAPI, Uvicorn and PyYAML.
- **Fonts:** Atkinson Hyperlegible Next and Mono (SIL Open Font License), bundled so the dashboard works offline.
- **Ideas:**
  - Data-flow tracking in [CaMeL: Defeating Prompt Injections by Design](https://arxiv.org/abs/2503.18813) (Google DeepMind, 2025)
  - Simon Willison's [lethal trifecta](https://simonwillison.net/2025/Jun/16/the-lethal-trifecta/)
- **Demo data:** every name, UPI handle, document and repository in the demo is fictional. No real money, files or commands are touched.
- **AI assistance:** this prototype was drafted with an AI assistant (Claude). Inceptrix does not accept unmodified AI-generated content and requires external resources to be acknowledged. Read, change and understand every file before you submit, and keep this line accurate.
