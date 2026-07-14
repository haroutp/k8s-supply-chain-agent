# k8s-supply-chain-agent

**A container-image supply-chain agent — the check you'd run before an image hits your cluster. It scans, triages, and writes an honest admission verdict.**

Raw scanners lie by exaggeration. Point one at `python:3.9-slim` and it screams **298 findings, 5 CRITICAL** — but 298 raw findings are really **118 unique CVEs** (the same CVE counted once per sibling package), and one of those "CRITICAL"s is a bug that only fires on 32-bit platforms with a >1GB certificate: on a 64-bit image, it isn't reachable. A scanner can't tell you that. This agent can. It argues the false alarms down with cited reasoning, verifies the decisive CVEs against a second source, and **shows its work so you can check it** — so you act on what's real, not on the noise.

## What it does

Given an image, the agent runs one loop: **scan** it with [Trivy](https://trivy.dev/), **triage** the honest digest (unique-CVE count, severity spread, what's fixable), **enrich** only the decisive CVEs against the [OSV](https://osv.dev/) database, and write a **verdict** — `BLOCK` / `REVIEW` / `PASS` — with the fixes worth making and the findings it consciously isn't escalating. The model makes the decisions (which CVEs to investigate, when to stop, what to conclude); the code just runs the tools it asks for and hands back the results. For *how* the loop works and *why* it's built this way, see [ARCHITECTURE.md](ARCHITECTURE.md).

![Agent loop architecture](docs/architecture.svg)

## Running it

### Prerequisites

- **Python 3.x**
- **Trivy** installed and on your `PATH` — see the [Trivy install guide](https://trivy.dev/latest/getting-started/installation/) (`brew install trivy` on macOS). On its first scan Trivy downloads its vulnerability database (~one-time, ~30s).
- **An Anthropic API key** — the agent reasons via the Anthropic API (paid usage). Get a key from the [Anthropic Console](https://console.anthropic.com/).

### Setup

```bash
git clone <this-repo-url>
cd k8s-supply-chain-agent
pip install -r requirements.txt
cp .env.example .env      # then edit .env and paste in your key
```

That's it — the agent loads `.env` automatically on startup. `.env` is gitignored, so your key never gets committed; `.env.example` is the checked-in template.

> Prefer not to use a file? Export the key instead and skip the `.env` step: `export ANTHROPIC_API_KEY=sk-ant-...`. Either way the key is read from the `ANTHROPIC_API_KEY` environment variable — never hardcoded.

### Run

```bash
python3 agent.py python:3.9-slim
```

You can pass any image reference Trivy can reach — a public image (`nginx:1.25`), a private-registry image you're logged into, or one you built locally (`docker build -t my-app:dev . && python3 agent.py my-app:dev`).

### What to expect

The run narrates itself as it goes: it scans once, prints `↳` **grounding lines** showing exactly what each tool returned, reasons over the digest, enriches the handful of CVEs it decides matter, and prints a verdict. Those `↳` lines are the point — every claim in the verdict is traceable to a tool result you can see. For a full, annotated run, read [examples/sample-run.md](examples/sample-run.md).

## Scope

This is a focused build with deliberate boundaries — reachability is a reasoned argument (not call-graph proof), it scans one hand-named image (not a manifest or live cluster), and it uses a hosted model. See [Limitations and what's next](ARCHITECTURE.md#limitations-and-whats-next) for the full, honest list.

## More

The complete writeup — the agent loop, the tool design, the honesty discipline, and what broke along the way — is in **[ARCHITECTURE.md](ARCHITECTURE.md)**.
