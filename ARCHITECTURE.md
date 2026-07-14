# Architecture

<!-- TODO: write in your own words -->
## What it does

A container-image supply-chain scanner with an agent on top. Raw scanners lie by exaggeration: 298 raw findings that are really 118 unique, because the same CVE gets counted across sibling packages. Trivy flagged CVE-2026-31789 as CRITICAL — and OSV’s CVSS agrees, 9.8. But OSV’s own detail text carries OpenSSL’s upstream assessment: the issue was assigned a Low severity, because the overflow only fires on 32-bit platforms and needs a >1GB certificate. The agent read past the score to the reasoning and downgraded it — on a 64-bit image, it isn’t reachable. A scanner can’t make that call. A reasoning agent can. It reasons over the findings, verifies the decisive ones against a second source, and writes a verdict a human can act on — with its reasoning visible so you can check it. It cuts the false alarms so you act on what’s real.

## Why it’s an agent, not a script

In a script, the human writes the decisions and the machine follows. In an agent, the human writes the loop and the tools it can reach for, and the model makes the decisions. *Decisions move out of the code and into the model's hands, one step at a time.* 
Trivy returns 298 findings, the code computes the digest — 118 unique CVEs, the severity tally, what’s fixable. Then the loop keeps asking Claude what to do next and does whatever it says. Call Claude; Claude replies with either “run this tool” or “I’m done, here’s the report.” If it’s a tool request, we run the tool and hand back the result then loop. Claude looks at the result and decides its next move based on what it just saw. Nobody wrote “enrich the CRITICALs.” The model looked at the digest, chose, spent its tool calls on them, and stopped when it had enough. That choice is the agent.
It cannot scan an image or enrich a CVE. It can’t invent tools, and it can’t run one without requesting it — when it asks for `scan_image`, the code decides whether to actually run Trivy. It doesn’t produce the numbers: the 118 unique CVEs, the fix version, the OSV description all come from the tools, not from the model. That’s deliberate — a model counting 298 rows by eye would get it wrong, and the whole project rests on the counts being honest. And it can’t loop forever, `MAX_ITERATIONS` is a ceiling. If it hasn’t finished in ten rounds, the loop stops it regardless of what it wants.
The two tools are its security boundary — you secure the model by limiting what it can reach. You can trust the facts even if you distrust the prose. And the ceiling guarantees the thing terminates and doesn’t drain your wallet. 

## How it works

**The stack.** Python, with Claude reached through the Anthropic API. Go is my stronger language and it's what my scanner is written in, but the LLM tool-use ecosystem is Python-first — the SDK, the patterns, the examples you find when you're stuck at 11pm. I picked Python so my time went into the loop mechanics I'd never built before rather than into plumbing. I used the hosted API rather than a local model because the loop depends entirely on tool-use, and smaller local models are fiddlier and reason worse about *when* to call *what* — on a deadline, that's debugging time I didn't want to spend wondering whether my loop was broken or the model was just confused. The honest cost of that choice: a local model would mean nothing leaves the machine, which is a genuinely attractive property for a tool that inspects artifacts. I traded it for a faster, more reliable first build.

**The tools** live in `tools.py`.

- `scan_image(image_ref)` — the "what's in this image?" tool. Give it an image name (`python:3.9-slim`); it runs Trivy under the hood and hands back a clean list of vulnerabilities plus an honest tally.
- `enrich_cve(cve_id)` — the "tell me more about this one" tool. Give it a single CVE id; it looks the record up in OSV for detail the scan alone doesn't have.

Both tools normalize rather than dump. Trivy's raw JSON is deeply nested and enormous; OSV records run to pages of prose. Each tool flattens its output to the handful of fields the model actually needs to reason. That isn't cosmetic — everything a tool returns rides along in the conversation on every subsequent turn, so noise costs money and crowds out signal.

![Agent loop architecture](docs/architecture.svg)

**One tool call, end to end:**

```
we send the question + the tool menu   
	→ model replies "call scan_image(...)" and pauses   (it asked; nothing ran)   
	→ our loop saves that reply, reads the request   
	→ run_tool → the real Python function → Trivy runs  (the only execution)
	→ we wrap the answer, tagged with the same id       (the id matches each result to the request it answers)
	→ we append it and resend the whole conversation    (the API is stateless — it doesn't remember the last turn)   
	→ model reads the answer and reasons
```

In a normal run that means: scan once, enrich the handful of CVEs it chose, then write the verdict. The loop is generic — it doesn't know which tool it's running — but the model has no reason to re-scan an image it already has results for.

The model doesn't see my Python — it sees a schema describing what each tool does and what arguments it takes. It's choosing from a described menu, not reading the code. And it can ask for several tools in one turn (mine requested three `enrich_cve` calls at once), which is why the ids matter: each result has to find its way back to the request it answers.

From there the loop has three exits: back to the top for another round, `end_turn` with a `stop_reason` when the model has reasoned enough and writes the verdict, or the iteration ceiling.

**Failure is information, not a crash.** Every tool hands back an `{"error": ...}` dict instead of throwing. A missing image or an OSV 404 flows back to the model as a readable result, and the model reasons about the failure — "OSV had no record; I'll fall back to Trivy" — instead of the program dying mid-run.

**The bounded loop is the same idea one level up.** If the model gets stuck calling tools in a circle, `MAX_ITERATIONS` stops it rather than spinning forever on a paid key — and it says so loudly, marking the output incomplete rather than passing off a half-finished run as a verdict.

## **The honesty discipline**

*Present* and *fixable* are scanned facts. Trivy found a vulnerable package in the image — present. A fixed version exists — fixable. *Reachable* is not a fact. It's the model's argument about whether the vulnerable code path can actually be hit in this workload. Scanners collapse the three, and that's the exaggeration: a CRITICAL that's present but not reachable isn't an emergency. The openssl CVE was exactly that — real, present, and unreachable on a 64-bit image.

It can't just be a prompt. A prompt is a request, and models drift. Honesty has to be structural — enforced by what the model can and can't reach, and visible so it can be checked. Two things made that urgent. OSV lags on fresh CVEs: `CVE-2026-31789` returned a 404 the first time I looked it up, and the freshest CVEs are often the ones the agent most wants to enrich. And you could see the tool *call* in the run, but not what came back — a confident claim followed a call with nothing visible in between. I couldn't tell grounded from guessed.

The fix has two layers. In the prompt: vulnerability specifics — severity, attack conditions, platform caveats — may only be asserted if a tool returned them; no record means the CVE is labeled **Unenriched** and reasoned about from Trivy's fields alone. In the narration: every tool result prints (the `↳` lines), so a reader sees exactly what the model had when it made each claim. The label fired and the narration made it visible — `libcap2` came back with no enrichment, and the model wrote *"Unenriched — reasoning from Trivy fields only."*

The failure mode wasn't that the model lied. It's that I couldn't have told if it had. The fix wasn't asking it to be honest — it was making dishonesty visible.

## What I learned — including what broke

I knew "agent" by name and had a vague idea of what it meant — *it just does stuff within certain boundaries.* Building one sharpened that a lot. An agent is a loop: the model is given a described set of tools, and at each step it decides what to do next based on what it just saw. There's no plan, no memory — the API keeps no state, so the whole conversation resends every turn. What makes it an agent isn't sophistication; it's that the decisions live in the model instead of in my code.

Two other things were new. The mechanics — tool schemas, reading `stop_reason` to tell a tool request from a finished answer, matching `tool_use_id` so each result finds the request it answers. And the design judgment — deciding what the model gets to decide, and what it should never touch.

While smoke-testing `enrich_cve` against `CVE-2023-5752`, a pip vulnerability, the tool came back with:

`"fixed_version": "e3dc91dad93a020b3034a87ebe59027f63370fe8"`

A git commit hash, presented as a version number. If that had reached the report, the agent would have told a user to "upgrade pip to `e3dc91dad93a…`" — which is not a thing anyone can do. The real answer was pip 23.3, and Trivy already had it.

OSV records often carry more than one range type for the same vulnerability. A `GIT` range tracks the fix by commit — its events are SHAs. An `ECOSYSTEM` (or `SEMVER`) range tracks it by release — its events are real version numbers like `23.3`. My code walked the ranges and grabbed the first `fixed` event it saw, with no regard for which kind it came from. The fix was to make the extraction range-type aware: skip `GIT` ranges, only accept a version from `ECOSYSTEM`/`SEMVER`.

Then the twist. After the fix, `fixed_version` came back **empty** — because that OSV record *only* has a GIT range. No ECOSYSTEM entry exists at all. The clean `23.3` lives in Trivy's data and in OSV's prose description, but not in OSV's structured fields. So the rule became: **Trivy is authoritative for the upgrade target; OSV enrichment is for context.** An empty OSV field doesn't mean "no fix exists" — it means OSV doesn't have it structured. That went into the system prompt, and it's why the final run correctly takes fix targets from Trivy and attack conditions from OSV.

The code looked fine on the page. Only running it against a real CVE caught it.

The first real scan returned 297 findings, and the naive design didn't survive it. I'd assumed I could hand the model the findings and let it reason. That's where the tool-counts-agent-judges split came from — I didn't design it in; the data forced it.

I went in assuming honesty was a prompt problem — write a careful enough instruction and the model behaves. It isn't. The problem wasn't that the model lied; it's that I'd built something where I couldn't have told either way. Honesty had to be structural, not requested.

The SHA bug looked correct on the page. The 297-findings problem didn't exist until a real image produced 297 findings. The grounding hole only appeared watching a live run. Reading the code caught nothing. Running it against real data caught everything.

## Limitations and what’s next

**Known limitations**

- Reachability is an argument, not call-graph analysis — I don't prove the vulnerable code executes.
- Single image, named by hand. Not a manifest, not a live cluster.
- No digest pinning — I scan a tag, and tags move.
- OSV coverage lags on fresh CVEs.
- Hosted model — nothing runs air-gapped; findings go to an API. For a tool that inspects artifacts, that's a real cost.

**What's next**

- **`parse_manifest`** — read a Kubernetes manifest or Helm chart and scan every image in a deployment spec before it ships. The most K8s-native next step, and the one I'd build first.
- **Pin by digest** so a run is reproducible.
- **Swap in a local model** so it runs fully offline, nothing leaving the machine.
- **A PASS example** — every sample run so far is a REVIEW verdict on a deliberately old image. Running it against a clean, current one would show the agent *not* raising alarms, which proves it isn't just a machine that finds problems.