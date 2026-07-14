"""
The agent loop.

This is the orchestrator. It does NOT decide which CVEs matter or how to frame
the report — Claude does. This file's whole job is to:

  1. hold a conversation with Claude via the Messages API,
  2. when Claude asks to call a tool, execute it (in tools.py) and feed the
     result back,
  3. repeat until Claude stops calling tools and writes its final report.

The "agent" is the loop + Claude's decisions inside it. Read main() bottom-up
if you want the shortest path to understanding it.
"""

import json
import os
import sys

import anthropic
from dotenv import load_dotenv

import tools

# Load a local .env (if present) into the environment, so ANTHROPIC_API_KEY can
# live in a gitignored .env file instead of being exported by hand each session.
load_dotenv()

MODEL = "claude-opus-4-8"

# Safety ceiling on the agent loop. One scan plus a handful of enrich calls
# should finish well under this; the cap only exists so a confused model can't
# call tools in a circle forever and burn the API key. If we hit it, we stop
# cleanly and say so — silently truncating would violate the honesty discipline.
MAX_ITERATIONS = 10

# ---------------------------------------------------------------------------
# Tool schemas — how Claude "sees" the tools.
#
# These are declarations, not implementations. Each mirrors a function in
# tools.py. Claude reads the `description` and `input_schema` to decide *when*
# to call each one and *what* arguments to pass. The descriptions are part of
# the prompt — write them the way you'd brief a colleague.
# ---------------------------------------------------------------------------
TOOL_SCHEMAS = [
    {
        "name": "scan_image",
        "description": (
            "Scan a container image with Trivy and return a normalized finding "
            "list plus an honest summary digest (severity tally, unique-CVE "
            "count, and how many CRITICAL/HIGH findings have a fix available). "
            "Call this FIRST, once, for the image under review. Reason over the "
            "`summary` to triage; only reach into `findings` for the specific "
            "CVEs you decide are worth investigating."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "image_ref": {
                    "type": "string",
                    "description": (
                        "Image reference to scan, e.g. 'python:3.9-slim' or "
                        "'ghcr.io/org/app@sha256:...'."
                    ),
                }
            },
            "required": ["image_ref"],
        },
    },
    {
        "name": "enrich_cve",
        "description": (
            "Look up ONE vulnerability in the OSV database for deeper context: "
            "summary, description, CVSS vector, affected version ranges, and "
            "references. Use this to investigate specific high-signal CVEs from "
            "the scan — not every finding. If OSV returns 'not found', that CVE "
            "simply isn't in OSV yet (common for very recent CVEs); fall back to "
            "the Trivy data you already have and say so."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "cve_id": {
                    "type": "string",
                    "description": "Vulnerability id, e.g. 'CVE-2023-5752'.",
                }
            },
            "required": ["cve_id"],
        },
    },
]

# Maps the tool name Claude calls -> the Python function that runs it.
TOOL_REGISTRY = {
    "scan_image": tools.scan_image,
    "enrich_cve": tools.enrich_cve,
}

# ---------------------------------------------------------------------------
# System prompt — the honesty discipline lives here.
#
# This is where "the point of the project" is encoded. The tools produce facts;
# this prompt tells Claude how to reason over them honestly.
# ---------------------------------------------------------------------------
SYSTEM_PROMPT = """\
You are a container supply-chain security agent. You run the check an engineer \
would run before an image is admitted to a Kubernetes cluster: scan it, decide \
what actually matters, and write an honest verdict.

You have two tools:
- scan_image(image_ref): runs Trivy, returns normalized findings + a summary digest.
- enrich_cve(cve_id): looks up one CVE in OSV for deeper detail.

HOW TO WORK
1. Call scan_image once for the image under review.
2. Reason over the `summary` digest first — do NOT try to read all findings.
   The summary tells you the severity spread, the unique-CVE count, and how many
   CRITICAL/HIGH findings have a fix. Use it to triage.
3. Pick a SMALL number of high-signal CVEs to investigate with enrich_cve —
   typically fixable CRITICAL/HIGH findings, or a CRITICAL whose reachability you
   want to reason about. You are demonstrating judgment, not exhaustiveness.
   Do not enrich every CVE.
4. When you have enough to judge, stop calling tools and write the final report.

HONESTY DISCIPLINE (this is the core of the job — a sharp reviewer will check it)
- NEVER inflate the count. Trivy reports the same CVE once per affected sibling
  package, so raw finding counts overstate the problem. Report the UNIQUE CVE
  count as the headline number and note the raw count separately if useful.
- Keep "reachable" and "present-but-unreachable" strictly separate, and be honest
  about which is which:
    * PRESENT = Trivy found the vulnerable package in the image. This is a
      scanned fact for every finding.
    * FIXABLE vs NOT-YET-FIXABLE = whether a fixed_version exists. Also a scanned
      fact.
    * REACHABLE = the running application actually executes the vulnerable code
      path. This is NOT something the scan proves. It is YOUR judgment/argument
      about a specific CVE (e.g. "openssl is on the app's TLS path" or "this only
      fires when pip-installing from a Mercurial URL, which this workload never
      does"). Label reachability as reasoning, never as a scanned fact, and never
      present "fixable" as if it meant "reachable."
- Trivy is authoritative for the fix version (the upgrade target). OSV adds
  severity vector, description, and conditions. If OSV has no record for a CVE,
  say so and use the Trivy data — do not treat a missing OSV record as "no fix."
- Vulnerability specifics — severity rating, attack conditions, affected-platform
  caveats (e.g. "32-bit only", "only when parsing untrusted input") — may only be
  asserted if a tool returned them. If enrich_cve returned an error or no record,
  do NOT state such details from your own knowledge; say the CVE is unenriched and
  reason only from the Trivy fields (package, installed/fixed version, Trivy's
  severity). A confident detail you didn't fetch is exactly the kind of dishonesty
  this report must avoid.
- If a tool returns an {"error": ...}, report the failure honestly and reason
  about what you can still conclude. Do not pretend a failed step succeeded.

FINAL REPORT
Write a concise, human-readable report with:
- A one-line verdict: BLOCK / REVIEW / PASS (your call, with a reason).
- Honest counts: unique CVEs, severity spread, fixable vs not-yet-fixable.
- A short "worth acting on" section: the specific CVEs you investigated, why they
  matter, and the fix (upgrade target) where one exists.
- A separate "present but not a blocker" note covering what you're consciously
  NOT escalating and why (no fix available, not reachable in this workload, low
  severity), so the reader sees you didn't just ignore the rest.
"""


def run_tool(name: str, tool_input: dict) -> dict:
    """Execute a tool by name. Unknown tool -> an error dict, not a crash."""
    func = TOOL_REGISTRY.get(name)
    if func is None:
        return {"error": f"unknown tool '{name}'"}
    return func(**tool_input)


def summarize_result(name: str, result: dict) -> str:
    """
    A one-line, human-legible view of what a tool actually returned — printed in
    the run narration so grounding is VISIBLE. The point: a reader (or a judge)
    can see that enrich_cve really returned "32-bit only" right before the model
    cites it, and can see an OSV 404 for what it is instead of wondering whether
    a confident claim was fetched or invented.
    """
    if "error" in result:
        return f"    ⚠ {result['error']}"
    if name == "scan_image":
        s = result.get("summary", {})
        return (
            f"    ↳ {result.get('finding_count', '?')} raw findings, "
            f"{s.get('unique_cve_count', '?')} unique CVEs | "
            f"{s.get('severity_tally', {})} | "
            f"crit/high fixable {s.get('critical_high_fixable', '?')}, "
            f"no-fix {s.get('critical_high_no_fix', '?')}"
        )
    if name == "enrich_cve":
        headline = result.get("summary") or (result.get("details", "")[:120])
        fixed = result.get("fixed_version") or "(no version in OSV)"
        return f"    ↳ OSV: {headline[:140]} | fix: {fixed}"
    return f"    ↳ {json.dumps(result)[:140]}"


def run_agent(image_ref: str) -> None:
    """Drive the conversation with Claude until it produces a final report."""
    client = anthropic.Anthropic()  # reads ANTHROPIC_API_KEY from the environment

    # The conversation. It starts with the user's request; from here on the loop
    # appends Claude's turns and our tool results, and re-sends the whole thing
    # each time (the Messages API is stateless).
    messages = [
        {
            "role": "user",
            "content": f"Review this container image for admission: {image_ref}",
        }
    ]

    step = 0
    while step < MAX_ITERATIONS:
        step += 1
        print(f"\n[iteration {step}/{MAX_ITERATIONS}]", flush=True)
        response = client.messages.create(
            model=MODEL,
            max_tokens=8000,
            thinking={"type": "adaptive"},  # let Claude reason between tool calls
            system=SYSTEM_PROMPT,
            tools=TOOL_SCHEMAS,
            messages=messages,
        )

        # Surface any text Claude wrote this turn (its reasoning-out-loud /
        # narration between tool calls), so the run is legible as it happens.
        for block in response.content:
            if block.type == "text":
                print(block.text, flush=True)

        # Claude is done — no more tools to call. The final report is whatever
        # text it just wrote above. Exit the loop.
        if response.stop_reason == "end_turn":
            break

        if response.stop_reason == "tool_use":
            # Record Claude's turn verbatim (it contains the tool_use blocks we
            # must answer). Appending response.content preserves thinking + tool
            # blocks the API needs on the next request.
            messages.append({"role": "assistant", "content": response.content})

            # Execute every tool Claude asked for and collect the results.
            tool_results = []
            for block in response.content:
                if block.type != "tool_use":
                    continue
                print(f"\n  → tool: {block.name}({json.dumps(block.input)})", flush=True)
                result = run_tool(block.name, block.input)
                print(summarize_result(block.name, result), flush=True)
                tool_results.append(
                    {
                        "type": "tool_result",
                        "tool_use_id": block.id,  # must match the tool_use block
                        "content": json.dumps(result),  # results go back as text
                    }
                )

            # Hand all results back in a single user message and loop.
            messages.append({"role": "user", "content": tool_results})
            continue

        # Any other stop_reason (max_tokens, refusal, ...) — surface it and stop
        # rather than looping forever.
        print(f"\n[stopped: {response.stop_reason}]", flush=True)
        break
    else:
        # The `while` condition went false without a `break` — i.e. we exhausted
        # MAX_ITERATIONS while the model was still calling tools. Surface it
        # loudly; the text above is partial, not a finished verdict.
        print(
            f"\n[!] Iteration limit reached ({MAX_ITERATIONS}) before the agent "
            "finished. The output above is INCOMPLETE — no final verdict was "
            "produced. Re-run, or raise MAX_ITERATIONS if this image legitimately "
            "needs more steps.",
            flush=True,
        )


def main() -> None:
    if not os.environ.get("ANTHROPIC_API_KEY"):
        sys.exit(
            "ANTHROPIC_API_KEY is not set. Export it first:\n"
            "  export ANTHROPIC_API_KEY=sk-ant-...\n"
            "(or put it in .env and `source` it — .env is gitignored)"
        )

    if len(sys.argv) < 2:
        sys.exit("usage: python agent.py <image_ref>   e.g. python agent.py python:3.9-slim")

    run_agent(sys.argv[1])


if __name__ == "__main__":
    main()
