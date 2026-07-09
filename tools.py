"""
Tools the agent can call.

Each tool is a plain Python function that takes simple arguments and returns
a JSON-serializable Python object (dict / list). The agent loop in agent.py is
what decides *when* to call these — this file only knows *how* to execute them.

Tool #1: scan_image — runs `trivy image` and returns a clean list of findings.
"""

import json
import subprocess

import requests

OSV_API = "https://api.osv.dev/v1/vulns/{cve_id}"
_DETAILS_MAX = 1500  # OSV "details" can be pages of markdown; cap what enters context


def scan_image(image_ref: str) -> dict:
    """
    Scan a container image with Trivy and return a normalized finding list.

    Args:
        image_ref: an image reference, e.g. "python:3.9-slim" or
                   "ghcr.io/org/app@sha256:...".

    Returns:
        A dict:
          {
            "image": "<image_ref>",
            "findings": [
              {
                "cve_id": "CVE-2023-1234",
                "package": "libfoo",
                "installed_version": "1.2.3",
                "fixed_version": "1.2.4",   # "" if no fix is published
                "severity": "HIGH",
              },
              ...
            ],
            "finding_count": <int>,
          }

    On failure (trivy missing, image not found, bad JSON) returns:
          {"error": "<message>", "image": "<image_ref>"}
    so the agent can read the failure instead of the process crashing.
    """
    cmd = ["trivy", "image", "--quiet", "--format", "json", image_ref]

    try:
        completed = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=300,  # image DB download + scan can be slow the first time
        )
    except FileNotFoundError:
        return {"error": "trivy is not installed or not on PATH", "image": image_ref}
    except subprocess.TimeoutExpired:
        return {"error": "trivy scan timed out after 300s", "image": image_ref}

    if completed.returncode != 0:
        # Trivy writes the real reason (auth, unknown image, etc.) to stderr.
        return {
            "error": f"trivy exited {completed.returncode}: {completed.stderr.strip()}",
            "image": image_ref,
        }

    try:
        raw = json.loads(completed.stdout)
    except json.JSONDecodeError:
        return {"error": "could not parse trivy JSON output", "image": image_ref}

    findings = _normalize(raw)
    return {
        "image": image_ref,
        "findings": findings,
        "finding_count": len(findings),
        "summary": _summarize(findings),
    }


def _normalize(raw: dict) -> list:
    """
    Flatten Trivy's nested JSON into a flat finding list.

    Trivy's shape is:
      {"Results": [ {"Target": "...", "Vulnerabilities": [ {...}, ... ]}, ... ]}
    Some results (e.g. the OS layer with no CVEs) omit "Vulnerabilities" entirely.
    """
    findings = []
    for result in raw.get("Results", []) or []:
        for vuln in result.get("Vulnerabilities", []) or []:
            findings.append(
                {
                    "cve_id": vuln.get("VulnerabilityID", ""),
                    "package": vuln.get("PkgName", ""),
                    "installed_version": vuln.get("InstalledVersion", ""),
                    "fixed_version": vuln.get("FixedVersion", ""),
                    "severity": vuln.get("Severity", "UNKNOWN"),
                }
            )
    return findings


def _summarize(findings: list) -> dict:
    """
    Compute an honest digest of the finding list so the agent reasons over
    counts it can trust, instead of eyeballing hundreds of raw rows.

    The tool counts; the agent judges. Everything here is mechanical and
    deterministic — the kind of arithmetic a model should never do by hand:

      severity_tally    count of raw findings per severity level
      unique_cve_count  distinct CVE ids (one CVE hits many sibling packages,
                        e.g. CVE-2026-13595 across libuuid1/login/mount/util-linux)
      total_findings    raw rows (unique_cve_count <= total_findings always)
      fixable           of the CRITICAL/HIGH findings, how many have a
                        fixed_version vs. none — the reachable-vs-present seed
    """
    levels = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"]
    severity_tally = {level: 0 for level in levels}
    unique_cves = set()
    crit_high_fixable = 0
    crit_high_no_fix = 0

    for f in findings:
        sev = f.get("severity", "UNKNOWN")
        severity_tally[sev] = severity_tally.get(sev, 0) + 1
        unique_cves.add(f.get("cve_id", ""))

        if sev in ("CRITICAL", "HIGH"):
            if f.get("fixed_version"):
                crit_high_fixable += 1
            else:
                crit_high_no_fix += 1

    return {
        "total_findings": len(findings),
        "unique_cve_count": len(unique_cves),
        "severity_tally": severity_tally,
        "critical_high_fixable": crit_high_fixable,
        "critical_high_no_fix": crit_high_no_fix,
    }


def enrich_cve(cve_id: str) -> dict:
    """
    Look up a single vulnerability in the OSV database and return a condensed
    view — the fields the agent needs to make a judgment, not the raw blob.

    Args:
        cve_id: a vulnerability id, e.g. "CVE-2026-31789".

    Returns:
        A dict:
          {
            "cve_id": "CVE-2026-31789",
            "summary": "<one-line summary>",
            "details": "<longer prose, truncated>",
            "aliases": ["GHSA-...", ...],
            "severity": ["CVSS_V3:<vector> (9.8)", ...],
            "affected_ranges": ["openssl: introduced 0 → fixed 3.5.5-1~deb13u2", ...],
            "fixed_version": "3.5.5-1~deb13u2",   # first fix seen, "" if none
            "references": ["https://...", ...],    # a few links, not all
          }

    On failure returns {"error": "<message>", "cve_id": "<cve_id>"} so the agent
    reads the failure and decides what to do — never raises.
    """
    url = OSV_API.format(cve_id=cve_id)

    try:
        resp = requests.get(url, timeout=15)
    except requests.exceptions.Timeout:
        return {"error": "OSV request timed out after 15s", "cve_id": cve_id}
    except requests.exceptions.RequestException as exc:
        return {"error": f"OSV request failed: {exc}", "cve_id": cve_id}

    if resp.status_code == 404:
        # OSV has no record — a real answer, not an error condition to hide.
        return {"error": f"{cve_id} not found in OSV", "cve_id": cve_id}
    if resp.status_code != 200:
        return {
            "error": f"OSV returned HTTP {resp.status_code}",
            "cve_id": cve_id,
        }

    try:
        raw = resp.json()
    except ValueError:
        return {"error": "could not parse OSV JSON response", "cve_id": cve_id}

    return _condense_osv(cve_id, raw)


def _condense_osv(cve_id: str, raw: dict) -> dict:
    """
    Flatten OSV's rich record down to the judgment-relevant fields.

    OSV's shape (the parts we use):
      {
        "summary": "...",
        "details": "... (can be very long markdown) ...",
        "aliases": ["GHSA-...", ...],
        "severity": [{"type": "CVSS_V3", "score": "<vector>"}, ...],
        "affected": [
          {"package": {"name": "openssl", ...},
           "ranges": [{"events": [{"introduced": "0"}, {"fixed": "3.5.5"}]}]},
          ...
        ],
        "references": [{"type": "ADVISORY", "url": "https://..."}, ...],
      }
    """
    details = raw.get("details", "") or ""
    if len(details) > _DETAILS_MAX:
        details = details[:_DETAILS_MAX].rstrip() + " …[truncated]"

    # Severity: OSV gives CVSS vectors; surface the vector plus its base score.
    severity = []
    for sev in raw.get("severity", []) or []:
        vector = sev.get("score", "")
        score = _cvss_base_score(vector)
        label = f"{sev.get('type', 'CVSS')}:{vector}"
        severity.append(f"{label} ({score})" if score else label)

    # Affected ranges: condense each package's introduced→fixed events to one line.
    # OSV often carries multiple range *types* per vuln: a GIT range whose events
    # are commit SHAs, and an ECOSYSTEM/SEMVER range whose events are real
    # versions. We surface all of them (labeled), but only trust a non-GIT range
    # for `fixed_version` — a commit hash is not an upgrade target, and reporting
    # one as "the fix" would be misleading.
    affected_ranges = []
    fixed_version = ""
    for affected in raw.get("affected", []) or []:
        pkg = (affected.get("package") or {}).get("name", "") or "?"
        for rng in affected.get("ranges", []) or []:
            rtype = rng.get("type", "?")
            introduced = ""
            fixed = ""
            for event in rng.get("events", []) or []:
                if "introduced" in event:
                    introduced = event["introduced"]
                if "fixed" in event:
                    fixed = event["fixed"]
            affected_ranges.append(
                f"{pkg} [{rtype}]: introduced {introduced or '0'} → "
                f"fixed {fixed or '(none)'}"
            )
            if fixed and not fixed_version and rtype != "GIT":
                fixed_version = fixed

    references = [
        ref.get("url", "")
        for ref in (raw.get("references", []) or [])
        if ref.get("url")
    ][:5]  # a handful of links is plenty for a judgment; don't dump dozens

    return {
        "cve_id": cve_id,
        "summary": raw.get("summary", ""),
        "details": details,
        "aliases": raw.get("aliases", []) or [],
        "severity": severity,
        "affected_ranges": affected_ranges,
        "fixed_version": fixed_version,
        "references": references,
    }


def _cvss_base_score(vector: str) -> str:
    """Best-effort: pull a base score if OSV embedded one, else "" — never raise."""
    # OSV stores the CVSS *vector*, not the numeric score, so there's usually
    # nothing to extract. We keep this as a hook and stay quiet if absent.
    return ""


if __name__ == "__main__":
    # Quick manual smoke test:
    #   python tools.py python:3.9-slim
    import sys

    image = sys.argv[1] if len(sys.argv) > 1 else "alpine:3.14"
    print(json.dumps(scan_image(image), indent=2))
