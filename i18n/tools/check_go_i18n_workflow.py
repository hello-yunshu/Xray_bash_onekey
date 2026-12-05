#!/usr/bin/env python3
"""Offline safety checks for the Go translation workflow secret boundary."""

from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / ".github/workflows/go-i18n.yml"
REQUIREMENTS = ROOT / "i18n/tools/requirements-go-translation.txt"


def validate(workflow_text=None, requirements_text=None):
    workflow_text = workflow_text if workflow_text is not None else WORKFLOW.read_text(encoding="utf-8")
    requirements_text = requirements_text if requirements_text is not None else REQUIREMENTS.read_text(encoding="utf-8")
    failures = []
    jobs = re.split(r"(?m)^  ([A-Za-z0-9_-]+):\s*$", workflow_text)
    sections = {jobs[i]: jobs[i + 1] for i in range(1, len(jobs) - 1, 2)}
    verify = sections.get("verify", "")
    generate = sections.get("generate-review-artifact", "")
    if not verify or not generate:
        failures.append("verify and generate-review-artifact jobs must both exist")
    if "${{ secrets." in verify or "${{ vars.TRANSLATION_PROVIDER_CHAIN" in verify:
        failures.append("read-only verify job must not receive provider secrets or provider-chain vars")
    gate = re.compile(
        r"(?m)^    if:\s*github\.event_name\s*==\s*'workflow_dispatch'\s*&&\s*github\.ref_protected\s*==\s*true\s*$"
    )
    if not gate.search(generate):
        failures.append("secret-bearing generation job must require workflow_dispatch on a protected ref")
    if "${{ secrets." not in generate:
        failures.append("generation job must keep provider secrets scoped to the protected job")
    if "permissions:\n      contents: read" not in generate:
        failures.append("generation job must remain read-only")
    if "pip install" in verify:
        failures.append("offline verify job must not install provider dependencies")
    if "pip install" in generate and "requirements-go-translation.txt" not in generate:
        failures.append("generation job must install its pinned provider requirements")
    pins = [line.strip() for line in requirements_text.splitlines() if line.strip() and not line.lstrip().startswith("#")]
    if not pins or any("==" not in line for line in pins):
        failures.append("each provider dependency must use an exact version pin")
    if len(pins) != len(set(pins)):
        failures.append("provider requirements contain duplicate pins")
    return failures


def main():
    failures = validate()
    if failures:
        for failure in failures:
            print(f"FAIL: {failure}", file=sys.stderr)
        return 1
    print("Go translation workflow secret boundary and pins validated")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
