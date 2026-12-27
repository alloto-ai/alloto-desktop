"""Check the macOS portion of a product queue candidate's ci-gate."""

import json
import os
import subprocess
import sys

# The called workflow's job name includes the caller's display name.
LANES = {
    "queue-macos-15": ("macos-15", "queue (macos-15)"),
    "screenshots-macos-15-intel": ("macos-15-intel", "screenshots (macos-15-intel)"),
    "screenshots-macos-26-intel": ("macos-26-intel", "screenshots (macos-26-intel)"),
}
NO_RUNNER = "The job was not acquired by Runner of type hosted even after multiple attempts"


def api(path):
    return json.loads(
        subprocess.check_output(
            ["gh", "api", f"repos/{os.environ['GITHUB_REPOSITORY']}/{path}?per_page=100"],
            timeout=45,
        )
    )


def attempt_jobs():
    run = int(os.environ["GITHUB_RUN_ID"])
    attempt = int(os.environ["GITHUB_RUN_ATTEMPT"])
    data = api(f"actions/runs/{run}/attempts/{attempt}/jobs")
    jobs = data["jobs"]
    # This workflow fits on one page. A partial response cannot prove uniqueness.
    if len(jobs) != data["total_count"]:
        raise ValueError("incomplete job list for this attempt")
    return jobs


def require_unassigned(jobs, image, caller):
    screenshot = "" if image == "macos-26-intel" else " + screenshot"
    name = f"{caller} / desktop checks{screenshot} ({image})"
    matches = [job for job in jobs if job["name"] == name]
    if len(matches) != 1:
        raise ValueError(f"{image}: expected one job for this attempt, got {len(matches)}")
    job = matches[0]
    # An acquired VM can stop reporting before recording even its first step.
    # A cancellation alone (including manual cancellation) proves nothing.
    if not (
        job["run_id"] == int(os.environ["GITHUB_RUN_ID"])
        and job["run_attempt"] == int(os.environ["GITHUB_RUN_ATTEMPT"])
        and job["head_sha"] == os.environ["GITHUB_SHA"]
        and job["labels"] == [image]
        and job["status"] == "completed"
        and job["conclusion"] == "cancelled"
        and job["runner_id"] == 0
        and job["runner_name"] == ""
        and job["steps"] == []
    ):
        raise ValueError(f"{image}: job {job['id']} was assigned or lacks proof of non-assignment")

    # Tie the annotation to this job. Never follow a URL supplied by the response.
    check_path = f"check-runs/{int(job['id'])}"
    if not job["check_run_url"].endswith(f"/repos/{os.environ['GITHUB_REPOSITORY']}/{check_path}"):
        raise ValueError(f"{image}: mismatched check run")
    annotations = api(f"{check_path}/annotations")
    failures = [a for a in annotations if a["annotation_level"] == "failure"]
    if (
        len(annotations) >= 100
        or len(failures) != 1
        or failures[0]["path"] != ".github"
        or failures[0]["message"] != NO_RUNNER
    ):
        raise ValueError(f"{image}: GitHub did not confirm a hosted runner allocation failure")


def check(needs):
    jobs = None
    passed = 0
    for key, (image, caller) in LANES.items():
        lane = needs[key]
        result = lane["result"]
        if result in ("cancelled", "failure"):
            # A reusable workflow can report failure for a cancelled child.
            if jobs is None:
                jobs = attempt_jobs()
            require_unassigned(jobs, image, caller)
            print(f"| {image} | No hosted runner assigned | - |")
            continue
        if result != "success":
            raise ValueError(f"{image}: unexpected result {result!r}")
        outputs = lane["outputs"]
        for suite in ("ui-harness", "hosted-writes"):
            if outputs.get(suite) != "success":
                raise ValueError(f"{image}: missing or failed {suite}")
        artifact = "not captured on this image"
        if image != "macos-26-intel":
            url = outputs.get("artifact-url", "")
            if not url.startswith("https://") or not url[8:]:
                raise ValueError(f"{image}: missing validated screenshot")
            artifact = f"[validated artifact]({url})"
        print(f"| {image} | Passed, including UI and 31 config writes | {artifact} |")
        passed += 1
    if not passed:
        raise ValueError("No macOS runner acquired the candidate. At least one must pass.")


if __name__ == "__main__":
    try:
        check(json.loads(os.environ["NEEDS"]))
    except (KeyError, TypeError, ValueError, OSError, subprocess.SubprocessError) as error:
        sys.exit(f"macOS gate failed: {error}")
