"""Compare original and candidate dependency code in private copies, without changing the app build."""
import argparse
import json
from pathlib import Path
import subprocess
from sing_tun_candidate import ROOT, SOURCE_SHA256, clean_env, prepare, sha256


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--directory", type=Path, required=True, help="New directory outside the repository")
    args = parser.parse_args()
    output = args.directory.resolve()
    source, variants = prepare(output)
    env = clean_env()
    outcomes = {}
    concurrent = "TestNetodeLazyCloseUnlocksAfterConcurrentHandshakeFailure"
    first = "TestNetodeLazyFirstCloseReleasesMutex"
    half = "TestNetodeLazySuccessfulCloseWritePreservesRead"
    original_failures = {concurrent, first, half} | {
        name + "/" + method for name in (concurrent, first) for method in ("Close", "CloseRead", "CloseWrite")}
    for kind, count, expected_failures in (("original", 1, original_failures), ("mutex", 1, {half}), ("mutex-and-half-close", 20, set())):
        result = subprocess.run(["go", "test", "-json", "-timeout=90s", "-modfile", str(variants[kind]["modfile"]),
                                 "-tags", "with_gvisor", "-ldflags=-checklinkname=0", "github.com/sagernet/sing-tun",
                                 "-run", "^TestNetodeLazy", "-count=" + str(count)],
                                cwd=ROOT, env=env, capture_output=True, text=True, timeout=180)
        log = result.stdout + result.stderr
        (output / (kind + ".log")).write_text(log, encoding="utf-8")
        events = [json.loads(line) for line in result.stdout.splitlines() if line.startswith("{")]
        failures = {event["Test"] for event in events if event.get("Action") == "fail" and "Test" in event}
        passes = sum(event.get("Action") == "pass" and "Test" in event for event in events)
        verified = failures == expected_failures and (result.returncode != 0 if expected_failures else result.returncode == 0 and passes == 9 * count)
        verified = verified and "panic:" not in log and "could not establish" not in log
        if kind == "original":
            verified = verified and all(method + suffix in log for method in ("Close", "CloseRead", "CloseWrite")
                for suffix in (" returned while holding handshakeAccess", " first close retained handshakeAccess"))
        if expected_failures:
            verified = verified and "CloseWrite closed the read side" in log
        outcomes[kind] = {"exit_code": result.returncode, "expected_result_verified": verified, "repetitions": count,
                          "failed_tests": sorted(failures), "passed_test_events": passes}
        if not verified:
            raise SystemExit("Dependency regression was inconclusive; inspect " + str(output / (kind + ".log")))
    if sha256(source / "stack_gvisor_lazy.go") != SOURCE_SHA256:
        raise SystemExit("Module cache changed during the test")
    report = {"status": "LOCK_LEAK_AND_HALF_CLOSE_REPRODUCED_FULL_CANDIDATE_PASSED", "original_source_sha256": SOURCE_SHA256,
              "outcomes": outcomes, "module_cache_unchanged": True, "app_dependency_or_apk_patched": False,
              "cause_of_phone_idle_failure_established": False, "race_detector_executed": False}
    (output / "validation.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report))


if __name__ == "__main__":
    main()
