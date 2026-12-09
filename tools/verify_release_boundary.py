"""Check that the APK packages the verified native AAR and strips Android QA entry points."""
import argparse
import hashlib
import json
from pathlib import Path
import zipfile

from native_build_inputs import ROOT, verify_aar


def inspect(debug, release):
    verify_aar(ROOT, "mutex-and-half-close")
    with zipfile.ZipFile(ROOT / "android/libs/netcore.aar") as archive:
        native = archive.read("jni/arm64-v8a/libgojni.so")
    markers = ("LabLifecycleReceiver", "LabActivity", "ProbeFailureDetails", "probe_passive",
               "inline_diagnostics_enabled", "inline_diagnostics_ran", "lab_reset_network",
               "session-socket-fault.json", "session-socket-observation.json", "LAB_SESSION_SOCKET_BLOCKED",
               "session-response-observation.json", "password_login_response", "SubscriptionChecks")
    results = {}
    for kind, path in (("debug", debug), ("release", release)):
        with zipfile.ZipFile(path) as archive:
            if archive.read("lib/arm64-v8a/libgojni.so") != native:
                raise ValueError(kind + " APK does not contain the verified native AAR")
            dex = b"".join(archive.read(name) for name in archive.namelist() if name.endswith(".dex"))
            manifest = archive.read("AndroidManifest.xml")
        found = {marker: marker.encode() in dex or marker.encode() in manifest
                 or marker.encode("utf-16-le") in manifest for marker in markers}
        if kind == "debug" and not all(found.values()):
            raise ValueError("Debug positive control missing: " + str(found))
        if kind == "release" and any(found.values()):
            raise ValueError("Release contains Android QA markers: " + str(found))
        results[kind] = {"apk_sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
                         "verified_native_matches": True, "android_qa_markers": found}
    return {"status": "PASSED", "native_sha256": hashlib.sha256(native).hexdigest(), "apks": results,
            "native_diagnostic_symbols_absent_claimed": False,
            "release_signed_for_distribution": False}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--debug", type=Path, required=True)
    parser.add_argument("--release", type=Path, required=True)
    parser.add_argument("--report", type=Path, required=True)
    args = parser.parse_args()
    if args.report.exists():
        raise ValueError("Report exists; preserve the first observation")
    try:
        result = inspect(args.debug, args.release)
    except Exception as failure:
        args.report.write_text(json.dumps({"status": "FAILED", "failure": str(failure)}, indent=2) + "\n", encoding="utf-8")
        raise
    args.report.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(result))
