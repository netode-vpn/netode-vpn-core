"""Build an opt-in debug candidate in a new private ASCII directory; never replace the default AAR."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import xml.etree.ElementTree as ET
import zipfile

from sing_tun_candidate import LOCK, PATCHES, ROOT, clean_env, sha256
from native_build_inputs import write_manifest, write_receipt


def write_json(path, value):
    path.write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")


def copy_tree(source, destination):
    shutil.copytree(source, destination, ignore=shutil.ignore_patterns(
        ".git", ".gradle", ".kotlin", "build", "__pycache__", ".venv", "local.properties", ".env", ".env.*"))


def inventory(root):
    return {path.relative_to(root).as_posix(): sha256(path) for path in sorted(root.rglob("*")) if path.is_file()}


def build(args):
    output = args.directory.resolve()
    project = ROOT.parent.resolve()
    if output.exists() or output == project or project in output.parents or output in project.parents:
        raise ValueError("A new directory outside the project and its parents is required")
    if not str(output).isascii():
        raise ValueError("Android AIDL requires an ASCII output path")
    env = clean_env()
    go_version = subprocess.check_output(["go", "version"], env=env, text=True).strip()
    if go_version.split()[2] != LOCK["go_version"]:
        raise ValueError("Go toolchain differs from close-candidate.lock.json")
    commit = subprocess.check_output(["git", "-C", str(ROOT / "upstream/sing-box"), "rev-parse", "HEAD"], text=True).strip()
    if commit != LOCK["sing_box_commit"]:
        raise ValueError("Upstream sing-box commit differs from the recorded tree")
    protected = [ROOT / "go.mod", ROOT / "go.sum", ROOT / "android/libs/netcore.aar"]
    original_hashes = {str(path): sha256(path) if path.is_file() else None for path in protected}
    output.mkdir(parents=True)
    if os.name == "nt":
        identity = subprocess.check_output(["whoami", "/user", "/fo", "csv", "/nh"])
        sid = re.search(rb"S-1-5-(?:\d+-)*\d+", identity)
        if not sid:
            raise ValueError("Cannot establish private build owner")
        subprocess.run(["icacls", str(output), "/inheritance:r", "/grant:r",
                        "*" + sid.group().decode("ascii") + ":(OI)(CI)F", "*S-1-5-18:(OI)(CI)F"],
                       check=True, stdout=subprocess.DEVNULL)
    report = {"status": "STARTED", "patch_set": args.patch_set, "go_version": go_version,
              "upstream_commit": commit, "installed": False, "hardware_accepted": False,
              "byte_identical_rebuild_promised": False, "default_inputs_unchanged": False}

    def run(name, command, cwd, timeout=900):
        with (output / (name + ".log")).open("w", encoding="utf-8") as log:
            subprocess.run([str(part) for part in command], cwd=cwd, env=env, stdout=log,
                           stderr=subprocess.STDOUT, check=True, timeout=timeout)

    try:
        run("regression", [sys.executable, ROOT / "tools/test_sing_tun_close.py", "--directory", output / "regression"], ROOT)
        variant = output / "regression" / args.patch_set
        app = output / "app"
        app.mkdir()
        for filename in ("build.gradle.kts", "settings.gradle.kts", "gradle.properties", "toolchain.lock.json", "gradlew", "gradlew.bat"):
            shutil.copyfile(project / filename, app / filename)
        copy_tree(project / "gradle", app / "gradle")
        for module in ("androidApp", "shared", "securityProbe"):
            target = app / module
            target.mkdir()
            shutil.copyfile(project / module / "build.gradle.kts", target / "build.gradle.kts")
            copy_tree(project / module / "src", target / "src")
        if (project / "shared/GEIST-OFL.txt").is_file():
            shutil.copyfile(project / "shared/GEIST-OFL.txt", app / "shared/GEIST-OFL.txt")
        native = app / "netcore"
        native.mkdir()
        for path in ROOT.iterdir():
            if path.is_file() and (path.suffix == ".go" or path.name in {"go.mod", "go.sum", "LICENSE.md", "THIRD_PARTY_NOTICES.md"}):
                shutil.copyfile(path, native / path.name)
            elif path.is_dir() and not path.name.startswith(".") and path.name not in {"android", "build", "tools", "patches"}:
                copy_tree(path, native / path.name)
        copy_tree(ROOT / "android", native / "android")
        copy_tree(ROOT / "patches", native / "patches")
        # No prebuilt AAR is used, even when one exists in the main workspace.
        for aar in (native / "android/libs").glob("*.aar"):
            aar.unlink()
        (native / "android/libs/netcore-build.properties").unlink(missing_ok=True)
        shutil.copyfile(variant / "stack_gvisor_lazy.go", native / "upstream/sing-tun/stack_gvisor_lazy.go")
        lazy = native / "upstream/sing-tun/stack_gvisor_lazy.go"
        lazy.write_bytes(lazy.read_bytes().replace(b"\r\n", b"\n"))
        write_manifest(native, args.patch_set)
        inputs = inventory(app)
        recipe = {"tools/" + path.name: sha256(path) for path in (ROOT / "tools").glob("*.py")}
        recipe.update({"patches/" + path.name: sha256(path) for path in (ROOT / "patches").iterdir() if path.is_file()})
        write_json(output / "source-manifest.json", {"application_sources": inputs, "recipe": recipe,
            "dependency_source_sha256": sha256(lazy), "patches": PATCHES[args.patch_set]})
        report["dependency_source_sha256"] = sha256(lazy)
        report["regression_variant_source_sha256"] = sha256(variant / "stack_gvisor_lazy.go")
        report["known_half_close_defect_retained"] = args.patch_set == "mutex"
        if args.prepare_only:
            report["status"] = "PREPARED_BUILD_NOT_RUN"
        else:
            ndk = Path(env["ANDROID_NDK_HOME"])
            if not (ndk / "source.properties").is_file():
                raise ValueError("Pinned NDK is missing; run install-toolchain.ps1 -WithNative")
            gobin = Path(subprocess.check_output(["go", "env", "GOPATH"], env=env, text=True).strip().split(os.pathsep)[0]) / "bin"
            env["PATH"] = str(gobin) + os.pathsep + env["PATH"]
            suffix = ".exe" if os.name == "nt" else ""
            for tool in ("gomobile", "gobind"):
                info = subprocess.check_output(["go", "version", "-m", str(gobin / (tool + suffix))], text=True)
                if "github.com/sagernet/gomobile\t" + LOCK["gomobile_version"] not in info:
                    raise ValueError("Pinned gomobile/gobind binary is required")
            run("mod-tidy", ["go", "mod", "tidy"], native)
            write_json(output / "native-module-inputs.json", {name: sha256(native / name) for name in ("go.mod", "go.sum")})
            (native / "android/libs").mkdir(exist_ok=True)
            aar = native / "android/libs/netcore.aar"
            run("native-build", [gobin / ("gomobile" + suffix), "bind", "-target", "android/arm64", "-androidapi", "26",
                "-javapkg", "xyz.netode", "-o", aar, "-tags",
                "engine_singbox,with_gvisor,with_quic,with_utls,with_clash_api,badlinkname,tfogo_checklinkname0",
                "-ldflags", "-X github.com/sagernet/sing-box/constant.Version=1.13.13 -checklinkname=0 -s -w",
                "./bind", "github.com/sagernet/sing-box/experimental/libbox"], native)
            write_receipt(native)
            java = Path(env["JAVA_HOME"]) / "bin" / ("java" + suffix)
            run("android-build", [java, "-classpath", app / "gradle/wrapper/gradle-wrapper.jar",
                "org.gradle.wrapper.GradleWrapperMain", ":shared:jvmTest", ":vpn-core-android:testDebugUnitTest",
                ":androidApp:testDebugUnitTest", ":androidApp:assembleDebug", ":androidApp:lintDebug"], app)
            apk = output / ("Netode-Dev-close-" + args.patch_set + ".apk")
            shutil.copyfile(app / "androidApp/build/outputs/apk/debug/androidApp-debug.apk", apk)
            sdk = Path(env["ANDROID_HOME"])
            config = json.loads((app / "toolchain.lock.json").read_text(encoding="utf-8"))
            signer = sdk / "build-tools" / config["android"]["buildTools"] / "lib/apksigner.jar"
            run("apk-signature", [java, "-jar", signer, "verify", "--print-certs", apk], app)
            native_path = "jni/arm64-v8a/libgojni.so"
            with zipfile.ZipFile(aar) as archive:
                native_bytes = archive.read(native_path)
            library = output / "libgojni.so"
            library.write_bytes(native_bytes)
            run("native-build-info", ["go", "version", "-m", library], native)
            info = (output / "native-build-info.log").read_text(encoding="utf-8").replace("\\", "/")
            if "=>\t./upstream/sing-tun\t" not in info:
                raise ValueError("Embedded native replacement was not verified")
            with zipfile.ZipFile(apk) as archive:
                if archive.read("lib/arm64-v8a/libgojni.so") != native_bytes:
                    raise ValueError("APK does not contain the newly built native library")
            results = {}
            for module in ("shared", "netcore/android", "androidApp"):
                suites = [ET.parse(path).getroot() for path in (app / module / "build/test-results").rglob("TEST-*.xml")]
                if not suites or any(int(s.get("failures", "0")) or int(s.get("errors", "0")) for s in suites):
                    raise ValueError("Missing or failed test results: " + module)
                results[module] = sum(int(s.get("tests", "0")) for s in suites)
            lint = ET.parse(app / "androidApp/build/reports/lint-results-debug.xml").getroot()
            if any(issue.get("severity") in {"Error", "Fatal"} for issue in lint):
                raise ValueError("Android lint reported an error")
            report.update(status="BUILT_EXPERIMENTAL_HARDWARE_PENDING", apk=apk.name, apk_sha256=sha256(apk),
                aar_sha256=sha256(aar), native_sha256=hashlib.sha256(native_bytes).hexdigest(),
                embedded_patch_verified=True, signature_verified=True, jvm_tests=results,
                lint_warnings=sum(issue.get("severity") == "Warning" for issue in lint))
    except BaseException as failure:
        report.update(status="FAILED", failure_type=type(failure).__name__)
        raise
    finally:
        report["default_inputs_unchanged"] = all(
            (sha256(Path(path)) if Path(path).is_file() else None) == digest for path, digest in original_hashes.items())
        write_json(output / "build-validation.json", report)
        if not report["default_inputs_unchanged"]:
            raise RuntimeError("Default inputs changed during the build; result not accepted")
    print(json.dumps(report))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--directory", type=Path, required=True)
    parser.add_argument("--patch-set", choices=("mutex", "mutex-and-half-close"), default="mutex")
    parser.add_argument("--prepare-only", action="store_true")
    build(parser.parse_args())
