"""Verify the reviewed dependency and bind the generated AAR to its source inputs."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import zipfile

from sing_tun_candidate import LOCK, PATCHES, ROOT, clean_env, pristine_source, sha256

MANIFEST = "patches/sing-tun-source.json"
RECEIPT = "android/libs/netcore-build.properties"
INPUT_DIRECTORIES = ("api", "bind", "common", "cmd", "engine", "tun", "upstream", "patches")
EXCLUDED = {".git", "build", ".gradle", "__pycache__"}
REPLACEMENT = "replace github.com/sagernet/sing-tun => ./upstream/sing-tun"


def inventory(directory):
    return {path.relative_to(directory).as_posix(): sha256(path)
            for path in sorted(directory.rglob("*")) if path.is_file()}


def write_manifest(root, patch_set):
    dependency = root / "upstream/sing-tun"
    if sha256(dependency / "stack_gvisor_lazy.go") != LOCK["patched_source_sha256_lf"][patch_set]:
        raise ValueError("Dependency differs from the reviewed patch set")
    value = {"version": LOCK["sing_tun_version"], "module_sum": LOCK["module_sum"],
             "go_mod_sum": LOCK["go_mod_sum"], "patch_set": patch_set, "files": inventory(dependency)}
    (root / MANIFEST).write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")


def import_dependency(root):
    destination = root / "upstream/sing-tun"
    if destination.exists() or (root / MANIFEST).exists():
        raise ValueError("Reviewed dependency already exists; import never overwrites it")
    source = pristine_source()
    shutil.copytree(source, destination)
    (destination / "stack_gvisor_lazy.go").chmod(0o644)
    for patch in PATCHES["mutex-and-half-close"]:
        subprocess.run(["git", "apply", "--check", root / "patches" / patch], cwd=destination, check=True)
        subprocess.run(["git", "apply", root / "patches" / patch], cwd=destination, check=True)
    lazy = destination / "stack_gvisor_lazy.go"
    lazy.write_bytes(lazy.read_bytes().replace(b"\r\n", b"\n"))
    ignore = destination / ".gitignore"
    ignore.chmod(0o644)
    ignore.write_bytes(ignore.read_bytes().replace(b"!/README.md\n/*.md\n", b"/*.md\n!/README.md\n"))
    shutil.copyfile(root / "patches/sing-tun-close-regression_test.go.txt",
                    destination / "netode_lazy_close_regression_test.go")
    write_manifest(root, "mutex-and-half-close")


def verify_dependency(root, required_patch_set=None):
    manifest = json.loads((root / MANIFEST).read_text(encoding="utf-8"))
    variant = manifest["patch_set"]
    if variant not in LOCK["patched_source_sha256"] or (required_patch_set and variant != required_patch_set):
        raise ValueError("Unexpected dependency patch set")
    if any(manifest[key] != LOCK[key] for key in ("module_sum", "go_mod_sum")) or manifest["version"] != LOCK["sing_tun_version"]:
        raise ValueError("Dependency provenance differs from the lock")
    dependency = root / "upstream/sing-tun"
    if inventory(dependency) != manifest["files"]:
        raise ValueError("Dependency files changed; review the source manifest")
    if sha256(dependency / "stack_gvisor_lazy.go") != LOCK["patched_source_sha256_lf"][variant]:
        raise ValueError("Reviewed close patches are missing or changed")
    if sha256(dependency / "netode_lazy_close_regression_test.go") != sha256(root / "patches/sing-tun-close-regression_test.go.txt"):
        raise ValueError("Dependency regression tests changed")
    replacements = [line.strip() for line in (root / "go.mod").read_text(encoding="utf-8").splitlines()
                    if line.strip().startswith("replace github.com/sagernet/sing-tun")]
    if replacements != [REPLACEMENT]:
        raise ValueError("The default dependency must use the reviewed local source")
    return variant


def input_digest(root):
    paths = [root / "go.mod", root / "go.sum"]
    for name in INPUT_DIRECTORIES:
        for directory, folders, files in os.walk(root / name):
            folders[:] = [folder for folder in folders if folder not in EXCLUDED]
            paths.extend(Path(directory) / filename for filename in files if filename not in EXCLUDED)
    entries = sorted((path.relative_to(root).as_posix(), sha256(path)) for path in paths)
    text = "".join(digest + "  " + name + "\n" for name, digest in entries)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def write_receipt(root):
    variant = verify_dependency(root)
    aar = root / "android/libs/netcore.aar"
    with zipfile.ZipFile(aar) as archive:
        native = archive.read("jni/arm64-v8a/libgojni.so")
    with tempfile.TemporaryDirectory() as temporary:
        library = Path(temporary) / "libgojni.so"
        library.write_bytes(native)
        info = subprocess.check_output(["go", "version", "-m", library], env=clean_env(), text=True)
    if "github.com/sagernet/sing-tun" not in info or "=>\t./upstream/sing-tun\t" not in info:
        raise ValueError("AAR does not record the reviewed local sing-tun replacement")
    values = {"format": "1", "aar.sha256": sha256(aar), "inputs.sha256": input_digest(root),
              "dependency.patch-set": variant, "native.sha256": hashlib.sha256(native).hexdigest()}
    xray_aar = root / "android/libs/netcore-xray.aar"
    if xray_aar.exists():
        values["xray.aar.sha256"] = sha256(xray_aar)
    (root / RECEIPT).write_text("".join(key + "=" + value + "\n" for key, value in values.items()), encoding="utf-8")


def verify_aar(root, required_patch_set=None):
    variant = verify_dependency(root, required_patch_set)
    values = dict(line.split("=", 1) for line in (root / RECEIPT).read_text(encoding="utf-8").splitlines())
    if (values.get("format") != "1" or values.get("dependency.patch-set") != variant
            or values.get("aar.sha256") != sha256(root / "android/libs/netcore.aar")
            or values.get("inputs.sha256") != input_digest(root)):
        raise ValueError("Native AAR is stale or unverified; run build-native.ps1")
    xray_aar = root / "android/libs/netcore-xray.aar"
    recorded_xray = values.get("xray.aar.sha256")
    if xray_aar.exists() or recorded_xray is not None:
        if not xray_aar.exists() or recorded_xray != sha256(xray_aar):
            raise ValueError("Xray native AAR is stale or unverified; run build-native.ps1")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=("import-dependency", "verify-sources", "write-receipt", "verify-aar"))
    parser.add_argument("--require-patch-set", choices=("mutex", "mutex-and-half-close"))
    args = parser.parse_args()
    if args.operation == "import-dependency":
        import_dependency(ROOT)
    elif args.operation == "verify-sources":
        verify_dependency(ROOT, args.require_patch_set)
    elif args.operation == "write-receipt":
        write_receipt(ROOT)
    else:
        verify_aar(ROOT, args.require_patch_set)
    print("Native build inputs: " + args.operation + " PASS")
