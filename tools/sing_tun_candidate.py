"""Prepare reviewed sing-tun variants without editing the project or module cache."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess

ROOT = Path(__file__).resolve().parents[1]
LOCK = json.loads((ROOT / "patches/close-candidate.lock.json").read_text(encoding="utf-8"))
VERSION = LOCK["sing_tun_version"]
SOURCE_SHA256 = LOCK["source_sha256"]
PATCHES = {
    "original": (),
    "mutex": ("sing-tun-v0.8.10-close-unlock.patch",),
    "mutex-and-half-close": ("sing-tun-v0.8.10-close-unlock.patch", "sing-tun-v0.8.10-close-write.patch"),
}


def sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def clean_env():
    return dict(os.environ, GOWORK="off", GOFLAGS="")


def pristine_source():
    # An explicit download outside the Go module also works after the default
    # graph uses our local copy, without adding sums to the project's go.sum.
    info = json.loads(subprocess.check_output(
        ["go", "mod", "download", "-json", "github.com/sagernet/sing-tun@" + VERSION],
        cwd=ROOT.parent, env=clean_env()))
    source = Path(info["Dir"])
    if (info.get("Version") != VERSION or info.get("Sum") != LOCK["module_sum"]
            or info.get("GoModSum") != LOCK["go_mod_sum"]
            or sha256(source / "stack_gvisor_lazy.go") != SOURCE_SHA256):
        raise ValueError("Unmodified reviewed sing-tun v0.8.10 source is required")
    return source


def prepare(output):
    output = Path(output).resolve()
    project = ROOT.parent.resolve()
    if output.exists() or output == project or project in output.parents or output in project.parents:
        raise ValueError("A new directory outside the repository and its parents is required")
    env = clean_env()
    source = pristine_source()
    output.mkdir(parents=True)
    mod_text = (ROOT / "go.mod").read_text(encoding="utf-8")
    upstream = "=> ./upstream/sing-box"
    if mod_text.count(upstream) != 1:
        raise ValueError("Unexpected upstream replacement; review the isolated build recipe")
    mod_text = mod_text.replace(upstream, "=> " + json.dumps((ROOT / "upstream/sing-box").as_posix()))
    mod_text = mod_text.replace("replace github.com/sagernet/sing-tun => ./upstream/sing-tun\n", "")
    variants = {}
    for kind, patches in PATCHES.items():
        target = output / kind
        shutil.copytree(source, target)
        (target / "stack_gvisor_lazy.go").chmod(0o644)
        for patch in patches:
            patch_path = str(ROOT / "patches" / patch)
            subprocess.run(["git", "apply", "--check", patch_path], cwd=target, env=env, check=True)
            subprocess.run(["git", "apply", patch_path], cwd=target, env=env, check=True)
        if patches and sha256(target / "stack_gvisor_lazy.go") != LOCK["patched_source_sha256"][kind]:
            raise ValueError("Patched source differs from the reviewed variant")
        shutil.copyfile(ROOT / "patches/sing-tun-close-regression_test.go.txt", target / "netode_lazy_close_regression_test.go")
        modfile = output / (kind + ".mod")
        modfile.write_text(mod_text + "\nreplace github.com/sagernet/sing-tun => " + json.dumps(target.as_posix()) + "\n", encoding="utf-8")
        shutil.copyfile(ROOT / "go.sum", modfile.with_suffix(".sum"))
        variants[kind] = {"directory": target, "modfile": modfile}
    return source, variants
