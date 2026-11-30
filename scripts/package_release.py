#!/usr/bin/env python3
"""
Builds a flashable NishTools zip from uploaded stock framework.jar & services.jar
(plus optional plat_sepolicy.cil & plat_file_contexts) and the precompiled NishTools
native/APK/DEX payloads (no Java or C++ source compilation required).
"""

import argparse
import hashlib
import json
import os
import pathlib
import shutil
import subprocess
import tempfile
import urllib.request
import zipfile


def fetch_smali_tools(deps_json: pathlib.Path, tools_dir: pathlib.Path) -> str:
    tools_dir.mkdir(parents=True, exist_ok=True)
    entries = json.loads(deps_json.read_text(encoding="utf-8"))
    for entry in entries:
        if not entry["file"].endswith(".jar"):
            continue
        dst = tools_dir / entry["file"]
        expected = entry["sha256"].lower()
        if dst.is_file() and hashlib.sha256(dst.read_bytes()).hexdigest().lower() == expected:
            continue
        print(f"[fetch] {entry['url']}")
        with urllib.request.urlopen(entry["url"], timeout=60) as resp:
            data = resp.read()
        actual = hashlib.sha256(data).hexdigest().lower()
        if actual != expected:
            raise RuntimeError(f"SHA-256 mismatch for {entry['file']}: {actual} != {expected}")
        dst.write_bytes(data)
    return str(tools_dir / "*")


def find_zipalign(explicit_path: str) -> str:
    if explicit_path and os.path.isfile(explicit_path):
        return explicit_path
    which = shutil.which("zipalign")
    if which:
        return which
    candidates = []
    for env in ("ANDROID_HOME", "ANDROID_SDK_ROOT", "LOCALAPPDATA"):
        base = os.environ.get(env)
        if not base:
            continue
        bt_root = (
            pathlib.Path(base) / "Android" / "Sdk" / "build-tools"
            if env == "LOCALAPPDATA"
            else pathlib.Path(base) / "build-tools"
        )
        if bt_root.is_dir():
            for ver_dir in sorted(bt_root.iterdir(), reverse=True):
                exe = ver_dir / ("zipalign.exe" if os.name == "nt" else "zipalign")
                if exe.is_file():
                    candidates.append(str(exe))
    if candidates:
        return candidates[0]
    raise RuntimeError("Could not locate zipalign binary")


def run_cmd(cmd):
    print("+", " ".join(cmd))
    subprocess.run(cmd, check=True)


def stage_prebuilt_tree(repo_root: pathlib.Path, system_out: pathlib.Path) -> None:
    prebuilt_sys = repo_root / "prebuilt" / "system"
    lf_text_paths = {"bin/pif_init_props.sh", "etc/init/pif_init_props.rc"}
    for src in sorted(prebuilt_sys.rglob("*")):
        if not src.is_file():
            continue
        rel = src.relative_to(prebuilt_sys)
        dst = system_out / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        if rel.as_posix() in lf_text_paths:
            dst.write_bytes(src.read_bytes().replace(b"\r\n", b"\n"))
        else:
            shutil.copy2(src, dst)


def package_zip(repo_root: pathlib.Path, system_out: pathlib.Path, zip_out: pathlib.Path) -> None:
    zip_out.parent.mkdir(parents=True, exist_ok=True)
    exec_paths = {"system/bin/resetprop", "system/bin/pif_init_props.sh"}
    with zipfile.ZipFile(zip_out, "w", compression=zipfile.ZIP_DEFLATED) as z:
        for p in sorted(system_out.rglob("*")):
            if not p.is_file():
                continue
            arc = ("system/" + p.relative_to(system_out).as_posix())
            data = p.read_bytes()
            zi = zipfile.ZipInfo(arc, date_time=(2009, 1, 1, 0, 0, 0))
            zi.compress_type = zipfile.ZIP_DEFLATED
            mode = 0o755 if arc in exec_paths else 0o644
            zi.external_attr = (0o100000 | mode) << 16
            z.writestr(zi, data)

        for rel in [
            pathlib.Path("init_patch/pif_init_props.sh"),
            pathlib.Path("init_patch/pif_init_props.rc"),
            pathlib.Path("init_patch/sepolicy/pif_resetprop.te"),
            pathlib.Path("init_patch/sepolicy/pif_resetprop.fc"),
            pathlib.Path("init_patch/system_core_init_snet.patch"),
            pathlib.Path("init_patch/selinux_and_boot_notes.txt"),
            pathlib.Path("scripts/preopt_device.ps1"),
            pathlib.Path("README.md"),
        ]:
            src = repo_root / rel
            if src.is_file():
                z.write(src, rel.as_posix())

    with zipfile.ZipFile(zip_out, "r") as z:
        bad = z.testzip()
        if bad is not None:
            raise RuntimeError(f"Corrupt ZIP entry: {bad}")
        print(f"[ok] packaged {zip_out} ({zip_out.stat().st_size} bytes, {len(z.infolist())} entries)")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--framework-in", required=True)
    ap.add_argument("--services-in", required=True)
    ap.add_argument("--cil-in", default="")
    ap.add_argument("--fc-in", default="")
    ap.add_argument("--api", default="36")
    ap.add_argument("--smali-cp", default="")
    ap.add_argument("--tools-dir", default="")
    ap.add_argument("--zipalign", default="")
    ap.add_argument("--zip-out", required=True)
    args = ap.parse_args()

    repo_root = pathlib.Path(__file__).resolve().parent.parent
    zipalign = find_zipalign(args.zipalign)
    smali_cp = args.smali_cp
    if not smali_cp:
        tools_dir = pathlib.Path(args.tools_dir) if args.tools_dir else (repo_root / ".tools_cache")
        smali_cp = fetch_smali_tools(repo_root / "scripts" / "smali_deps.json", tools_dir)

    with tempfile.TemporaryDirectory(prefix="nishtools_rel_", ignore_cleanup_errors=True) as work_str:
        work = pathlib.Path(work_str)
        system_out = work / "system"
        stage_prebuilt_tree(repo_root, system_out)

        fw_raw = work / "framework_patched.jar"
        srv_raw = work / "services_patched.jar"
        run_cmd([
            "python3" if os.name != "nt" else "python",
            str(repo_root / "scripts" / "patch_jars.py"),
            "--smali-cp", smali_cp,
            "--framework-in", args.framework_in,
            "--services-in", args.services_in,
            "--framework-extra-dex", str(repo_root / "prebuilt" / "dex" / "fw_classes.dex"),
            "--services-extra-dex", str(repo_root / "prebuilt" / "dex" / "srv_classes.dex"),
            "--framework-out", str(fw_raw),
            "--services-out", str(srv_raw),
            "--api", args.api,
        ])

        fw_final = system_out / "framework" / "framework.jar"
        srv_final = system_out / "framework" / "services.jar"
        fw_final.parent.mkdir(parents=True, exist_ok=True)
        run_cmd([zipalign, "-f", "-p", "4", str(fw_raw), str(fw_final)])
        run_cmd([zipalign, "-f", "-p", "4", str(srv_raw), str(srv_final)])
        run_cmd([zipalign, "-c", "-v", "4", str(fw_final)])
        run_cmd([zipalign, "-c", "-v", "4", str(srv_final)])

        if args.cil_in and args.fc_in and os.path.isfile(args.cil_in) and os.path.isfile(args.fc_in):
            se_out = system_out / "etc" / "selinux"
            run_cmd([
                "python3" if os.name != "nt" else "python",
                str(repo_root / "scripts" / "patch_sepolicy.py"),
                "--cil-in", args.cil_in,
                "--fc-in", args.fc_in,
                "--cil-out", str(se_out / "plat_sepolicy.cil"),
                "--fc-out", str(se_out / "plat_file_contexts"),
                "--sha-out", str(se_out / "plat_sepolicy_and_mapping.sha256"),
            ])

        package_zip(repo_root, system_out, pathlib.Path(args.zip_out))


if __name__ == "__main__":
    main()
