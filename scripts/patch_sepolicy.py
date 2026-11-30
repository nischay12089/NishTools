#!/usr/bin/env python3
"""
Patches Android split SELinux CIL policy (/system/etc/selinux/plat_sepolicy.cil) and
file contexts (/system/etc/selinux/plat_file_contexts) with the confined pif_resetprop
execution domain for /system/bin/pif_init_props.sh and /system/bin/resetprop.
"""

import argparse
import hashlib
import os
import re

PIF_CIL_BLOCK = """
; === Rootless PlayIntegrityFix init/resetprop execution domain ===
(type pif_resetprop)
(roletype object_r pif_resetprop)
(type pif_resetprop_exec)
(roletype object_r pif_resetprop_exec)

(typeattributeset domain (pif_resetprop))
(typeattributeset coredomain (pif_resetprop))
(typeattributeset mlstrustedsubject (pif_resetprop))
(typeattributeset file_type (pif_resetprop_exec))
(typeattributeset exec_type (pif_resetprop_exec))
(typeattributeset system_file_type (pif_resetprop_exec))

(allow init pif_resetprop_exec (file (read getattr map execute open)))
(allow init pif_resetprop (process (transition)))
(allow pif_resetprop pif_resetprop_exec (file (ioctl read getattr lock map execute open watch watch_reads entrypoint execute_no_trans)))
(dontaudit init pif_resetprop (process (noatsecure)))
(allow init pif_resetprop (process (siginh rlimitinh)))
(typetransition init pif_resetprop_exec process pif_resetprop)

(allow pif_resetprop self (capability (dac_override dac_read_search)))
(allow pif_resetprop shell_exec (file (ioctl read getattr lock map execute open watch watch_reads execute_no_trans)))
(allow pif_resetprop toolbox_exec (file (ioctl read getattr lock map execute open watch watch_reads execute_no_trans)))
(allow pif_resetprop system_file (dir (read getattr open search)))
(allow pif_resetprop system_file (file (ioctl read getattr lock map execute open watch watch_reads execute_no_trans)))
(allow pif_resetprop system_lib_file (dir (read getattr open search)))
(allow pif_resetprop system_lib_file (file (ioctl read getattr lock map execute open watch watch_reads)))

(allow pif_resetprop properties_device (dir (ioctl read write getattr lock add_name remove_name search open watch watch_reads)))
(allow pif_resetprop properties_device (file (ioctl read write create getattr setattr lock append map unlink rename open watch watch_reads)))
(allow pif_resetprop properties_serial (file (ioctl read write getattr lock map open watch watch_reads)))
(allow pif_resetprop property_type (file (ioctl read write getattr setattr lock append map open watch watch_reads)))
(allow pif_resetprop property_data_file (dir (ioctl read write getattr lock add_name remove_name search open watch watch_reads)))
(allow pif_resetprop property_data_file (file (ioctl read write create getattr setattr lock append map unlink rename open watch watch_reads)))
(allow pif_resetprop property_socket (sock_file (write)))
(allow pif_resetprop init (unix_stream_socket (connectto)))
(allow pif_resetprop property_type (property_service (set)))

(allow pif_resetprop selinuxfs (dir (read getattr open search)))
(allow pif_resetprop selinuxfs (file (read getattr open)))
"""

FC_LINES = [
    "/system/bin/pif_init_props\\.sh      u:object_r:pif_resetprop_exec:s0",
    "/system/bin/resetprop               u:object_r:pif_resetprop_exec:s0",
]


def patch_cil(cil_in: str, cil_out: str) -> bytes:
    with open(cil_in, "r", encoding="utf-8") as f:
        text = f.read()

    if "(type pif_resetprop)" in text:
        print(f"  [skip] pif_resetprop already in {cil_in}")
    else:
        if not text.endswith("\n"):
            text += "\n"
        text += PIF_CIL_BLOCK.lstrip("\n")
        print(f"  [patched] appended pif_resetprop CIL rules -> {cil_out}")

    data = text.replace("\r\n", "\n").encode("utf-8")
    os.makedirs(os.path.dirname(cil_out), exist_ok=True)
    with open(cil_out, "wb") as f:
        f.write(data)
    return data


def patch_file_contexts(fc_in: str, fc_out: str) -> None:
    with open(fc_in, "r", encoding="utf-8") as f:
        text = f.read()

    additions = []
    for line in FC_LINES:
        marker = line.split()[0]
        if not re.search(rf"^{re.escape(marker)}\s", text, re.MULTILINE):
            additions.append(line)

    if additions:
        if not text.endswith("\n"):
            text += "\n"
        text += "\n".join(additions) + "\n"
        print(f"  [patched] added {len(additions)} file_contexts entries -> {fc_out}")
    else:
        print(f"  [skip] file_contexts entries already present in {fc_in}")

    data = text.replace("\r\n", "\n").encode("utf-8")
    os.makedirs(os.path.dirname(fc_out), exist_ok=True)
    with open(fc_out, "wb") as f:
        f.write(data)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--cil-in", required=True)
    ap.add_argument("--fc-in", required=True)
    ap.add_argument("--cil-out", required=True)
    ap.add_argument("--fc-out", required=True)
    ap.add_argument("--sha-out", default="")
    args = ap.parse_args()

    cil_bytes = patch_cil(args.cil_in, args.cil_out)
    patch_file_contexts(args.fc_in, args.fc_out)

    if args.sha_out:
        digest = hashlib.sha256(cil_bytes).hexdigest() + "\n"
        os.makedirs(os.path.dirname(args.sha_out), exist_ok=True)
        with open(args.sha_out, "wb") as f:
            f.write(digest.encode("ascii"))
        print(f"  [ok] wrote {args.sha_out} ({digest.strip()})")


if __name__ == "__main__":
    main()
