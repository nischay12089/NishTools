#!/usr/bin/env python3
"""
Surgically patches stock Android (SDK 33-37) framework.jar and services.jar with prebuilt
rootless PlayIntegrityFix, Keybox attestation, PropImitationHooks, and Hide My Applist hooks,
appending precompiled extra DEX payloads uncompressed (ZIP_STORED).
"""

import argparse
import os
import re
import shutil
import struct
import subprocess
import tempfile
import zipfile


def run_tool(cp, main_class, args):
    cmd = ["java", "-cp", cp, main_class] + args
    print("+", " ".join(cmd))
    res = subprocess.run(cmd, capture_output=True, text=True)
    combined = (res.stderr or "") + (res.stdout or "")
    if res.returncode != 0 or any(
        k in combined
        for k in ("Exception", "missing ", "mismatched ", "Invalid register", "Error occurred")
    ):
        if res.stdout:
            print(res.stdout)
        if res.stderr:
            print(res.stderr)
        raise RuntimeError(f"Command failed ({res.returncode}): {' '.join(cmd)}")
    if res.stderr:
        print(res.stderr.strip())
    return res.stdout


def dex_class_descriptors(dex_bytes):
    """Return the set of class descriptors defined inside a single DEX file."""
    if len(dex_bytes) < 112 or dex_bytes[:4] != b"dex\n":
        return set()
    string_ids_size, string_ids_off = struct.unpack_from("<II", dex_bytes, 56)
    type_ids_size, type_ids_off = struct.unpack_from("<II", dex_bytes, 64)
    class_defs_size, class_defs_off = struct.unpack_from("<II", dex_bytes, 96)

    def read_uleb128(pos):
        val = 0
        shift = 0
        while True:
            b = dex_bytes[pos]
            pos += 1
            val |= (b & 0x7F) << shift
            if (b & 0x80) == 0:
                return val, pos
            shift += 7

    def get_string(str_idx):
        str_off = struct.unpack_from("<I", dex_bytes, string_ids_off + str_idx * 4)[0]
        utf16_len, p = read_uleb128(str_off)
        end = dex_bytes.find(b"\x00", p)
        if end < 0:
            return ""
        return dex_bytes[p:end].decode("utf-8", errors="replace")

    out = set()
    for i in range(class_defs_size):
        type_idx = struct.unpack_from("<I", dex_bytes, class_defs_off + i * 32)[0]
        if type_idx < type_ids_size:
            desc_str_idx = struct.unpack_from("<I", dex_bytes, type_ids_off + type_idx * 4)[0]
            if desc_str_idx < string_ids_size:
                out.add(get_string(desc_str_idx))
    return out


def find_dex_map(jar_path, required_classes):
    """Locate which classesN.dex inside a JAR defines each required DEX descriptor."""
    mapping = {}
    with zipfile.ZipFile(jar_path, "r") as z:
        dex_names = sorted(
            [n for n in z.namelist() if re.fullmatch(r"classes\d*\.dex", n)],
            key=lambda s: (0 if s == "classes.dex" else int(s[7:-4])),
        )
        for dex_name in dex_names:
            descs = dex_class_descriptors(z.read(dex_name))
            for cls in required_classes:
                if cls in descs and cls not in mapping:
                    mapping[cls] = dex_name
        next_dex = f"classes{len(dex_names) + 1}.dex"
    missing = [c for c in required_classes if c not in mapping]
    if missing:
        raise RuntimeError(f"Could not locate classes in {jar_path}: {missing}")
    return mapping, next_dex


def find_first_instruction_pos(block):
    pos = 0
    in_annotation = False
    for line in block.splitlines(keepends=True):
        stripped = line.strip()
        if pos == 0:
            pos += len(line)
            continue
        if in_annotation:
            pos += len(line)
            if stripped == ".end annotation":
                in_annotation = False
            continue
        if stripped.startswith(".annotation"):
            in_annotation = True
            pos += len(line)
            continue
        if not stripped or stripped.startswith(".") or stripped.startswith("#"):
            pos += len(line)
            continue
        return pos
    raise RuntimeError("No instruction found in method block")


def _patch_method(text, method_sig, patch_fn):
    idx = text.find(method_sig)
    if idx < 0:
        raise RuntimeError(f"Could not locate {method_sig}")
    end = text.find(".end method", idx)
    if end < 0:
        raise RuntimeError(f"Could not locate .end method for {method_sig}")
    return text[:idx] + patch_fn(text[idx:end]) + text[end:]


def patch_instrumentation(smali_path):
    with open(smali_path, "r", encoding="utf-8") as f:
        text = f.read()

    if "Lcom/android/internal/pif/PropImitationHooks;->setProps" in text:
        print(f"  [skip] already patched: {smali_path}")
        return

    pat1 = re.compile(
        r"(\.method public static (?:whitelist )?newApplication\(Ljava/lang/Class;Landroid/content/Context;\)Landroid/app/Application;.*?\.locals \d+[^\n]*\n(?:[ \t]*\.(?:param|annotation|end annotation|line|local|prologue)[^\n]*\n)*)",
        re.DOTALL,
    )
    m1 = pat1.search(text)
    if not m1:
        raise RuntimeError("Could not locate static Instrumentation.newApplication(Class, Context)")
    method1_start = m1.start()
    method1_end = text.find(".end method", method1_start)
    block1 = text[method1_start:method1_end]
    target1 = "    invoke-virtual {p0}, Ljava/lang/Class;->newInstance()Ljava/lang/Object;"
    if target1 not in block1:
        raise RuntimeError("Unexpected body in static Instrumentation.newApplication")
    hook1 = "    invoke-static {p1}, Lcom/android/internal/pif/PropImitationHooks;->setProps(Landroid/content/Context;)V\n\n"
    block1 = block1.replace(target1, hook1 + target1, 1)
    text = text[:method1_start] + block1 + text[method1_end:]

    m2 = re.search(
        r"\.method public (?:whitelist )?newApplication\(Ljava/lang/ClassLoader;Ljava/lang/String;Landroid/content/Context;\)Landroid/app/Application;",
        text,
    )
    if not m2:
        raise RuntimeError("Could not locate Instrumentation.newApplication(ClassLoader, String, Context)")
    idx2 = m2.start()
    method2_end = text.find(".end method", idx2)
    block2 = text[idx2:method2_end]
    target2 = "    invoke-virtual {p3}, Landroid/content/Context;->getPackageName()Ljava/lang/String;"
    if target2 not in block2:
        raise RuntimeError("Unexpected body in Instrumentation.newApplication(ClassLoader, ...)")
    hook2 = "    invoke-static {p3}, Lcom/android/internal/pif/PropImitationHooks;->setProps(Landroid/content/Context;)V\n\n"
    block2 = block2.replace(target2, hook2 + target2, 1)
    text = text[:idx2] + block2 + text[method2_end:]

    with open(smali_path, "w", encoding="utf-8") as f:
        f.write(text)
    print(f"  [patched] {smali_path}")


def patch_application_package_manager(smali_path):
    with open(smali_path, "r", encoding="utf-8") as f:
        text = f.read()

    if "Lcom/android/internal/pif/PropImitationHooks;->overrideSystemFeature" in text:
        print(f"  [skip] already patched: {smali_path}")
        return

    m = re.search(
        r"\.method public (?:whitelist |test-api |blacklist )*hasSystemFeature\(Ljava/lang/String;I\)Z",
        text,
    )
    if not m:
        raise RuntimeError("Could not locate ApplicationPackageManager.hasSystemFeature(String, int)")
    idx = m.start()
    end = text.find(".end method", idx)
    block = text[idx:end]
    locals_m = re.search(r"\.locals (\d+)", block)
    if not locals_m or int(locals_m.group(1)) < 2:
        raise RuntimeError("hasSystemFeature needs at least 2 locals for the PIF hook")
    insert_pos = find_first_instruction_pos(block)

    hook = (
        "    invoke-static {p1}, Lcom/android/internal/pif/PropImitationHooks;->overrideSystemFeature"
        "(Ljava/lang/String;)Ljava/lang/Boolean;\n\n"
        "    move-result-object v0\n\n"
        "    if-eqz v0, :cond_pif_feat\n\n"
        "    invoke-virtual {v0}, Ljava/lang/Boolean;->booleanValue()Z\n\n"
        "    move-result v1\n\n"
        "    return v1\n\n"
        "    :cond_pif_feat\n"
    )
    block = block[:insert_pos] + hook + block[insert_pos:]
    text = text[:idx] + block + text[end:]

    with open(smali_path, "w", encoding="utf-8") as f:
        f.write(text)
    print(f"  [patched] {smali_path}")


def patch_keystore2(smali_path):
    with open(smali_path, "r", encoding="utf-8") as f:
        text = f.read()

    if "Lcom/android/internal/pif/KeyboxImitationHooks;->onGetKeyEntry" in text:
        print(f"  [skip] already patched: {smali_path}")
        return

    m = re.search(
        r"\.method public (?:blacklist )?getKeyEntry\(Landroid/system/keystore2/KeyDescriptor;\)Landroid/system/keystore2/KeyEntryResponse;",
        text,
    )
    if not m:
        raise RuntimeError("Could not locate KeyStore2.getKeyEntry")
    idx = m.start()
    end = text.find(".end method", idx)
    block = text[idx:end]
    ret_m = re.search(
        r"    check-cast (v\d+|p\d+), Landroid/system/keystore2/KeyEntryResponse;\s+return-object \1",
        block,
    )
    if not ret_m:
        raise RuntimeError("Unexpected return pattern in KeyStore2.getKeyEntry")
    reg = ret_m.group(1)

    replacement = (
        f"    check-cast {reg}, Landroid/system/keystore2/KeyEntryResponse;\n\n"
        f"    invoke-static {{p1, {reg}}}, Lcom/android/internal/pif/KeyboxImitationHooks;->onGetKeyEntry"
        f"(Landroid/system/keystore2/KeyDescriptor;Landroid/system/keystore2/KeyEntryResponse;)"
        f"Landroid/system/keystore2/KeyEntryResponse;\n\n"
        f"    move-result-object {reg}\n\n"
        f"    return-object {reg}"
    )
    block = block[:ret_m.start()] + replacement + block[ret_m.end():]
    text = text[:idx] + block + text[end:]

    with open(smali_path, "w", encoding="utf-8") as f:
        f.write(text)
    print(f"  [patched] {smali_path}")


def patch_keystore_security_level(smali_path):
    with open(smali_path, "r", encoding="utf-8") as f:
        text = f.read()

    if "Lcom/android/internal/pif/KeyboxImitationHooks;->onGenerateKey" in text:
        print(f"  [skip] already patched: {smali_path}")
        return

    m_sig = re.search(
        r"\.method public (?:blacklist )?generateKey\(Landroid/system/keystore2/KeyDescriptor;Landroid/system/keystore2/KeyDescriptor;Ljava/util/Collection;I\[B\)Landroid/system/keystore2/KeyMetadata;",
        text,
    )
    if not m_sig:
        raise RuntimeError("Could not locate KeyStoreSecurityLevel.generateKey")
    idx = m_sig.start()
    end = text.find(".end method", idx)
    block = text[idx:end]

    m = re.search(r"    check-cast (v\d+|p\d+), Landroid/system/keystore2/KeyMetadata;\s+return-object \1", block)
    if not m:
        raise RuntimeError("Unexpected return pattern in KeyStoreSecurityLevel.generateKey")
    reg = m.group(1)
    replacement = (
        f"    check-cast {reg}, Landroid/system/keystore2/KeyMetadata;\n\n"
        f"    invoke-static {{{reg}}}, Lcom/android/internal/pif/KeyboxImitationHooks;->onGenerateKey"
        f"(Landroid/system/keystore2/KeyMetadata;)Landroid/system/keystore2/KeyMetadata;\n\n"
        f"    move-result-object {reg}\n\n"
        f"    return-object {reg}"
    )
    block = block[:m.start()] + replacement + block[m.end():]
    text = text[:idx] + block + text[end:]

    with open(smali_path, "w", encoding="utf-8") as f:
        f.write(text)
    print(f"  [patched] {smali_path}")


def patch_android_keystore_spi(smali_path):
    with open(smali_path, "r", encoding="utf-8") as f:
        text = f.read()

    if "Lcom/android/internal/pif/KeyboxImitationHooks;->onEngineGetCertificateChain" in text:
        print(f"  [skip] already patched: {smali_path}")
        return

    m = re.search(
        r"\.method public (?:whitelist |test-api )*engineGetCertificateChain\(Ljava/lang/String;\)\[Ljava/security/cert/Certificate;",
        text,
    )
    if not m:
        raise RuntimeError("Could not locate AndroidKeyStoreSpi.engineGetCertificateChain")
    idx = m.start()
    end = text.find(".end method", idx)
    block = text[idx:end]
    target = "    invoke-direct {p0, p1}, Landroid/security/keystore2/AndroidKeyStoreSpi;->getKeyMetadata(Ljava/lang/String;)Landroid/system/keystore2/KeyEntryResponse;"
    if target not in block:
        raise RuntimeError("Unexpected body in AndroidKeyStoreSpi.engineGetCertificateChain")
    hook = "    invoke-static {}, Lcom/android/internal/pif/KeyboxImitationHooks;->onEngineGetCertificateChain()V\n\n"
    block = block.replace(target, hook + target, 1)
    text = text[:idx] + block + text[end:]

    with open(smali_path, "w", encoding="utf-8") as f:
        f.write(text)
    print(f"  [patched] {smali_path}")


def patch_activity_manager_service(smali_path):
    with open(smali_path, "r", encoding="utf-8") as f:
        text = f.read()

    if "Lcom/android/server/pif/PifSystemService;->handleTransact" in text:
        print(f"  [skip] already patched: {smali_path}")
        return

    sig = ".method public onTransact(ILandroid/os/Parcel;Landroid/os/Parcel;I)Z"
    idx = text.find(sig)
    if idx < 0:
        raise RuntimeError("Could not locate ActivityManagerService.onTransact")
    end = text.find(".end method", idx)
    block = text[idx:end]
    insert_pos = find_first_instruction_pos(block)

    hook = (
        "    const v0, 0x50494601\n\n"
        "    if-ne p1, v0, :cond_pif_skip\n\n"
        "    move-object/from16 v0, p0\n\n"
        "    iget-object v1, v0, Lcom/android/server/am/ActivityManagerService;->mContext:Landroid/content/Context;\n\n"
        "    move-object/from16 v2, p2\n\n"
        "    move-object/from16 v3, p3\n\n"
        "    invoke-static {v0, v1, v2, v3}, Lcom/android/server/pif/PifSystemService;->handleTransact"
        "(Ljava/lang/Object;Landroid/content/Context;Landroid/os/Parcel;Landroid/os/Parcel;)Z\n\n"
        "    move-result v0\n\n"
        "    if-eqz v0, :cond_pif_skip\n\n"
        "    const/4 v0, 0x1\n\n"
        "    return v0\n\n"
        "    :cond_pif_skip\n"
    )
    block = block[:insert_pos] + hook + block[insert_pos:]
    text = text[:idx] + block + text[end:]

    with open(smali_path, "w", encoding="utf-8") as f:
        f.write(text)
    print(f"  [patched] {smali_path}")


def patch_computer_engine_hma(smali_path):
    with open(smali_path, "r", encoding="utf-8") as f:
        text = f.read()

    if "Lcom/android/server/pif/HmaSystemService;->" in text:
        print(f"  [skip] already patched: {smali_path}")
        return

    def hook_should_filter(block):
        pattern = re.compile(
            r"invoke-virtual \{p0, v4, v3\}, Lcom/android/server/pm/ComputerEngine;->isCallerSameApp\(Ljava/lang/String;I\)Z\s+"
            r"move-result v4\s+"
            r"if-eqz v4, (:cond_[A-Za-z0-9_]+)\s+(?:\.line \d+\s+)?return v2\s+(?:\.line \d+\s+)?\1\b"
        )
        m = pattern.search(block)
        if not m:
            raise RuntimeError("Could not locate isCallerSameApp anchor in shouldFilterApplication")
        hook = (
            "\n\n    invoke-interface {p1}, Lcom/android/server/pm/pkg/PackageStateInternal;->getPackageName()Ljava/lang/String;\n\n"
            "    move-result-object v4\n\n"
            "    invoke-static {p0, v3, v4}, Lcom/android/server/pif/HmaSystemService;->shouldHidePackage"
            "(Ljava/lang/Object;ILjava/lang/String;)Z\n\n"
            "    move-result v4\n\n"
            "    if-eqz v4, :cond_pif_hma_allow\n\n"
            "    return v1\n\n"
            "    :cond_pif_hma_allow\n"
        )
        return block[:m.end()] + hook + block[m.end():]

    def hook_perms(block):
        pattern_oplus = re.compile(
            r"invoke-interface \{v0, v1, p1\}, Lcom/android/server/pm/IPackageManagerServiceExt;->shouldFilterPackageHoldingPermissions"
            r"\(Ljava/lang/String;\[Ljava/lang/String;\)Z\s+"
            r"move-result v0\s+"
            r"if-eqz v0, (:cond_[A-Za-z0-9_]+)\s+(?:\.line \d+\s+)?(goto(?:/16|/32)? :[A-Za-z0-9_]+)\s+(?:\.line \d+\s+)?\1\b"
        )
        m = pattern_oplus.search(block)
        if m:
            loop_goto = m.group(2)
            hook = (
                "\n\n    invoke-static {}, Landroid/os/Binder;->getCallingUid()I\n\n"
                "    move-result v0\n\n"
                "    invoke-static {p0, v0, v1}, Lcom/android/server/pif/HmaSystemService;->shouldHidePackage"
                "(Ljava/lang/Object;ILjava/lang/String;)Z\n\n"
                "    move-result v0\n\n"
                "    if-eqz v0, :cond_pif_hma_perm_ok\n\n"
                f"    {loop_goto}\n\n"
                "    :cond_pif_hma_perm_ok\n"
            )
            return block[:m.end()] + hook + block[m.end():]

        # AOSP fallback without OEM extension call in getPackagesHoldingPermissions
        pattern_aosp = re.compile(
            r"(invoke-direct/range \{v\d+ \.\. v\d+\}, Lcom/android/server/pm/ComputerEngine;->addPackageHoldingPermissions)"
        )
        m2 = pattern_aosp.search(block)
        if not m2:
            raise RuntimeError("Could not locate getPackagesHoldingPermissions anchor")
        loop_m = re.search(r"\n    (goto(?:/16|/32)? :[A-Za-z0-9_]+)\s+(?:\.line \d+\s+)?\.end local", block)
        if not loop_m:
            raise RuntimeError("Could not locate loop goto in AOSP getPackagesHoldingPermissions")
        loop_goto = loop_m.group(1)
        hook = (
            "invoke-interface {v3}, Lcom/android/server/pm/pkg/PackageStateInternal;->getPackageName()Ljava/lang/String;\n\n"
            "    move-result-object v1\n\n"
            "    invoke-static {}, Landroid/os/Binder;->getCallingUid()I\n\n"
            "    move-result v0\n\n"
            "    invoke-static {p0, v0, v1}, Lcom/android/server/pif/HmaSystemService;->shouldHidePackage"
            "(Ljava/lang/Object;ILjava/lang/String;)Z\n\n"
            "    move-result v0\n\n"
            "    if-eqz v0, :cond_pif_hma_perm_aosp\n\n"
            f"    {loop_goto}\n\n"
            "    :cond_pif_hma_perm_aosp\n    "
        )
        return block[:m2.start()] + hook + block[m2.start():]

    def hook_install_source(block):
        pattern = re.compile(
            r"(invoke-interface \{v0\}, Lcom/android/server/pm/pkg/PackageStateInternal;->getInstallSource\(\)"
            r"Lcom/android/server/pm/InstallSource;\s+move-result-object v1\s+(?:\.line \d+\s+)?)"
            r"(return-object v1)"
        )
        m = pattern.search(block)
        if not m:
            raise RuntimeError("Could not locate getInstallSource return anchor")
        hook = (
            "if-eqz v1, :cond_pif_keep_src\n\n"
            "    iget-object v0, v1, Lcom/android/server/pm/InstallSource;->mInstallerPackageName:Ljava/lang/String;\n\n"
            "    invoke-static {p0, p2, p1, v0}, Lcom/android/server/pif/HmaSystemService;->shouldHideInstallSource"
            "(Ljava/lang/Object;ILjava/lang/String;Ljava/lang/String;)Z\n\n"
            "    move-result v0\n\n"
            "    if-eqz v0, :cond_pif_keep_src\n\n"
            "    sget-object v1, Lcom/android/server/pm/InstallSource;->EMPTY:Lcom/android/server/pm/InstallSource;\n\n"
            "    :cond_pif_keep_src\n    "
        )
        return block[:m.start(2)] + hook + block[m.start(2):]

    def hook_service_filter(block):
        pattern = re.compile(
            r"(invoke-interface/range \{v0 \.\. v5\}, Lcom/android/server/pm/AppsFilterSnapshot;->shouldFilterApplication"
            r"\(Lcom/android/server/pm/snapshot/PackageDataSnapshot;ILjava/lang/Object;Lcom/android/server/pm/pkg/PackageStateInternal;I\)Z\s+"
            r"move-result v0\s+"
            r"if-nez v0, :cond_[A-Za-z0-9_]+\s+(?:\.line \d+\s+)?)"
            r"(goto(?:/16|/32)? :[A-Za-z0-9_]+)"
        )
        m = pattern.search(block)
        if not m:
            raise RuntimeError("Could not locate applyPostServiceResolutionFilter anchor")
        hook = (
            "iget-object v0, v9, Landroid/content/pm/ResolveInfo;->serviceInfo:Landroid/content/pm/ServiceInfo;\n\n"
            "    iget-object v0, v0, Landroid/content/pm/ServiceInfo;->packageName:Ljava/lang/String;\n\n"
            "    invoke-static {v1, v2, v0}, Lcom/android/server/pif/HmaSystemService;->shouldHidePackage"
            "(Ljava/lang/Object;ILjava/lang/String;)Z\n\n"
            "    move-result v0\n\n"
            "    if-eqz v0, :cond_pif_srv_keep\n\n"
            "    invoke-interface {v6, v8}, Ljava/util/List;->remove(I)Ljava/lang/Object;\n\n"
            "    :cond_pif_srv_keep\n    "
        )
        return block[:m.start(2)] + hook + block[m.start(2):]

    def hook_activity_filter(block):
        pattern = re.compile(
            r"(invoke-interface/range \{v0 \.\. v5\}, Lcom/android/server/pm/AppsFilterSnapshot;->shouldFilterApplication"
            r"\(Lcom/android/server/pm/snapshot/PackageDataSnapshot;ILjava/lang/Object;Lcom/android/server/pm/pkg/PackageStateInternal;I\)Z\s+"
            r"move-result v0\s+"
            r"if-nez v0, (:cond_[A-Za-z0-9_]+)\s+(?:\.line \d+\s+)?)"
            r"(goto(?:/16|/32)? :[A-Za-z0-9_]+)"
        )
        m = pattern.search(block)
        if not m:
            raise RuntimeError("Could not locate applyPostResolutionFilter anchor")
        skip_lbl = m.group(2)
        hook = (
            "iget-object v0, v12, Landroid/content/pm/ResolveInfo;->activityInfo:Landroid/content/pm/ActivityInfo;\n\n"
            "    iget-object v0, v0, Landroid/content/pm/ActivityInfo;->packageName:Ljava/lang/String;\n\n"
            "    invoke-static {v1, v2, v0}, Lcom/android/server/pif/HmaSystemService;->shouldHidePackage"
            "(Ljava/lang/Object;ILjava/lang/String;)Z\n\n"
            "    move-result v0\n\n"
            f"    if-nez v0, {skip_lbl}\n\n"
            "    "
        )
        return block[:m.start(3)] + hook + block[m.start(3):]

    text = _patch_method(
        text,
        ".method public final shouldFilterApplication(Lcom/android/server/pm/pkg/PackageStateInternal;ILandroid/content/ComponentName;IIZZ)Z",
        hook_should_filter,
    )
    text = _patch_method(
        text,
        ".method public getPackagesHoldingPermissions([Ljava/lang/String;JI)Landroid/content/pm/ParceledListSlice;",
        hook_perms,
    )
    text = _patch_method(
        text,
        ".method private getInstallSource(Ljava/lang/String;II)Lcom/android/server/pm/InstallSource;",
        hook_install_source,
    )
    text = _patch_method(
        text,
        ".method private applyPostServiceResolutionFilter(Ljava/util/List;Ljava/lang/String;II)Ljava/util/List;",
        hook_service_filter,
    )
    text = _patch_method(
        text,
        ".method public final applyPostResolutionFilter(Ljava/util/List;Ljava/lang/String;ZIZILandroid/content/Intent;)Ljava/util/List;",
        hook_activity_filter,
    )

    with open(smali_path, "w", encoding="utf-8") as f:
        f.write(text)
    print(f"  [patched] {smali_path}")


def rebuild_jar(input_jar, output_jar, replaced_dex_map, added_dex_map):
    os.makedirs(os.path.dirname(os.path.abspath(output_jar)), exist_ok=True)
    tmp_out = output_jar + ".tmp"
    with zipfile.ZipFile(input_jar, "r") as zin, zipfile.ZipFile(tmp_out, "w") as zout:
        for info in zin.infolist():
            if info.filename in replaced_dex_map:
                with open(replaced_dex_map[info.filename], "rb") as f:
                    data = f.read()
                new_info = zipfile.ZipInfo(info.filename, date_time=(2009, 1, 1, 0, 0, 0))
                new_info.compress_type = zipfile.ZIP_STORED
                zout.writestr(new_info, data)
            elif info.filename in added_dex_map:
                continue
            else:
                data = zin.read(info.filename)
                new_info = zipfile.ZipInfo(info.filename, date_time=info.date_time)
                new_info.compress_type = info.compress_type
                zout.writestr(new_info, data)

        for name, path in added_dex_map.items():
            with open(path, "rb") as f:
                data = f.read()
            new_info = zipfile.ZipInfo(name, date_time=(2009, 1, 1, 0, 0, 0))
            new_info.compress_type = zipfile.ZIP_STORED
            zout.writestr(new_info, data)

    shutil.move(tmp_out, output_jar)
    print(f"[ok] wrote {output_jar} ({os.path.getsize(output_jar)} bytes)")


def patch_jar_set(smali_cp, api, jar_in, class_patchers, extra_dex, jar_out):
    baksmali_cls = "com.android.tools.smali.baksmali.Main"
    smali_cls = "com.android.tools.smali.smali.Main"

    cls_to_dex, next_dex = find_dex_map(jar_in, list(class_patchers.keys()))
    dex_to_targets = {}
    for cls, dex_name in cls_to_dex.items():
        dex_to_targets.setdefault(dex_name, []).append((cls, class_patchers[cls]))
    print(f"[scan] {os.path.basename(jar_in)} class mapping: {cls_to_dex} (extra -> {next_dex})")

    with tempfile.TemporaryDirectory(prefix="nishtools_patch_", ignore_cleanup_errors=True) as work:
        replaced_map = {}
        with zipfile.ZipFile(jar_in, "r") as z:
            for dex_name in dex_to_targets:
                z.extract(dex_name, work)

        for dex_name, items in dex_to_targets.items():
            smali_dir = os.path.join(work, dex_name.replace(".", "_"))
            run_tool(smali_cp, baksmali_cls, ["d", "-l", "-a", api, "-o", smali_dir, os.path.join(work, dex_name)])
            for cls_desc, patch_fn in items:
                rel_smali = cls_desc[1:-1].replace("/", os.sep) + ".smali"
                patch_fn(os.path.join(smali_dir, rel_smali))
            out_dex = os.path.join(work, "patched_" + dex_name)
            run_tool(smali_cp, smali_cls, ["a", "-a", api, "-o", out_dex, smali_dir])
            replaced_map[dex_name] = out_dex

        rebuild_jar(jar_in, jar_out, replaced_map, {next_dex: extra_dex})


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--smali-cp", required=True)
    parser.add_argument("--framework-in", required=True)
    parser.add_argument("--services-in", required=True)
    parser.add_argument("--framework-extra-dex", required=True)
    parser.add_argument("--services-extra-dex", required=True)
    parser.add_argument("--framework-out", required=True)
    parser.add_argument("--services-out", required=True)
    parser.add_argument("--api", default="36")
    args = parser.parse_args()

    patch_jar_set(
        args.smali_cp,
        args.api,
        args.framework_in,
        {
            "Landroid/app/Instrumentation;": patch_instrumentation,
            "Landroid/app/ApplicationPackageManager;": patch_application_package_manager,
            "Landroid/security/KeyStore2;": patch_keystore2,
            "Landroid/security/KeyStoreSecurityLevel;": patch_keystore_security_level,
            "Landroid/security/keystore2/AndroidKeyStoreSpi;": patch_android_keystore_spi,
        },
        args.framework_extra_dex,
        args.framework_out,
    )

    patch_jar_set(
        args.smali_cp,
        args.api,
        args.services_in,
        {
            "Lcom/android/server/am/ActivityManagerService;": patch_activity_manager_service,
            "Lcom/android/server/pm/ComputerEngine;": patch_computer_engine_hma,
        },
        args.services_extra_dex,
        args.services_out,
    )


if __name__ == "__main__":
    main()
