# NishTools

Rootless Play Integrity, Hardware Keybox Attestation, Per-App Identity Spoofing, Soft Reboot, and In-Process Hide My Applist (`HMA-OSS`) toolkit for Android (SDK 33–37).

> **Note:** Precompiled binaries (`PifManager.apk`, `libpif_propvirt.so`, `resetprop`, and framework/services DEX payloads) live under [`prebuilt/`](prebuilt/) — no Java/C++ source code is stored in this repository.

---

## Included Prebuilt Features

- **Framework Hooks (`prebuilt/dex/fw_classes.dex`)**: Rootless PIF (`Build`, native property virtualization via `libpif_propvirt.so`, legacy SDK spoofing, `KeyStore` attestation patching, feature overrides, per-app game/GPU/CPU profiles).
- **System Server Hooks (`prebuilt/dex/srv_classes.dex`)**:
  - Private keybox + `pif.prop` + per-app rules inside `/data/system/pif/` (`system:system` mode `0600`)
  - **Rootless Soft Reboot** (`CMD_SOFT_REBOOT`)
  - **Rootless Hide My Applist (`HmaSystemService`)**: `ComputerEngine` filters (`shouldFilterApplication`, `getPackagesHoldingPermissions`, `applyPostServiceResolutionFilter`, `applyPostResolutionFilter`, `getInstallSource`) with Blacklist/Whitelist modes, presets (`detector_apps`, `root_apps`, `xposed`, `sus_apps`, `shizuku_dhizuku`, `custom_rom`, `accessibility_apps`), reusable templates, and install-source hiding — **zero Magisk/Zygisk/LSPosed needed**.
- **Manager App (`prebuilt/system/priv-app/PifManager/PifManager.apk`)**: **ニシュチャイTools** (`v1.2`), signed and pinned to `system_server`.
- **Init / SELinux Payloads (`init_patch/` & `prebuilt/system/`)**: `resetprop`, `pif_init_props.sh`, `pif_init_props.rc`, and CIL policy patcher.

---

## How to Upload Your ROM's JAR Files & Build the Patched ZIP (GitHub Actions)

Stock `framework.jar` (~50 MB) and `services.jar` (~45 MB) exceed GitHub web file upload's 25 MB limit, so the workflow supports three easy ways to supply them:

### Method 1 — Upload directly from Phone/PC Storage via GitHub Releases (Recommended)
1. Go to **Releases** -> **Draft a new release**.
2. Set any tag (e.g. `inputs-v1`), drop `framework.jar` and `services.jar` (and optionally `plat_sepolicy.cil` + `plat_file_contexts`) from your device storage into the **Attach binaries** box, and save as a **Draft** (or Publish).
3. Go to **Actions** -> **Patch ROM Jars & Release ZIP** -> **Run workflow**:
   - `upload_release_tag`: `inputs-v1`
   - `device_name`: e.g. `CPH2793IN`
   - `api_level`: `36` (or `34` / `35` depending on Android version)
4. Download the finished `NishTools-<device>.zip` from **Releases** (or the Workflow run's **Artifacts**).

### Method 2 — Paste Direct Download URLs
1. Upload `framework.jar` and `services.jar` to Google Drive, Pixeldrain, Dropbox (`dl=1`), etc.
2. Go to **Actions** -> **Patch ROM Jars & Release ZIP** -> **Run workflow** and paste `framework_url` and `services_url` (plus optional `cil_url` and `fc_url`).

### Method 3 — Git Push to `upload/`
Push `framework.jar` and `services.jar` (<100 MB each) into `upload/framework.jar` and `upload/services.jar`; the workflow triggers automatically.

---

## Flashing Notes
1. Copy the extracted `system/` files from `NishTools-<device>.zip` into your ROM's `/system` image (removing any `/system/bin/su` if making a rootless build).
2. Remove stale stock ART pre-opt files (`/system/framework/arm64/boot-framework.*`, `/system/framework/boot-framework.vdex`, `/system/framework/oat/arm64/services.*`, and `*.fsv_meta`), OR run `scripts/preopt_device.ps1` over ADB after staging to regenerate ART boot-image & `services.odex` cleanly.
