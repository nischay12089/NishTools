#!/system/bin/sh
# Rootless boot-time property masking executed by init under domain u:r:pif_resetprop:s0.
# Replaces C++ system/core/init patching via /system/bin/resetprop.

RESETPROP=/system/bin/resetprop
SETPROP=/system/bin/setprop
TOYBOX=/system/bin/toybox

if [ ! -x "$RESETPROP" ]; then
    exit 0
fi

resetprop_if_diff() {
    NAME="$1"
    EXPECTED="$2"
    CURRENT="$("$RESETPROP" "$NAME" 2>/dev/null)"
    case "$NAME" in
        persist.sys.nischaydebug|persist.sys.usb.config|persist.vendor.usb.config|sys.usb.config|vendor.usb.config|persist.device_config.remote_key_provisioning_native.enable_rkpd)
            [ "$CURRENT" = "$EXPECTED" ] || "$SETPROP" "$NAME" "$EXPECTED" >/dev/null 2>&1 || "$RESETPROP" -n "$NAME" "$EXPECTED" >/dev/null 2>&1
            return
            ;;
    esac
    [ -z "$CURRENT" ] || [ "$CURRENT" = "$EXPECTED" ] || "$RESETPROP" -n "$NAME" "$EXPECTED" >/dev/null 2>&1
}

resetprop_if_match() {
    NAME="$1"
    CONTAINS="$2"
    VALUE="$3"
    CURRENT="$("$RESETPROP" "$NAME" 2>/dev/null)"
    case "$CURRENT" in
        *"$CONTAINS"*)
            "$RESETPROP" -n "$NAME" "$VALUE" >/dev/null 2>&1
            ;;
    esac
}

sync_from_pif_prop() {
    if [ -r /data/system/pif/pif.prop ]; then
        PIF_USBDEBUG="$("$TOYBOX" sed -n 's/^[[:space:]]*persist\.sys\.nischaydebug[[:space:]]*=[[:space:]]*\([^#[:space:]]*\).*/\1/p' /data/system/pif/pif.prop | "$TOYBOX" tail -n 1)"
        if [ -n "$PIF_USBDEBUG" ]; then
            resetprop_if_diff persist.sys.nischaydebug "$PIF_USBDEBUG"
        fi
    fi
}

apply_usbdebug() {
    if [ "$(getprop persist.sys.nischaydebug)" = "1" ]; then
        resetprop_if_diff ro.force.debuggable "1"
        resetprop_if_diff persist.sys.usb.config "mtp,adb"
        resetprop_if_diff persist.vendor.usb.config "mtp,adb"
        case "$(getprop sys.usb.config)" in
            *adb*) ;;
            *) resetprop_if_diff sys.usb.config "mtp,adb" ;;
        esac
        resetprop_if_diff ro.adb.secure "0"
        resetprop_if_diff ro.secure "0"
        resetprop_if_diff ro.debuggable "1"
        resetprop_if_diff ro.boot.ramdump "true"
    else
        resetprop_if_diff persist.vendor.usb.config "mtp"
        resetprop_if_diff persist.sys.usb.config "mtp"
        resetprop_if_diff sys.usb.config "mtp"
        resetprop_if_diff vendor.usb.config "mtp"
        resetprop_if_diff persist.sys.nischay.usbdebug "0"
        resetprop_if_diff ro.adb.secure "1"
        resetprop_if_diff ro.secure "1"
        resetprop_if_diff ro.debuggable "0"
        resetprop_if_diff ro.force.debuggable "0"
        resetprop_if_diff ro.boot.ramdump "false"
    fi
}

run_early() {
    # Recovery mode props (safety parity with KOWX712 service.sh)
    resetprop_if_match ro.boot.mode recovery unknown
    resetprop_if_match ro.bootmode recovery unknown
    resetprop_if_match vendor.boot.mode recovery unknown

    # SELinux boot prop check
    resetprop_if_diff ro.boot.selinux enforcing

    # OEM warranty / tamper flags
    resetprop_if_diff ro.boot.warranty_bit 0
    resetprop_if_diff ro.vendor.boot.warranty_bit 0
    resetprop_if_diff ro.vendor.warranty_bit 0
    resetprop_if_diff ro.warranty_bit 0
    resetprop_if_diff ro.boot.realmebootstate green
    resetprop_if_diff ro.is_ever_orange 0

    # Ensure release-keys and user build tags across all partition build props
    for PROP in $("$RESETPROP" | "$TOYBOX" grep -oE 'ro\.[a-zA-Z0-9._-]*\.build\.tags'); do
        resetprop_if_diff "$PROP" release-keys
    done
    resetprop_if_diff ro.build.tags release-keys

    for PROP in $("$RESETPROP" | "$TOYBOX" grep -oE 'ro\.[a-zA-Z0-9._-]*\.build\.type'); do
        resetprop_if_diff "$PROP" user
    done
    resetprop_if_diff ro.build.type user

    [ -n "$(getprop persist.sys.nischaydebug)" ] || sync_from_pif_prop
    apply_usbdebug

    # Neutralize conflicting custom-ROM GMS spoofing persist properties if present
    ALL_PROPS="$("$RESETPROP")"
    case "$ALL_PROPS" in
        *persist.sys.pihooks*|*persist.sys.entryhooks*|*persist.sys.pixelprops*|*persist.sys.pp.*|*persist.sys.spoof.gms*)
            for PAIR in \
                "persist.sys.pihooks.disable.gms_props=true" \
                "persist.sys.pihooks.disable.gms_key_attestation_block=true" \
                "persist.sys.entryhooks_enabled=false" \
                "persist.sys.pixelprops.gms=false" \
                "persist.sys.pixelprops.gapps=false" \
                "persist.sys.pixelprops.google=false" \
                "persist.sys.pixelprops.pi=false" \
                "persist.sys.pp.gms=false" \
                "persist.sys.pp.vending=false" \
                "persist.sys.spoof.gms=false"
            do
                K="${PAIR%%=*}"
                V="${PAIR#*=}"
                case "$ALL_PROPS" in
                    *"[$K]:"*) resetprop_if_diff "$K" "$V" ;;
                esac
            done
            ;;
    esac
}

run_late() {
    # Post-boot_completed sensitive verified-boot / bootloader lock flags
    # (Delayed until boot_completed so display/fingerprint HAL calibration is never disrupted.)
    resetprop_if_diff ro.secureboot.lockstate locked
    resetprop_if_diff ro.boot.flash.locked 1
    resetprop_if_diff ro.boot.realme.lockstate 1
    resetprop_if_diff ro.boot.vbmeta.device_state locked
    resetprop_if_diff vendor.boot.vbmeta.device_state locked
    resetprop_if_diff vendor.boot.verifiedbootstate green
    resetprop_if_diff ro.boot.verifiedbootstate green
    resetprop_if_diff ro.boot.veritymode enforcing
    resetprop_if_diff sys.oem_unlock_allowed 0

    # Keep Google Remote Key Provisioning daemon flag enabled (prevents stale false override)
    resetprop_if_diff remote_provisioning.enable_rkpd true
    resetprop_if_diff persist.device_config.remote_key_provisioning_native.enable_rkpd true

    apply_usbdebug
}

run_watch() {
    while [ ! -d /data/system/pif ]; do
        "$TOYBOX" sleep 2
    done
    exec "$TOYBOX" inotifyd /system/bin/pif_init_props.sh /data/system/pif:ywd
}

case "$1" in
    early)
        run_early
        ;;
    usb)
        apply_usbdebug
        ;;
    late)
        run_late
        ;;
    watch)
        run_watch
        ;;
    *)
        if [ "$2" = "/data/system/pif" ]; then
            if [ "$3" = "pif.prop" ]; then
                sync_from_pif_prop
                apply_usbdebug
            fi
        else
            run_early
            run_late
        fi
        ;;
esac

exit 0
