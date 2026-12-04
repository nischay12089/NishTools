param(
    [Parameter(Mandatory = $true)]
    [string]$OutDir,
    [string]$DeviceSerial = ""
)

$ErrorActionPreference = "Continue"
$adbDevices = & adb devices 2>&1 | ForEach-Object { $_.ToString() }
$adbExit = $LASTEXITCODE
$ErrorActionPreference = "Stop"
if ($adbExit -ne 0) {
    Write-Warning "adb not found; skipping on-device ART pre-optimization."
    exit 0
}

if ([string]::IsNullOrEmpty($DeviceSerial)) {
    foreach ($line in $adbDevices) {
        if ($line -match "^([^\s]+)\s+device$") {
            $DeviceSerial = $Matches[1]
            break
        }
    }
}

if ([string]::IsNullOrEmpty($DeviceSerial)) {
    Write-Warning "No online ADB device; skipping ART boot-image pre-optimization (UI will rely on post-boot dexopt)."
    exit 0
}

$fwIn = Join-Path $OutDir "system\framework\framework.jar"
$srvIn = Join-Path $OutDir "system\framework\services.jar"
if (-not (Test-Path $fwIn) -or -not (Test-Path $srvIn)) {
    Write-Warning "Patched framework.jar / services.jar not found in $OutDir; skipping preopt."
    exit 0
}

$ErrorActionPreference = "Continue"
$tmpOk = (& adb -s $DeviceSerial shell "test -d /data/local/tmp && test -w /data/local/tmp && echo OK" 2>$null | Out-String).Trim()
$ErrorActionPreference = "Stop"
if ($tmpOk -ne "OK") {
    Write-Warning "/data/local/tmp is missing or not writable on $DeviceSerial; skipping ART pre-optimization."
    exit 0
}

Write-Host "=== Pre-optimizing ART boot image & services.odex on device $DeviceSerial ==="
adb -s $DeviceSerial shell "rm -rf /data/local/tmp/pif_preopt && mkdir -p /data/local/tmp/pif_preopt/out/arm64 /data/local/tmp/pif_preopt/out/oat/arm64" | Out-Null
adb -s $DeviceSerial push $fwIn /data/local/tmp/pif_preopt/framework.jar | Out-Null
adb -s $DeviceSerial push $srvIn /data/local/tmp/pif_preopt/services.jar | Out-Null

$remoteScript = @'
set -e
OUT=/data/local/tmp/pif_preopt/out

BCP="/apex/com.android.art/javalib/core-oj.jar:/apex/com.android.art/javalib/core-libart.jar:/apex/com.android.art/javalib/okhttp.jar:/apex/com.android.art/javalib/bouncycastle.jar:/apex/com.android.art/javalib/apache-xml.jar:/system/framework/framework.jar:/system/framework/framework-graphics.jar:/system/framework/framework-location.jar:/system/framework/ext.jar:/system/framework/telephony-common.jar:/system/framework/voip-common.jar:/system/framework/ims-common.jar:/system/framework/framework-ondeviceintelligence-platform.jar:/system/framework/framework-nfc.jar:/system/framework/framework-telecom.jar:/system/framework/tcmiface.jar:/system/framework/qcom.fmradio.jar:/system/framework/QPerformance.jar:/system/framework/UxPerformance.jar:/system/framework/WfdCommon.jar:/system/framework/oplus-framework.jar:/system/framework/subsystem-framework.jar:/apex/com.android.i18n/javalib/core-icu4j.jar"
APEX_JARS="/apex/com.android.adservices/javalib/framework-adservices.jar:/apex/com.android.adservices/javalib/framework-sdksandbox.jar:/apex/com.android.appsearch/javalib/framework-appsearch.jar:/apex/com.android.configinfrastructure/javalib/framework-configinfrastructure.jar:/apex/com.android.conscrypt/javalib/conscrypt.jar:/apex/com.android.conscrypt/javalib/framework-conscrypt-nsc.jar:/apex/com.android.crashrecovery/javalib/framework-crashrecovery.jar:/apex/com.android.devicelock/javalib/framework-devicelock.jar:/apex/com.android.healthfitness/javalib/framework-healthfitness.jar:/apex/com.android.ipsec/javalib/android.net.ipsec.ike.jar:/apex/com.android.media/javalib/updatable-media.jar:/apex/com.android.mediaprovider/javalib/framework-mediaprovider.jar:/apex/com.android.mediaprovider/javalib/framework-pdf.jar:/apex/com.android.mediaprovider/javalib/framework-pdf-v.jar:/apex/com.android.mediaprovider/javalib/framework-photopicker.jar:/apex/com.android.npumanager/javalib/framework-npumanager.jar:/apex/com.android.ondevicepersonalization/javalib/framework-ondevicepersonalization.jar:/apex/com.android.os.statsd/javalib/framework-statsd.jar:/apex/com.android.permission/javalib/framework-permission.jar:/apex/com.android.permission/javalib/framework-permission-s.jar:/apex/com.android.profiling/javalib/framework-anomaly-detector.jar:/apex/com.android.profiling/javalib/framework-profiling.jar:/apex/com.android.scheduling/javalib/framework-scheduling.jar:/apex/com.android.sdkext/javalib/framework-sdkextensions.jar:/apex/com.android.telephonycore/javalib/framework-telephony.jar:/apex/com.android.tethering/javalib/framework-connectivity.jar:/apex/com.android.tethering/javalib/framework-connectivity-b.jar:/apex/com.android.tethering/javalib/framework-connectivity-t.jar:/apex/com.android.tethering/javalib/framework-tethering.jar:/apex/com.android.uprobestats/javalib/framework-uprobestats.jar:/apex/com.android.uwb/javalib/framework-ranging.jar:/apex/com.android.uwb/javalib/framework-uwb.jar:/apex/com.android.virt/javalib/framework-virtualization.jar:/apex/com.android.webapp/javalib/framework-webapp.jar:/apex/com.android.wifi/javalib/framework-wifi.jar"
FULL_BCP="$BCP:$APEX_JARS"
LOCAL_BCP="$(echo "$BCP" | sed 's|/system/framework/framework\.jar|/data/local/tmp/pif_preopt/framework.jar|g')"
LOCAL_FULL_BCP="$LOCAL_BCP:$APEX_JARS"

DEX_ARGS=""
LOC_ARGS=""
OLD_IFS="$IFS"
IFS=":"
for jar in $BCP; do
    if [ "$jar" = "/system/framework/framework.jar" ]; then
        DEX_ARGS="$DEX_ARGS --dex-file=/data/local/tmp/pif_preopt/framework.jar"
    else
        DEX_ARGS="$DEX_ARGS --dex-file=$jar"
    fi
    LOC_ARGS="$LOC_ARGS --dex-location=$jar"
done
APEX_DEX=""
APEX_LOC=""
for jar in $APEX_JARS; do
    APEX_DEX="$APEX_DEX --dex-file=$jar"
    APEX_LOC="$APEX_LOC --dex-location=$jar"
done
IFS="$OLD_IFS"

echo "[preopt 1/3] Compiling 23-jar multi-image boot.art..."
/apex/com.android.art/bin/dex2oat64 \
    $DEX_ARGS $LOC_ARGS \
    --image=$OUT/arm64/boot.art \
    --oat-file=$OUT/arm64/boot.oat \
    --oat-location=/system/framework/arm64/boot.oat \
    --base=0x70000000 \
    --instruction-set=arm64 \
    --instruction-set-variant=oryon \
    --instruction-set-features=default \
    --compiler-filter=speed-profile \
    --profile-file=/apex/com.android.art/etc/boot-image.prof \
    --profile-file=/system/etc/boot-image.prof \
    --dirty-image-objects=/apex/com.android.art/etc/dirty-image-objects \
    --multi-image \
    --no-allow-profile-code \
    --assume-value=Landroid/os/Build\$VERSION\;-\>SDK_INT:37 \
    --max-image-block-size=524288 \
    --resolve-startup-const-strings=true \
    --runtime-arg -Xms64m --runtime-arg -Xmx512m \
    -j4

echo "[preopt 2/3] Compiling 35-jar boot-framework-adservices extension..."
mkdir -p $OUT/ext/arm64
/apex/com.android.art/bin/dex2oat64 \
    $APEX_DEX $APEX_LOC \
    --runtime-arg -Xbootclasspath:$LOCAL_FULL_BCP \
    --runtime-arg -Xbootclasspath-locations:$FULL_BCP \
    --boot-image=$OUT/boot.art \
    --image=$OUT/ext/arm64/boot.art \
    --oat-file=$OUT/ext/arm64/boot.oat \
    --oat-location=/system/framework/arm64/boot.oat \
    --single-image \
    --instruction-set=arm64 \
    --instruction-set-variant=oryon \
    --instruction-set-features=default \
    --compiler-filter=speed-profile \
    --profile-file=/system/etc/boot-image.prof \
    --no-allow-profile-code \
    --assume-value=Landroid/os/Build\$VERSION\;-\>SDK_INT:37 \
    --max-image-block-size=524288 \
    --runtime-arg -Xms64m --runtime-arg -Xmx512m \
    -j4
mv $OUT/ext/arm64/boot-framework-adservices.* $OUT/arm64/
rm -rf $OUT/ext

echo "[preopt 3/3] Compiling com.android.location.provider & services.odex..."
/apex/com.android.art/bin/dex2oat64 \
    --dex-file=/system/framework/com.android.location.provider.jar \
    --dex-location=/system/framework/com.android.location.provider.jar \
    --oat-file=$OUT/oat/arm64/com.android.location.provider.odex \
    --output-vdex=$OUT/oat/arm64/com.android.location.provider.vdex \
    --boot-image=$OUT/boot.art:$OUT/boot-framework-adservices.art \
    --runtime-arg -Xbootclasspath:$LOCAL_FULL_BCP \
    --runtime-arg -Xbootclasspath-locations:$FULL_BCP \
    --class-loader-context="PCL[]" \
    --instruction-set=arm64 \
    --instruction-set-variant=oryon \
    --instruction-set-features=default \
    --compiler-filter=speed \
    --assume-value=Landroid/os/Build\$VERSION\;-\>SDK_INT:37 \
    --max-image-block-size=524288 \
    --runtime-arg -Xms64m --runtime-arg -Xmx512m \
    -j4

/apex/com.android.art/bin/dex2oat64 \
    --dex-file=/data/local/tmp/pif_preopt/services.jar \
    --dex-location=/system/framework/services.jar \
    --oat-file=$OUT/oat/arm64/services.odex \
    --output-vdex=$OUT/oat/arm64/services.vdex \
    --app-image-file=$OUT/oat/arm64/services.art \
    --boot-image=$OUT/boot.art:$OUT/boot-framework-adservices.art \
    --runtime-arg -Xbootclasspath:$LOCAL_FULL_BCP \
    --runtime-arg -Xbootclasspath-locations:$FULL_BCP \
    --class-loader-context="PCL[/system/framework/com.android.location.provider.jar]" \
    --instruction-set=arm64 \
    --instruction-set-variant=oryon \
    --instruction-set-features=default \
    --compiler-filter=speed-profile \
    --profile-file=/system/framework/services.jar.prof \
    --assume-value=Landroid/os/Build\$VERSION\;-\>SDK_INT:37 \
    --max-image-block-size=524288 \
    --resolve-startup-const-strings=true \
    --runtime-arg -Xms64m --runtime-arg -Xmx512m \
    -j4

echo "PREOPT_DONE"
'@

$b64 = [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($remoteScript.Replace("`r`n", "`n")))
adb -s $DeviceSerial shell "echo '$b64' | base64 -d | sh"
if ($LASTEXITCODE -ne 0) {
    adb -s $DeviceSerial shell "rm -rf /data/local/tmp/pif_preopt" | Out-Null
    throw "On-device dex2oat64 preopt failed"
}

$fwDir = Join-Path $OutDir "system\framework"
$arm64Dir = Join-Path $fwDir "arm64"
$oatDir = Join-Path $fwDir "oat\arm64"
New-Item -ItemType Directory -Force -Path $arm64Dir, $oatDir | Out-Null

adb -s $DeviceSerial pull /data/local/tmp/pif_preopt/out/arm64/. $arm64Dir | Out-Null
if ($LASTEXITCODE -ne 0) { throw "Failed pulling arm64 boot image" }
adb -s $DeviceSerial pull /data/local/tmp/pif_preopt/out/oat/arm64/. $oatDir | Out-Null
if ($LASTEXITCODE -ne 0) { throw "Failed pulling oat/arm64 services" }

Get-ChildItem $arm64Dir -Filter "boot*.vdex" | ForEach-Object {
    Copy-Item $_.FullName (Join-Path $fwDir $_.Name) -Force
}

adb -s $DeviceSerial shell "rm -rf /data/local/tmp/pif_preopt" | Out-Null
Write-Host "=== Pulled pre-opted boot image + services.odex into $fwDir ==="
