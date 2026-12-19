param(
    [ValidateSet("build", "selftest", "status", "run")]
    [string]$Command = "selftest",
    [string]$ArkmKernelDir = "C:\msys64\home\OM PRAKASH JHA\arkm-kernel"
)

$Root = Split-Path -Parent $PSScriptRoot
$OutDir = Join-Path $Root "signum-agent\build\arkm"
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null

$Src = Join-Path $Root "signum-agent\src\arkm_native.c"
$Inc = Join-Path $Root "signum-agent\include"
$Obj = Join-Path $OutDir "signum-arkm.o"

# Build freestanding ARKM-X native object (zero Linux/POSIX dependencies)
gcc -std=c11 -Wall -Wextra -ffreestanding -nostdlib -D__ARKM__ -I"$Inc" -c "$Src" -o "$Obj"
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
Write-Output "[signum-arkm] Built freestanding ARKM-X native component: $Obj"

if ($Command -eq "build") { exit 0 }

if ($Command -eq "selftest") {
    $TestExe = Join-Path $OutDir "arkm_selftest.exe"
    $Harness = Join-Path $OutDir "arkm_selftest_main.c"
    @"
#include <stdio.h>
int arkm_signum_selftest(void);
int main(void) {
    int rc = arkm_signum_selftest();
    printf("ARKM_SIGNUM_SELFTEST=%s (rc=%d)\n", rc == 0 ? "PASS" : "FAIL", rc);
    return rc == 0 ? 0 : 1;
}
"@ | Set-Content -Path $Harness -Encoding Ascii
    gcc -std=c11 -Wall -Wextra -I"$Inc" "$Src" "$Harness" -o "$TestExe"
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    & $TestExe
    exit $LASTEXITCODE
}

if ($Command -eq "status") {
    $hasKernel = Test-Path (Join-Path $ArkmKernelDir "kernel\abi\signum_abi.h")
    Write-Output "ARKM Kernel Path : $ArkmKernelDir (detected=$hasKernel)"
    Write-Output "Native Component : $Obj"
    Write-Output "Protocol ABI     : SMPv2 (magic=0x5347, ver=0x02, int 0x80 syscalls)"
    exit 0
}

if ($Command -eq "run") {
    if (-not (Test-Path (Join-Path $ArkmKernelDir "run.sh"))) {
        Write-Error "arkm-kernel not found at $ArkmKernelDir"
        exit 1
    }
    Write-Output "[signum-arkm] Launching ARKM-X kernel with native SIGNUM subsystem..."
    C:\msys64\usr\bin\bash.exe -lc "cd '$($ArkmKernelDir -replace '\\','/')' && ./run.sh"
}
