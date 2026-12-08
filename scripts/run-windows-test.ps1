param([string]$Executable)

$ErrorActionPreference = 'Stop'
# Run beside the verified DLL. Parallel doctests can share an executable name.
$testExe = Join-Path $env:SYMCRYPT_LIB_PATH "$([guid]::NewGuid()).exe"
Copy-Item -LiteralPath $Executable -Destination $testExe
try {
    & $testExe @args
    exit $LASTEXITCODE
} finally {
    Remove-Item -LiteralPath $testExe
}
