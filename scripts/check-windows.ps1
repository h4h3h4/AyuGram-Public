[CmdletBinding()]
param(
    [switch]$FetchReview
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$root = (Get-Item -LiteralPath (Join-Path $PSScriptRoot '..')).FullName
$useLauncher = $null -ne (Get-Command py.exe -ErrorAction SilentlyContinue)
function Invoke-AyuPython {
    if ($useLauncher) {
        & py.exe -3 -X utf8 -B @args
    } else {
        & python.exe -X utf8 -B @args
    }
    if ($LASTEXITCODE -ne 0) { throw "Python failed with exit code $LASTEXITCODE" }
}
Push-Location -LiteralPath $root
try {
    Invoke-AyuPython -c 'import sys; assert sys.version_info >= (3, 11); print(sys.version)'
    Invoke-AyuPython scripts/checks.py
    Invoke-AyuPython -m unittest discover -s tests -p 'test_*.py' -v
    if ($FetchReview) {
        if (Test-Path -LiteralPath '.source') {
            throw 'The .source path already exists. Use a fresh project directory for a new fetch.'
        }
        Get-Command git.exe -ErrorAction Stop | Out-Null
        Invoke-AyuPython scripts/prepare.py .source --fetch review
        Invoke-AyuPython scripts/checks.py .source
    }
    Write-Output 'Source checks completed. Xcode compilation and device tests are separate.'
} finally {
    Pop-Location
}
