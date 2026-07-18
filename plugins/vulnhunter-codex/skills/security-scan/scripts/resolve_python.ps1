[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'

$candidates = @()
if ($env:VULNHUNTER_PYTHON) {
    $candidates += $env:VULNHUNTER_PYTHON
}
$candidates += @(
    (Join-Path $env:USERPROFILE '.cache\codex-runtimes\codex-primary-runtime\dependencies\python\python.exe'),
    (Join-Path $env:USERPROFILE '.venv\Scripts\python.exe'),
    (Join-Path $env:LOCALAPPDATA 'Microsoft\WindowsApps\python.exe')
)

foreach ($candidate in $candidates | Select-Object -Unique) {
    if (-not (Test-Path -LiteralPath $candidate -PathType Leaf)) {
        continue
    }
    $version = & $candidate -c 'import sys; print(sys.version_info.major, sys.version_info.minor, sep=chr(46))' 2>$null
    if ($LASTEXITCODE -eq 0 -and [version]$version -ge [version]'3.12') {
        Write-Output (Resolve-Path -LiteralPath $candidate).Path
        exit 0
    }
}

$uv = Get-Command uv -ErrorAction SilentlyContinue
if ($uv) {
    $resolved = & $uv.Source python find '>=3.12' 2>$null
    if ($LASTEXITCODE -eq 0 -and $resolved -and (Test-Path -LiteralPath $resolved -PathType Leaf)) {
        Write-Output (Resolve-Path -LiteralPath $resolved).Path
        exit 0
    }
}

throw 'Python 3.12 or newer was not found. Set VULNHUNTER_PYTHON to a trusted Python executable.'
