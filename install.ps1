<#
.SYNOPSIS
  Installs MaaSSpec into .\.venv and builds the web UI. Changes nothing outside this folder.
.DESCRIPTION
  Finds Python 3.12+, creates .venv, installs the package (pydantic is the only runtime dependency),
  builds the web UI when Node 20+ is present, and runs a self-check. It does not change PATH, does not
  need administrator rights, and is safe to run again.
.PARAMETER NoUi
  Skip the web UI build. The command line tool works without it.
.PARAMETER Dev
  Also install pytest and ruff, and run the tests.
.PARAMETER Python
  Python 3.12+ to use (a path or a command). Defaults to the MAASSPEC_PYTHON environment variable,
  then the first suitable Python found.
#>
[CmdletBinding()]
param(
  [switch]$NoUi,
  [switch]$Dev,
  [string]$Python = $env:MAASSPEC_PYTHON
)

$ErrorActionPreference = 'Stop'
Set-Location -LiteralPath $PSScriptRoot

function Fail([string]$Message) {
  Write-Host "error: $Message" -ForegroundColor Red
  exit 1
}

function Step([string]$Message) {
  Write-Host "==> $Message"
}

function Test-Python([string[]]$Command) {
  try {
    $exe = $Command[0]
    $rest = @($Command | Select-Object -Skip 1)
    & $exe @rest -c "import sys; sys.exit(0 if sys.version_info >= (3, 12) else 1)" 2>$null
    return ($LASTEXITCODE -eq 0)
  } catch {
    return $false
  }
}

function Test-Pip([string]$Exe) {
  try {
    & $Exe -m pip --version 2>$null | Out-Null
    return ($LASTEXITCODE -eq 0)
  } catch {
    return $false
  }
}

if ($Python) {
  $candidates = @(, @($Python))
} else {
  $candidates = @(@('py', '-3.14'), @('py', '-3.13'), @('py', '-3.12'), @('py', '-3'), @('python'), @('python3'))
}
$found = $null
foreach ($candidate in $candidates) {
  if (Test-Python $candidate) { $found = $candidate; break }
}
if (-not $found) {
  Fail "Python 3.12 or newer was not found. Install it from https://www.python.org/downloads/ (or pass -Python <path>) and run this again."
}

$venvPython = Join-Path $PSScriptRoot '.venv\Scripts\python.exe'
# A .venv without pip is what a failed first run can leave behind: make it again.
if (-not ((Test-Path -LiteralPath $venvPython) -and (Test-Python @($venvPython)) -and (Test-Pip $venvPython))) {
  Step 'Creating .venv'
  & $found[0] @($found | Select-Object -Skip 1) -m venv --clear .venv
  if ($LASTEXITCODE -ne 0) { Fail 'Could not create the virtual environment.' }
}

$target = if ($Dev) { '.[dev]' } else { '.' }
Step 'Installing MaaSSpec (pydantic is the only runtime dependency)'
& $venvPython -m pip install --disable-pip-version-check --quiet -e $target
if ($LASTEXITCODE -ne 0) { Fail 'pip could not install the package. Re-run without --quiet in .venv to see why: .venv\Scripts\python -m pip install -e .' }

$uiBuilt = $false
if ($NoUi) {
  Write-Host 'Skipping the web UI (-NoUi).'
} else {
  $major = 0
  if (Get-Command node -ErrorAction SilentlyContinue) {
    $major = [int](& node -p "process.versions.node.split('.')[0]")
  }
  if ($major -lt 20) {
    Write-Host 'Node 20 or newer was not found, so the web UI was not built. Install Node from https://nodejs.org/ and run this again, or use -NoUi.' -ForegroundColor Yellow
  } else {
    Step 'Building the web UI (npm ci --ignore-scripts, then build)'
    & npm --prefix ui/app ci --ignore-scripts --no-audit --no-fund
    if ($LASTEXITCODE -ne 0) { Fail 'npm ci failed.' }
    & npm --prefix ui/app run build
    if ($LASTEXITCODE -ne 0) { Fail 'The web UI build failed.' }
    $uiBuilt = $true
  }
}

Step 'Self-check'
& $venvPython -m maasspec validate examples/fixture.spectrum.json
if ($LASTEXITCODE -ne 0) { Fail 'The self-check failed: the example spectrum did not validate.' }
if ($Dev) {
  Step 'Running the tests'
  & $venvPython -m pytest -q
  if ($LASTEXITCODE -ne 0) { Fail 'Some tests failed.' }
}

Write-Host ''
Write-Host 'MaaSSpec is installed.'
Write-Host '  Analyze a file:  .\maasspec.cmd analyze <file> --out spectrum.json'
Write-Host '  Public feeds:    .\maasspec.cmd feed list'
if ($uiBuilt) {
  Write-Host '  Web UI:          .\maasspec.cmd serve     (prints http://127.0.0.1:8787/#t=<token>)'
} else {
  Write-Host '  Web UI:          not built (see above)'
}
Write-Host 'Keys come from the environment only: MAASSPEC_ABUSECH_KEY, MAASSPEC_NOCTORNAL_URL, MAASSPEC_INGEST_KEY.'
