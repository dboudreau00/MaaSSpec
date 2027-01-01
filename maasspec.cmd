@echo off
rem Runs MaaSSpec from the .venv that install.ps1 made: maasspec.cmd serve
if not exist "%~dp0.venv\Scripts\python.exe" (
  echo MaaSSpec is not installed here. Run install.ps1 first. 1>&2
  exit /b 1
)
"%~dp0.venv\Scripts\python.exe" -m maasspec %*
