@echo off
rem agent-sandbox for Windows. Needs Python 3.11+ on PATH; see README.
rem Resolve python to an absolute path and refuse one in the current directory: the project
rem is writable inside the sandbox, and CreateProcess searches the current directory before
rem PATH, so a python.exe/cmd/bat/com planted there by an earlier sandboxed session would
rem otherwise run on the host at the next launch. where.exe is called by absolute path for
rem the same reason.
set "_py="
for /f "delims=" %%i in ('"%SystemRoot%\System32\where.exe" python 2^>nul') do if not defined _py set "_py=%%i"
if not defined _py (
	echo agent-sandbox: python not found on PATH 1>&2
	exit /b 127
)
rem Refuse a python resolved from the current directory whatever its extension: where.exe
rem searches it first for every PATHEXT entry, so a planted python.cmd/.bat/.com would run
rem on the host too. Compare parent directories: %%~dpd always ends in a backslash, and
rem %CD% already does at a drive root.
set "_cwd=%CD%"
if not "%_cwd:~-1%"=="\" set "_cwd=%_cwd%\"
for %%d in ("%_py%") do if /i "%%~dpd"=="%_cwd%" (
	echo agent-sandbox: refusing to run python from the current directory ^(searched before PATH; a sandboxed session could have planted it^) 1>&2
	exit /b 126
)
"%_py%" "%~dp0..\libexec\agent_sandbox_win.py" %*
exit /b %ERRORLEVEL%
