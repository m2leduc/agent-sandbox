@echo off
rem agent-sandbox for Windows. Needs Python 3.11+ on PATH; see README.
rem Resolve python to an absolute path and refuse one in the current directory: the project
rem is writable inside the sandbox, and CreateProcess searches the current directory before
rem PATH, so a python.exe planted there by an earlier sandboxed session would otherwise run
rem on the host at the next launch. where.exe is called by absolute path for the same reason.
set "_py="
for /f "delims=" %%i in ('"%SystemRoot%\System32\where.exe" python 2^>nul') do if not defined _py set "_py=%%i"
if not defined _py (
	echo agent-sandbox: python not found on PATH 1>&2
	exit /b 127
)
if /i "%_py%"=="%CD%\python.exe" (
	echo agent-sandbox: refusing to run python.exe from the current directory ^(searched before PATH; a sandboxed session could have planted it^) 1>&2
	exit /b 126
)
"%_py%" "%~dp0..\libexec\agent_sandbox_win.py" %*
exit /b %ERRORLEVEL%
