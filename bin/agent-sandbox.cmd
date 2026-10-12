@echo off
rem agent-sandbox for Windows. Needs Python 3.11+ on PATH; see README.
python "%~dp0..\libexec\agent_sandbox_win.py" %*
exit /b %ERRORLEVEL%
