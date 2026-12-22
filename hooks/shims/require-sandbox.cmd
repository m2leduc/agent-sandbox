@echo off
rem Launch guard for agents without a tool-call hook API (Aider) and a second line of defence
rem for OpenHands. install.ps1 copies this file to %USERPROFILE%\.local\share\agent-sandbox\shims\<agent>.cmd
rem and puts that directory first on your user PATH. Inside the sandbox it runs the real
rem <agent>; outside it refuses.
rem
rem Environment-derived values are expanded with delayed expansion (!var!), which happens
rem after cmd has parsed metacharacters: a value containing &, |, ^ or quotes cannot inject
rem commands or invert the token comparison the way %var% expansion could.
setlocal EnableDelayedExpansion
set "name=%~n0"
set "shims=%~dp0"
set "shims=%shims:~0,-1%"
if not defined AGENT_SANDBOX_SESSION goto refuse
if not defined AGENT_SANDBOX_TOKEN_FILE goto refuse
set "token="
set /p token=<"!AGENT_SANDBOX_TOKEN_FILE!"
if not "!token!"=="!AGENT_SANDBOX_SESSION!" goto refuse
rem Inside the sandbox the token file is read-only; outside it is your own writable file.
(type nul >>"!AGENT_SANDBOX_TOKEN_FILE!") 2>nul && goto refuse
set "p=;!PATH!;"
set "p=!p:;%shims%;=!"
set "p=!p:;%shims%\;=!"
set "PATH=!p:~1,-1!"
"%name%" %*
exit /b

:refuse
echo agent-sandbox: refusing to start %name% outside the sandbox. Run: agent-sandbox %name% %* 1>&2
exit /b 126
