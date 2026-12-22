@echo off
rem Launch guard for agents without a tool-call hook API (Aider) and a second line of defence
rem for OpenHands. install.ps1 copies this file to %USERPROFILE%\.local\share\agent-sandbox\shims\<agent>.cmd
rem and puts that directory first on your user PATH. Inside the sandbox it runs the real
rem <agent>; outside it refuses.
rem
rem The token comparison and the PATH edit below use delayed expansion (!var!), which happens
rem after cmd has parsed metacharacters: a value containing &, |, ^ or quotes cannot inject
rem commands or invert the token comparison the way %var% expansion could. Delayed expansion
rem is scoped to an inner setlocal: the endlocal that restores PATH also switches it off
rem again, so the agent's own arguments (%*) are not delayed-expanded and no internal
rem variables leak into the agent.
setlocal
set "name=%~n0"
set "shims=%~dp0"
set "shims=%shims:~0,-1%"
rem Capture PATH into p NOW, before delayed expansion is enabled: inside the
rem delayed-expansion block, %PATH% would be expanded at parse time and any ! in
rem the result would then be scanned as a delayed-expansion variable reference.
rem Once stored in p, !p:...! reads the value without re-parsing ! inside it.
set "p=;%PATH%;"
if not defined AGENT_SANDBOX_SESSION goto refuse
if not defined AGENT_SANDBOX_TOKEN_FILE goto refuse
setlocal EnableDelayedExpansion
set "token="
set /p token=<"!AGENT_SANDBOX_TOKEN_FILE!"
if not "!token!"=="!AGENT_SANDBOX_SESSION!" goto refuse
rem Inside the sandbox the token file is read-only; outside it is your own writable file.
(type nul >>"!AGENT_SANDBOX_TOKEN_FILE!") 2>nul && goto refuse
rem Strip the shim directory from PATH so the real agent is found; the replacement keeps
rem the semicolon separators (replacing with nothing would glue the neighbours together).
set "p=!p:;%shims%;=;!"
set "p=!p:;%shims%\;=;!"
for /f "delims=" %%P in ("!p:~1,-1!") do endlocal & set "PATH=%%P"
"%name%" %*
exit /b

:refuse
echo agent-sandbox: refusing to start %name% outside the sandbox. Run: agent-sandbox %name% %* 1>&2
exit /b 126
