# Installs agent-sandbox for Windows for the current user. No administrator rights needed.
#   powershell -ExecutionPolicy Bypass -File install.ps1
# Re-runnable: files you changed are kept and the new version is written next to them as *.new.
# -Target installs into another profile directory (for testing); your PATH is then left alone.
param(
	[string]$Target = $env:USERPROFILE,
	[string]$MxcVersion = '1.0.0'
)
$ErrorActionPreference = 'Stop'

$repo = $PSScriptRoot
$config = Join-Path $Target '.config'
$data = Join-Path $Target '.local\share\agent-sandbox'
$bin = Join-Path $Target '.local\bin'
$shims = Join-Path $data 'shims'
$guidance = Join-Path $config 'agent-sandbox\AGENTS.md'

function Put([string]$src, [string]$dest) {
	New-Item -ItemType Directory -Force (Split-Path $dest) | Out-Null
	if ((Test-Path $dest) -and (Get-FileHash $src).Hash -ne (Get-FileHash $dest).Hash) {
		Copy-Item $src "$dest.new" -Force
		Write-Host "kept existing $dest (new version in $dest.new; merge by hand)"
	} else {
		Copy-Item $src $dest -Force
		Write-Host "installed $dest"
	}
}

# Resolve the tools this script runs to absolute paths, and refuse one that resolves inside
# the current directory: CreateProcess searches the cwd before PATH, so a python.exe or
# npm.cmd planted there by an earlier sandboxed session would run on the host.
function Resolve-HostTool([string]$name) {
	$cmd = Get-Command $name -ErrorAction Stop
	if ($cmd.Source -and (Split-Path $cmd.Source -Parent) -eq $PWD.Path) {
		throw "$name resolves to $($cmd.Source) in the current directory; run install.ps1 from another directory (a sandboxed session could have planted it)"
	}
	return $cmd.Source
}
$python = Resolve-HostTool 'python'
$npm = Resolve-HostTool 'npm.cmd'
if (-not (Get-Command git -ErrorAction SilentlyContinue)) { throw "git is not on PATH (see README)" }

# MXC: the Node SDK package ships wxc-exec.exe; only that binary is used.
New-Item -ItemType Directory -Force (Join-Path $data 'mxc') | Out-Null
Push-Location (Join-Path $data 'mxc')
try {
	# Pinned install: npm ci verifies every tarball against the integrity hashes in the
	# shipped lockfile (config/mxc/). A -MxcVersion that differs from the pinned one falls
	# back to a plain install, which is not integrity-pinned.
	$pinned = (Get-Content "$repo\config\mxc\package.json" -Raw | ConvertFrom-Json).dependencies.'@microsoft/mxc-sdk'
	if ($MxcVersion -eq $pinned) {
		Copy-Item "$repo\config\mxc\package.json", "$repo\config\mxc\package-lock.json" .
		& $npm ci --ignore-scripts --no-audit --no-fund | Out-Host
	} else {
		Write-Host "WARNING: MXC $MxcVersion is not the lockfile-pinned version ($pinned); installing without integrity pinning"
		if (-not (Test-Path package.json)) { '{"private": true}' | Set-Content -Encoding ascii package.json }
		& $npm install --ignore-scripts --no-audit --no-fund "@microsoft/mxc-sdk@$MxcVersion" | Out-Host
	}
	if ($LASTEXITCODE -ne 0) { throw 'npm install @microsoft/mxc-sdk failed' }
	Write-Host "installed MXC $MxcVersion in $(Join-Path $data 'mxc')"
} finally { Pop-Location }

New-Item -ItemType Directory -Force $bin | Out-Null
$launcher = Join-Path $bin 'agent-sandbox.cmd'
"@`"$repo\bin\agent-sandbox.cmd`" %*`r`n" | Set-Content -Encoding ascii -NoNewline $launcher
Write-Host "installed $launcher -> $repo\bin\agent-sandbox.cmd"
Put "$repo\config\config.windows.toml" (Join-Path $config 'agent-sandbox\config.toml')
Put "$repo\templates\sandbox-guidance.windows.md" $guidance

# Amp: system plugin (local machine only) + user AGENTS.md. Neither is synced to orbs.
Put "$repo\hooks\amp\agent-sandbox-guard.ts" (Join-Path $config 'amp\plugins\agent-sandbox-guard.ts')
Put "$repo\templates\sandbox-guidance.windows.md" (Join-Path $config 'amp\AGENTS.md')

# OpenHands: always-on user skill. Its PreToolUse hook (hooks/openhands/hooks.json) is a POSIX
# shell command, so on Windows the launch shim below is the only OpenHands guard.
Put "$repo\templates\sandbox-guidance.windows.md" (Join-Path $Target '.openhands\skills\agent-sandbox.md')

# OpenAI Codex and Mistral Vibe: user AGENTS.md; enforcement via the launch shims below.
# Vibe's pre_tool hook (hooks/vibe/hooks.toml) is a POSIX shell command, so on Windows only
# the launch shim guards Vibe — the same limitation as OpenHands above (see README).
Put "$repo\templates\sandbox-guidance.windows.md" (Join-Path $Target '.codex\AGENTS.md')
Put "$repo\templates\sandbox-guidance.windows.md" (Join-Path $Target '.vibe\AGENTS.md')

# Aider has no hook API: guidance via read:, enforcement via the launch shim below.
$aiderConf = Join-Path $Target '.aider.conf.yml'
$guidanceYaml = $guidance -replace '\\', '/'
$conf = if (Test-Path $aiderConf) { Get-Content -Raw $aiderConf } else { '' }
if (-not $conf.Contains($guidanceYaml)) {
	if ($conf -match '(?m)^read:') {
		Write-Host "ACTION: add `"$guidanceYaml`" to the read: list in $aiderConf"
	} else {
		Add-Content -Encoding utf8 $aiderConf "`n# agent-sandbox guidance`nread: [`"$guidanceYaml`"]"
		Write-Host "added read: entry to $aiderConf"
	}
}

foreach ($agent in 'aider', 'agy', 'codex', 'openhands', 'vibe') {
	Put "$repo\hooks\shims\require-sandbox.cmd" (Join-Path $shims "$agent.cmd")
}

# Launch guards first on PATH, the launcher's directory anywhere on it.
$wanted = @($shims, $bin)
if ($Target -eq $env:USERPROFILE) {
	$path = [Environment]::GetEnvironmentVariable('Path', 'User')
	$entries = @($path -split ';' | Where-Object { $_ -and $_ -ne $shims })
	$new = (@($shims) + $entries + @($bin | Where-Object { $entries -notcontains $_ })) -join ';'
	if ($new -ne $path) {
		[Environment]::SetEnvironmentVariable('Path', $new, 'User')
		Write-Host "updated your user PATH: $shims first, $bin present (open a new terminal)"
	}
	# User PATH is merged AFTER System PATH, so a machine-wide install of a guarded agent
	# shadows its shim and the guard never runs; check the merged order and warn.
	$sysPath = [Environment]::GetEnvironmentVariable('Path', 'Machine')
	foreach ($agent in 'aider', 'agy', 'codex', 'openhands', 'vibe') {
		foreach ($dir in (($sysPath + ';' + $new) -split ';')) {
			# where.exe tries every PATHEXT extension per directory, so check them all:
			# a machine-wide aider.exe shadows the aider.cmd shim just the same.
			$hit = $null
			if ($dir) {
				foreach ($ext in 'com', 'exe', 'bat', 'cmd') {
					$candidate = Join-Path $dir "$agent.$ext"
					if (Test-Path $candidate -PathType Leaf) { $hit = $candidate; break }
				}
			}
			if ($hit) {
				if ($dir -ne $shims) {
					Write-Host "WARNING: $agent resolves to $hit ahead of the shim directory; the launch guard will not run for it (System PATH precedes User PATH)"
				}
				break
			}
		}
	}
} else {
	Write-Host "not touching PATH for -Target; it would need: $($wanted -join ';')"
	$env:XDG_DATA_HOME = Join-Path $Target '.local\share'
	$env:AGENT_SANDBOX_CONFIG = Join-Path $config 'agent-sandbox\config.toml'
}

Write-Host ''
& $python "$repo\libexec\agent_sandbox_win.py" doctor
