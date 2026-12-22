#!/usr/bin/env bash
# Installs agent-sandbox for the current user. Re-runnable: files you changed are kept and
# the new version is written next to them as *.new.
set -euo pipefail

repo=$(cd "$(dirname "$0")" && pwd)
config="${XDG_CONFIG_HOME:-$HOME/.config}"
shims="$HOME/.local/share/agent-sandbox/shims"
guidance="$config/agent-sandbox/AGENTS.md"

put() { # put SRC DEST [MODE]
	mkdir -p "$(dirname "$2")"
	if [ -e "$2" ] && ! cmp -s "$1" "$2"; then
		install -m "${3:-644}" "$1" "$2.new"
		echo "kept existing $2 (new version in $2.new; merge by hand)"
	else
		install -m "${3:-644}" "$1" "$2"
		echo "installed $2"
	fi
}

mkdir -p "$HOME/.local/bin"
ln -sfn "$repo/bin/agent-sandbox" "$HOME/.local/bin/agent-sandbox"
echo "linked ~/.local/bin/agent-sandbox -> $repo/bin/agent-sandbox"
put "$repo/config/config.toml" "$config/agent-sandbox/config.toml"
put "$repo/templates/sandbox-guidance.md" "$guidance"

# Amp: system plugin (local machine only) + user AGENTS.md. Neither is synced to orbs.
put "$repo/hooks/amp/agent-sandbox-guard.ts" "$config/amp/plugins/agent-sandbox-guard.ts"
put "$repo/templates/sandbox-guidance.md" "$config/amp/AGENTS.md"

# OpenHands: user-level PreToolUse hook + always-on user skill.
put "$repo/hooks/openhands/hooks.json" "$HOME/.openhands/hooks.json"
put "$repo/templates/sandbox-guidance.md" "$HOME/.openhands/skills/agent-sandbox.md"

# OpenAI Codex: user AGENTS.md; enforcement via the launch shim below.
put "$repo/templates/sandbox-guidance.md" "$HOME/.codex/AGENTS.md"

# Mistral Vibe: user-level pre_tool hook + user AGENTS.md (+ launch shim backstop below).
put "$repo/hooks/vibe/hooks.toml" "$HOME/.vibe/hooks.toml"
put "$repo/templates/sandbox-guidance.md" "$HOME/.vibe/AGENTS.md"

# Aider has no hook API: guidance via read:, enforcement via the launch shim below.
if ! grep -qF "$guidance" "$HOME/.aider.conf.yml" 2>/dev/null; then
	if grep -q '^read:' "$HOME/.aider.conf.yml" 2>/dev/null; then
		echo "ACTION: add \"$guidance\" to the read: list in ~/.aider.conf.yml"
	else
		printf '\n# agent-sandbox guidance\nread: ["%s"]\n' "$guidance" >>"$HOME/.aider.conf.yml"
		echo "added read: entry to ~/.aider.conf.yml"
	fi
fi

for agent in aider agy codex openhands vibe; do
	put "$repo/hooks/shims/require-sandbox" "$shims/$agent" 755
done
line="export PATH=\"$shims:\$PATH\"  # agent-sandbox launch guards"
for rc in "$HOME/.bashrc" "$HOME/.profile" "$HOME/.zshrc"; do
	# Non-interactive shells read no rc file, so the launch guard cannot cover them (see
	# README); login and interactive shells of the common shells are covered here.
	if [ "$rc" = "$HOME/.bashrc" ] || [ -f "$rc" ]; then
		if ! grep -qF "$line" "$rc" 2>/dev/null; then
			printf '\n%s\n' "$line" >>"$rc"
			echo "added launch-guard PATH entry to $rc (open a new shell)"
		fi
	fi
done

echo
"$repo/bin/agent-sandbox" doctor

if [ "$config" != "$HOME/.config" ]; then
	echo "note: XDG_CONFIG_HOME is set ($config); the read_only entries in config.toml assume ~/.config — adjust them to match, or the pins will miss"
fi
