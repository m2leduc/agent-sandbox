// Amp system plugin: install as ~/.config/amp/plugins/agent-sandbox-guard.ts (local machine only).
// Blocks every tool call unless this Amp process was started with `agent-sandbox amp`.
// Do not import it into your personal plugins: those also load in orbs, where it would block everything.
import type { PluginAPI } from '@ampcode/plugin'
import { closeSync, existsSync, openSync, readFileSync } from 'node:fs'

export const description = 'Blocks all tool calls unless Amp runs inside agent-sandbox.'

const BLOCKED =
	'Blocked by agent-sandbox: this Amp session is NOT running inside the sandbox, so no tool may run. ' +
	'Do not retry or try other tools. Tell the user to quit and restart from the project directory with: agent-sandbox amp'

function insideSandbox(): boolean {
	const expected = process.env.AGENT_SANDBOX_SESSION
	if (!expected) return false
	// Linux: only the sandbox can have this file, because creating /run/... needs root.
	// Windows: the launcher names the file; inside the sandbox it is read-only, outside it is
	// your own writable file.
	const windows = process.platform === 'win32'
	const tokenFile = windows ? process.env.AGENT_SANDBOX_TOKEN_FILE : '/run/agent-sandbox/session/token'
	if (!tokenFile) return false
	try {
		if (readFileSync(tokenFile, 'utf8').trim() !== expected) return false
	} catch {
		return false
	}
	if (!windows) return true
	try {
		closeSync(openSync(tokenFile, 'r+'))
		return false
	} catch {
		// The file read successfully above, so a failed write-open means read-only (inside)
		// — unless it was deleted in between, which must not count as inside.
		return existsSync(tokenFile)
	}
}

export default function (amp: PluginAPI) {
	amp.on('tool.call', () => (insideSandbox() ? { action: 'allow' } : { action: 'reject-and-continue', message: BLOCKED }))
}
