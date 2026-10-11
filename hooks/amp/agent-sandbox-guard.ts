// Amp system plugin: install as ~/.config/amp/plugins/agent-sandbox-guard.ts (local machine only).
// Blocks every tool call unless this Amp process was started with `agent-sandbox amp`.
// Do not import it into your personal plugins: those also load in orbs, where it would block everything.
import type { PluginAPI } from '@ampcode/plugin'
import { readFileSync } from 'node:fs'

export const description = 'Blocks all tool calls unless Amp runs inside agent-sandbox.'

const BLOCKED =
	'Blocked by agent-sandbox: this Amp session is NOT running inside the sandbox, so no tool may run. ' +
	'Do not retry or try other tools. Tell the user to quit and restart from the project directory with: agent-sandbox amp'

function insideSandbox(): boolean {
	const expected = process.env.AGENT_SANDBOX_SESSION
	if (!expected) return false
	try {
		return readFileSync('/run/agent-sandbox/session/token', 'utf8').trim() === expected
	} catch {
		return false
	}
}

export default function (amp: PluginAPI) {
	amp.on('tool.call', () => (insideSandbox() ? { action: 'allow' } : { action: 'reject-and-continue', message: BLOCKED }))
}
