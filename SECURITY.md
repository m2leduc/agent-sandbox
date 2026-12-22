# Security

## Reporting a vulnerability

If you discover a security issue in agent-sandbox, please report it privately
rather than opening a public issue. Use [GitHub private vulnerability reporting](https://docs.github.com/en/code-security/security-advisories/guidance-about-reporting-and-writing/privately-reporting-a-security-vulnerability)
or contact the maintainer directly.

Please include:

- A description of the vulnerability and its potential impact
- Steps to reproduce or a proof of concept
- The version of agent-sandbox and the host environment (OS, kernel, backend)

We will acknowledge receipt within a reasonable timeframe and work with you
on a fix and coordinated disclosure.

## Security model and known limitations

agent-sandbox is a **defense-in-depth** tool, not a complete security boundary.
It layers bubblewrap namespaces, Landlock, seccomp, and a domain-allowlist
proxy to constrain coding agents, but it does not replace proper isolation.

- **Not a sandbox escape proof.** Determined attackers with knowledge of
  kernel or container runtime vulnerabilities may be able to escape. Treat
  it as raising the bar, not as an absolute guarantee.
- **Single-user machine assumption.** The loopback proxy, session tokens, and
  per-session Squid assume a single-user workstation. Do not deploy on shared
  or multi-tenant systems.
- **Domain allowlist, not content inspection.** The egress proxy filters by
  destination hostname only. It does not inspect TLS payloads (SNI is not
  checked inside CONNECT tunnels), does not do credential injection, and does
  not apply L7 (method/path) rules.
- **Windows MXC backend** relies on Microsoft Execution Containers. Its
  enforcement depends on the Windows build and MXC tier; see the README's
  Windows section for current gaps.
- **Configuration is the user's responsibility.** The default config is
  conservative, but adding `read_write` paths, widening network allowlists,
  or passing through additional environment variables reduces the security
  posture. Review `config/config.toml` (or `config.windows.toml`) carefully.

See the README's "Known gaps" section for the full list of documented
limitations.

## Warranty

This software is provided **as is**, without warranty of any kind, express or
implied. See the LICENSE file (Apache License 2.0) for the full disclaimer.
You are solely responsible for determining the appropriateness of using this
software and assume any risks associated with its use.
