# Security policy

## Reporting a vulnerability

Please **don't open a public issue** for security problems, either in this harness or in a project that uses it.

- Email: `SECURITY-CONTACT@your-org.example` _(replace with your team's security address)_
- Or use GitHub → Security → **Report a vulnerability** (private advisory).

Include what you found, how to reproduce it, and the impact. We aim to acknowledge reports within
2 working days.

## Found a leaked secret?

Rotate it first, then report it. See [docs/incident-response.md](docs/incident-response.md).

## Weaknesses in the harness itself

The guard rules are pattern-based. A command that does something dangerous but slips past
`tools/command_guard.py` is a valid report. Please include the exact command.
