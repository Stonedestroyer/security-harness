# Incident response: newcomer edition

Something went wrong. **Speed matters more than blame.** Telling someone within minutes is always right.

## 1. Leaked secret (committed, pushed, pasted, or shown to an AI)

1. **Revoke/rotate it now** in the provider console (GitHub, AWS, Anthropic, Stripe…). Do this first.
2. Tell the incident commander ([roles.md](../roles.md)): what leaked, where, when, and whether it was pushed or public.
3. Check the provider's audit logs for use since the leak.
4. Remove it from the code and load it from the environment instead. Rewriting git history
   (`git filter-repo`) is optional cleanup that the incident commander decides on. It does **not** replace rotation.
5. Add a test or rule so the same mistake gets caught next time.

## 2. Suspicious package installed

1. Disconnect from the network if you suspect it's running something right now.
2. Don't run the project again. Note the package name, version, and how it got there (you, Claude, Dependabot).
3. Tell the incident commander. Treat every credential on that machine as exposed: environment variables,
   `~/.npmrc`, `~/.aws`, SSH keys, browser sessions. They will likely all need rotating.
4. Report the package to the registry (npm: `npm report`/support; PyPI: "Report project as malware").

## 3. Claude ran something unexpected

1. Stop the session (Esc / Ctrl+C). Don't approve anything else.
2. Save the transcript and the exact command that ran.
3. Find where the instruction came from. A file, web page, issue, or MCP tool output → possible prompt injection.
4. Tell the Claude tooling owner. If credentials could have been exposed, follow section 1.

## 4. Critical vulnerability in a dependency

1. Check whether the vulnerable code path is reachable in your app, but **don't wait on that** for Critical issues.
2. Upgrade to the fixed version (`harness audit` shows it); run the tests; ship.
3. No fix available? Mitigate (config, WAF rule, disable the feature) and record an exception with an expiry date.

## Afterwards

Write a short blameless note: timeline, impact, root cause, and what will prevent it next time. Share it.
