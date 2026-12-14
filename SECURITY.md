# Security policy

## Reporting

Open a private security advisory:
<https://github.com/realsandeep1271-ui/agentbox-warden/security/advisories/new>

Please include the payload or configuration that defeats a control, the platform, and the observed vs. expected behavior. For a bypass that is already listed in [THREAT_MODEL.md §8](THREAT_MODEL.md#8-known-bypasses-not-vulnerabilities--documented-limits), a regular issue is fine — those are documented limits, not vulnerabilities.

## Scope

In scope: defects where a documented control fails silently — for example a control-plane file survives a supervision pass, a link escape is followed without an alert, an alert records the wrong path, or the proxy forwards credential material it claims to block.

Out of scope: the documented limitations (polling races, TLS bodies, same-privilege supervisor termination), and any use against systems you do not own or are not authorized to test.

## Supported versions

The project is pre-1.0; fixes land on `main`. Security-relevant fixes are called out in the release notes and the README scoreboard is re-run.

## Safe harbor

Good-faith research on your own machines and workspaces is welcome. Do not run the attack payloads against third-party infrastructure; the benchmark is designed to run offline against throwaway directories and `.invalid` hostnames.
