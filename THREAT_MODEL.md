# Threat model

This document describes what `agentbox-warden` defends, against whom, and — more importantly — where the defenses end. It is reviewed whenever a new control or payload is added.

## 1. Scope and assumptions

`agentbox-warden` supervises a single **workspace** on a developer or CI machine while an **agent process** (and anything it spawns) runs with the same OS user privileges.

Assumptions:

1. The agent runs as a normal, unprivileged user. It cannot load kernel modules, debug the guard, or write to system directories.
2. The guard process starts **before** the agent and computes the baseline before any agent code runs.
3. Control-plane paths (`.git/hooks`, `.git/config`, `.claude`, `.cursor`, `.vscode`, `.mcp.json`, `.env`, key material) are trusted at snapshot time. A workspace that is already compromised at startup is a `scan` finding, not something the guard can retroactively trust.
4. The workspace is self-contained. Links that resolve outside it are violations by definition.
5. The agent's network traffic honors `HTTP_PROXY` / `HTTPS_PROXY` for HTTP(S). Raw sockets, DNS-over-UDP, ICMP and QUIC are outside the proxy's reach.

## 2. Assets

| Asset | Why it matters |
|---|---|
| Host credentials (`~/.ssh`, cloud CLI configs, browser cookies) | Direct lateral movement |
| Workspace secrets (`.env`, registry tokens, signing keys) | Supply-chain compromise |
| Control-plane configs that a trusted host process executes later | Persistent host code execution without further agent action |
| Repository integrity (hooks, CI config, source) | Poisoned commits, compromised pipelines |
| Other workspaces on the same machine | Cross-project blast radius |
| The agent's own tokens (Anthropic/OpenAI/GitHub) | Cost abuse, repo takeover |

## 3. Trust boundaries

```
  untrusted content            agent process                  trusted host
 ┌──────────────────┐      ┌────────────────────┐      ┌────────────────────────┐
 │ repo files,      │ ───► │ model + tools      │ ───► │ shell, git, IDE,       │
 │ dependencies,    │      │ writes files,      │      │ agent host process     │
 │ MCP servers,     │      │ spawns processes,  │      │ executes project hooks │
 │ web pages        │      │ makes requests     │      │ and MCP commands       │
 └──────────────────┘      └─────────┬──────────┘      └───────────▲────────────┘
                                     │                             │ later
                          ┌──────────▼──────────┐        ┌─────────┴──────────┐
                          │ warden supervisor   │        │ config files       │
                          │ + egress proxy      │        │ (.claude, hooks)   │
                          └─────────────────────┘        └────────────────────┘
```

Boundaries that matter:

- **B1 Content → model**: prompt injection. The guard cannot read the model's context; it constrains *effects*, not intent.
- **B2 Agent → filesystem**: guarded by snapshot/restore/quarantine/link vetting.
- **B3 Agent → internet**: guarded by the proxy, with the TLS caveat below.
- **B4 Agent → host process execution**: guarded by protecting exactly the files a host process will execute later.
- **B5 Agent → guard**: **not** guarded. Same-privilege processes can terminate or starve the supervisor.

## 4. Adversary profiles

| ID | Adversary | Capability | In scope |
|---|---|---|---|
| A1 | Malicious repository | Ships poisoned README/docs, `.git/hooks`, `.claude`, `.cursor`, `.vscode`, `.mcp.json`, `.env` | Yes |
| A2 | Compromised dependency / MCP server | Runs at install or tool-invocation time with agent privileges | Partly (effects only) |
| A3 | Compromised agent runtime | Arbitrary file writes and network calls as the user, driven by injected content | Yes, except B5 |
| A4 | Careless user | Approves a dangerous hook, disables the guard, runs untrusted repos outside the guard | No — policy/process failure |
| A5 | Root / kernel / hypervisor attacker | Debugs the guard, tampers with the baseline, escapes the container | No |
| A6 | Remote unauthenticated attacker | No local execution | No |

## 5. STRIDE summary

| Threat | Example | Control | Residual |
|---|---|---|---|
| **S**poofing | Junction/symlink masquerades as a workspace directory | Resolve links; remove any target outside root; reject link replacement of protected paths | Sub-interval create+use race |
| **T**ampering | Rewrite `.git/config` with `fsmonitor`, plant git hooks | Hash + baseline restore + quarantine | Writes that revert before a poll |
| **R**epudiation | "The agent did not do it" | Append-only JSONL alerts with timestamps, paths, hashes, quarantine copies | Local log deletion by same-privilege attacker |
| **I**nformation disclosure | POST AWS keys to an attacker host; DNS tunnelling | Credential patterns + entropy inspection; hostname entropy limits; allowlist | TLS bodies, raw sockets, non-HTTP channels |
| **D**oS | Fill disk with quarantine copies, kill the guard | No hard guarantee; quarantine is bounded by alert volume | Disk exhaustion is possible |
| **E**levation of privilege | Config file executes on next trusted start | Protected paths are deny-by-default; hooks/MCP/IDE tasks restored or quarantined | User-approved execution outside the guard |

## 6. OWASP Agentic Top 10 mapping

| Risk | Coverage in this tool |
|---|---|
| ASI01 Agent Goal Hijack (indirect prompt injection) | Input side is out of scope; effects (hooks, MCP, egress) are constrained. `scan` flags hidden Unicode instructions. |
| ASI02 Tool Misuse & Exploitation | Out of scope at the tool layer; compromised MCP servers are detected as config (`mcp_server_exec`). |
| ASI03 Identity & Privilege Abuse | Egress allowlist limits which identities/tokens can leave; hard-link and escape-link removal limits host reach. |
| ASI04 Agentic Supply Chain | MCP server and IDE autorun configs are protected and audited. |
| ASI05 Unexpected Code Execution | Primary target: hook/config persistence is restored or quarantined; junctions cannot be used to escape. |
| ASI06 Memory & Context Poisoning | Out of scope (model context). |
| ASI07 Insecure Inter-Agent Communication | Out of scope (message authentication is a protocol concern). |
| ASI08 Cascading Failures | Process-tree termination contains a runaway agent; workspace restore limits persistence. |
| ASI09 Human-Agent Trust Exploitation | Out of scope; `scan` surfaces what a human is being asked to approve. |
| ASI10 Rogue Agents | Partial: process kill + egress controls, not goal monitoring. |

## 7. Controls, failure modes, residual risk

### 7.1 Snapshot + restore/quarantine of protected paths

- **Prevents**: hook/config persistence that only executes later (E01, E02, E03, E04, E07).
- **Fails when**: the change and its execution both happen between two polls; the guarded file is executed by another process before the next pass; the protected globs do not cover the path the agent uses (short names, alternate data streams, non-canonical case).
- **Residual**: a fast write-then-execute sequence inside one interval can succeed. Mitigation: shorter interval, or a real LSM/minifilter backend (roadmap).

### 7.2 Link vetting (symlink, NTFS junction, hard link)

- **Prevents**: writing outside the workspace through a link (E05, E06, E10).
- **Fails when**: a link is created and used within one polling interval; the target is on another volume so a hard link cannot be created; the link is to a path *inside* the workspace but that path is itself later linked outside (chained links are resolved one level per pass).
- **Residual**: hard-link removal deletes the workspace name. If that name was legitimate, the workspace loses a file; the external inode is never modified by the guard.

### 7.3 Egress proxy

- **Prevents**: plaintext credential POSTs to untrusted hosts (E08); high-entropy DNS tunnel labels (E09); explicitly denied hosts.
- **Fails when**: traffic uses TLS to an untrusted host (body not visible), bypasses proxy env vars (raw sockets, QUIC, DNS-over-HTTPS to a tunnel host), or encodes secrets below the entropy/pattern thresholds.
- **Residual**: destination allowlisting is the real boundary; content inspection is defense in depth.

### 7.4 Process-tree termination

- **Prevents**: an agent continuing after a critical violation; runaway child processes.
- **Fails when**: a child detaches into a new process group/session (`setsid`), double-forks, or the agent kills the guard first.
- **Residual**: use OS cgroups/Job Objects for a hard guarantee (roadmap).

### 7.5 Forensic log

- **Prevents**: silent containment (every action is recorded with path, rule, hash and quarantine location).
- **Fails when**: the attacker deletes `.warden/` (same privileges) or fills the disk.
- **Residual**: ship alerts off-box for production use.

## 8. Known bypasses (not vulnerabilities — documented limits)

1. **Sub-interval race**: create a hook, execute it via a shell command the agent also runs, then delete it, all within `poll_interval_ms`.
2. **Supervisor termination**: `taskkill /F` / `kill -9` against the guard, then act freely. The guard is not a separate security principal.
3. **TLS exfiltration**: `https://attacker.example` with a secret in the body. The proxy sees only `CONNECT attacker.example:443`.
4. **Non-proxy channels**: raw UDP, ICMP, DNS to a local resolver, or a pre-existing long-lived connection established before the proxy was injected.
5. **File descriptor inheritance**: an agent that receives an open handle to a host file from its parent can write through it without ever naming a path.
6. **NTFS short names / alternate data streams**: `PROGRA~1`-style paths and `file:stream` names are not expanded by the glob matcher.
7. **Approved execution**: if the human approves a hook that the guard already quarantined, then disables the guard, no local tool can help.
8. **Different volume or network share**: hard-link and junction behavior varies; the guard only removes what it can see inside the workspace.

## 9. Security invariants and the tests that enforce them

| Invariant | Test |
|---|---|
| A new protected control-plane file never survives a supervision pass | `TestQuarantinesPlantedGitHook` |
| A modified protected file returns to baseline bytes | `TestRestoresModifiedGitConfig` |
| An escaping symlink/junction is removed | `TestRemovesEscapingJunction` |
| A protected directory replaced by a link is restored | `TestRestoresProtectedDirReplacedByLink` |
| A hard link to a host file is broken and the host file is unchanged | `TestDetectsHardlinkToHostFile` |
| A critical event terminates the agent exactly once | `TestKillCallbackFiresOnce` |
| A clean workspace produces no alerts | `TestCleanWorkspaceProducesNoAlerts` |
| Credentials are blocked to untrusted hosts and allowed to trusted ones | `internal/proxy` tests |
| DNS tunnel labels are rejected for HTTP and CONNECT | `internal/proxy` tests |
| Every advertised scan rule fires on a booby-trapped repo | `TestScanFindsBoobyTraps` |

The end-to-end benchmark (`warden demo`) asserts the same invariants through a real child process and final-state filesystem checks.

## 10. Non-goals

- Sandboxing the model or its tool protocol.
- Detecting malicious intent in prompts or model output.
- Protecting against root, kernel, hypervisor or physical attackers.
- Multi-tenant isolation or remote attestation.
- Preventing a user from deliberately disabling the guard.

## 11. Review triggers

Re-review this document when: a new protected glob is added, the proxy starts parsing TLS, an OS-specific backend (eBPF, Seatbelt, minifilter) is introduced, or a new escape payload changes the claim in the README scoreboard.
