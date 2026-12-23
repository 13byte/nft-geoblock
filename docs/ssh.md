# SSH: the pre-check and the rescue table

- [The SSH pre-check](#the-ssh-pre-check): a change that would shut out a live SSH session is
  refused.
- [SSH ports and the rescue table](#ssh-ports-and-the-rescue-table): what boot installs when
  it cannot apply the policy.

## The SSH pre-check

A firewall that filters by country can shut out the person configuring it. Before a change is
stored or applied, the tool looks at the live SSH sessions of the host and judges each
session's source address as a new connection under the table it is about to enforce.

When that table would drop it, the command fails with `ssh_lockout` (exit 6) and changes
nothing: no rule is stored, the kernel is not touched. The message names the address, its
country and the two ways on: allow that country first, or repeat the command with
`--allow-lockout`. The exception is an `update` that has already published its dataset: the
dataset stays published, the kernel is not touched, and the command fails with
`saved_not_applied` (exit 5), whose message names the refusal.

```
# nft-geoblock allow JP
error[ssh_lockout]: refused: new SSH connections from 203.0.113.5 (US) would be dropped, and a live SSH session of this host comes from there; nothing was changed. Allow the source first (nft-geoblock allow US), or repeat with --allow-lockout to apply anyway (the established session stays open, new connections from there are dropped)
```

### What a session is

A session is an `SSH_CONNECTION` in the environment of a process of the host whose four
values (client address and port, server address and port) are an established TCP connection.

- That is what sshd leaves behind for a login: its shell carries the variable whatever runs
  inside it (`sudo`, `su`, a terminal multiplexer).
- A scanner holding the port open is not a session.
- Neither is the stale variable of a process that outlived its login, nor a session of
  another network namespace.
- Sessions are read from `/proc` (`<pid>/environ`, `net/tcp`, `net/tcp6`), or from
  `GEOBLOCK_PROC_DIR` (`paths.proc_dir`). Tests point it at a private directory, so the
  sessions of the machine running them are never seen.

### When it is checked

- **Checked:** every policy command (`allow`, `block`, `remove`, `allow-all`, `block-all`).
- **Checked:** the apply of `reconcile`, `update` and `admin boot-restore` when it enforces
  the protected countries for the first time: nothing was ever applied on the host, or
  `protected_countries` changed since the table in force was built. When no readable record of
  that table exists (it is from 3.0 or the Python implementation), it is taken to protect
  `KR`, as those did.
- **Never checked:** any other apply by `reconcile`, `update` or `admin boot-restore` (an
  expired temporary rule, a new dataset, drift, a reboot). Who is logged in never keeps the
  kernel from following the stored policy.
- **At boot** a refusal installs nothing, not even the rescue table.
- **The units see no session:** their sandbox (capability bounding set,
  `ProtectProc=invisible`) cannot read the environment of other processes, so the timers and the boot unit apply without the check. That is why the
  [first run](../README.md#first-run) enables them last, after a command run from your
  session has applied the table.

### What is refused

- Refused only when the change is what shuts the session out: a source that the table in
  force already drops (you blocked it on purpose with `--allow-lockout`) does not hold later
  changes back.
- The table in force is the one in the kernel, not the stored policy. A policy command is
  therefore refused too when it would be the first to apply something that is stored already
  and shuts the session out: a temporary allow that has expired, a dataset published with
  `update --no-apply`, or a `block` with `--allow-lockout` that was saved but not applied
  (`saved_not_applied`). Allow the source, or repeat with `--allow-lockout`.
- Without a table of this tool, and with the rescue table, every source counts as accepted.
- The table 5.0.1 wrote (layout 3) is judged like one of this version, so the first command
  after an upgrade is checked too.
- When the kernel cannot be read (`nft` cannot list the table or look an address up), its
  table is of any other layout, or the table is gone, another one or has other rules, chains or
  sets by the end of the check, the stored policy does not stand for it: a session the new table
  would drop counts as accepted so far. A policy command is then refused, and the message
  says that the table in force could not be read, and why. The timers and the boot unit see no
  session, so this never holds them back.
- Never locked out: sessions from a protected country, from the private networks, and
  loopback sessions (a loopback source or the host's own address). The dataset is consulted
  only when a source needs a country lookup: its country index file, or its ranges when that
  file is missing, damaged or cannot stand for them. The answer is the same.
- The established session itself stays open (established connections are accepted first); what
  the check protects is the next login. The exception is the first apply on a host where nothing
  used connection tracking before: the kernel does not know the open sessions then, and drops
  what a blocked source sends until the host itself has sent something on that connection. The
  session the command runs in gets the command's output and goes on; an idle one from a blocked
  source hangs, because its keystrokes never arrive.
- The check only refuses. It never chooses or changes the protected countries: an address
  seen in a session may be a VPN or a jump host.

### In `doctor`

`nft-geoblock doctor` lists the sources of the live sessions with the verdict of the current
policy (`ssh.sessions`) and reports `ssh_session_blocked` for one that could not log in again.
When a source cannot be looked up because neither the country index file nor the ranges of the
active dataset can be used, `ssh.sessions_error` holds the cause and the problem is
`ssh_sessions_unknown` (severity `error`): until the dataset is
repaired (`nft-geoblock update` replaces it) every policy command
without `--allow-lockout` fails for the same reason. Damaged ranges next to an intact index
file are found by `nft-geoblock doctor --deep` (`dataset_unavailable`).

## SSH ports and the rescue table

The tool never configures a management port. It asks sshd: the effective ports are the `port`
and `listenaddress` lines of `sshd -T` (run with `-C` naming a connection, because OpenSSH
refuses a configuration with `Match LocalPort` without it).

In normal operation SSH needs no special rule: a source is accepted or dropped by its country
on every port, and the protected countries are always accepted. The ports matter at boot.

When `nft-geoblock.service` cannot apply the stored policy and no table of its own exists, it
installs a rescue table instead:

- Accepted: established connections, loopback, the private networks and the sshd ports
  (from any source).
- Dropped: everything else addressed to the host itself, including traffic from a protected
  country to other ports.
- Not filtered: ports published with DNAT to a container, and routed traffic. The rescue table
  has no chain `early`, so such a TCP port is open to every country until the policy is
  restored.

With an invalid configuration file (see
[The file is strict](configuration.md#the-file-is-strict)), or an invalid `GEOBLOCK_*` variable
or program path, boot cannot know the policy and installs the rescue table too. Until the
configuration is fixed that table stays, and it accepts only the sshd ports, established
connections, loopback and the private networks.

Of such a file boot still uses every `paths` and `programs` entry that is valid on its own,
below the environment as always, and writes the operation log where `paths.log_dir` says. Which
sshd it asks for the ports:

- The one `GEOBLOCK_SSHD` names, when that variable is set and not empty; else the one
  `programs.sshd` names.
- None, when the configured one is not a usable program path, or when the file leaves unclear
  which one is meant: `programs` is not a table or holds an unknown key, a key `sshd` stands
  anywhere but directly in `[programs]`, or the file is not TOML and a line begins with the
  key `sshd` (or `programs.sshd`) or sets it in an inline table `programs = { ... }` or
  behind `[programs]` on the same line; a byte order mark before the first line changes
  nothing. Boot then installs nothing and fails. A `GEOBLOCK_SSHD` settles every doubt about the file.
- The built-in `/usr/sbin/sshd`, when neither names one. That is also the case when no file is
  found, when others can write the file, when it is refused for another reason (its owner, its
  size) or cannot be read, and when it is not TOML and has no such line.

`nft-geoblock doctor` reports the rescue table, except while the configuration file is invalid:
then `doctor` fails with `invalid_config` like every other command. `nft-geoblock reconcile`
(the timer runs it about every minute) replaces the rescue table with the policy once the cause
is fixed.

`sshd -T` fails without the directory `/run/sshd`, which on Debian 12 and Ubuntu only
`ssh.service` creates, after this unit. The boot unit therefore creates it when it is missing
(empty, root:root 0755), and leaves it in place when it stops.

When the sshd ports cannot be determined, boot installs nothing and fails, leaving the host
unfiltered rather than unreachable.
