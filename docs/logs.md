# Logs

All logs are JSON Lines in one directory, `/var/log/nft-geoblock/`.

- [The files](#the-files)
- [Packet records](#packet-records)
- [Operation events](#operation-events)
- [Reading them](#reading-them)
- [Log volume](#log-volume)
- [Lost records](#lost-records)

## The files

The directory is `GEOBLOCK_LOG_DIR` (`paths.log_dir`): `/var/log/nft-geoblock` with the
default state directory, else `<state dir>/logs`, so pointing only the state directory
elsewhere never writes under the host's `/var/log`; the units set both. It is root:root 0750,
created by the units (`LogsDirectory=nft-geoblock`, `LogsDirectoryMode=0750`) or by the tool
when it is missing; the tool never changes the mode of an existing directory.

- `access.jsonl`, `drop.jsonl` (root:root 0640): one record per logged packet.
  - The table sends accepted new connections (which ones: [Log volume](#log-volume)) and
    dropped packets to an nflog group (`log group N`).
  - `nft-geoblock-logd.service` (`nft-geoblock logd`) receives them, looks up the country of
    the source address in an index of the active dataset and appends the record.
  - `cc` is a country code, `STATIC` for the private networks, or `UNKNOWN` for
    an address no country lists.
  - Each file is rotated by size: `<file>.1`, then `<file>.2.gz` and older, compressed
    (`logging.max_file_bytes`, `logging.keep_files`).
  - Records are written only while the log daemon runs: what the table logs while it is
    stopped is neither recorded nor counted as lost. `doctor` reports the unit when it is not
    active.
- `ops.jsonl` (0600; `GEOBLOCK_OPS_LOG_FILE`): the operation log of every command that
  changes something, except `update`. Read-only commands, `admin install` with `--dry-run` or
  `--root`, and a refused `block` of a protected country leave no event. The log daemon's
  events (`listen`, `index`, `lost`) are here under the command `logd`.
- `update.jsonl` (0600; `GEOBLOCK_UPDATE_LOG_FILE`): the events of `update` (dataset check,
  download, convert, encode, publish and the reconcile it triggers); absent until the first
  update.
- The tool writes and rotates `ops.jsonl` and `update.jsonl` itself: at 8 MiB the file
  becomes `<file>.1`.

The logs of the Python implementation this tool replaced (`/var/log/iptables/`,
`<var>/logs/geoip-update.log`) are neither read nor deleted.

## Packet records

`access.jsonl` and `drop.jsonl` hold one JSON object per line, written by the log daemon
from the packet bytes the kernel hands it over nflog (the IP header, the IPv6 extension
headers, the TCP or UDP header; nothing after them). The fields are the ones the kernel's own
packet log printed, so the records are the same as those of the 3.0 pipeline, which the
committed vectors pin (`crates/geoblock-core/tests/log_records.rs`). Keys are written in the
order of the table; readers must not depend on it.

This schema is a contract with the log analysis tool that reads the files: keys are added,
never renamed or retyped.

| Key | Type | Value | Absent when |
|---|---|---|---|
| `ts` | string | wall clock when the daemon received the packet (the kernel batches for at most 100 ms), RFC 3339 local time with numeric offset (`2026-12-03T00:42:04+09:00`) | never |
| `verdict` | string | `ACCEPT` or `DROP`, from the rule that logged the packet | never |
| `cc` | string | the country of the source in the active dataset: `STATIC` for the static networks, else the first country code (ascending) that lists the address, else `UNKNOWN`. Old files also hold `OTHER` (3.0's token for a logged packet without a country) | never |
| `src`, `dst` | string | addresses as the kernel prints them (IPv6 in full: `2001:0db8:0000:...`) | never |
| `sport`, `dport` | number | source and destination port | the protocol has no ports (ICMP, ICMPv6, ...), or the packet is a later fragment |
| `proto` | string | `TCP`, `UDP`, `UDPLITE`, `ICMP`, `ICMPv6`, `AH`, `ESP`, or the protocol number | never |
| `flags` | array of strings | TCP flag words in kernel order (`CWR ECE URG ACK PSH RST SYN FIN`) | not TCP, or no flag set |
| `iface` | string | the input interface | the kernel names none |
| `len` | number | IP length (IPv4 total length; IPv6 payload length plus 40) | never |
| `ttl` | number | TTL (IPv4) or hop limit (IPv6) | never |

```json
{"ts":"2026-12-03T00:42:04+09:00","verdict":"ACCEPT","cc":"KR","src":"192.0.2.57","sport":59248,"dst":"198.51.100.1","dport":22,"proto":"TCP","flags":["SYN"],"iface":"eth0","len":60,"ttl":50}
```

## Operation events

`ops.jsonl` and `update.jsonl` hold `geoblock.op.v1` events, keys in this order:
`schema`, `ts` (same convention as above; the offset comes from the system time zone, `TZ`
else `/etc/localtime`; `+00:00` when it cannot be determined), `op_id`, `seq`, `command`,
`step`, `ok`, `duration_ms`, `detail` (an object, its keys in alphabetical order; its shape
depends on the step: `StepDetail` in `crates/geoblock-ops/src/steplog.rs`, `LogdDetail` in
`logd/mod.rs` beside it for the log daemon, `start` and `end` in
`crates/geoblock-state/src/oplog.rs`). Logging never fails a command.

`bytes` of the steps `render` and `nft_apply` is the size of the netlink message that carries
the whole table to the kernel. Up to 5.0.1 it was the size of the script given to `nft`.

## Reading them

`nft-geoblock logs [--stream drop|access|ops|update|all] [--lines N] [--follow]` reads this
directory only. It prints, per selected stream in the order drop, access, ops, update, the
newest `--lines` records (continuing into `<file>.1`), then with `--follow` new ones.

- `--follow` follows rotation by rename and by copy-truncate. A file rotated away is still
  read until it has been quiet for 10 s, because its writer appends to it until it reopens.
  A file that was rotated away before it was ever read (two rotations within half a second,
  or while the reader of stdout paused) is read from `<file>.1`; the files before that one
  are not followed any more, their records are in `<file>.2.gz` and older.
  Following ends (exit 0) as soon as the reader of stdout is gone, also while the logs are
  quiet.
- Without `--json` each record is one human line, the stored wall-clock time unconverted:

  ```
  2026-12-03 00:42:04  ACCEPT  KR  192.0.2.57:59248 -> :22  TCP SYN
  2026-12-03 00:42:08  DROP    UNKNOWN  203.0.113.5 -> 198.51.100.1  ICMP
  2026-12-03 03:00:12  update  end  ok  8123 ms  op=0123456789abcdef  {"error_code":null}
  ```

  An IPv6 source with a port is bracketed; the destination shows its port, or its address
  for a packet without ports; an event shows `FAILED` for `ok:false` and omits an empty
  detail.
- With `--json` each record is printed exactly as stored, one object per line, no envelope.
- `--country`, `--verdict` and `--src` (a prefix of the stored `src` text) select packet
  records and hide every event. The country a record holds is the one of the dataset that
  was active when the packet arrived.
- A line that is not a record of its stream (for example a pre-JSON `drop.log` line, a cut
  line, an event whose `schema` is not `geoblock.op.v1`) is skipped and counted on stderr.

## Log volume

Disk use is bounded: each of the two files is rotated at `max_file_bytes` and only
`keep_files` rotated files are kept (with the defaults at most 64 MiB plus eight older files
of each, compressed from the second on). What a flood can do is push older records out, so
the drop log is also rate-limited by default.

**Dropped packets**: `logging.drop_log_rate` is `50/sec` by default. At most 50 drop records
per second are written for each address family, after a burst of 100.

- At about 200 bytes a record that is about 10 KB per second for each family, so the nine
  default files hold roughly 17 hours of a sustained IPv4 flood.
- The nft counters still count every dropped packet: `nft-geoblock counters`.
- A packet the limit left without a record is not a `lost` record
  (see [Lost records](#lost-records)): the kernel never sent it to the daemon.

**Accepted connections**: `logging.accept_log_rate` is `unlimited` by default, so every new
connection accepted for the host itself becomes a record.

- Not recorded: accepted connections to a port published with DNAT that are forwarded (a
  container), loopback, and packets to a multicast address. A dropped connection to such a
  port is in `drop.jsonl`, with the published port as `dport`.
- Recorded although it uses loopback: a connection of the host to one of its own addresses that
  a protected country lists. The protected countries are looked at before the interface.
- A rate limits the records of one source address and source port. It does not bound the
  total: a client's connections normally use different source ports, and each gets its record.
- With a rate set, at most 65,536 pairs of address and port are tracked at a time for each
  address family, each for one period of the rate (1 s, 1 min, 1 h or 1 day). Connections
  beyond that are accepted without a record, and nothing reports it.

`drop_log_rate = "unlimited"` records every dropped packet, as 4.0.0 to 4.2.0 did by default
(3.0 recorded at most 30 per minute for each country). A scan or a flood is then written as
fast as it arrives, again in records of about 200 bytes:

- about 20 MB per second at 100,000 packets per second,
- most of one processor core for the daemon at several hundred thousand,
- at 10,000 packets per second, every earlier drop record is rotated away within about five
  minutes.

Both settings are described in [Configuration](configuration.md#logging). `doctor` reports
`log_rate_unlimited` (information) with the keys whose rate is unlimited, which by default is
the accept rate.

## Lost records

When packets arrive faster than the daemon reads them, the kernel discards log messages,
never packets: filtering is not affected.

- The daemon counts what was lost (gaps in the kernel's sequence numbers, and its
  buffer-overrun errors) and writes a `lost` event to `ops.jsonl`, at most every 10 seconds.
- When the daemon is stopped (SIGTERM, as the unit does, or SIGINT) it writes the packets it has
  read, reports the losses it has not reported yet and ends within about a second. Packets
  logged by then that it has not read (normally the last 100 ms) are neither recorded nor
  counted.
- `doctor` reports `log_records_lost` while such an event is among the recent operations.
- On the development host no record was lost up to about 760,000 logged packets per second,
  the most the test could send.
