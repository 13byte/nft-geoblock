# Logs

All logs are JSON Lines in `/var/log/nft-geoblock/`.

- [The files](#the-files)
- [Reading them](#reading-them)
- [Log volume](#log-volume)
- [Lost records](#lost-records)

## The files

- `access.jsonl`, `drop.jsonl`: one record per logged packet.
  - The table sends accepted new connections and dropped packets to an nflog group.
  - `nft-geoblock-logd.service` receives them, looks up the country of the source address in
    an index of the active dataset and appends the record.
  - `cc` is a country code, `STATIC` for the private and Cloudflare networks, or `UNKNOWN` for
    an address no country lists.
  - Each file is rotated by size: `<file>.1`, then `<file>.2.gz` and older, compressed.
- `ops.jsonl`, `update.jsonl`: the tool's own operation and update events, rotated by the
  tool.

```json
{"ts":"2026-12-03T00:42:04+09:00","verdict":"ACCEPT","cc":"KR","src":"192.0.2.57","sport":59248,"dst":"198.51.100.1","dport":22,"proto":"TCP","flags":["SYN"],"iface":"eth0","len":60,"ttl":50}
```

The record schema is in [AGENTS.md](../AGENTS.md#log-records), "Log records".

## Reading them

`nft-geoblock logs` reads them:

- a human line per record by default,
- the stored objects with `--json`,
- `--follow` to keep reading,
- `--country`, `--verdict` and `--src` to select packet records.

## Log volume

By default nothing is rate-limited: every accepted new connection and every dropped packet
becomes a record of about 170 bytes. A scan or a flood against the host is therefore written
as fast as it arrives:

- about 17 MB per second at 100,000 packets per second,
- most of one processor core for the daemon at several hundred thousand.

Disk use stays bounded, because each of the two files is rotated at `max_file_bytes` and only
`keep_files` rotated files are kept (with the defaults at most 64 MiB plus eight older files
of each, compressed from the second on). A flood costs disk writes and processor time and
pushes older records out.

To bound the volume itself, set `logging.drop_log_rate` (for example `"30/min"`) and, on a
host with many accepted connections, `logging.accept_log_rate`
(see [Configuration](configuration.md#logging)). `doctor` reports `log_rate_unlimited`
(information) while a rate is unlimited.

## Lost records

When packets arrive faster than the daemon reads them, the kernel discards log messages,
never packets: filtering is not affected.

- The daemon counts what was lost (gaps in the kernel's sequence numbers, and its
  buffer-overrun errors) and writes a `lost` event to `ops.jsonl`, at most every 10 seconds.
- `doctor` reports `log_records_lost` while such an event is among the recent operations.
- On the development host no record was lost up to about 760,000 logged packets per second,
  the most the test could send.
