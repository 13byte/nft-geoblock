# Units and the dataset

## Units

`admin install` puts six unit files in place: four services and two timers. Four of them are
enabled by hand, after the [first run](../README.md#first-run).

- **`nft-geoblock.service`**
  - When: boot, before the network is up.
  - Runs `admin boot-restore`: restores the policy, or the
    [rescue table](ssh.md#ssh-ports-and-the-rescue-table).
  - Creates `/run/sshd` when it is missing, because `sshd -T` needs it, and never removes it.
  - Starts without the state directory too (a lost disk): it then installs the rescue table.
- **`nft-geoblock-reconcile.timer`**
  - When: about every minute (up to 40 s later), the first time 5 minutes after boot.
  - Runs `reconcile`: expires temporary rules, verifies the table, applies what is needed.
- **`nft-geoblock-update.timer`**
  - When: monthly, the 2nd at 03:00 (up to 1 h random delay, persistent).
  - Runs `update`: fetches the new dataset, publishes it, reconciles.
- **`nft-geoblock-logd.service`**
  - When: always running.
  - Runs `logd`: receives the packets the table logs, writes `access.jsonl` and
    `drop.jsonl`, rotates them.

The log daemon only reads the state directory and holds no lock; the table filters the same
whether it runs or not. While it is stopped, logged packets are not recorded (the kernel
discards them), and `doctor` reports the unit. It runs without the state directory too (a lost
disk): until a dataset exists the country of every record is `UNKNOWN`.

## Dataset

`nft-geoblock update` downloads the free DB-IP Country Lite database of the current month
(`https://download.db-ip.com/free/dbip-country-lite-YYYY-MM.mmdb.gz`), validates it, converts
it and publishes it under `/var/lib/nft-geoblock/datasets/`. DB-IP's own licence terms apply
to that data.

An update also repairs the active dataset: when its files are damaged or missing, it downloads
the dataset again even if the remote file has not changed, and replaces them.

- `--url URL` fetches from another `https://` location.
- `--no-apply` publishes without touching the kernel.
