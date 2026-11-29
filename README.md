# NodeOwl

Self-hosted fleet monitoring. The Linux pilot displays node health, last contact, firewall visibility, possible inbound scan events, and a world map with manually configured city-level locations.

## Run the controller

Requires Python 3.10+ and OpenSSH on the controller, and Python 3 and `journalctl` on the monitored Linux host. Use an existing SSH alias that can connect non-interactively and whose host key you have already verified. The SSH account needs read access to the relevant kernel journal. NodeOwl does not install anything on the remote host or change its firewall.

```sh
umask 077
state="$HOME/.local/state/nodeowl"
mkdir -p "$state"
# First run only; keep the existing password on subsequent starts.
python3 -c 'import secrets; print(secrets.token_urlsafe(32))' > "$state/dashboard.password"
chmod 600 "$state/dashboard.password"
```

Save a node inventory in `$state/nodes.json`, replacing the SSH alias and city:

```json
[
  {
    "id": "pilot",
    "name": "Pilot node",
    "ssh": "my-linux-alias",
    "location": {"city": "London", "country": "United Kingdom", "lat": 51.5072, "lon": -0.1276}
  }
]
```

`location` is optional. Use a city center, not sensitive facility coordinates. The map does not use external tiles or IP geolocation.

```sh
python3 nodeowl.py --nodes "$state/nodes.json" --state "$state/events.sqlite3" \
  --password-file "$state/dashboard.password"
```

Go to <http://127.0.0.1:8787/> and log in as `admin` using the contents of `dashboard.password`. For a browser on another machine, use `ssh -NT -L 8787:127.0.0.1:8787 <controller-ssh-alias>` and open the same URL locally. Do not expose this pilot's HTTP port to the internet.

## What the pilot can see

- The controller polls over SSH every 30 seconds. It marks a node stale 90 seconds after its last successful report. Health samples are kept in memory; alerts persist locally for up to seven days.
- Scan detection is passive: it flags five distinct destination ports from the same public source IP within ten minutes in inbound `[UFW BLOCK]` records from the kernel journal. The sampler reads at most 1,000 recent kernel records per poll. It does not detect all scans, monitor allowed connections, or attribute source IPs to operators. Other firewalls can show basic status, but their log formats are not currently parsed.
- Firewall rule editing, software inventory, and Windows support are not implemented.

Run local tests with `python3 -m unittest -v`.
