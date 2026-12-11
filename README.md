# MiceScale

Carrier operations for a private network without Tailscale's cloud: a plain WireGuard hub with no coordination server, or a self-hosted Headscale server with the stock `tailscale` client.

It moves packets only: reachability is never authorization, which stays with the services above it.
Parked: lmice runs its own plain WireGuard network (`lmice net`), which covers the WireGuard carrier. The code stays as it was.


## Layout

- `crates/micescale/`: The `micescale` command.
- `crates/micescale-core/`: Config, carrier profiles, WireGuard config, health checks, audit events.
- `deploy/headscale/`: Headscale server: config template, systemd unit, DERP example, firewall, backup and key rotation.
- `manifests/`: lmice component contract.
- `scripts/smoke-unit.sh`: Local smoke check.
- `docs/`: [Architecture](docs/architecture.md), [WireGuard carrier](docs/wireguard-carrier.md), [operations](docs/operations.md), [audit events](docs/audit-events.md), [moving from Tailscale](docs/migration-from-tailscale.md).


## Status

| Part              | Builds, tests | Run on real hosts |
|-------------------|---------------|-------------------|
| WireGuard carrier | Y             | N                 |
| Headscale carrier | Y             | N                 |

Linux only. Early: not a production VPN.


## Use

WireGuard hub, one host with a public address:

```sh
micescale wg hub-init --address 10.60.0.1/24 --endpoint hub.example.com:51820
micescale wg hub-add-peer --name laptop --pubkey KEY --address 10.60.0.2
sudo micescale wg up
```

Each device:

```sh
micescale wg client-init --address 10.60.0.2/24 --endpoint hub.example.com:51820 \
  --hub-pubkey KEY --allowed-ips 10.60.0.0/24
sudo micescale wg up
micescale wg status
```

Headscale (server setup in [deploy/headscale/README.md](deploy/headscale/README.md)):

```sh
MICESCALE_AUTHKEY=KEY micescale enroll --server https://headscale.example.com
micescale status
micescale doctor
micescale leave
```

| Command | Does |
|---------|------|
| `wg hub-init`, `hub-add-peer`, `hub-remove-peer`, `hub-render` | The hub's WireGuard config and its peers. |
| `wg client-init`, `wg up`, `wg down`, `wg status` | A device's WireGuard config; `up` and `down` run `wg-quick`. |
| `enroll`, `leave` | Joins or leaves a Headscale tailnet through `tailscale up`. |
| `status`, `doctor` | Membership and health checks. |
| `carrier policy`, `carrier profiles`, `config show` | The transport policy, the carriers, the non-secret config. |
| `audit tail` | The local audit log. |

The read commands take `--format json` or `yaml`.
Config: `~/.config/micescale/config.toml` (`MICESCALE_CONFIG`); audit log: `~/.local/state/micescale/audit.jsonl`.
Auth keys live only in the environment and a short-lived 0600 file for `tailscale`; WireGuard private keys only in 0600 files under `~/.local/state/micescale/wireguard`.
Under `sudo`, `~` is the invoking user's home.


## Build

```sh
cargo build --release
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
./scripts/smoke-unit.sh
```


## License

Apache-2.0, see [LICENSE](LICENSE).
