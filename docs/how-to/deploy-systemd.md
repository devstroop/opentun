# Deploy with systemd

Service units live under `systemd/`. Install binaries to `/usr/local/bin/` and configs to `/etc/opentun/`.

## Install a unit

```sh
sudo cp systemd/opentun-edge.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now opentun-edge
```

## Units

| Unit | Binary | Notes |
|---|---|---|
| `opentun-control.service` | `opentun-control` | Admin listen `127.0.0.1:17840`. |
| `opentun-edge.service` | `opentun-edge` | Needs `CAP_NET_BIND_SERVICE` for low ports. |
| `opentun-origin.service` | `opentun-origin` | Reads `/etc/opentun/origin.toml`. |
| `opentun-client.service` | `opentun-client` | Reads `/etc/opentun/client.toml`. |
| `opentun-k8s.service` | `opentun-k8s` | Standalone controller. |

## Logs

```sh
journalctl -u opentun-edge -f
```

All units restart on failure with a 5s delay and raise `LimitNOFILE` to 65535.
