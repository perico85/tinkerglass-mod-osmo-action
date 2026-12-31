# Osmo Action BLE (`osmo_action`)

Direct Bluetooth LE control of **DJI Osmo Action 6** (also compatible with **Osmo Action 4 / 5 Pro / Osmo 360**) directly from your **DJI Goggles 3** built-in Bluetooth 5.0 LE radio — **no ESP32, no extra hardware on your quad, and no external dependencies**.

> **Tested on real hardware:** DJI Goggles 3 (`zv902`, firmware `01.00.1600`) + DJI Osmo Action 6 (`0x18`, `cameraId=0xFF55`). Verified live: BLE scan, instant 1-second zero-PIN connect, Start REC, Stop REC, live battery % & microSD free space readout, and clean HCI disconnect (`0` leaked handles).

## Features

- **Zero extra hardware:** Uses the DJI Goggles 3 internal Unisoc Marlin3Lite Bluetooth 5.0 LE controller directly via raw Linux `AF_BLUETOOTH` sockets (`BTPROTO_HCI` + `BTPROTO_L2CAP` ATT CID 4).
- **Instant zero-PIN connection (Action 6):** Uses `verify_mode = 0` over DJI R SDK (`0xAA` frames on GATT `0xFFF0` / `0xFFF4` / `0xFFF5`), linking in ~1 second without needing to tap Accept on the camera touchscreen.
- **Full camera control from the goggles menu (`Osmo Action 6`):**
  - Scan nearby DJI Osmo cameras & connect in 1 click
  - Toggle Recording (Start / Stop) with real `0x1D/0x02` state-transition confirmation
  - Wake-on-BLE (`WKP` manufacturer advert from public BLE address) & Sleep (`0x00/0x1A`)
  - Live battery % and microSD free space readout on the goggles UI & Home card
- **Hands-free recording before takeoff:** Pair with [`tinkerglass-mod-head-gestures`](https://github.com/perico85/tinkerglass-mod-head-gestures) and assign Turn Left / Turn Right / Tilt Up to **Osmo Action 6 REC** to start/stop your action camera without taking your hands off the transmitter sticks.

## Technical notes (Goggles 3 Bluetooth quirks solved)

1. **Unisoc Marlin3Lite bring-up & clean teardown (`auto_hci_up`):** Refuses to run if DJI's `bluetoothd` is active. When `hci0` is absent, loads DJI's stock kernel modules (`/system/lib/modules/sprdbt_tty.ko`, plus `bluetooth.ko`/`hci_uart.ko` if absent) with a 5 s timeout, runs `hciattach -n /dev/ttyBT0 sprd 3000000` as a direct managed child (`PR_SET_PDEATHSIG`), and enables LE + powers `hci0` strictly through kernel MGMT sockets (zero `btmgmt` subprocess). On every exit path (and on `SIGTERM`/`SIGINT`/`SIGHUP`), turns the radio off (`MGMT_POWERED=0` / `HCIDEVDOWN`) and stops the managed `hciattach` child. If `hci0` was already powered on with LE active (e.g. by `kb_headphones`), it reuses it without disruption. Stock kernel modules remain loaded and inert until reboot.
2. **Strictly read-only `probe`:** `osmo_action_cli probe` never loads kernel modules, starts `hciattach`, or powers `hci0`.
3. **Linux 5.4 L2CAP workaround & strict ATT parsing:** On Goggles 3 Linux `5.4.123-rt59`, `l2cap_chan_connect()` issues BT 5.0 `LE Set Extended Scan Parameters` (`0x08|0x0041`), which Marlin3Lite rejects with `0x0C Command Disallowed` (`EBUSY`). `osmo_action_cli` pre-establishes the ACL handle using legacy `HCI LE Create Connection` (`0x08|0x000D`), attaches L2CAP ATT CID 4 with strict GATT discovery validation (exact ATT item sizes, strictly monotonic handles, bounded rounds and deadlines), and disconnects via `HCI Disconnect` (`0x01|0x0006`, reason `0x13`).
4. **20-byte ATT write segmentation:** Segments `ATT_OP_WRITE_CMD` (`0x52`) to `0xFFF5` into 20-byte chunks (15 ms pacing) so Linux 5.4's default raw ATT `OMTU=23` never silently drops 51-byte R SDK handshake frames.

## Safety & Architecture

- **No `dji_glasses` preload / hooks:** Ships only standalone user-space binaries (`osmo_action_cli`, `osmo_action_ui`). A crash cannot affect DJI's stock UI or video feed.
- **Short on-demand BLE with full radio teardown:** No persistent background daemon — BLE runs strictly during each button press or gesture, tears down scanning/advertising/ACL/radio power/`hciattach` on exit or signal, and leaves zero background 2.4 GHz traffic during flight. (Recommended for pre-takeoff / post-landing triggers on the ground.)
- **Scoped writes & session-pinned Home status:** Writes exclusively inside `config/osmo_action.conf` and `$TG_RUN_ROOT/osmo_action/` (`status` pinned to the active `tgd`/`dji_glasses` session PID/start ticks, cleared on Sleep / unreachable / Forget Paired Camera, plus `0600` `hci.lock`). Never touches `/system` or `/vendor`.
- **Cross-mod env safety:** Validates `TG_MOD_ID` before reading `TG_CONFIG_FILE` so invocation from companion mods (like `head_gestures`) always reads `osmo_action.conf`.

## License

AGPL-3.0-or-later. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
