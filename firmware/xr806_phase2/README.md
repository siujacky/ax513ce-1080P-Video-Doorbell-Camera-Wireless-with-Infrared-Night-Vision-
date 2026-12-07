# XR806 Phase-2 Open-Source Firmware (Wi-Fi SoftAP + BLE Scanner + iBeacon + 433 MHz TX)

> **SAFETY WARNING — NEVER FLASH AUTOMATICALLY!**
> Stock `/dev/eonet` (`HalWifi_ota*`, opcodes `0x0A`–`0x0C`) is **write-only** and provides **no flash read-back**
> for the XR806's internal 4 MiB QSPI flash.
>
> **Do NOT write any firmware to the XR806 until you have saved a verified hardware flash backup via UART0 or SWD!**

## 1. Why Wi-Fi SoftAP Requires Phase-2 XR806 Firmware

Complete disassembly of stock `ciapp` (`HalWifi.c` `0x26518`–`0x27980`, including `0x03`, `0x05`, `0x3E6` `USER##`, and `AP#STATION@EK-`) confirmed:
- Stock XR806 firmware supports **Wi-Fi STA (`0x04`)** and **BLE GATT Wi-Fi Setup (`0x03`, `0x1A`, `0x1E`, advertising `EKDBTR-<mac12>`, service `12345678-...de01`)**, which `ax513-wifid` enables live today with **zero XR806 flash modification**.
- Stock XR806 firmware autonomously transmits **433.92 MHz OOK/ASK** chime signals on physical doorbell press.
- Stock XR806 firmware does **NOT** expose `/dev/eonet` opcodes for:
  1. **Wi-Fi SoftAP + DHCP Setup Portal** (`wlan_ap_enable` + `dhcp_server_start`) — and because Linux `/dev/eonet` is a SPI Ethernet bridge (not a `cfg80211`/`nl80211` wireless phy), Linux `hostapd` cannot run on `eonet`.
  2. **BLE Scanner** (`bt_le_scan_start`)
  3. **Custom Apple iBeacon Broadcast** (`bt_le_adv_start` with `0x004C 0x0215`)
  4. **Host-triggered 433 MHz EV1527 TX** from AX513CE Linux

All four are natively supported by Allwinner's Apache-2.0 **XR806 FreeRTOS SDK (`xr_skylark`)**, and **`ax513-wifid` + `onvifd` ALREADY auto-detect and drive Phase-2 SoftAP over `/dev/eonet` (`0x46` -> `0x44` -> `0x45`)** with zero AX513CE firmware changes needed!

## 2. Mandatory Hardware Backup Procedure (Before Any XR806 Flashing)

1. Power off the doorbell and disconnect battery + USB.
2. Locate the XR806 test pads on the `EKEN-DB-M500` PCB:
   - **SWD**: `PA12` (`SWCLK`), `PA13` (`SWDIO`), `GND`, `3V3`
   - **UART0 Bootloader**: `PB0` (`TX0`), `PB1` (`RX0`), `GND` (115200 8N1)
3. Dump the entire 4 MiB XR806 internal flash twice and verify matching SHA-256 hashes:
   ```bash
   openocd -f interface/cmsis-dap.cfg -c "transport select swd" \
     -c "init; halt; dump_image xr806_backup_1.bin 0x10000000 0x400000; shutdown"
   openocd -f interface/cmsis-dap.cfg -c "transport select swd" \
     -c "init; halt; dump_image xr806_backup_2.bin 0x10000000 0x400000; shutdown"
   sha256sum xr806_backup_1.bin xr806_backup_2.bin
   ```
4. Trace with a multimeter which XR806 GPIO drives the 433 MHz TX IC (`DATA` pin) and confirm SPI pins (`eonet` CS/CLK/MOSI/MISO + `GPIO26`/`GPIO27` IRQ lines).

## 3. Building Inside Allwinner `xr_skylark` SDK

```bash
git clone https://github.com/Allwinner-Homlet/xr806_rtos.git   # or official xr_skylark SDK
cp firmware/xr806_phase2/*.{h,c} xr806_rtos/project/ax513_eonet_bridge/
# Build with gcc-arm-none-eabi (-mcpu=cortex-m33 -DXR806_SDK)
make -C xr806_rtos/project/ax513_eonet_bridge build
```

Once flashed (ONLY after step 2 backup!):
- On boot, `ax513-wifid` sends `0x46` (`EONET_MSG_CAPABILITIES`).
- Phase-2 XR806 replies with `XR806_CAP_SOFTAP | XR806_CAP_BLE_SCAN | XR806_CAP_IBEACON | XR806_CAP_RF433`.
- If `wifi.conf` is unconfigured (or user clicks **Wi-Fi AP Mode** in `onvifd` Web UI -> `SIGUSR2`), `ax513-wifid` sends `0x44` (`AX513-Setup-<MAC4>`, `192.168.4.1/24`, DHCP `192.168.4.10..50`).
- XR806 starts SoftAP + DHCP, replies `0x45` (`active=1, ip=192.168.4.1`), and `ax513-wifid` binds `eonet` to `192.168.4.1` so `http://192.168.4.1/` serves `onvifd`'s setup portal immediately.
- Once Wi-Fi credentials are submitted (via SoftAP Web UI, BLE, or QR), XR806 stops SoftAP and joins STA automatically.

## 4. Extended `/dev/eonet` SPI Protocol (Backward-Compatible with Stock `0x03..0x23`)

| Opcode | Direction | Payload Struct | Purpose |
|---|---|---|---|
| `0x40` | Host -> XR806 | `xr806_ble_scan_ctrl_t` (8 B) | Start/stop GAP BLE scanner |
| `0x41` | XR806 -> Host | `xr806_ble_scan_result_t` (64 B) | Discovered BLE device / parsed iBeacon |
| `0x42` | Host -> XR806 | `xr806_ibeacon_cfg_t` (28 B) | Enable/disable Apple iBeacon broadcast |
| `0x43` | Host -> XR806 | `xr806_rf433_tx_t` (8 B) | Transmit 24-bit EV1527 OOK/ASK frame |
| `0x44` | Host -> XR806 | `xr806_softap_cfg_t` (112 B) | Enable/disable SoftAP + DHCP (`192.168.4.1`) |
| `0x45` | XR806 -> Host | `xr806_softap_status_t` (44 B) | Report active SoftAP state, IP, SSID, clients |
| `0x46` | Bidir | `xr806_caps_t` (16 B) | Capability handshake (`X806` magic + bitmask) |

## 5. Files in This Directory

- `xr806_eonet_proto.h`: Packed wire structs with `_Static_assert` ABI checks.
- `xr806_softap.c`: SoftAP SSID/WPA2/channel/IPv4/DHCP pool builder & validator.
- `xr806_skylark_app.c`: Portable + `XR806_SDK` SoftAP/STA/capabilities `/dev/eonet` dispatcher.
- `xr806_ble_beacon_scan.c`: 30-byte Apple iBeacon AD builder & GAP scanner parser.
- `xr806_rf433_ev1527.c`: EV1527 24-bit OOK/ASK pulse-train encoder.
- `test_xr806_phase2.c`: Host ASan/UBSan unit test suite (run by `run_all_verify.sh`).
