# AX513CE 1080p Wireless Video Doorbell — Open Local Firmware (`ax513-open v1.2`)

Clean, open-source, **100% local-only** Linux firmware for the **AX513CE / AX520 (M500) 1080p Wireless Video Doorbell with Infrared Night Vision & RF 433 MHz Indoor Chime**.

- **Zero Vendor Cloud & Zero Remote Relay Plugin:** Completely replaces the proprietary `ciapp` / Aiwit / Aliyun MQTT stack **without** `fuss-server-plugin` (`cctv-fusslink`). Zero outbound cloud connections, zero telemetry, zero hardcoded backdoor credentials.
- **100% From-Scratch Static ARMv7 Userland:** 10 self-compiled static ARMv7 Cortex-A7 HF musl daemons + upstream GPLv2 BusyBox `1.36.1` (`2,048 KiB` / `3,648 KiB` LZO SquashFS — `1,600 KiB` free, zero `.so` libraries, zero copied vendor userspace binaries).
- **Smooth 1080p @ 30 fps Video + Two-Way Wideband Audio:** Hardware H.264 Main Profile (`1920×1080` @ 30 fps + `640×360` @ 30 fps, 2 s GOP, zero frame-skipping), 16 kHz wideband speaker/mic pipeline, RTSP (`track0` H.264 + `track1` G.711 PCMU mic + `track2` ONVIF backchannel), and low-latency browser WebSockets (`HTTPS :443` / `HTTP :80`).
- **On-Device 0.5 TOPS NPU Person Detection:** Runs the doorbell's local INT8 YOLOv5 detector on `/dev/xsnn` with hardware `/dev/osd` bounding boxes, browser overlay, ONVIF `PeopleDetect`, and local HTTPS webhooks.
- **Zero-App Setup Mode + Twice-Spoken IPv4:** Enter Setup Mode automatically on unconfigured boot, **by short-pressing the front doorbell button during startup** (within 30 seconds after the brief Purple boot-ready ring flash; holding ~3–4 seconds hardware-restarts the doorbell first), or from **Web Admin → System → Erase All Settings & Reset**. Provision Wi-Fi via **Lens Wi-Fi QR Code**, **Offline Browser Web Bluetooth / QR page** (`tools/ax513_ble_setup.html`), or **USB-C** (`tools/ax513_usb.py wifi`). On every Wi-Fi connection, the doorbell clearly speaks its assigned IPv4 address **twice** over the onboard speaker until disabled in Web Admin.

<p align="center">
  <img src="photos/Doorbell_photo_2.jpg" alt="AX513CE 1080p Wireless Video Doorbell and RF 433 MHz Indoor Chime" width="46%" />
  &nbsp;&nbsp;
  <img src="photos/Doorbell_photo1.jpg" alt="AX513CE Doorbell and Chime Dimensions" width="46%" />
</p>

---

## 1. Hardware Platform

| Component | Specification |
| --- | --- |
| **Device** | AX513CE / AX520 (Board LP, Model M500) 1080p Wireless Video Doorbell + RF 433 MHz Plug-in Chime |
| **Main SoC** | Axera / Nextchip AX513CE (ARMv7 Cortex-A7, `36 MiB` Linux RAM + `28 MiB` MMZ + `0.5 TOPS` `/dev/xsnn` NPU) |
| **Image Sensor** | GalaxyCore `GC2083` (`1920×1080` @ 30 fps, 2-lane MIPI CSI-2, closed-loop I²C AE, motorized IR-Cut + 4× IR LEDs) |
| **Wi-Fi / BLE MCU** | Allwinner `XR806` over SPI (`/dev/eonet`), 2.4 GHz Wi-Fi + BLE GATT provisioning (`EKDBTR-<mac>`) + PIR + front ring LED + battery gauge |
| **Indoor Chime** | Integrated 433 MHz RF transmitter (`/dev/rf433`, configurable SN) + onboard speaker chime |
| **SPI NOR Flash** | `16 MiB` (`XM25QH128C`): `mtd0` boot (`192K`), `mtd1` kernel (`3648K`), `mtd2` **rootfs** (`3648K`), `mtd3` kernel2 (`3648K`), `mtd4` **rootfs2** (`3648K`), `mtd5` JFFS2 config (`384K`), `mtd6` system (`1024K`), `mtd7-9` user |
| **Kernel** | Stock Linux `3.10.108` + OneOS fastboot subcore (preserved untouched) |

---

## 2. Key Features

### Local Video, Audio, ONVIF & Web Admin
- **RTSP Streams (`vf-rtspd` on `:554`):**
  - HD 1080p: `rtsp://<camera-ip>:554/live/HD` (`1920×1080` H.264 @ 30 fps, `1024 kbps` CBR, 2 s GOP + `track1` mic PCMU + `track2` ONVIF talkback)
  - SD 360p: `rtsp://<camera-ip>:554/live/profile.0` or `/live/profile.1` (`640×360` H.264 @ 30 fps, `448 kbps` CBR, 2 s GOP)
- **Web UI (`onvifd` on `:80`, `cctv-tlsd` ECDSA P-256 HTTPS/WSS on `:443`, `cctv-mediad` on `:8081`):**
  - Live MSE fMP4 HD/SD video, live microphone audio, and Push-to-Talk speaker audio
  - Split Night Vision controls (`Auto` / `Day` / `Night`, independent IR-Cut & IR LED switches) with closed-loop GC2083 AE
  - Front Ring LED modes: `Auto`, `Off`, `Blue`, `Red`, `Purple`, fast/slow blink, alternating, and 125 Hz PDM 3-color breathing
  - Microphone gain slider (`0–100%`, calibrated `+29 dB` default with 2-pole hum HPF & soft limiter)
  - Offline Swagger / OpenAPI 3.0.3 API docs at `/docs` and `/openapi.json`
- **ONVIF + Auto-Discovery:** mDNS (`ax513-doorbell.local`), WS-Discovery, and ONVIF PullPoint events (`DoorbellButton`, `MotionDetection`, `PeopleDetect`).
- **Local Webhooks & Event History (`ax513-notifyd`):** Verified TLS 1.2 HTTPS / HTTP webhooks (JSON + optional Base64 JPEG snapshot, Bearer token, HMAC-SHA256 signature) for Home Assistant, Frigate, ntfy, or custom servers — plus an in-memory 50-event ring buffer & continuous **QR Code Reader** on the **Debug** tab.
- **Zero-Wear Read-Only Flash Architecture:** `/`, `/system`, and `/mnt/flash` (`mtd5` JFFS2) stay mounted **read-only** at runtime; `/mnt/persist` lives in RAM `tmpfs` and `ax513-persist-save` commits diff-only changes atomically when settings change.

---

## 3. Setup Mode & Spoken IP Announcement

| Trigger / State | Behavior |
| --- | --- |
| **First Boot (No Wi-Fi saved)** | Automatically enters **Setup Mode**: enables BLE (`EKDBTR-<mac>`), starts Wi-Fi QR lens scanner (`ax513-qrsetup --setup-mode`), and speaks *"Setup mode. Looking for Wi-Fi Q R code."* |
| **Doorbell Button Short-Pressed During Startup (first 30 s)** | On startup, the front ring briefly flashes **Purple (2.5 s)** when Linux is ready. Short-pressing (`< 2 s`) the front doorbell button anytime in the first **30 s** immediately interrupts any spoken IP, clears all old settings (`wifi.conf`, `doorbell.conf`, `camera.conf`, auth/TLS, BLE cache, event history), commits clean defaults (`speak_ip_on_connect=1`), resets XR806 Wi-Fi, and enters **Setup Mode** (fast blinking Red ring). After 30 s, normal presses ring the doorbell as usual. |
| **Front Button Hold (~3–4 s) / Web Admin System Reset** | Holding the front button for ~3–4 s triggers an XR806 hardware restart (after which a single short press during the 30 s startup window enters Setup Mode). You can also reset anytime from **Web Admin → System → Erase All Settings & Reset** (`POST /api/doorbell` `action=factory_setup_reset`). |
| **Saved Wi-Fi Offline 1 Min After Boot** | Does **not** wipe credentials or auto-enter Setup Mode; speaks *"No Wi-Fi. Please enter setup mode."* once at 60 s. |
| **Wi-Fi Connected** | Exits Setup Mode and speaks the assigned IPv4 address **twice** in one continuous click-free 16 kHz wideband voice stream (*"Wi-Fi connected. I P address is ... Repeat. I P address is ..."*) on **every** connect until toggled off in Web Admin (**Settings → Wi-Fi** or **Doorbell & Push**). |

### Three Zero-Cloud Wi-Fi Setup Methods
1. **Lens Wi-Fi QR Code:** Show any standard `WIFI:T:WPA;S:<SSID>;P:<PASS>;;` QR code (from a phone's Wi-Fi Share screen or `tools/ax513_ble_setup.html`) to the camera lens while in Setup Mode.
2. **Standalone Offline Browser Setup Page:** Open [`tools/ax513_ble_setup.html`](tools/ax513_ble_setup.html) locally in Chrome/Edge (no server, no internet) to either send Wi-Fi credentials directly over **Web Bluetooth** to `EKDBTR-<mac>` or render a crisp local Wi-Fi QR code.
3. **USB-C Wired Provisioning:**
   ```bash
   python tools/ax513_usb.py wifi --ssid "Your24GHzWiFi" --password "YourPassword" --wait 25
   ```

---

## 4. Prebuilt Release & Flashing

| Artifact | Size | SHA-256 |
| --- | --- | --- |
| [`release/rootfs-ax513-open.sqsh`](release/rootfs-ax513-open.sqsh) | `2,097,152 B` (`2,048 KiB` / `3,648 KiB`) | `19da0420410d7b9b1b9f45d32d9cefd563377ed41684900fc529fb53c2965ce5` |

> **Always make and verify a full 16 MiB SPI NOR backup (`xm25qh128c_rom.bin`) before flashing for the first time.** Stock factory firmware enforces ECDSA P-256 signatures on OTA updates, so the initial migration from stock firmware requires a CH341A / SPI NOR flasher on the `XM25QH128C` chip (`mtd2` at `0x3C0000`). Once `ax513-open` is installed, all future updates work **without opening the case** over USB-C or microSD.

### Initial Flash from Stock Firmware (CH341A, Slot 2 Only — Preserves Bootloader/Kernel/System)
```bash
# 1. Dry-run safety check first
python tools/ch341a_write.py --dry-run --slot mtd2 release/rootfs-ax513-open.sqsh

# 2. Write ONLY mtd2 (0x3C0000..0x74FFFF) with full read-back verification
python tools/ch341a_write.py --slot mtd2 release/rootfs-ax513-open.sqsh
```

### Subsequent Updates (No Case Opening Required!)
- **Via USB-C (`ax513-usbd` gadget `18D1:0001`):**
  ```bash
  python tools/ax513_usb.py ping
  python tools/ax513_usb.py flash release/rootfs-ax513-open.sqsh --slot 2
  python tools/ax513_usb.py reboot
  ```
- **Via microSD (`S10sdflash`):** Copy `rootfs-ax513-open.sqsh` as `ax513_rootfs.sqsh` alongside its `ax513_rootfs.sha256` to a FAT32 microSD card and boot — `S10sdflash` verifies SHA-256 before erasing, flashes, verifies read-back, renames to `.flashed`, and reboots.

---

## 5. Architecture & Repository Layout

```text
ax513ce-open-doorbell/
├── photos/                      # Hardware & dimension photos (.jpg & .avif)
├── release/                     # Prebuilt reproducible rootfs-ax513-open.sqsh + SHA256SUMS.txt
├── firmware/
│   ├── common/                  # AX513CE kernel ioctl ABI, IPC, and click-free 16 kHz voice streamer
│   ├── wifid/                   # XR806 MCU bridge, Setup Mode, startup/10s button reset, spoken IP, LED, PIR
│   ├── usbd/                    # USB-C bulk gadget shell/push/pull + SHA-256 verified MTD flasher
│   ├── capture/                 # GC2083 AE, /dev/VPS + /dev/VENC 30fps H.264/JPEG, 16 kHz audio, WDT
│   ├── rtspd/                   # H.264 + PCMU mic + ONVIF backchannel RTSP server (vf-rtspd)
│   ├── notifyd/                 # Local/private TLS 1.2 webhooks + 50-event ring buffer
│   ├── qrsetup/                 # 6-pass integral-image QR decoder (Wi-Fi setup + Debug QR reader)
│   ├── aid/                     # 0.5 TOPS /dev/xsnn YOLOv5 person detector + /dev/osd boxes
│   ├── onvif/                   # Local-only onvifd + Web UI patcher (zero fuss-server-plugin)
│   ├── voice/                   # 22 mastered 16 kHz wideband AX16 G.711 mu-law voice clips
│   ├── rootfs/                  # Read-only FHS overlay, init scripts (S10..S99), ax513-persist-save
│   ├── xr806_phase2/            # Optional open-source Phase-2 XR806 scaffold (SoftAP/BLE-scan/EV1527)
│   └── tests/                   # Native ASan/UBSan + ARMv7 QEMU build & E2E verification suite
├── third_party/cctv-sd/         # Self-contained MIT/ISC upstream components (onvifd, vf_ring, mediad, tlsd, quirc)
└── tools/                       # build_busybox.sh, build_firmware.sh, ax513_usb.py, ax513_ble_setup.html/.py, ch341a_write.py
```

### Daemons Included in `rootfs-ax513-open.sqsh` (10 Daemons + BusyBox 1.36.1)
`ax513-wifid` · `ax513-usbd` · `ax513-capture` · `vf-rtspd` · `onvifd` · `cctv-mediad` · `cctv-tlsd` · `ax513-notifyd` · `ax513-qrsetup` · `ax513-aid` · `/bin/busybox`

---

## 6. Building & Verifying From Source (Linux / WSL2)

Prerequisites: `gcc`, `python3`, `nodejs`, `mksquashfs` / `unsquashfs`, `qemu-arm-static`, `arm-linux-gnueabihf-binutils`, and `zig` (`0.17.x` for static ARMv7 musl cross-compilation).

```bash
# 1. Build static GPLv2 BusyBox 1.36.1 (one-time)
bash tools/build_busybox.sh

# 2. Compile & test all 10 daemons (native ASan/UBSan + ARMv7 QEMU)
bash firmware/tests/run_step3.sh
bash firmware/tests/run_step4.sh
bash firmware/tests/run_step5_qrsetup.sh
bash firmware/tests/run_step6_notifyd.sh
bash firmware/tests/run_step_aid.sh
bash firmware/tests/run_step5_webstack.sh

# 3. Pack reproducible SquashFS using your own backed-up stock ROM dump (for the 2 audio .ko modules)
STOCK_ROM=/path/to/xm25qh128c_rom.bin bash tools/build_firmware.sh

# 4. Run complete E2E, reproducible SHA-256, and zero-cloud / zero-fuss-server-plugin audit
STOCK_ROM=/path/to/xm25qh128c_rom.bin bash firmware/tests/run_all_verify.sh
```

> **Security Note:** On first boot (or after a factory reset), the Web UI and RTSP stream have no default password so you can configure the device immediately on your LAN. Set an admin password in **Settings → Password** and place IoT cameras on an isolated VLAN.

---

## 7. License

Dual-licensed under **MIT** (userspace daemons, Web UI patches, host tools, and upstream `cctv-sd` components) and **GPL-2.0-only** (BusyBox 1.36.1), with **ISC** (`quirc`) and **Apache-2.0 / GPL-2.0+** (mbedTLS 3.6.3 LTS fetched at build time). See [`LICENSE`](LICENSE) for full details.

---

## Unified CCTV System Framework (`UDCP v1`), Voice IP & Factory Reset

- **Unified Single-App Cloud Control (`UDCP v1`):** When paired to **[`https://fuss-cam.us`](https://fuss-cam.us)** (Web PWA or native Android/iOS `fuss-cam-mobile`), `cctv-fusslink --device-class doorbell --platform ax513ce` advertises `device_caps` (`proto: "udcp/1"`) and supports remote **Ring Chime**, **Siren**, **IR LED / Front LED mode**, **0.5 TOPS XSNN AI Person Detect toggle**, **Speak IP**, **BLE Setup**, **Battery % & Wi-Fi RSSI telemetry**, **Reboot**, and **Factory Reset** (`confirm: "RESET"`), plus live `cam_event` alerts (`doorbell`, `person`, `motion`, `battery_low`) bridged from `ax513-notifyd` via `/run/fusslink/events.jsonl`.
- **Fuss-Cam Cloud 3-Step Password-First Setup:** `/api/fusscam` returns HTTP `403` until an admin password is saved under **System → Password**; then enable Fuss-Cam Cloud, click **Pair**, and claim the 8-character code on `https://fuss-cam.us`.
- **Click-Free Twice-Spoken IPv4:** Streams 22 mastered 16 kHz wideband `AX16` clips inside one continuous `VFTK` session on every Wi-Fi connect (toggleable via `speak_ip_on_connect`).
- **Hardened Synchronous Factory Reset & Wake Latch:** Holding the doorbell button 10 s or clicking **System → Erase & Reset All Settings** synchronously wipes `/mnt/flash/cctv` & `/mnt/persist/cctv`, stops `S90fusslink`, restores defaults, and enters BLE + QR Setup Mode without hard-rebooting mid-flush or looping on XR806's latched `wakeup_type=5`.
- **Local DVR Event Capture:** `ax513-notifyd` sends HMAC-SHA256-signed (`X-Doorbell-Signature: sha256=...`) webhooks with optional JPEG thumbnails directly to `linksys-e8350-NVR` (`/api/events/ingest`). See [`C:\cctv-framework`](file:///C:/cctv-framework/README.md) for the full cross-device specification.
