# nRF52840 Dongle as a BLE Sniffer + Wireshark — Setup Guide (Windows)

A start-to-finish guide for turning a **Nordic nRF52840 Dongle (PCA10059)** into a
Bluetooth LE sniffer and getting it working in **Wireshark** on Windows.

This documents the exact path that worked, including the non-obvious pitfalls
(the newer `nrfutil`-based flow, the flashing button trick, and the missing-COM-port
driver fix) so the next person doesn't lose hours on them.

> Written for the **official Nordic nRF52840 Dongle (PCA10059)** — the one with two
> buttons and a white USB-A edge connector. A different vendor's dongle (e.g. the
> makerdiary MDK dongle) uses a `.uf2` drag-and-drop flow instead; this guide is **not**
> for that one.

---

## What you'll end up with

The dongle running Nordic's nRF Sniffer firmware, appearing as a capture interface in
Wireshark, so you can record Bluetooth LE packets that are in the air around you.

Two software pieces are involved:
1. **Sniffer firmware** flashed onto the dongle.
2. **nRF Util** (`nrfutil`) — the modern Nordic CLI that both flashes the dongle and
   installs the Wireshark capture plugin.

---

## Prerequisites

- Windows 10/11
- **Python 3.11** (a clean, stable version — see the note on Python 3.14 below)
- **Wireshark** (4.x), installed **with the "Tools / External Capture (extcap)" component**
- **nRF Util** (`nrfutil.exe`) — a single executable, downloaded from Nordic

> **Python-version pitfall:** a very new Python (e.g. 3.14) can silently break the
> sniffer's helper scripts. Install **Python 3.11** and use it. On Windows you can keep
> both and call 3.11 explicitly with `py -3.11 ...`.

> **Wireshark component pitfall:** during Wireshark install, make sure **External
> capture tools (extcap)** is checked. If it wasn't, re-run the installer and enable it,
> otherwise **no** extcap interface (including the sniffer) will ever appear.

---

## Step 1 — Get nRF Util

1. Download `nrfutil.exe` for Windows from Nordic's nRF Util download page.
2. Put it somewhere easy, e.g. `C:\Users\<you>\Downloads\nrfutil.exe`.
3. Open a Command Prompt in that folder (type `cmd` in the File Explorer address bar).
4. Because it isn't on PATH, call it with `.\` in front:

   ```
   .\nrfutil.exe --version
   ```

> Note: an old `nrfutil` installed via `pip` (Python package) is a **different, older**
> tool and does **not** have the `ble-sniffer` command. Use the standalone `nrfutil.exe`
> from Nordic.

---

## Step 2 — Install the sniffer + device commands

`nrfutil` is modular; install the two commands you need:

```
.\nrfutil.exe install ble-sniffer
.\nrfutil.exe install device
```

---

## Step 3 — Bootstrap the Wireshark plugin

This copies the sniffer capture plugin into Wireshark's extcap folder:

```
.\nrfutil.exe ble-sniffer bootstrap
```

It prints the list of supported boards and the **firmware path** for each. Note the one
for the dongle, e.g.:

```
nRF52840 Dongle (firmware = C:\Users\<you>\.nrfutil\share\nrfutil-ble-sniffer\firmware\sniffer_nrf52840dongle_nrf52840_4.1.1.zip)
```

> Run this in an **Administrator** Command Prompt if the copy into Wireshark's folder
> fails with a permissions error.

---

## Step 4 — Put the dongle into bootloader (DFU) mode

This is the step that trips everyone up. On the PCA10059 the **RESET button does not
face up** — it is on the far side from the USB connector and you push it **sideways,
from the outside in, toward the USB plug**.

1. Plug the dongle into a USB port.
2. Press the RESET button (sideways, toward the USB connector).
3. The **red LED should start a slow fade/pulse** — that means the bootloader is running.

The dongle now shows up as `Open DFU Bootloader`. Confirm with:

```
.\nrfutil.exe device list
```

You should see something like:

```
Product         Open DFU Bootloader
Board version   PCA10059
Ports           COM9
```

> This dongle does **not** mount as a `UF2BOOT` drive. If you were looking for a
> drag-and-drop drive, that's the makerdiary dongle, not this one.

---

## Step 5 — Flash the sniffer firmware

Use the firmware path from Step 3 and the serial number from `device list`:

```
.\nrfutil.exe device program --firmware "C:\Users\<you>\.nrfutil\share\nrfutil-ble-sniffer\firmware\sniffer_nrf52840dongle_nrf52840_4.1.1.zip" --serial-number <SERIAL>
```

When it finishes (`Programmed`), the dongle reboots into the sniffer. Verify:

```
.\nrfutil.exe device list
```

The product line should now read:

```
Product         nRF Sniffer for Bluetooth LE
```

---

## Step 6 — Make Windows expose the COM port (THE hardest blocker — read this carefully)

This was by far the most time-consuming problem, and almost every symptom that looks
like "the sniffer doesn't work in Wireshark" actually traces back to here. Everything
downstream (the Wireshark interface, `nrfutil ble-sniffer sniff`, the Python extcap
script) needs the dongle to be present as a **serial COM port**. If that port is
missing, nothing works — so fix this first and confirm it before touching Wireshark.

### How to recognise the problem

After flashing, run:

```
.\nrfutil.exe device list
```

If it lists the dongle as `nRF Sniffer for Bluetooth LE` with traits like
`nordicUsb, usb` but **no `Ports` line**, and:

```
py -3.11 -m serial.tools.list_ports -v
```

shows only `Standard Serial over Bluetooth link` entries (Windows' own virtual
Bluetooth ports) and **nothing for the dongle**, then Windows has enumerated the dongle
as a bare **`USB Composite Device`** and has **not** created the CDC/ACM serial port.
That is the blocker.

### Confirm which device is the dongle

1. Open **Device Manager** and expand **Universal Serial Bus controllers**.
2. Unplug/replug the dongle and watch which `USB Composite Device` entry
   appears/disappears — that one is the dongle.
3. Right-click it → **Properties → Details**, and in the dropdown choose **Hardware
   Ids**. It must show Nordic's vendor id:

   ```
   USB\VID_1915&PID_522A
   ```

   `VID_1915` = Nordic Semiconductor. `PID_522A` = the sniffer firmware. This confirms
   you're about to re-driver the right device (do **not** touch the other composite
   devices — they may be your webcam, keyboard, etc.).

### Force the CDC serial driver

1. Right-click the dongle's `USB Composite Device` → **Update driver**.
2. Choose **Browse my computer for drivers**.
3. Choose **Let me pick from a list of available drivers on my computer**.
4. Select **USB Serial Device (CDC)** (may also read *Serial USB Device*), then **Next**.

Windows binds its built-in CDC/ACM driver (`usbser.sys`) and the dongle moves under
**Ports (COM & LPT)**, e.g.:

```
nRF Connect USB CDC ACM (COM12)
```

**Write down that COM number** — you need it for both Wireshark and the CLI.

### Verify before moving on

```
py -3.11 -m serial.tools.list_ports -v
```

You should now see the new `COMxx` with a `USB VID:PID=1915:522A` hardware id. Only once
this shows up should you go to Wireshark (Step 7).

### If "USB Serial Device (CDC)" is not offered, or the port still doesn't appear

- In Device Manager, right-click the dongle → **Uninstall device** (tick *delete the
  driver software* if offered), then unplug/replug so Windows re-enumerates it fresh,
  and repeat the "Update driver" steps.
- Try a **different physical USB port** (a rear/motherboard port, not a hub or a front-
  panel port) — hubs and some front ports don't enumerate CDC cleanly.
- Try a **different PC** to confirm the dongle itself is fine; a stubborn Windows USB
  stack is the usual culprit, not the hardware.
- The dongle's COM number can change after each flash or re-plug — always re-check with
  `serial.tools.list_ports` rather than assuming the old number.

---

## Step 7 — Use it

### Option A — Wireshark (GUI)

1. Open Wireshark (close and reopen it if it was already running).
2. Press **F5** (`Capture → Refresh Interfaces`).
3. In the interface list you'll see two entries for the dongle:
   - `nRF Sniffer for Bluetooth LE COMxx: COMxx` &nbsp;→ the **1M PHY** (standard). **Use this one.**
   - `nRF Sniffer for Bluetooth LE COMxx: COMxx-4.6` &nbsp;→ the **Coded (long-range) PHY**; rarely needed.
4. Double-click the first one to start capturing.
5. Use the **nRF Sniffer toolbar** (`View → Interface Toolbars → nRF Sniffer for
   Bluetooth LE`) to pick a specific device to follow.

### Option B — Command line straight to a PCAP (no Wireshark integration needed)

This bypasses all the extcap/Python integration and just writes a capture file you can
open later:

```
.\nrfutil.exe ble-sniffer sniff --port COM12 --output-pcap-file capture.pcap
```

Let it run, generate/observe some BLE traffic, then stop with `Ctrl+C`. Open
`capture.pcap` in Wireshark.

---

## Troubleshooting quick reference

| Symptom | Likely cause / fix |
|---|---|
| `nrfutil` not recognized | Call it as `.\nrfutil.exe`, or add its folder to PATH. |
| `command 'device' not found` | Run `.\nrfutil.exe install device`. |
| No `UF2BOOT` drive appears | Correct — this dongle doesn't use UF2. Use `nrfutil`, not drag-and-drop. |
| RESET does nothing | Push it **sideways toward the USB connector**, not down. Look for the slow red fade. |
| Flashed OK but no COM port | Device Manager → Update driver → **USB Serial Device (CDC)** (Step 6). |
| Interface missing in Wireshark | Wireshark installed without extcap → re-run installer and enable **Tools/extcap**. Also ensure the helper scripts use **Python 3.11**, not 3.14. |
| Interface still missing | Re-run `nrfutil ble-sniffer bootstrap` in an **Administrator** prompt, then reopen Wireshark. |
| `sniff --port COMx` → "cannot find the file specified" | Wrong/old COM number. Re-check with `serial.tools.list_ports`; the port changes after flashing. |

---

## Notes

- Firmware version referenced here is `4.1.1`; yours may differ — use whatever
  `nrfutil ble-sniffer bootstrap` reports.
- The two `COMxx` / `COMxx-4.6` interfaces are the 1M and Coded PHYs of the same dongle,
  not two devices.
