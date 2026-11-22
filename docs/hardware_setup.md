# Hardware Setup — 802.15.4 Sniffer for the live tool

`zigbee_live_runner.py` captures through Wireshark/**tshark** and an IEEE 802.15.4
sniffer dongle. This guide sets up the reference sniffer (Nordic nRF52840 + nRF Sniffer
for 802.15.4) and notes a TI alternative. The **offline** tool needs none of this.

---

## 1. Parts

- A **Nordic nRF52840** board that can run the sniffer firmware — either the
  **nRF52840 USB Dongle (PCA10059)** or the **nRF52840 DK (PCA10056)**.
- **Wireshark** (which provides `tshark`) on your machine.
- **Python 3** with `pyserial` (`pip install pyserial`) — the nRF Sniffer extcap uses it.

> The study devices are nRF54L15 / ESP32 *targets*; the **sniffer** is a separate
> nRF52840 running Nordic's sniffer firmware. Don't flash the sniffer firmware onto a
> device under test.

---

## 2. Flash the nRF Sniffer for 802.15.4 firmware

1. Download **"nRF Sniffer for 802.15.4"** from Nordic Semiconductor (it ships the
   firmware hex plus the Wireshark extcap scripts).
2. Flash the matching `.hex` to the nRF52840:
   - **Dongle (PCA10059):** use **nRF Connect for Desktop → Programmer**, or `nrfutil`,
     to write the firmware over USB (press the dongle's reset button to enter
     bootloader if prompted).
   - **DK (PCA10056):** drag-and-drop the `.hex` onto the `JLINK` mass-storage drive,
     or flash with the Programmer app.
3. After flashing, the board enumerates as a serial port:
   - Windows: `COMx`  · Linux: `/dev/ttyACM0`  · macOS: `/dev/tty.usbmodemXXXX`.

---

## 3. Install the Wireshark extcap plugin

The sniffer integrates with Wireshark as an **extcap** interface.

1. Find Wireshark's *Personal Extcap path*: **Wireshark → Help → About Wireshark →
   Folders → Personal Extcap path**.
2. Copy the sniffer's extcap files (e.g. `nrf802154_sniffer.py` plus the
   `nrf802154_sniffer.bat`/`.sh` wrapper) into that folder.
3. Ensure `pyserial` is installed for the Python that Wireshark's extcap will call.
4. Restart Wireshark. A **"nRF Sniffer for 802.15.4"** interface should appear.

---

## 4. Verify tshark sees the sniffer

```
tshark -D
```
You should see a line like:
```
N. nrf802154_sniffer_/dev/ttyACM0 (nRF Sniffer for 802.15.4)
```
If it is missing: confirm the firmware flashed, the extcap files are in the right
folder, and `pyserial` is installed for the extcap's Python.

---

## 5. Use with zigbee_live_runner.py

First run launches a short wizard that finds the interface automatically, writes
`zigbee_live.conf`, and creates your credential files from `examples/`:

```
python3 zigbee_live_runner.py            # scan all channels, then propose
python3 zigbee_live_runner.py --watch 16 # watch a specific Zigbee channel (11-26)
```
The default capture command targets the nRF extcap:
```
tshark -i {iface} --channel {channel} -a duration:{duration} -w {outfile} -q
```
Change it (or the interface) with `--capture-cmd` / `--iface`, or by editing
`zigbee_live.conf`; `--reconfigure` reruns the wizard. If you replug the dongle and the
COM port changes, the tool detects it and switches automatically.

---

## 6. TI CC2531 / CC1352 alternative

A TI CC2531 or CC1352 with the TI packet-sniffer firmware also works:
- CC2531: flash the TI sniffer firmware and use **`whsniff`** as an extcap, or TI's own
  SmartRF Packet Sniffer 2 extcap for CC1352.
- Point the tool at it: `--iface <that-interface>` and, if needed, a matching
  `--capture-cmd` (the channel is set differently per sniffer — see its extcap docs).

---

## 7. Operating notes

- **One dongle hears one channel at a time.** The scan hops channels with a short dwell;
  raise `--scan-seconds` to listen longer, and park on a channel with `--watch` to catch
  a join.
- **Loss:** USB sniffers drop frames under load. Treat live capture as monitoring; keep
  the saved `.pcapng` as the authority for any formal result.
- **Passive only.** The sniffer and tools never transmit.
