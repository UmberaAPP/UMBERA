# Can a passive observer tell when a person speaks on an encrypted call?

Preliminary measurement on emulators (Android emulator and iOS simulator on one computer), not on real phones
and not on mobile networks.

Read the study with charts: https://umbera.app/research/call-pause-leak

**The protection is released in Umbera 2.1.10.** If you use the app, update.

![older build: the volume byte follows the speech](screenshots/chart-before-i2a.png)

## Check your own call

You need two phones of your own and a computer that shares Wi-Fi with one of them.

1. `sudo tcpdump -i <interface> -w call.pcap udp`
2. Call your other phone. Talk for ten seconds, stay quiet for ten, repeat.
3. `python3 scripts/check.py call.pcap`

The script prints packet size and the header loudness byte second by second (plain Python, no packages).
It reads header extension id 1; another application may use a different id. Capture only your own calls.

## What is observed
Only what anyone on the network path sees: the time, length and direction of every packet, and the parts of the
protocols that are not encrypted (the RTP header with its extensions among them). Nothing is decrypted, no
connection is modified, nothing is installed on a phone for the observation.

## What was done
1. A recording with known pauses (synthetic voice) is fed into the microphone of one side of a one-to-one audio call.
2. All packets of the call are captured.
3. From the capture alone, every 100 ms is classified as "speaking" or "silent".

Methods: a random forest and a logistic regression on packet sizes, gaps, counts, control packets and the opposite
direction, with smoothing of 0.3 to 3 s, trained on other recordings (other pause schedules) and tested on a
recording they have not seen; a threshold on packet size with no training at all; the unencrypted volume byte of
the RTP header (RFC 6464) when it is present.

Score: balanced accuracy. 50% is guessing. "Chance" is the same method run with the speech labels shifted in time.

All recordings begin with 4 s of silence, and the first seconds of a call carry connection set-up packets, so a
classifier can learn "start of call = silent". `SKIP_S=8` leaves out the first 8 s of every call; both variants are
in `RESULTS.md`.

## Conditions
- `demofix`: the test build with the protection (constant audio bitrate, no volume byte in the header).
- `democtl`: the control. The same build with the constant-bitrate switch turned off. It shows that the method
  does find pauses when sizes follow the voice.
- `before`: the older build, without the protection. The volume byte is in every packet.
- `after`: an intermediate build with a constant bitrate only. Sizes are flat, the volume byte is still there.
  This was our first fix, and it was not enough.

## Pass and fail
The protection fails the test if the score on `demofix` is clearly above the 95th percentile of chance, or if a
volume byte is found in the captured headers. A method that does not find pauses in `democtl` proves nothing.

## What is in the folder
- `captures/`: PCAP (raw IP) with one JSON per call: pause labels, device types. Addresses, ports, host data,
  STUN attribute values and DTLS records are removed; lengths, timing, RTP headers and encrypted media are as captured.
- `audio/`: the recordings and their labels. Voice: Piper, model en_US-libritts_r (trained on LibriTTS-R, CC BY 4.0).
- `scripts/`: parsing, analysis, sanitizing, video, and the test-bench tool that replaces the simulator microphone.
- `video/`: the recording with pauses, the running call, the capture and the analysis on one time line.
- `screenshots/`: charts of single calls from each build, and frames of the videos.
- `RESULTS.md`, `SHA256SUMS`.

## Repeat the analysis
Python 3 with numpy and scikit-learn:

    AUDIO_DIR=audio python3 scripts/analyze.py captures results.json '*'
    SKIP_S=8 AUDIO_DIR=audio python3 scripts/analyze.py captures results-skip8.json '*'
    python3 scripts/report.py results.json results-skip8.json

## Repeat the measurement with your own calls
1. Use your own two devices and your own test accounts. Capture only your own traffic.
2. Put the sender on a network where you can capture (for example a computer sharing Wi-Fi, with tcpdump).
3. Play a recording from `audio/` into the sender's microphone and write down the moment it starts.
4. Capture UDP for the whole call. Place the capture as `<name>.pcap` in the raw-IP form with the sender as
   10.0.0.1 (see `scripts/sanitize.py`) and a `<name>.json` with `start`, `wav`, `path`, `labels`, `flows: true`.
5. Name the files `<condition>_<path>_<recording>` so that runs of one condition are trained against each other,
   and use at least three recordings per condition.

## Not checked
Real phones, real cameras, mobile networks, Tor, video calls (picture movement can show in video traffic), group
calls, the desktop application, the fact and length of a call, longer or human recordings, stronger models than the
ones listed. No statement is made about the absence of leaks outside the listed methods.

## Who

Measured, fixed and published by Umbera (https://umbera.app). Questions and corrections are welcome in the issues of this repository.
