# Analysis methods

Each analysis is a small, documented algorithm with tests that check it against the virtual vehicle's ground truth.

## Per-identifier statistics and bus load

For each (channel, ID, frame format) Arbiter tracks count, mean period and jitter (Welford), minimum and maximum gap, DLCs seen, per-byte change counts, per-bit flip counts, per-byte value sets and ranges. Bus load is exact for classic CAN: the real bit stream is built (SOF, identifier, control, data and the computed CRC-15), stuffed bit by bit and counted with delimiters, ACK, EOF and intermission. A test checks it against an independent implementation on 2,000 random frames. CAN FD uses the fixed-stuff-bit model with the data phase at the data bit rate.

## Field inference

Per ID, every byte is classified in this order:

1. **Constant:** one value throughout.
2. **Checksum:** the byte equals one of nine models computed over the other bytes (XOR, sum, sum or XOR including the ID, two's-complement sum, CRC-8 SAE J1850 with standard and zero parameters, CRC-8 AUTOSAR, CRC-8 J1850 including the ID) in at least 97% of frames (configurable). XOR-type relations are symmetric, so each model keeps one position, preferring the last byte.
3. **Counter:** inside the remaining bits, the window (full byte, nibble, 2 or 3 bits) whose consecutive values step by +1 modulo its size most often, above 90% (configurable).
4. **Signal:** a 16-bit window whose values move smoothly, with the endianness that is smoother; otherwise a smooth 8-bit value.
5. **Flag / enum:** bytes with few values; independent single bits are reported as flags.

The result can be exported as a DBC skeleton to rename and refine.

## Baseline versus action diff

Two profiles are built (one quiet, one recorded while doing the action). For every bit, Arbiter records whether it was ever 0 and ever 1. A bit counts as changed when it took a value never seen in the baseline. That catches both bits that toggle during the action and latched state changes (doors stay unlocked) that are constant inside the action window. Candidates are ranked so that a few bits on an ID that was otherwise silent win, and values that only extend the baseline range contiguously (slow drift, a counter running past its earlier maximum) are down-weighted. On the virtual vehicle the door frame ranks first in 80 of 80 seeded trials, whether the action window opens before or after the change.

## Correlation

Given a reference series (OBD-II mode 01 answers for a PID, a DBC signal, or a CSV), each 8-bit and 16-bit (big and little endian) window of every ID is sampled at the reference times (the latest frame at or before each reference sample) and compared with Pearson's r. A least-squares fit gives factor and offset, and the factor is snapped to a readable value when within 1% (0.2500 becomes 0.25). Windows that include a constant byte are skipped and diagnostic IDs are excluded, because the reference usually comes from them. On the virtual vehicle the top result is `0x110 bytes 1-2, big-endian, factor 0.25, r = 1.0000`.

## Passive fingerprinting

The c0f method from Chapter 11: whether DLCs are dynamic, the padding byte, the common IDs (those seen as often as the most frequent ID, within 2%), the main ID (the common ID with the shortest interval) and its interval, in c0f's JSON shape. Matching against a fingerprint database combines common-ID overlap, ID-set overlap, interval agreement within a tolerance, and the dynamic and padding flags.

## Expert findings and intrusion detection

During a learning window (5 s by default) each ID's period is learned robustly as the median gap with the median absolute deviation, so attack frames inside the window do not spoil it. After that:

- a frame on a regular ID (spread under 30% of the period) arriving faster than a fraction of the period (0.5 by default) is flagged as possible injection;
- IDs first seen after learning are flagged, unless they are diagnostic IDs or turn out to be learned ISO-TP channels;
- DLC changes, floods of ID 0x000, error frames and bus-off, bus load above the threshold;
- diagnostics: negative responses, failed SecurityAccess (with a brute-force note after three failures in 30 s), session changes, writes and downloads, ISO-TP sequence errors.

Labelled captures (HCRL `R`/`T`, or the simulator's attack scenarios) are scored per frame after the learning window as precision, recall and F1. On the simulator's scenarios the defaults reach recall 0.98 / precision 0.82 for injection, 1.00 / 1.00 for floods and 0.81 / 0.99 for fuzzing. The thresholds are settings, so the trade-off can be swept from the GUI, the CLI or an agent.

## Diagnostic transactions

UDS and OBD-II requests are paired with responses using the addressing rules (0x7DF to any of 0x7E8-0x7EF, 0x7E0+n to 0x7E8+n, the 29-bit 0x18DA/0x18DB swap, and pairs learned from the ISO-TP handshake). Response-pending (NRC 0x78) keeps a request open. Requests without an answer within 2 s are reported as `no response`.

## Replay bisection

The halving method of Figure 5-6: replay the first half of the range; if the action happens keep it, otherwise keep the second half; repeat until a handful of frames remain, then list their IDs. About log2(n/8) questions for n frames.
