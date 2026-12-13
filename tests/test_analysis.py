from __future__ import annotations

import random

import pytest

from arbiter.core.analysis import bisect, busload, correlate, diff, expert, fingerprint, infer, transactions
from arbiter.core.capture import CaptureStore
from arbiter.core.checksums import crc8_j1850, crc15_can
from arbiter.core.frame import Frame, parse_compact
from arbiter.core.sources.simulator import VehicleSimulator, sa_key


@pytest.mark.parametrize("seed", [1, 2, 3, 4, 5])
def test_inference_matches_simulator_answer_key(seed):
    sim = VehicleSimulator(seed=seed)
    frames = sim.generate(45.0)
    lay = sim.layout

    def fields(cid):
        r = infer.infer([f for f in frames if f.arbitration_id == cid])
        return {(g.kind, g.byte, g.length, g.big_endian) for g in r.fields}

    assert ("signal", lay.rpm_byte, 16, True) in fields(lay.rpm_id)
    assert ("counter", 6, 4, False) in fields(0x1A0) and ("checksum", 7, 8, False) in fields(0x1A0)
    assert ("checksum", 5, 8, False) in fields(0x2C4) and ("counter", 0, 8, False) in fields(0x2C4)
    assert ("checksum", 3, 8, False) in fields(0x3D1) and ("counter", 1, 2, False) in fields(0x3D1)
    flags = {(k, b) for (k, b, n, _) in fields(lay.door_id) if k == "flag"}
    assert flags == {("flag", lay.door_byte)}


@pytest.mark.parametrize("seed", range(10, 30))
def test_diff_finds_the_door_frame(seed):
    sim = VehicleSimulator(seed=seed, diagnostics=False, drive=False)
    sim.open()
    base = sim.advance(2.0)
    sim.control("doors", 0)
    act = sim.advance(4.0)
    top = diff.diff(base, act)[0]
    assert top.can_id == sim.layout.door_id
    assert {b for b, _ in top.bits} == {sim.layout.door_byte}


def test_correlation_recovers_rpm_scaling():
    sim = VehicleSimulator(seed=4)
    st = CaptureStore()
    st.extend(sim.generate(40.0))
    ref = [
        (st.frame(i).timestamp, st.dissect(i).fields()["obd.value"][0])
        for i in st.select("obd.pid == 0x0c && obd.reply")
    ]
    best = correlate.correlate(st.snapshot(), ref)[0]
    assert (best.can_id, best.byte, best.length, best.big_endian) == (0x110, 1, 16, True)
    assert correlate.nice_factor(best.factor) == 0.25 and best.r > 0.999


def test_fingerprint_shape_and_similarity():
    a = fingerprint.fingerprint(VehicleSimulator(seed=1).generate(20))
    b = fingerprint.fingerprint(VehicleSimulator(seed=1).generate(20))
    c = fingerprint.fingerprint(VehicleSimulator(seed=99).generate(20))
    assert a.main_id and a.main_interval > 0 and a.common
    assert fingerprint.similarity(a, b) > 0.9 > fingerprint.similarity(a, c)
    out = a.to_c0f()
    assert set(out) >= {"Make", "Model", "Year", "Trim", "Dynamic", "Common", "MainID", "MainInterval"}


def test_fingerprint_db(tmp_path):
    db = fingerprint.FingerprintDB(tmp_path / "fp.json")
    fp = fingerprint.fingerprint(VehicleSimulator(seed=1).generate(15))
    fp.make = "Virtual"
    db.add(fp)
    again = fingerprint.FingerprintDB(tmp_path / "fp.json")
    best = again.match(fingerprint.fingerprint(VehicleSimulator(seed=1).generate(15)))[0]
    assert best[1].make == "Virtual" and best[0] > 0.9


@pytest.mark.parametrize(
    "attack,min_recall,min_precision", [("injection", 0.9, 0.75), ("dos", 0.99, 0.99), ("fuzzy", 0.75, 0.95)]
)
def test_ids_detection_quality(attack, min_recall, min_precision):
    st = CaptureStore()
    st.extend(VehicleSimulator(seed=9, attack=attack).generate(40.0))
    ex = expert.analyse_store(st)
    score = expert.score_ids(st, ex)
    assert score.recall >= min_recall and score.precision >= min_precision, score.to_dict()


def test_no_false_alarms_on_clean_traffic():
    st = CaptureStore()
    st.extend(VehicleSimulator(seed=12).generate(40.0))
    ex = expert.analyse_store(st)
    assert not [f for f in ex.findings if f.group == "timing"], [f.summary for f in ex.findings]


def test_expert_flags_security_access_brute_force():
    st = CaptureStore()
    lines = []
    for k in range(4):
        lines += ["7E0#0227010000000000", "7E8#066701AABBCCDD00", f"7E0#062702{k:08X}", "7E8#037F2735"]
    st.extend(parse_compact(x, i * 0.05) for i, x in enumerate(lines))
    ex = expert.analyse_store(st)
    assert any("possible key brute force" in f.summary for f in ex.findings)


def test_transactions_pairing_and_latency(sim_store):
    tx = transactions.transactions(sim_store)
    assert tx and all(t.latency_ms is None or 0 < t.latency_ms < 50 for t in tx)
    outcomes = {t.outcome for t in tx}
    assert "positive" in outcomes and any(o.startswith("negative:") for o in outcomes)
    body = [t for t in tx if t.request_id == 0x737]
    assert body and body[0].response_id == 0x73F


def _reference_bits(frame: Frame) -> int:
    """Independent bit-level reference: build the frame, stuff it, count."""
    bits = [0]
    cid = frame.arbitration_id
    bits += [(cid >> (10 - i)) & 1 for i in range(11)] + [1 if frame.remote else 0, 0, 0]
    dlc = len(frame.data)
    bits += [(dlc >> (3 - i)) & 1 for i in range(4)]
    for b in frame.data:
        bits += [(b >> (7 - i)) & 1 for i in range(8)]
    crc = crc15_can(bits)
    bits += [(crc >> (14 - i)) & 1 for i in range(15)]
    out, run, last = [], 0, None
    for b in bits:
        out.append(b)
        run = run + 1 if b == last else 1
        last = b
        if run == 5:
            out.append(1 - b)
            last, run = 1 - b, 1
    return len(out) + 13


def test_exact_frame_length_against_independent_reference():
    rng = random.Random(5)
    for _ in range(2000):
        f = Frame(0, rng.randrange(0x800), bytes(rng.randrange(256) for _ in range(rng.randrange(9))))
        n = busload.classic_frame_bits(f)
        assert n == _reference_bits(f)
        assert 47 + 8 * len(f.data) <= n <= 47 + 8 * len(f.data) + (34 + 8 * len(f.data) - 1) // 4 + 1


def test_crc8_known_vectors():
    assert crc8_j1850(b"123456789") == 0x4B  # CRC-8/SAE-J1850 check value


def test_busload_meter():
    m = busload.BusLoadMeter(500000)
    for i in range(1000):
        m.add(Frame(i * 0.001, 0x100, b"\x00" * 8))
    assert 20 < m.load() < 30  # ~111-135 bits per ms at 500 kbit/s


def test_bisect_session_converges():
    frames = [Frame(i, 0x100 + i % 10, b"") for i in range(1000)]
    target = 637
    s = bisect.BisectSession(frames, stop_at=4)
    steps = 0
    while not s.done:
        lo, hi = s.next_range()
        s.answer(lo <= target < hi)
        steps += 1
    assert s.lo <= target < s.hi and s.hi - s.lo <= 4 and steps <= 9
    with pytest.raises(ValueError):
        bisect.BisectSession([])


def test_security_access_algorithm_roundtrip():
    seed = 0x12345678
    assert sa_key(seed) == (((seed << 7) | (seed >> 25)) & 0xFFFFFFFF) ^ 0x5A5AA5A5
