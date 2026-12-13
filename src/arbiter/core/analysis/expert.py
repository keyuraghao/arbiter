"""Expert findings: Wireshark's Expert Information for CAN, which doubles as a timing and content intrusion detector.

Rules learn each id's period during a learning window, then flag frames that arrive much faster than learned (injection right after the genuine frame, as Chapter 5 describes for spoofing), ids that appear only after learning, DLC changes, high-priority floods, error frames and diagnostic events such as invalid security keys.
"""

from __future__ import annotations

from collections import deque
from dataclasses import asdict, dataclass, field
from typing import TYPE_CHECKING

from .busload import BusLoadMeter

if TYPE_CHECKING:
    from ..capture import CaptureStore

SEVERITIES = ("chat", "note", "warn", "error")


@dataclass
class Finding:
    severity: str
    group: str  # timing, sequence, protocol, diagnostics, bus, security
    summary: str
    frame: int  # absolute index, -1 for capture-wide findings
    can_id: int | None = None
    count: int = 1

    def to_dict(self) -> dict:
        d = asdict(self)
        d["frame_number"] = self.frame + 1 if self.frame >= 0 else None
        if self.can_id is not None:
            d["can_id"] = f"0x{self.can_id:X}"
        return d


@dataclass
class _IdState:
    last: float = -1.0
    gaps: list[float] = field(default_factory=list)
    period: float = 0.0  # median gap learned during the window
    spread: float = 0.0  # median absolute deviation of gaps
    dlc: int = -1
    learned: bool = False
    first: float = 0.0

    def learn(self) -> None:
        """Median and MAD: robust to attack frames already present during learning."""
        g = sorted(self.gaps)
        n = len(g)
        self.period = g[n // 2] if n % 2 else (g[n // 2 - 1] + g[n // 2]) / 2
        dev = sorted(abs(x - self.period) for x in g)
        self.spread = dev[n // 2]
        self.learned = True
        self.gaps = []


@dataclass
class ExpertConfig:
    learn_seconds: float = 5.0
    injection_ratio: float = 0.5
    busload_warn: float = 70.0
    bitrate: int = 500000
    flood_hz: float = 2000.0


@dataclass
class Expert:
    config: ExpertConfig = field(default_factory=ExpertConfig)
    findings: list[Finding] = field(default_factory=list)
    flagged: set[int] = field(default_factory=set)  # frame indices flagged by intrusion rules (for IDS scoring)

    def __post_init__(self) -> None:
        self.ids: dict[tuple[str, int, bool], _IdState] = {}
        self.t0: float | None = None
        self._agg: dict[tuple[str, int | None], Finding] = {}
        self._sa_fail: deque[float] = deque(maxlen=16)
        self._load = BusLoadMeter(self.config.bitrate)
        self._load_flag_until = -1.0
        self._recent: deque[float] = deque()

    def _emit(
        self,
        severity: str,
        group: str,
        summary: str,
        frame: int,
        can_id: int | None = None,
        aggregate: str | None = None,
    ) -> None:
        if aggregate is not None:
            key = (aggregate, can_id)
            prev = self._agg.get(key)
            if prev is not None:
                prev.count += 1
                return
            f = Finding(severity, group, summary, frame, can_id)
            self._agg[key] = f
            self.findings.append(f)
            return
        self.findings.append(Finding(severity, group, summary, frame, can_id))

    def feed(self, index: int, frame, protocol: str = "", fields: dict | None = None) -> None:
        cfg = self.config
        ts = frame.timestamp
        if self.t0 is None:
            self.t0 = ts
        learning = ts - self.t0 < cfg.learn_seconds
        if frame.error:
            cls = frame.arbitration_id
            sev = "error" if cls & 0x40 else "warn"
            what = "bus off" if cls & 0x40 else "error frame"
            self._emit(sev, "bus", f"CAN {what} (class 0x{cls:03X})", index, None, aggregate=what)
            return
        self._load.add(frame)
        if self._load.load() > cfg.busload_warn and ts > self._load_flag_until:
            self._emit(
                "warn",
                "bus",
                f"bus load {self._load.load():.0f}% exceeds {cfg.busload_warn:.0f}% at {cfg.bitrate} bit/s",
                index,
            )
            self._load_flag_until = ts + 5.0
        self._recent.append(ts)
        while self._recent and ts - self._recent[0] > 0.1:
            self._recent.popleft()
        key = (frame.channel, frame.arbitration_id, frame.extended)
        st = self.ids.get(key)
        if st is None:
            st = self.ids[key] = _IdState(first=ts)
            if not learning:
                diag = (
                    frame.arbitration_id == 0x7DF
                    or 0x7E0 <= frame.arbitration_id <= 0x7EF
                    or protocol in DIAG_PROTOCOLS
                )
                if diag:
                    self._emit(
                        "note",
                        "diagnostics",
                        f"diagnostic id 0x{frame.id_str()} became active",
                        index,
                        frame.arbitration_id,
                    )
                else:
                    self.flagged.add(index)
                    self._emit(
                        "warn",
                        "security",
                        f"id 0x{frame.id_str()} first seen after the learning window",
                        index,
                        frame.arbitration_id,
                        aggregate="new_id",
                    )
        if st.last >= 0:
            gap = ts - st.last
            if learning:
                if len(st.gaps) < 2000:
                    st.gaps.append(gap)
            else:
                if not st.learned and len(st.gaps) >= 8:
                    st.learn()
                if (
                    st.learned
                    and st.period > 0
                    and st.spread < 0.3 * st.period
                    and gap < cfg.injection_ratio * st.period
                ):
                    self.flagged.add(index)
                    self._emit(
                        "warn",
                        "timing",
                        f"0x{frame.id_str()} arrived {gap * 1000:.2f} ms after the previous one; learned period "
                        f"{st.period * 1000:.1f} ms (possible injection)",
                        index,
                        frame.arbitration_id,
                        aggregate="injection",
                    )
        if st.dlc >= 0 and frame.dlc != st.dlc and not learning:
            self.flagged.add(index)
            self._emit(
                "warn",
                "sequence",
                f"0x{frame.id_str()} DLC changed {st.dlc} -> {frame.dlc}",
                index,
                frame.arbitration_id,
                aggregate="dlc",
            )
        st.dlc = frame.dlc
        st.last = ts
        if frame.arbitration_id == 0 and len(self._recent) > cfg.flood_hz * 0.1 * 0.5:
            self.flagged.add(index)
            self._emit(
                "error",
                "security",
                "flood of highest-priority id 0x000 (bus denial of service pattern)",
                index,
                0,
                aggregate="dos",
            )
        if fields:
            self._diagnostics(index, ts, frame, fields)

    def _diagnostics(self, index: int, ts: float, frame, fields: dict) -> None:
        nrc = fields.get("uds.nrc")
        if nrc:
            code = nrc[0]
            name = (fields.get("uds.nrc.name") or ["?"])[0]
            svc = (fields.get("uds.service") or ["?"])[0]
            if code in (0x35, 0x36):
                self._sa_fail.append(ts)
                recent = [t for t in self._sa_fail if ts - t < 30]
                sev = "warn" if code == 0x35 else "error"
                self._emit(
                    sev,
                    "security",
                    f"SecurityAccess rejected: {name}"
                    + (f" ({len(recent)} failures in 30 s, possible key brute force)" if len(recent) >= 3 else ""),
                    index,
                    frame.arbitration_id,
                )
            elif code == 0x78:
                self._emit(
                    "chat", "diagnostics", f"{svc}: response pending", index, frame.arbitration_id, aggregate="pending"
                )
            else:
                self._emit(
                    "note",
                    "diagnostics",
                    f"{svc} rejected: {name}",
                    index,
                    frame.arbitration_id,
                    aggregate=f"nrc{code}",
                )
        sess = fields.get("uds.session")
        if sess and fields.get("uds.reply"):
            if sess[0] in (0x02, 0x03, 0x04) or sess[0] > 0x04:
                label = {2: "programming", 3: "extended", 4: "safety system"}.get(sess[0], f"OEM 0x{sess[0]:02X}")
                self._emit(
                    "note", "diagnostics", f"ECU entered {label} diagnostic session", index, frame.arbitration_id
                )
        if fields.get("uds.sa.key") is None and fields.get("uds.sa.seed") is not None and fields.get("uds.reply"):
            seed = fields["uds.sa.seed"][0]
            if seed and not any(seed):
                self._emit(
                    "note",
                    "security",
                    "SecurityAccess seed is all zero (level already unlocked)",
                    index,
                    frame.arbitration_id,
                )
        if fields.get("isotp.error"):
            self._emit(
                "warn",
                "protocol",
                f"ISO-TP: {fields['isotp.error'][0]}",
                index,
                frame.arbitration_id,
                aggregate="isotp",
            )
        if (
            fields.get("uds.sid")
            and fields["uds.sid"][0] in (0x34, 0x36, 0x3D, 0x2E)
            and not fields.get("uds.reply")
            and not fields.get("uds.nrc")
        ):
            self._emit(
                "note",
                "diagnostics",
                f"{fields['uds.service'][0]} request (writes to the ECU)",
                index,
                frame.arbitration_id,
                aggregate=f"w{fields['uds.sid'][0]}",
            )

    def summary(self) -> dict[str, int]:
        out = dict.fromkeys(SEVERITIES, 0)
        for f in self.findings:
            out[f.severity] += f.count
        return out


DIAG_PROTOCOLS = {"UDS", "OBD-II", "ISO-TP"}


def analyse_store(store: CaptureStore, config: ExpertConfig | None = None) -> Expert:
    ex = Expert(config or ExpertConfig())
    with store.lock:
        base = store.base
        rows = list(zip(store.frames, store.protocols, strict=True))
    for k, (f, proto) in enumerate(rows):
        idx = base + k
        fields = store.dissect(idx).fields() if proto in DIAG_PROTOCOLS else None
        ex.feed(idx, f, proto, fields)
    # ids that turned out to be ISO-TP diagnostic channels (learned from their handshake) are diagnostics, not new attackers
    learned = set(store.engine.isotp.learned)
    for finding in ex.findings:
        if finding.group == "security" and "first seen" in finding.summary and finding.can_id in learned:
            finding.severity, finding.group = "note", "diagnostics"
            finding.summary = finding.summary.replace(
                "first seen after the learning window", "is an ISO-TP diagnostic channel that became active"
            )
            ex.flagged.discard(finding.frame)
    return ex


@dataclass
class IdsScore:
    true_positive: int
    false_positive: int
    false_negative: int
    true_negative: int

    @property
    def precision(self) -> float:
        d = self.true_positive + self.false_positive
        return self.true_positive / d if d else 0.0

    @property
    def recall(self) -> float:
        d = self.true_positive + self.false_negative
        return self.true_positive / d if d else 0.0

    @property
    def f1(self) -> float:
        p, r = self.precision, self.recall
        return 2 * p * r / (p + r) if p + r else 0.0

    def to_dict(self) -> dict:
        return {
            "tp": self.true_positive,
            "fp": self.false_positive,
            "fn": self.false_negative,
            "tn": self.true_negative,
            "precision": round(self.precision, 4),
            "recall": round(self.recall, 4),
            "f1": round(self.f1, 4),
        }


def score_ids(
    store: CaptureStore, expert: Expert, attack_labels: tuple[str, ...] = ("T", "1", "attack")
) -> IdsScore | None:
    """Frame-level detection score against ground-truth labels (HCRL style R/T). None when the capture carries no labels."""
    tp = fp = fn = tn = 0
    labelled = False
    with store.lock:
        base = store.base
        frames = list(store.frames)
    learn_end = (frames[0].timestamp + expert.config.learn_seconds) if frames else 0
    for k, f in enumerate(frames):
        if not f.label:
            continue
        labelled = True
        if f.timestamp < learn_end:
            continue  # the detector is not armed during learning
        attack = f.label in attack_labels
        hit = (base + k) in expert.flagged
        if attack and hit:
            tp += 1
        elif attack:
            fn += 1
        elif hit:
            fp += 1
        else:
            tn += 1
    return IdsScore(tp, fp, fn, tn) if labelled else None
