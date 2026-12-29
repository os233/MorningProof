"""MorningProof: deterministic, offline developer-run evidence replay."""
from __future__ import annotations

import argparse
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import html
import json
from pathlib import Path
import re
import sys

VERSION = "0.1.0"
MAX_BYTES = 8 * 1024 * 1024
MAX_EVENTS = 50_000
MAX_LINE = 8192
ID = re.compile(r"[A-Za-z0-9_.:~-]{1,80}\Z")
DIGEST = re.compile(r"[0-9a-f]{64}\Z")
KINDS = {"start", "heartbeat", "finish", "fail", "review", "sleep", "wake"}
JOB = {"start", "heartbeat", "finish", "fail"}
HOST = {"sleep", "wake"}
COMMON = {"schema", "host", "boot", "stream", "seq", "wall", "mono_ms", "kind"}
WALL = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,6})?(?:Z|[+-]\d\d:\d\d)\Z")


class TraceError(ValueError):
    """Invalid or oversized input, with a source line when applicable."""


def _unique_pairs(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key")
        obj[key] = value
    return obj


def _integer(value, minimum, maximum):
    return type(value) is int and minimum <= value <= maximum


@dataclass(frozen=True)
class Event:
    line: int
    host: str
    boot: str
    stream: str
    seq: int
    wall: datetime
    mono_ms: int
    kind: str
    run: str | None = None
    candidate: str | None = None
    verdict: str | None = None
    evidence: str | None = None

    def witness(self):
        return {"line": self.line, "stream": self.stream, "seq": self.seq,
                "boot": self.boot, "wall_utc": self.wall.isoformat(),
                "mono_ms": self.mono_ms, "kind": self.kind}


def parse_trace(raw: bytes):
    if not isinstance(raw, bytes) or len(raw) > MAX_BYTES:
        raise TraceError("input exceeds 8 MiB")
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeError:
        raise TraceError("input must be UTF-8 JSONL") from None
    events = []
    for line, value in enumerate(text.splitlines(), 1):
        if not value.strip():
            continue
        try:
            if len(value.encode("utf-8")) > MAX_LINE or len(events) >= MAX_EVENTS:
                raise ValueError("trace exceeds record limit")
            obj = json.loads(value, object_pairs_hook=_unique_pairs,
                             parse_constant=lambda _: (_ for _ in ()).throw(ValueError("nonfinite JSON")))
            if not isinstance(obj, dict) or not _integer(obj.get("schema"), 1, 1):
                raise ValueError("schema must be 1")
            kind = obj.get("kind")
            if not isinstance(kind, str) or kind not in KINDS:
                raise ValueError("unsupported kind")
            fields = COMMON | ({"run", "candidate"} if kind not in HOST else set())
            if kind == "review":
                fields |= {"verdict", "evidence"}
            if set(obj) != fields:
                raise ValueError("missing or unexpected fields")
            for key in ("host", "boot", "stream") + (() if kind in HOST else ("run",)):
                if not isinstance(obj[key], str) or not ID.fullmatch(obj[key]):
                    raise ValueError("invalid identifier")
            if not _integer(obj["seq"], 1, 10**12) or not _integer(obj["mono_ms"], 0, 10**15):
                raise ValueError("invalid seq or mono_ms")
            if not isinstance(obj["wall"], str) or not WALL.fullmatch(obj["wall"]):
                raise ValueError("timezone-aware ISO timestamp required")
            wall = datetime.fromisoformat(obj["wall"].replace("Z", "+00:00")).astimezone(timezone.utc)
            if kind not in HOST and (not isinstance(obj["candidate"], str) or not DIGEST.fullmatch(obj["candidate"])):
                raise ValueError("candidate must be SHA-256 hex")
            if kind == "review" and (obj["verdict"] not in ("passed", "failed")
                                     or not isinstance(obj["evidence"], str)
                                     or not DIGEST.fullmatch(obj["evidence"])):
                raise ValueError("invalid review")
            events.append(Event(line, obj["host"], obj["boot"], obj["stream"], obj["seq"], wall,
                                obj["mono_ms"], kind, obj.get("run"), obj.get("candidate"),
                                obj.get("verdict"), obj.get("evidence")))
        except (ValueError, TypeError, OverflowError, KeyError, RecursionError) as exc:
            raise TraceError(f"line {line}: invalid event ({type(exc).__name__})") from None
    if not events:
        raise TraceError("no events")
    return events


def _ms(delta):
    return delta.days * 86400000 + delta.seconds * 1000 + delta.microseconds // 1000


def analyze(raw: bytes, *, gap_seconds=120, tolerance_ms=5000):
    if not _integer(gap_seconds, 1, 86400) or not _integer(tolerance_ms, 0, 3600000):
        raise TraceError("invalid gap/tolerance")
    events = parse_trace(raw)
    streams = defaultdict(list)
    runs = defaultdict(list)
    for e in events:
        streams[(e.host, e.boot, e.stream)].append(e)
        if e.run is not None:
            runs[(e.host, e.run)].append(e)
    findings = []
    invalid_runs = set()
    sleep_spans = defaultdict(list)
    bad_streams = set()

    def finding(kind, severity, witnesses, detail, **other):
        if not witnesses:
            return
        first = witnesses[0]
        row = {"kind": kind, "severity": severity, "host": first.host,
               "run": first.run, "detail": detail, "witnesses": [e.witness() for e in witnesses]}
        row.update(other)
        findings.append(row)

    # Compare sequence and dual clocks only within the same declared clock stream and boot.
    for key, group in sorted(streams.items()):
        ordered = sorted(group, key=lambda e: (e.seq, e.line))
        seqs = [e.seq for e in group]
        ambiguous = len(set(seqs)) != len(seqs)
        shuffled = seqs != sorted(seqs)
        if ambiguous or shuffled:
            bad_streams.add(key)
            affected = [e for e in group if e.run]
            for e in affected:
                invalid_runs.add((e.host, e.run))
            finding("sequence_conflict" if ambiguous else "sequence_order", "uncertain", group[:20],
                    "Duplicate or out-of-order sequence; elapsed time and evidence order are not reliable.",
                    event_count=len(group))
        for a, b in zip(ordered, ordered[1:]):
            if b.seq <= a.seq:
                continue
            wd = _ms(b.wall - a.wall)
            md = b.mono_ms - a.mono_ms
            if md < 0:
                bad_streams.add(key)
                for e in (a, b):
                    if e.run:
                        invalid_runs.add((e.host, e.run))
                finding("monotonic_regression", "uncertain", [a, b], "Monotonic timestamp regressed in one boot/stream.",
                        wall_ms=wd, monotonic_ms=md)
            elif wd < 0 or abs(wd - md) > tolerance_ms:
                finding("clock_disagreement", "uncertain", [a, b],
                        "Wall and monotonic elapsed times differ; sleep or clock correction is possible, not proven.",
                        wall_ms=wd, monotonic_ms=md, difference_ms=wd-md)
        if key in bad_streams:
            continue
        sleeping = None
        for e in ordered:
            if e.kind == "sleep":
                if sleeping is not None:
                    finding("unpaired_sleep", "uncertain", [sleeping, e], "Two sleep markers without a wake.")
                    sleeping = None
                    continue
                sleeping = e
            elif e.kind == "wake":
                if sleeping is None:
                    finding("unpaired_wake", "uncertain", [e], "Wake without a matching sleep.")
                elif e.wall <= sleeping.wall or e.mono_ms < sleeping.mono_ms:
                    finding("power_clock_conflict", "uncertain", [sleeping, e], "Power interval has contradictory clocks.")
                else:
                    sleep_spans[(e.host, e.boot)].append((sleeping, e))
                    finding("recorded_sleep_interval", "observed", [sleeping, e],
                            "Input contains a paired sleep/wake interval; it does not establish causation.",
                            wall_ms=_ms(e.wall-sleeping.wall))
                sleeping = None
        if sleeping is not None:
            finding("unpaired_sleep", "uncertain", [sleeping], "No matching wake record.")

    threshold = gap_seconds * 1000
    # Walk each execution stream and run; never bridge boot/stream/candidate changes.
    for key, group in sorted(streams.items()):
        if key in bad_streams:
            continue
        jobgroups = defaultdict(list)
        for e in group:
            if e.kind in JOB:
                jobgroups[(e.run,e.candidate)].append(e)
        for _, rows in sorted(jobgroups.items()):
            rows.sort(key=lambda e: e.seq)
            for a,b in zip(rows, rows[1:]):
                if a.kind in ("finish","fail"):
                    continue
                wd, md = _ms(b.wall-a.wall), b.mono_ms-a.mono_ms
                if max(wd,md) < threshold or md < 0:
                    continue
                overlap = []
                # A clock discrepancy makes wall-time correlation uncertain.
                if wd >= 0 and abs(wd-md) <= tolerance_ms:
                    for s,w in sleep_spans[(a.host,a.boot)]:
                        if max(a.wall,s.wall) < min(b.wall,w.wall):
                            overlap.extend((s,w))
                kind = "heartbeat_gap_sleep_overlap" if overlap else "heartbeat_gap"
                msg = ("Recorded sleep/wake overlaps the gap; causation not established." if overlap
                       else "No reliable overlapping power witness; cause is unknown.")
                finding(kind, "uncertain", [a,b]+overlap[:10], msg, wall_ms=wd, monotonic_ms=md)

    summaries = []
    for (host, run), group in sorted(runs.items()):
        jobs = [e for e in group if e.kind in JOB]
        starts = [e for e in jobs if e.kind=="start"]
        terminals = [e for e in jobs if e.kind in ("finish","fail")]
        reviews = [e for e in group if e.kind=="review"]
        candidates = sorted({e.candidate for e in group})
        boots = sorted({e.boot for e in jobs})
        # No provenance promise: these are only records supplied by the caller.
        status, reason = "unknown", "Missing start or terminal record."
        if len(boots)>1:
            finding("boot_boundary", "uncertain", jobs[:20], "Run spans boot IDs; no monotonic delta across boots.", boots=boots)
        if (host,run) in invalid_runs or len(candidates)>1 or len(starts)>1 or len(terminals)>1:
            status, reason = "conflict", "Conflicting stream, candidate, start or terminal evidence."
        elif reviews and any(e.verdict=="failed" for e in reviews):
            status, reason = "failed_review", "A matching candidate has a recorded failed review."
        elif len(starts)==1 and len(terminals)==1:
            a,b = starts[0],terminals[0]
            if (a.boot,a.stream)!=(b.boot,b.stream) or b.seq<=a.seq:
                status, reason = "unknown", "Start and terminal cannot be reliably ordered in the same boot/stream."
            elif b.kind=="fail":
                status, reason = "reported_failed", "Input contains a terminal failure record."
                if any(e.verdict=="passed" for e in reviews):
                    status,reason="conflict","Reported terminal failure conflicts with passing review claim."
            elif reviews and all(e.verdict=="passed" for e in reviews):
                status, reason = "receipt_matched", "Terminal success and candidate-bound passing review claims agree; provenance not independently verified."
            else:
                status, reason = "reported_done", "Terminal success was reported, but no matching review receipt."
        elif reviews:
            status, reason = "unknown", "Review alone cannot establish a finished run."
        summaries.append({"host":host,"run":run,"status":status,"reason":reason,
                          "candidates":candidates,"boots":boots,"event_count":len(group),
                          "witnesses":[e.witness() for e in (starts+terminals+reviews)[:30]],
                          "review_references":[{"line":e.line,"verdict":e.verdict,"evidence_sha256":e.evidence} for e in reviews[:30]]})
    return {"schema":1,"version":VERSION,"input_sha256":hashlib.sha256(raw).hexdigest(),
            "events":len(events),"gap_seconds":gap_seconds,"clock_tolerance_ms":tolerance_ms,
            "scope":"offline records only; no independent provenance verification",
            "runs":summaries,"findings":findings}


LABEL = {"receipt_matched":"回执一致（未独立核实）","reported_done":"仅自报完成","reported_failed":"自报失败",
         "failed_review":"复核自报未通过","conflict":"证据冲突","unknown":"证据不足"}


def render_html(report):
    esc=lambda x: html.escape(str(x),quote=True)
    rows=[]
    for r in report["runs"]:
        refs=", ".join(str(w["line"]) for w in r["witnesses"]) or "—"
        rows.append(f"<tr><td>{esc(r['host'])} / {esc(r['run'])}</td><td><span class='tag {esc(r['status'])}'>{esc(LABEL.get(r['status'],r['status']))}</span></td><td>{esc(r['reason'])}</td><td>{esc(refs)}</td></tr>")
    findings=[]
    for f in report["findings"]:
        refs=" · ".join(f"#{w['line']} {w['kind']}" for w in f["witnesses"])
        timing= " / ".join(f"{k}: {f[k]} ms" for k in ("wall_ms","monotonic_ms","difference_ms") if k in f)
        findings.append(f"<article><h3>{esc(f['kind'])}</h3><p>{esc(f['detail'])}</p><small>{esc(f['host'])} · {esc(f['run'] or 'host')} · {esc(refs)}</small><p>{esc(timing)}</p></article>")
    css="""*{box-sizing:border-box}body{font:15px/1.65 system-ui,sans-serif;background:#0b1220;color:#dbe7f6;margin:0}main{max-width:1120px;margin:auto;padding:40px 22px}header{border-bottom:1px solid #334155;padding-bottom:22px}h1{font-size:clamp(32px,5vw,52px);margin:0;color:#dcecff}h2{margin-top:32px}p,small{color:#a9b9cd}code{overflow-wrap:anywhere}table{border-collapse:collapse;width:100%;min-width:650px}td,th{padding:14px;text-align:left;border-bottom:1px solid #334155;vertical-align:top}.scroll{overflow:auto}.tag{display:inline-block;border:1px solid #52647d;border-radius:18px;padding:3px 10px}.receipt_matched{color:#9adeca}.reported_done,.unknown{color:#f5d38b}.conflict,.reported_failed,.failed_review{color:#ffaaa8}article{border:1px solid #334155;padding:14px 20px;border-radius:12px;margin-bottom:12px;background:#111c2c}article h3{margin:0;color:#8bc8e9}@media(prefers-color-scheme:light){body{background:#f6f8fb;color:#172b42}h1{color:#172b42}p,small{color:#526176}article{background:white;border-color:#d6dfe9}article h3{color:#245e84}td,th,header{border-color:#d6dfe9}.tag{color:#334155}.receipt_matched{color:#08725d}.reported_done,.unknown{color:#8b5800}.conflict,.reported_failed,.failed_review{color:#9d2926}}"""
    return "<!doctype html><html lang='zh-CN'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width, initial-scale=1'><meta http-equiv='Content-Security-Policy' content=\"default-src 'none'; style-src 'unsafe-inline'\"><title>MorningProof</title><style>"+css+"</style></head><body><main><header><h1>MorningProof</h1><p>离线任务复盘 · 输入记录不等于独立认证。缺证永远不是成功。</p><p>"+esc(report["events"])+" 条事件 · "+esc(len(report["runs"]))+" 项任务 · "+esc(len(report["findings"]))+" 项发现</p><small>输入 SHA-256: <code>"+esc(report["input_sha256"])+"</code></small></header><h2>任务证据</h2><div class='scroll'><table><thead><tr><th>任务</th><th>结论</th><th>依据</th><th>原始行</th></tr></thead><tbody>"+"".join(rows)+"</tbody></table></div><h2>异常与见证</h2>"+("".join(findings) or "<p>未发现已定义的异常；不代表真实运行一定正常。</p>")+"</main></body></html>"


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("input",type=Path,help="UTF-8 JSONL trace")
    p.add_argument("--format",choices=("json","html"),default="html")
    p.add_argument("--output",type=Path,help="new file only (never overwrites)")
    p.add_argument("--gap-seconds",type=int,default=120)
    p.add_argument("--clock-tolerance-ms",type=int,default=5000)
    p.add_argument("--version",action="version",version=VERSION)
    args=p.parse_args(argv)
    try:
        if not args.input.is_file():
            raise TraceError("input must be a regular file")
        with args.input.open("rb") as f:
            raw=f.read(MAX_BYTES+1)
        report=analyze(raw,gap_seconds=args.gap_seconds,tolerance_ms=args.clock_tolerance_ms)
        result=render_html(report) if args.format=="html" else json.dumps(report,ensure_ascii=False,indent=2)
        if args.output:
            with args.output.open("x",encoding="utf-8",newline="\n") as f:
                f.write(result)
            print("Report saved (new file).")
        else:
            sys.stdout.buffer.write(result.encode("utf-8")+b"\n")
    except (OSError,TraceError) as e:
        print(f"MorningProof: {str(e)}",file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())