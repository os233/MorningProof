import hashlib,json,subprocess,sys,tempfile,unittest
from datetime import datetime,timedelta,timezone
from pathlib import Path
import morningproof as m
BASE=datetime(2026,12,30,tzinfo=timezone.utc)
A="a"*64; B="b"*64; E="e"*64
def ev(kind,seq,secs=0,*,stream="worker",run="job",boot="boot1",host="demo",mono=None,candidate=A,verdict="passed"):
    d={"schema":1,"host":host,"boot":boot,"stream":stream,"seq":seq,"wall":(BASE+timedelta(seconds=secs)).isoformat(),"mono_ms":secs*1000 if mono is None else mono,"kind":kind}
    if kind not in ("sleep","wake"):d.update(run=run,candidate=candidate)
    if kind=="review":d.update(verdict=verdict,evidence=E)
    return d
def raw(*rows):return ("\n".join(json.dumps(d,ensure_ascii=False) for d in rows)+"\n").encode()
def check(*rows,**kw):return m.analyze(raw(*rows),**kw)
def kinds(r):return {x["kind"] for x in r["findings"]}
class TestAnalysis(unittest.TestCase):
    def test_receipts(self):
        for expected,events in [
            ("receipt_matched",[ev("start",1),ev("finish",2,10),ev("review",1,11,stream="review")]),
            ("reported_done",[ev("start",1),ev("finish",2,10)]),
            ("reported_failed",[ev("start",1),ev("fail",2,10)]),
            ("failed_review",[ev("start",1),ev("finish",2,10),ev("review",1,11,stream="review",verdict="failed")]),
            ("unknown",[ev("start",1),ev("heartbeat",2,10)]),
            ("unknown",[ev("finish",1,10),ev("review",1,11,stream="review")]),
            ("conflict",[ev("start",1),ev("finish",2,10),ev("review",1,11,stream="review",candidate=B)]),
            ("conflict",[ev("start",1),ev("fail",2,10),ev("review",1,11,stream="review")]),
            ("conflict",[ev("start",1),ev("finish",2,10),ev("fail",3,11)])]:
            with self.subTest(expected=expected,events=events):
                r=check(*events);self.assertEqual(r["runs"][0]["status"],expected)
                if expected=="receipt_matched":
                    self.assertIn("not independently verified",r["runs"][0]["reason"]);self.assertEqual([w["line"] for w in r["runs"][0]["witnesses"]],[1,2,3])
    def test_sequence_conflict(self):
        r=check(ev("start",1),ev("heartbeat",1,2),ev("finish",2,3));self.assertIn("sequence_conflict",kinds(r));self.assertEqual(r["runs"][0]["status"],"conflict")
    def test_out_of_order(self):
        r=check(ev("finish",2,1),ev("start",1));self.assertIn("sequence_order",kinds(r));self.assertEqual(r["runs"][0]["status"],"conflict")
    def test_regression(self):
        r=check(ev("start",1,10),ev("finish",2,11,mono=1));self.assertIn("monotonic_regression",kinds(r));self.assertEqual(r["runs"][0]["status"],"conflict")
    def test_clock_rollback(self):
        self.assertIn("clock_disagreement",kinds(check(ev("start",1,10),ev("heartbeat",2,1,mono=20_000))))
    def test_clock_forward_not_sleep(self):
        r=check(ev("start",1),ev("heartbeat",2,300,mono=10));self.assertIn("heartbeat_gap",kinds(r));self.assertIn("clock_disagreement",kinds(r));self.assertNotIn("heartbeat_gap_sleep_overlap",kinds(r))
    def test_explicit_sleep_overlap(self):
        r=check(ev("start",1),ev("heartbeat",2,300),ev("sleep",1,30,stream="power"),ev("wake",2,270,stream="power"))
        self.assertIn("recorded_sleep_interval",kinds(r));f=next(x for x in r["findings"] if x["kind"]=="heartbeat_gap_sleep_overlap")
        self.assertEqual([w["line"] for w in f["witnesses"]],[1,2,3,4]);self.assertIn("causation not established",f["detail"])
    def test_wrong_host_sleep(self):
        r=check(ev("start",1),ev("heartbeat",2,300),ev("sleep",1,30,stream="power",host="other"),ev("wake",2,270,stream="power",host="other"))
        self.assertIn("heartbeat_gap",kinds(r));self.assertNotIn("heartbeat_gap_sleep_overlap",kinds(r))
    def test_unpaired_sleep(self):
        r=check(ev("sleep",1,20,stream="power"));self.assertIn("unpaired_sleep",kinds(r));self.assertEqual(r["runs"],[])
    def test_boot_boundary(self):
        r=check(ev("start",1),ev("finish",1,300,boot="boot2",mono=10));self.assertIn("boot_boundary",kinds(r));self.assertNotIn("heartbeat_gap",kinds(r));self.assertEqual(r["runs"][0]["status"],"unknown")
    def test_parallel_stream(self):
        r=check(ev("start",1),ev("finish",2,2),ev("start",1,1,stream="other",run="j2"),ev("finish",2,3,stream="other",run="j2"))
        self.assertEqual({x["status"] for x in r["runs"]},{"reported_done"});self.assertNotIn("sequence_conflict",kinds(r))
    def test_threshold(self):
        self.assertNotIn("heartbeat_gap",kinds(check(ev("start",1),ev("heartbeat",2,119))));self.assertIn("heartbeat_gap",kinds(check(ev("start",1),ev("heartbeat",2,120))))
    def test_determinism(self):
        data=raw(ev("start",1),ev("finish",2,9));self.assertEqual(m.analyze(data),m.analyze(data));self.assertEqual(m.analyze(data)["input_sha256"],hashlib.sha256(data).hexdigest())
class TestInput(unittest.TestCase):
    def test_invalid_matrix(self):
        rows=[]
        for key,value in [("schema",True),("seq",True),("mono_ms",-1),("wall","2026-12-30T00:00:00"),("candidate","x"),("kind","other"),("host","<script>"),("run","path/escape")]:
            d=ev("start",1);d[key]=value;rows.append(raw(d))
        d=ev("start",1);d["secret"]="not allowed";rows.append(raw(d))
        rows.extend([b'{"schema":1,"schema":1}',b"",b"\xff",b"[]",b'{"schema":NaN}',b"x"*(m.MAX_LINE+1)])
        for p in rows:
            with self.subTest(p=p[:40]):
                with self.assertRaises(m.TraceError):m.analyze(p)
    def test_size_and_parameters(self):
        with self.assertRaises(m.TraceError):m.analyze(b"x"*(m.MAX_BYTES+1))
        with self.assertRaises(m.TraceError):check(ev("start",1),gap_seconds=0)
        with self.assertRaises(m.TraceError):check(ev("review",1,verdict="maybe"))
    def test_html_escaping(self):
        r=check(ev("start",1),ev("finish",2,1));r["runs"][0]["reason"]="<script>alert(1)</script>";h=m.render_html(r)
        self.assertIn("&lt;script&gt;",h);self.assertNotIn("<script>",h);self.assertIn("default-src 'none'",h)
    def test_real_cli_exclusive_output(self):
        with tempfile.TemporaryDirectory(prefix="MorningProof path ") as tmp:
            base=Path(tmp);inp=base/"trace.jsonl";out=base/"report.html";inp.write_bytes(raw(ev("start",1),ev("finish",2,10)))
            command=[sys.executable,"-B",str(Path(m.__file__).resolve()),str(inp),"--output",str(out)]
            before=inp.read_bytes();first=subprocess.run(command,cwd=base,capture_output=True)
            self.assertEqual(first.returncode,0,first.stderr);report=out.read_bytes();self.assertIn(b"MorningProof",report)
            second=subprocess.run(command,cwd=base,capture_output=True);self.assertEqual(second.returncode,2);self.assertEqual(out.read_bytes(),report);self.assertEqual(inp.read_bytes(),before)
if __name__=="__main__":unittest.main()