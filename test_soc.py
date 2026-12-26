import json
from pathlib import Path
import tempfile
import unittest
from soc import *


def fixture(types, offsets=None, users=None):
    base=datetime(2026,1,1,tzinfo=timezone.utc)
    return [{"id":str(i),"timestamp":(base+timedelta(seconds=offsets[i] if offsets else i*30)).isoformat(),
             "type":typ,"user":users[i] if users else "lab-user","host":"lab-dc","source":"192.0.2.10"} for i,typ in enumerate(types)]


class Tests(unittest.TestCase):
    def load(self, records, extra=""):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/"events.jsonl"
            path.write_text("".join(json.dumps(r)+"\n" for r in records)+extra)
            return report(path)
    def test_threshold(self):
        self.assertEqual(self.load(fixture(["login_failed"]*5))["alerts"][0]["rule"],"AUTH-01")
    def test_below_threshold(self):
        self.assertEqual(self.load(fixture(["login_failed"]*4))["alert_count"],0)
    def test_window(self):
        self.assertEqual(self.load(fixture(["login_failed"]*5,[0,100,200,300,301]))["alert_count"],0)
    def test_success_after_failures(self):
        r=self.load(fixture(["login_failed"]*5+["login_success"]))
        self.assertEqual([a["rule"] for a in r["alerts"]],["AUTH-01","AUTH-02"])
        self.assertEqual(r["alerts"][-1]["severity"],"high")
        self.assertEqual(len(r["alerts"][-1]["event_ids"]),6)
    def test_grouping(self):
        self.assertEqual(self.load(fixture(["login_failed"]*5,users=["a","a","b","b","b"]))["alert_count"],0)
    def test_dedup_and_order(self):
        records=fixture(["login_failed"]*6)
        r=self.load(records[::-1]+[records[0]])
        self.assertEqual(r["accepted"],6)
        self.assertEqual(len(r["rejected"]),1)
        self.assertEqual(r["alert_count"],1)
    def test_reject_malformed(self):
        r=self.load([],extra='not json\n{}\n')
        self.assertEqual(len(r["rejected"]),2)
        self.assertEqual(r["accepted"],0)
    def test_timezone(self):
        r=fixture(["login_failed"])
        r[0]["timestamp"]="2026-01-01T12:00:00"
        self.assertEqual(len(self.load(r)["rejected"]),1)
    def test_privileges(self):
        a=self.load(fixture(["privilege_change","endpoint_alert"]))["alerts"]
        self.assertEqual([x["rule"] for x in a],["IAM-01","EDR-01"])
    def test_determinism(self):
        records=fixture(["login_failed"]*5)
        a=self.load(records)["alerts"]
        b=self.load(records[::-1])["alerts"]
        self.assertEqual(a,b)


if __name__=="__main__": unittest.main()
