"""Actual V3 critical teardown fixture, public observation only; no native execution."""
import copy, os, unittest
from pathlib import Path
import android_0111_cross_run_promotion as P
DRAIN=P.parse(b'''[{"stage":"teardown","state":"START"},{"prestop_children":[{"birth_ticks":21272,"comm_role":"adb","pgid":2794,"pid":2794,"ppid":2740,"state":"S"},{"birth_ticks":21278,"comm_role":"qemu","pgid":2801,"pid":2801,"ppid":2740,"state":"S"},{"birth_ticks":21306,"comm_role":"netsimd","pgid":2801,"pid":2862,"ppid":2801,"state":"S"}],"stage":"teardown","state":"OBSERVE"},{"console_stop":"sent","returncode":0,"stage":"teardown","state":"OBSERVE","stderr":{"bytes":0,"sample_sha256":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},"stdout":{"bytes":33,"sample_sha256":"e2d4238ce853e3f4c1ba7b36adf25ff824d93c36a0b94db50cb96dc047aac6d3"}},{"console_stop":"leader_exited","returncode":0,"stage":"teardown","state":"OBSERVE"},{"reaped_child":{"birth_ticks":21306,"comm_role":"netsimd","group_sigkill_sent":false,"group_sigterm_sent":false,"pgid":2801,"pid":2862,"ppid":2740,"prestop":{"birth_ticks":21306,"comm_role":"netsimd","pgid":2801,"pid":2862,"ppid":2801,"state":"S"},"previously_tracked":true,"returncode":0,"state":"Z","wait_code":1,"wait_status":0},"stage":"teardown","state":"OBSERVE"},{"natural_adopted_child":{"birth_ticks":25791,"comm_role":"emulator","pgid":2801,"pid":3209,"ppid":2740,"state":"S"},"stage":"teardown","state":"OBSERVE"},{"reaped_child":{"birth_ticks":25791,"comm_role":"emulator","group_sigkill_sent":false,"group_sigterm_sent":false,"pgid":2801,"pid":3209,"ppid":2740,"prestop":null,"previously_tracked":false,"returncode":0,"state":"Z","wait_code":1,"wait_status":0},"stage":"teardown","state":"OBSERVE"},{"emulator_grace_reason":"group_absent","emulator_natural_grace":"absent","reaped_exit_codes":[0,0],"stage":"teardown","state":"OBSERVE"},{"log":"adb","stage":"teardown","state":"OBSERVE","summary":{"bytes":112,"labels":[],"sample_sha256":"d2eeefc76b330cd987697b608691f581b707707468c980074815884e2e0b3463"}},{"log":"emulator","stage":"teardown","state":"OBSERVE","summary":{"bytes":14799,"labels":[],"sample_sha256":"1298dc4656dfbc43a041a30a4dcd4408494c5909b8a74cd5bb4e0448b818e22b"}},{"reaped_child":{"birth_ticks":21281,"comm_role":"crashpad","group_sigkill_sent":false,"group_sigterm_sent":false,"pgid":2804,"pid":2806,"ppid":2740,"prestop":null,"previously_tracked":false,"returncode":0,"state":"Z","wait_code":1,"wait_status":0},"stage":"teardown","state":"OBSERVE"},{"adopted_exit_codes":[0],"adopted_previously_tracked":0,"forced_kill_count":0,"group_kinds":[{},{}],"group_members":[{},{}],"own_children_absent":true,"owner_exit":[-15,0],"ports":{},"process_groups":["absent","absent"],"reaped_direct_adopted":1,"reaped_exit_codes":[0,0],"reaped_owned_descendants":2,"stage":"teardown","state":"OBSERVE","unscoped_adopted":{},"unscoped_kinds":{}},{"forced_kill_count":0,"groups":2,"owner_exit":[-15,0],"ports_empty":true,"stage":"teardown","state":"PASS"}]''')

class V3Tests(unittest.TestCase):
    def test_exact_observed_natural_reap(self):
        P.verify_v3_drain(copy.deepcopy(DRAIN),lambda row: row["returncode"]==0 and row["stderr"]["bytes"]==0)
    def test_unsafe_or_reordered_rows_rejected(self):
        mutations=(
            lambda d:d.pop(4),
            lambda d:d.insert(4,copy.deepcopy(d[4])),
            lambda d:d.__setitem__(slice(4,6),list(reversed(d[4:6]))),
            lambda d:d[4]["reaped_child"].update(group_sigkill_sent=True),
            lambda d:d[4]["reaped_child"].update(returncode=-9),
            lambda d:d[4]["reaped_child"].update(wait_status=False),
            lambda d:d[4]["reaped_child"].update(pid=9999),
            lambda d:d[5]["natural_adopted_child"].update(pgid=9999),
            lambda d:d[6]["reaped_child"].update(previously_tracked=True),
            lambda d:d[6]["reaped_child"].update(group_sigterm_sent=True),
            lambda d:d[7].update(emulator_grace_reason="timeout"),
            lambda d:d[10]["reaped_child"].update(comm_role="unverified"),
            lambda d:d[10]["reaped_child"].update(returncode=-9),
            lambda d:d[11].update(forced_kill_count=1),
            lambda d:d[11].update(adopted_exit_codes=[-9]),
            lambda d:d[11].update(own_children_absent=False),
            lambda d:d[12].update(ports_empty=False),
        )
        for mutate in mutations:
            d=copy.deepcopy(DRAIN);mutate(d)
            with self.assertRaises((ValueError,KeyError,IndexError)):
                # The caller's exact ordering/state cardinality gate is also enforced here.
                P.need(len(d)==13 and [r["state"] for r in d]==["START"]+["OBSERVE"]*11+["PASS"],"V3 row count/state")
                P.verify_v3_drain(d,lambda row:row["returncode"]==0 and row["stderr"]["bytes"]==0)
    @unittest.skipUnless(os.getenv("NSH_ACTUAL_V3_NATIVE") and os.getenv("NSH_ACTUAL_V3_PAIR"),"optional retained exact public logs")
    def test_full_retained_actual_prefixed_and_raw(self):
        root=Path(os.environ["NSH_ACTUAL_V3_NATIVE"]);pair_raw=Path(os.environ["NSH_ACTUAL_V3_PAIR"]).read_bytes()
        self.assertEqual(P.sha(pair_raw),"ab8fd44475e2aa6836a7d4dcd281ebdb56a326d200412909c2462de45783d7df")
        pair=P.parse(pair_raw);f=pair["fixture"]
        receipt=(root/"native-receipt.json").read_bytes();log=(root/"job-prefixed.log").read_bytes();raw=(root/"job-direct-api.log").read_bytes()
        self.assertEqual((len(raw),P.sha(raw)),(612347,"aa9f69bb6b4c90dd1cb005cc15d52cc9e5ee0a662796493eef4a3bd5bc7d942f"))
        api={f'actions/runs/{f["run"]}':P.parse((root/"run.json").read_bytes()),f'actions/jobs/{f["job"]}':P.parse((root/"job.json").read_bytes()),f'commits/{f["recipe"]}':P.parse((root/"commit.json").read_bytes())}
        self.assertEqual(P.verify_fixture(pair,receipt,log,api.__getitem__,lambda run,job:(log,raw)),P.parse(receipt))
        lines=log.splitlines(keepends=True);indices=[i for i,line in enumerate(lines) if b'Execute exact neutral APK native acceptance' in line and b'OWNER ' in line and b'"stage":"teardown"' in line]
        self.assertEqual(len(indices),13)
        for bad in (b"".join(lines[:indices[4]]+lines[indices[4]+1:]),log+lines[indices[6]],b"".join(lines[:indices[4]]+[lines[indices[5]],lines[indices[4]]]+lines[indices[5]+1:]),log.replace(b'"group_sigkill_sent":false',b'"group_sigkill_sent":true'),log.replace(b'"emulator_grace_reason":"group_absent"',b'"emulator_grace_reason":"timeout"')):
            with self.assertRaises((ValueError,KeyError)):P.verify_fixture_log(bad,pair,P.parse(receipt))
        wrong=copy.deepcopy(pair);wrong["fixture"]["job"]+=1
        with self.assertRaises(ValueError):P.verify_fixture_log(log,wrong,P.parse(receipt))
        with self.assertRaises(ValueError):P.corroborate_raw_job(log,raw.replace(b'"emulator_natural_grace":"absent"',b'"emulator_natural_grace":"unknown"'),api[f'actions/jobs/{f["job"]}'],v3=True)

if __name__=="__main__":unittest.main()
