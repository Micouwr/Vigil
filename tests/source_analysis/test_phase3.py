import sys,tempfile,unittest,copy
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[2]/'tools'))
from source_analysis import create_snapshot,provenance_policy,security_policy,evidence_bundle,render_report

def strip_meta(d):
    d=copy.deepcopy(d);d.pop('result_id');d.pop('generated_at');return d
class Phase3Tests(unittest.TestCase):
    def snap(self,content='x=1\n'):
        d=tempfile.TemporaryDirectory();root=Path(d.name);(root/'bot_engine').mkdir();(root/'bot_engine/routing_policy.py').write_text(content);self.addCleanup(d.cleanup);return create_snapshot(root,['bot_engine/routing_policy.py'])
    def test_provenance_status(self):
        s=self.snap();h=s.files[0].sha256
        self.assertEqual(provenance_policy(s,{'bot_engine/routing_policy.py':h}).status,'verified_clean')
        self.assertEqual(provenance_policy(s,{'bot_engine/routing_policy.py':'0'*64}).status,'changed')
    def test_security_inventory(self):
        r=security_policy(self.snap('x=eval("1")\n'));self.assertEqual(r.status,'inventory_complete');self.assertGreater(len(r.findings),0)
    def test_policy_independence_mutations(self):
        s=self.snap('import subprocess\nsubprocess.run(["ls"])\n');h=s.files[0].sha256
        p1=provenance_policy(s,{'bot_engine/routing_policy.py':h});p2=provenance_policy(s,{'bot_engine/routing_policy.py':'0'*64})
        sec1=security_policy(s);sec2=security_policy(s)
        self.assertNotEqual(strip_meta(p1.to_dict()),strip_meta(p2.to_dict()));self.assertEqual(strip_meta(sec1.to_dict()),strip_meta(sec2.to_dict()))
        sec3=security_policy(s,enabled_classes=set())
        self.assertNotEqual(strip_meta(sec1.to_dict()),strip_meta(sec3.to_dict()))
        p3=provenance_policy(s,{'bot_engine/routing_policy.py':h});self.assertEqual(strip_meta(p1.to_dict()),strip_meta(p3.to_dict()))
        self.assertEqual(sec3.denominator['occurrences'],0);self.assertTrue(sec3.denominator['filtered']);self.assertGreater(sec3.denominator['complete_inventory_occurrences'],0)
        bundle1=evidence_bundle(s,{'bot_engine/routing_policy.py':h},enabled_classes=None)
        bundle2=evidence_bundle(s,{'bot_engine/routing_policy.py':h},enabled_classes=set())
        self.assertNotEqual(strip_meta(bundle1['security']),strip_meta(bundle2['security']))
        self.assertEqual(strip_meta(bundle1['provenance']),strip_meta(bundle2['provenance']))
    def test_report(self):
        text=render_report(evidence_bundle(self.snap()));self.assertIn('Provenance',text);self.assertIn('Security',text)
if __name__=='__main__':unittest.main()
