import sys,tempfile,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[2]/'tools'))
from source_analysis import create_snapshot,compare_provenance,existing_detector_scope
class Phase4Tests(unittest.TestCase):
    def snap(self,routing='x=1\n',router='y=2\n'):
        d=tempfile.TemporaryDirectory();root=Path(d.name);(root/'bot_engine').mkdir();(root/'bot_engine/routing_policy.py').write_text(routing);(root/'bot_engine/router.py').write_text(router);self.addCleanup(d.cleanup);return create_snapshot(root,['bot_engine/routing_policy.py','bot_engine/router.py'])
    def test_scope_equivalence(self):
        s=self.snap();r=compare_provenance(s,{'bot_engine/routing_policy.py':s.files[0].sha256})
        self.assertEqual(r.existing_scope,('bot_engine/routing_policy.py',));self.assertEqual(r.unified_status,'verified_clean');self.assertEqual(r.equivalence,'equivalent_scope')
    def test_router_change_not_provenance_scope(self):
        s=self.snap(router='y=999\n');r=compare_provenance(s,{'bot_engine/routing_policy.py':s.files[0].sha256});self.assertEqual(r.unified_status,'verified_clean')
    def test_multifile_absolute_import_scope(self):
        d=tempfile.TemporaryDirectory();root=Path(d.name);(root/'bot_engine').mkdir();(root/'bot_engine/routing_policy.py').write_text('import bot_engine.helper\nx=1\n');(root/'bot_engine/helper.py').write_text('y=2\n');self.addCleanup(d.cleanup)
        s=create_snapshot(root,['bot_engine/routing_policy.py','bot_engine/helper.py']);r=compare_provenance(s,{f.path:f.sha256 for f in s.files})
        self.assertEqual(set(r.existing_scope),{'bot_engine/routing_policy.py','bot_engine/helper.py'});self.assertEqual(set(r.unified_scope),set(r.existing_scope));self.assertEqual(r.equivalence,'equivalent_scope')
    def test_multifile_relative_import_scope(self):
        d=tempfile.TemporaryDirectory();root=Path(d.name);(root/'bot_engine').mkdir();(root/'bot_engine/routing_policy.py').write_text('from .helper import y\nx=y\n');(root/'bot_engine/helper.py').write_text('y=2\n');self.addCleanup(d.cleanup)
        s=create_snapshot(root,['bot_engine/routing_policy.py','bot_engine/helper.py']);r=compare_provenance(s,{f.path:f.sha256 for f in s.files})
        self.assertEqual(set(r.existing_scope),{'bot_engine/routing_policy.py','bot_engine/helper.py'});self.assertEqual(set(r.unified_scope),set(r.existing_scope))
    def test_lim006_dynamic_mechanisms_unresolved(self):
        for expr in ['eval("1")','exec("x=1")','__import__("os")','importlib.import_module("os")']:
            s=self.snap(routing=f'import importlib\nx={expr}\n');r=compare_provenance(s,{'bot_engine/routing_policy.py':s.files[0].sha256})
            self.assertEqual(r.unified_status,'unresolved',expr);self.assertTrue(r.existing_unresolved,expr);self.assertEqual(r.equivalence,'equivalent_unresolved_handling',expr)
    def test_dynamic_unresolved_equivalence(self):
        s=self.snap(routing='x=eval("1")\n');r=compare_provenance(s,{'bot_engine/routing_policy.py':s.files[0].sha256})
        self.assertTrue(r.existing_unresolved);self.assertEqual(r.equivalence,'equivalent_unresolved_handling');self.assertFalse(r.divergences)

    def test_genuine_scope_divergence_detected(self):
        from unittest.mock import patch
        import source_analysis.differential as diff
        s=self.snap()
        with patch.object(diff,'unified_detector_scope',return_value=('bot_engine/router.py',)):
            r=diff.compare_provenance(s,{'bot_engine/routing_policy.py':s.files[0].sha256})
        self.assertEqual(r.equivalence,'divergent_scope');self.assertTrue(r.divergences)

if __name__=='__main__':unittest.main()
