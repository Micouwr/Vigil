import sys, tempfile, unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[2]/'tools'))
from source_analysis import create_snapshot, extract_ast_facts, SnapshotError

class Phase1Tests(unittest.TestCase):
    def make(self, files):
        d=tempfile.TemporaryDirectory(); root=Path(d.name)
        for p,t in files.items():
            f=root/p; f.parent.mkdir(parents=True,exist_ok=True); f.write_text(t)
        self.addCleanup(d.cleanup); return root
    def test_snapshot_identity_and_ast_reconciliation(self):
        root=self.make({'a.py':'import os\nx=os.getcwd()\n','pkg/b.py':'async def f():\n    return [i async for i in y]\n'})
        s=create_snapshot(root,['a.py','pkg/b.py'])
        f=extract_ast_facts(s)
        self.assertEqual(f.total_nodes,f.relevant_nodes+f.non_relevant_nodes+f.unrecognized_nodes)
        self.assertGreater(f.relevant_nodes,0); self.assertEqual(f.unresolved,())
        self.assertEqual(len(s.snapshot_id),64)
    def test_duplicate_and_collision_refused(self):
        root=self.make({'A.py':'x=1\n','a.py':'x=2\n'})
        with self.assertRaises(SnapshotError): create_snapshot(root,['A.py','A.py'])
        with self.assertRaises(SnapshotError): create_snapshot(root,['A.py','a.py'])
    def test_symlink_refused(self):
        root=self.make({'a.py':'x=1\n'})
        try: (root/'link.py').symlink_to(root/'a.py')
        except OSError: self.skipTest('symlink unavailable')
        with self.assertRaises(SnapshotError): create_snapshot(root,['link.py'])
    def test_hash_mismatch_refused(self):
        root=self.make({'a.py':'x=1\n'})
        with self.assertRaises(SnapshotError): create_snapshot(root,['a.py'],expected_sha256={'a.py':'0'*64})
    def test_dirty_candidate_refused(self):
        root=self.make({'a.py':'x=1\n'})
        with self.assertRaises(SnapshotError): create_snapshot(root,['a.py'],candidate_revision='abc',working_tree_state='dirty')
    def test_unsafe_and_equivalent_paths_refused(self):
        root=self.make({'a.py':'x=1\n'})
        for paths in [['../a.py'],['/a.py'],['./a.py','a.py'],['pkg/../a.py','a.py']]:
            with self.assertRaises(SnapshotError): create_snapshot(root,paths)
    def test_parent_symlink_refused(self):
        root=self.make({'real/a.py':'x=1\n'})
        try: (root/'link').symlink_to(root/'real',target_is_directory=True)
        except OSError: self.skipTest('symlink unavailable')
        with self.assertRaises(SnapshotError): create_snapshot(root,['link/a.py'])
    def test_root_symlink_refused(self):
        root=self.make({'a.py':'x=1\n'})
        link=root.parent/(root.name+'-link')
        try: link.symlink_to(root,target_is_directory=True)
        except OSError: self.skipTest('symlink unavailable')
        self.addCleanup(lambda: link.unlink(missing_ok=True))
        with self.assertRaises(SnapshotError): create_snapshot(link,['a.py'])
    def test_candidate_identity_required_and_blob_verified(self):
        root=self.make({'a.py':'x=1\n'})
        with self.assertRaises(SnapshotError):
            create_snapshot(root,['a.py'],candidate_revision='abc',working_tree_state='clean')
        import hashlib
        data=(root/'a.py').read_bytes(); blob=hashlib.sha1(b'blob '+str(len(data)).encode()+b'\0'+data).hexdigest()
        s=create_snapshot(root,['a.py'],candidate_revision='abc',git_tree_id='tree123',git_object_hash_algorithm='sha1',working_tree_state='clean',git_blob_ids={'a.py':blob})
        self.assertEqual(s.git_tree_id,'tree123')
        with self.assertRaises(SnapshotError):
            create_snapshot(root,['a.py'],candidate_revision='abc',git_tree_id='tree123',git_object_hash_algorithm='sha1',working_tree_state='clean',git_blob_ids={'a.py':'0'*40})
    def test_decorator_default_scope_is_enclosing(self):
        root=self.make({'a.py':'@decorator\ndef f(x=default):\n    return x\n'})
        facts=extract_ast_facts(create_snapshot(root,['a.py']))
        names=[n for n in facts.nodes if n.node_type=='Name']
        scopes={n.scope_id for n in names}
        self.assertIn('module',scopes)
        self.assertTrue(any(s!='module' for s in scopes))
    def test_syntax_error_unresolved(self):
        root=self.make({'a.py':'def broken(:\n'})
        f=extract_ast_facts(create_snapshot(root,['a.py']))
        self.assertTrue(f.unresolved)
if __name__=='__main__': unittest.main()
