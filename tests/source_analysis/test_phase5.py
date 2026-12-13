import json,unittest
from pathlib import Path
class Phase5Tests(unittest.TestCase):
    def test_worksheet_and_validation_map_present(self):
        root=Path(__file__).resolve().parents[2]
        worksheet_path=root/'governance/unified-analysis-analyst-worksheet.md'
        validation_map=root/'governance/source-analysis-validation-map.json'
        if not worksheet_path.exists() or not validation_map.exists(): self.skipTest('governance artifacts scheduled for Commit 2')
        worksheet=worksheet_path.read_text()
        self.assertIn('pending',worksheet.lower())
        data=json.loads(validation_map.read_text())
        self.assertEqual(data['version'],1)
        self.assertTrue(data['mappings'])

import os,sys,tempfile,hashlib,subprocess
sys.path.insert(0,str(Path(__file__).resolve().parents[2]/'tools'))
from source_analysis import create_snapshot,security_policy,evidence_bundle,render_report
from source_analysis import check_provenance
from source_analysis.check_provenance import main as check_main
class CorrectionTests(unittest.TestCase):
    def snap(self,text):
        d=tempfile.TemporaryDirectory();root=Path(d.name);(root/'bot_engine').mkdir();(root/'bot_engine/routing_policy.py').write_text(text);self.addCleanup(d.cleanup);return root,create_snapshot(root,['bot_engine/routing_policy.py'])
    def test_security_syntax_unresolved_preserved_in_report(self):
        root,s=self.snap('def broken(:\n');self.assertEqual(security_policy(s).status,'inventory_unresolved');self.assertIn('inventory_unresolved',render_report(evidence_bundle(s)))
    def test_security_clean_complete(self):
        root,s=self.snap('x=1\n');self.assertEqual(security_policy(s).status,'inventory_complete')
    def git(self,root,*args):
        subprocess.run(['git','-C',str(root),*args],check=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
    def git_out(self,root,*args):
        return subprocess.check_output(['git','-C',str(root),*args],text=True).strip()
    def manifest(self,root,text,sha=None,tree=None,commit=None):
        self.git(root,'init');self.git(root,'config','user.email','test@example.com');self.git(root,'config','user.name','Test');self.git(root,'add','.');self.git(root,'commit','-m','baseline')
        baseline=commit or self.git_out(root,'rev-parse','HEAD');baseline_tree=tree or self.git_out(root,'rev-parse','HEAD^{tree}')
        manifest={'candidate_commit':baseline,'candidate_tree':baseline_tree,'files':{'bot_engine/routing_policy.py':sha or hashlib.sha256(text.encode()).hexdigest()}}
        p=root/'baseline.json';p.write_text(json.dumps(manifest));self.git(root,'add','baseline.json');self.git(root,'commit','-m','manifest');return p
    def args(self,root,m):
        return ['--root',str(root),'--baseline-manifest',str(m)]
    def test_baseline_match_mismatch_dynamic(self):
        root,s=self.snap('x=1\n');m=self.manifest(root,'x=1\n');self.assertEqual(check_main(self.args(root,m)),0)
        root,s=self.snap('x=1\n');m=self.manifest(root,'x=1\n','0'*64);self.assertEqual(check_main(self.args(root,m)),1)
        root,s=self.snap('eval("1")\n');m=self.manifest(root,'eval("1")\n');self.assertEqual(check_main(self.args(root,m)),1)
    def test_git_identity_failures_and_integration_head(self):
        root,s=self.snap('x=1\n');m=self.manifest(root,'x=1\n',commit='0'*40);self.assertEqual(check_main(self.args(root,m)),1)
        root,s=self.snap('x=1\n');m=self.manifest(root,'x=1\n',tree='0'*40);self.assertEqual(check_main(self.args(root,m)),1)
        root,s=self.snap('x=1\n');m=self.manifest(root,'x=1\n');(root/'integration.txt').write_text('integration\n');self.git(root,'add','integration.txt');self.git(root,'commit','-m','integration');self.assertEqual(check_main(self.args(root,m)),0);(root/'dirty.txt').write_text('dirty\n');self.assertEqual(check_main(self.args(root,m)),1)
    def test_manifest_hash_checked_against_baseline_blob_not_current(self):
        root,s=self.snap('x=1\n');m=self.manifest(root,'x=2\n');(root/'bot_engine/routing_policy.py').write_text('x=2\n');self.git(root,'add','.');self.git(root,'commit','-m','current');self.assertEqual(check_main(self.args(root,m)),1)
    def test_crlf_working_tree_uses_git_blob_bytes(self):
        root,s=self.snap('x=1\n');m=self.manifest(root,'x=1\n');(root/'bot_engine/routing_policy.py').unlink();subprocess.run(['git','-C',str(root),'-c','core.autocrlf=true','checkout','--','bot_engine/routing_policy.py'],check=True);self.assertEqual((root/'bot_engine/routing_policy.py').read_bytes(),b'x=1\r\n')
        old={k:os.environ.get(k) for k in ('GIT_CONFIG_COUNT','GIT_CONFIG_KEY_0','GIT_CONFIG_VALUE_0')}
        os.environ.update({'GIT_CONFIG_COUNT':'1','GIT_CONFIG_KEY_0':'core.autocrlf','GIT_CONFIG_VALUE_0':'true'})
        try:self.assertEqual(check_main(self.args(root,m)),0)
        finally:
            for k,v in old.items():
                if v is None:os.environ.pop(k,None)
                else:os.environ[k]=v
    def test_head_change_during_check_fails_closed(self):
        root,s=self.snap('x=1\n');m=self.manifest(root,'x=1\n');original=check_provenance._git;calls={'head':0}
        def changing_git(root_arg,*args):
            if args==('rev-parse','HEAD'):
                calls['head']+=1
                if calls['head']>1:return 0,b'0'*40,''
            return original(root_arg,*args)
        check_provenance._git=changing_git
        try:self.assertEqual(check_main(self.args(root,m)),1)
        finally:check_provenance._git=original
    def test_non_default_scope(self):
        root,s=self.snap('x=1\n');(root/'bot_engine/helper.py').write_text('y=2\n');self.git(root,'init');self.git(root,'config','user.email','test@example.com');self.git(root,'config','user.name','Test');self.git(root,'add','.');self.git(root,'commit','-m','baseline');manifest={'candidate_commit':self.git_out(root,'rev-parse','HEAD'),'candidate_tree':self.git_out(root,'rev-parse','HEAD^{tree}'),'files':{'bot_engine/helper.py':hashlib.sha256(b'y=2\n').hexdigest()}};m=root/'baseline.json';m.write_text(json.dumps(manifest));self.git(root,'add','baseline.json');self.git(root,'commit','-m','manifest');self.assertEqual(check_main(self.args(root,m)+['--scope','bot_engine/helper.py']),0)
    def test_provenance_syntax_unresolved_report(self):
        root,s=self.snap('def broken(:\n');bundle=evidence_bundle(s,{'bot_engine/routing_policy.py':s.files[0].sha256});self.assertEqual(bundle['provenance']['status'],'unresolved');self.assertIn('unresolved',render_report(bundle))
