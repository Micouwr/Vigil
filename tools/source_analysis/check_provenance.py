"""Fail-closed provenance baseline check using actual Git identity."""
from __future__ import annotations
import argparse,hashlib,json,subprocess,sys
from pathlib import Path
from .snapshot import create_snapshot
from .ast_facts import extract_ast_facts
from .differential import compare_provenance

def _git(root,*args):
    r=subprocess.run(['git','-C',str(root),*args],stdout=subprocess.PIPE,stderr=subprocess.PIPE,check=False)
    return r.returncode,r.stdout,r.stderr.decode(errors='replace').strip()
def _fail(msg):
    print(json.dumps({'error':msg},sort_keys=True)); return 1

def main(argv=None):
    parser=argparse.ArgumentParser();parser.add_argument('--root',default='.');parser.add_argument('--scope',default='bot_engine/routing_policy.py');parser.add_argument('--baseline-manifest',required=True);args=parser.parse_args(argv)
    root=Path(args.root);manifest_bytes=Path(args.baseline_manifest).read_bytes();manifest=json.loads(manifest_bytes);expected=manifest.get('files') or {}
    if args.scope not in expected:return _fail('scope missing from baseline manifest')
    code,head,err=_git(root,'rev-parse','HEAD');code2,head_tree,err2=_git(root,'rev-parse','HEAD^{tree}')
    if code or code2:return _fail('cannot derive actual Git HEAD/tree')
    code,status,err=_git(root,'status','--porcelain')
    if code or status.strip():return _fail('working tree is dirty')
    baseline=manifest.get('candidate_commit');baseline_tree=manifest.get('candidate_tree')
    code,actual_tree,err=_git(root,'rev-parse',f'{baseline}^{{tree}}')
    if code:return _fail('baseline commit missing from repository')
    if actual_tree.decode().strip()!=baseline_tree:return _fail('baseline tree mismatch')
    for path,sha in expected.items():
        code,blob,err=_git(root,'show',f'{baseline}:{path}')
        if code:return _fail(f'baseline blob missing: {path}')
        if hashlib.sha256(blob).hexdigest()!=sha:return _fail(f'baseline blob hash mismatch: {path}')
    snapshot=create_snapshot(root,sorted(expected));facts=extract_ast_facts(snapshot);result=compare_provenance(snapshot,expected,entry=args.scope)
    print(json.dumps({'actual_head':head.decode().strip(),'actual_head_tree':head_tree.decode().strip(),'baseline_commit':baseline,'baseline_tree':baseline_tree,'manifest_sha256':hashlib.sha256(manifest_bytes).hexdigest(),'snapshot_id':snapshot.snapshot_id,'ast_unresolved':facts.unresolved,'differential':result.to_dict()},sort_keys=True))
    return 1 if facts.unresolved or result.unified_status!='verified_clean' or result.divergences else 0
if __name__=='__main__':sys.exit(main())
