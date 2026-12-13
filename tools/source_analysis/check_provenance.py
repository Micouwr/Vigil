"""Fail-closed provenance baseline check using actual Git identity."""
from __future__ import annotations
import argparse,hashlib,json,subprocess,sys
from pathlib import Path
from .snapshot import create_snapshot_from_bytes,SnapshotError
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
    code,head_bytes,err=_git(root,'rev-parse','HEAD')
    if code:return _fail('cannot derive actual Git HEAD')
    head=head_bytes.decode().strip();code2,head_tree,err2=_git(root,'rev-parse',f'{head}^{{tree}}')
    if code2:return _fail('cannot derive actual Git HEAD tree')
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
    code,object_format,err=_git(root,'rev-parse','--show-object-format')
    if code:return _fail('cannot derive Git object format')
    contents={};blob_ids={}
    for path in sorted(expected):
        code,blob,err=_git(root,'show',f'{head}:{path}')
        if code:return _fail(f'HEAD blob missing: {path}')
        code,blob_id,err=_git(root,'rev-parse',f'{head}:{path}')
        if code:return _fail(f'HEAD blob ID missing: {path}')
        blob_id=blob_id.decode().strip();code,tree_entry,err=_git(root,'ls-tree',head,'--',path)
        if code or not tree_entry.decode().strip().endswith('\t'+path) or blob_id not in tree_entry.decode():return _fail(f'HEAD blob not in captured tree: {path}')
        contents[path]=blob;blob_ids[path]=blob_id
    try:snapshot=create_snapshot_from_bytes(contents,candidate_revision=head,git_tree_id=head_tree.decode().strip(),git_object_hash_algorithm=object_format.decode().strip(),working_tree_state='clean',git_blob_ids=blob_ids)
    except SnapshotError as e:return _fail(str(e))
    code,head_after,err=_git(root,'rev-parse','HEAD');code2,status_after,err2=_git(root,'status','--porcelain')
    if code or code2 or head_after.decode().strip()!=head or status_after.strip():return _fail('repository state changed during provenance check')
    facts=extract_ast_facts(snapshot);result=compare_provenance(snapshot,expected,entry=args.scope)
    print(json.dumps({'actual_head':head,'actual_head_tree':head_tree.decode().strip(),'baseline_commit':baseline,'baseline_tree':baseline_tree,'manifest_sha256':hashlib.sha256(manifest_bytes).hexdigest(),'snapshot_id':snapshot.snapshot_id,'ast_unresolved':facts.unresolved,'differential':result.to_dict()},sort_keys=True))
    return 1 if facts.unresolved or result.unified_status!='verified_clean' or result.divergences else 0
if __name__=='__main__':sys.exit(main())
