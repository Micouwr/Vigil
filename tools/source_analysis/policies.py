"""Independent provenance/security policies and evidence generation."""
from __future__ import annotations
import ast,hashlib,json,uuid
from dataclasses import dataclass,asdict
from datetime import datetime,timezone
from .snapshot import SourceSnapshot
from .classifiers import classify_mechanisms

@dataclass(frozen=True)
class PolicyResult:
    result_id:str
    generated_at:str
    policy_id:str
    policy_version:str
    snapshot_id:str
    status:str
    denominator:dict
    findings:tuple[dict,...]
    limitations:tuple[str,...]
    def to_dict(self): return asdict(self)

def _meta(policy_id,version,snapshot):
    return str(uuid.uuid4()),datetime.now(timezone.utc).isoformat(),policy_id,version,snapshot.snapshot_id

def provenance_policy(snapshot:SourceSnapshot,expected_sha256:dict[str,str]|None=None,scope_paths:tuple[str,...]=('bot_engine/routing_policy.py',),version='1.0') -> PolicyResult:
    files={f.path:f for f in snapshot.files}; findings=[]; missing=[]
    for path in scope_paths:
        f=files.get(path)
        if not f: missing.append(path); continue
        expected=(expected_sha256 or {}).get(path)
        findings.append({'path':path,'sha256':f.sha256,'expected_sha256':expected,'match':None if expected is None else f.sha256==expected})
    dynamic=[]
    for path,data in zip([f.path for f in snapshot.files],snapshot.contents):
        if path not in scope_paths: continue
        try: tree=ast.parse(data.decode())
        except SyntaxError as e: dynamic.append({'path':path,'line':e.lineno,'mechanism':'syntax_error','message':e.msg}); continue
        for node in ast.walk(tree):
            if isinstance(node,ast.Call) and ast.unparse(node.func) in ('eval','exec','__import__','importlib.import_module','builtins.eval','builtins.exec','__builtins__.eval','__builtins__.exec'):
                dynamic.append({'path':path,'line':getattr(node,'lineno',None),'mechanism':ast.unparse(node.func)})
    if dynamic: findings.append({'dynamic_scope_mechanisms':dynamic})
    status='unresolved' if missing or dynamic else ('verified_clean' if findings and all(x['match'] for x in findings) else 'changed' if any(x['match'] is False for x in findings) else 'recorded')
    rid,ts,pid,ver,sid=_meta('provenance',version,snapshot)
    return PolicyResult(rid,ts,pid,ver,sid,status,{'scope_files':len(scope_paths),'present_files':len(findings),'missing_files':len(missing)},tuple(findings),('verified_clean means defined provenance scope unchanged, not whole application clean.','Tree identity externally retrieved; snapshot does not verify commit-to-tree relationship.'))

def security_policy(snapshot:SourceSnapshot,enabled_classes:set[str]|None=None,version='1.0') -> PolicyResult:
    result=classify_mechanisms(snapshot)
    occ=[o for o in result.occurrences if enabled_classes is None or o.mechanism_class in enabled_classes]
    counts={}
    for o in occ: counts[o.mechanism_class]=counts.get(o.mechanism_class,0)+1
    rid,ts,pid,ver,sid=_meta('security',version,snapshot)
    status='inventory_unresolved' if result.unresolved or result.unresolved_relevant_nodes else 'inventory_complete'
    return PolicyResult(rid,ts,pid,ver,sid,status,{'relevant_nodes':result.relevant_nodes,'complete_inventory_mechanism_associated_nodes':result.mechanism_associated_relevant_nodes,'complete_inventory_evaluated_none_nodes':result.evaluated_none_relevant_nodes,'unresolved':result.unresolved_relevant_nodes,'ast_unresolved':list(result.unresolved),'occurrences':len(occ),'complete_inventory_occurrences':len(result.occurrences),'complete_inventory_mechanism_associated':result.mechanism_associated_relevant_nodes,'filtered':enabled_classes is not None,'enabled_classes':sorted(enabled_classes) if enabled_classes is not None else None},tuple(asdict(o) for o in occ),('Occurrences are inventory candidates, not reachability/controllability dispositions.','Network classifier misses Gemini client/dynamic httpx.','Bounded lexical binding graph, not complete Python resolution.'))

def evidence_bundle(snapshot,expected_sha256=None,enabled_classes=None):
    return {'snapshot':snapshot.to_dict(),'provenance':provenance_policy(snapshot,expected_sha256).to_dict(),'security':security_policy(snapshot,enabled_classes).to_dict()}

def render_report(bundle:dict)->str:
    p=bundle['provenance'];s=bundle['security']
    return f"# Unified Analysis Evidence\n\nSnapshot: {bundle['snapshot']['snapshot_id']}\n\n## Provenance\nStatus: {p['status']}\nDenominator: {p['denominator']}\n\n## Security\nStatus: {s['status']}\nDenominator: {s['denominator']}\nOccurrences: {len(s['findings'])}\n\nLimitations:\n"+"\n".join('- '+x for x in p['limitations']+s['limitations'])+"\n"
