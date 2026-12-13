"""Differential provenance comparison: existing detector scope vs unified policy."""
from __future__ import annotations
import ast
from dataclasses import dataclass,asdict
from .snapshot import SourceSnapshot
from .policies import provenance_policy
from .bindings import build_binding_graph

@dataclass(frozen=True)
class DifferentialResult:
    existing_scope:tuple[str,...]
    existing_unresolved:tuple[str,...]
    unified_scope:tuple[str,...]
    unified_status:str
    equivalence:str
    divergences:tuple[str,...]
    def to_dict(self): return asdict(self)

def existing_detector_scope(snapshot:SourceSnapshot,entry='bot_engine/routing_policy.py'):
    files={f.path:data for f,data in zip(snapshot.files,snapshot.contents)}
    modules={p[:-3].replace('/','.') :p for p in files if p.endswith('.py')}
    scope=set(); unresolved=[]; queue=[entry]
    while queue:
        rel=queue.pop(0)
        if rel in scope: continue
        if rel not in files: unresolved.append(f'missing:{rel}'); continue
        scope.add(rel)
        try: tree=ast.parse(files[rel].decode())
        except SyntaxError: unresolved.append(f'syntax:{rel}'); continue
        for node in ast.walk(tree):
            if isinstance(node,ast.Import):
                for a in node.names:
                    if a.name in modules: queue.append(modules[a.name])
            elif isinstance(node,ast.ImportFrom):
                mod=node.module or ''
                if mod in modules: queue.append(modules[mod])
                elif node.level:
                    pkg=rel.rsplit('/',1)[0].replace('/','.')
                    cand=f'{pkg}.{mod}' if mod else pkg
                    if cand in modules: queue.append(modules[cand])
            elif isinstance(node,ast.Call):
                name=ast.unparse(node.func)
                if name in ('eval','exec','__import__','importlib.import_module'):
                    unresolved.append(f'dynamic:{rel}:{getattr(node,"lineno",None)}:{name}')
    return tuple(sorted(scope)),tuple(sorted(set(unresolved)))

def unified_detector_scope(snapshot,entry='bot_engine/routing_policy.py'):
    graph=build_binding_graph(snapshot); scope={entry}; queue=[entry]
    modules={f.path[:-3].replace('/','.') :f.path for f in snapshot.files if f.path.endswith('.py')}
    while queue:
        rel=queue.pop(0)
        for b in graph.bindings:
            if b.path==rel and b.kind in ('import','from_import') and b.state=='resolved_cross_file':
                target=b.target.rsplit('.',1)[0] if b.kind=='from_import' else b.target
                if target not in modules:
                    pkg=rel.rsplit('/',1)[0].replace('/','.')
                    target=pkg+'.'+target.lstrip('.')
                path=modules.get(target)
                if path and path not in scope: scope.add(path);queue.append(path)
    return tuple(sorted(scope))

def compare_provenance(snapshot,expected_sha256=None,entry="bot_engine/routing_policy.py"):
    existing,unresolved=existing_detector_scope(snapshot,entry)
    unified_scope=unified_detector_scope(snapshot,entry)
    unified=provenance_policy(snapshot,expected_sha256,scope_paths=unified_scope)
    divergences=[]
    if unresolved and unified.status!='unresolved': divergences.append('Existing detector reports unresolved dynamic scope; unified provenance does not.')
    equivalence='equivalent_scope' if not unresolved and existing==unified_scope else 'equivalent_unresolved_handling' if unresolved and unified.status=='unresolved' and existing==unified_scope else 'divergent_unresolved_handling' if unresolved else 'divergent_scope'
    if existing!=unified_scope: divergences.append(f'Scope divergence existing={existing} unified={unified_scope}')
    return DifferentialResult(existing,unresolved,unified_scope,unified.status,equivalence,tuple(divergences))
