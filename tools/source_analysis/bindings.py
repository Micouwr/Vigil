"""Binding graph facts for Phase 2."""
from __future__ import annotations
import ast, sys, builtins
from dataclasses import dataclass, asdict
from .snapshot import SourceSnapshot

@dataclass(frozen=True)
class BindingFact:
    binding_id: str
    path: str
    scope_id: str
    name: str
    kind: str
    target: str
    state: str
    line: int|None

@dataclass(frozen=True)
class ReferenceFact:
    path: str
    scope_id: str
    name: str
    line: int|None
    state: str
    binding_id: str|None
    candidate_binding_ids: tuple[str,...]=()

@dataclass(frozen=True)
class BindingGraph:
    bindings: tuple[BindingFact,...]
    references: tuple[ReferenceFact,...]
    unresolved: tuple[str,...]
    def to_dict(self): return asdict(self)

def _target_name(node):
    if isinstance(node,ast.Name): return node.id
    if isinstance(node,(ast.Tuple,ast.List)): return ','.join(_target_name(e) for e in node.elts)
    if isinstance(node,ast.Attribute): return ast.unparse(node)
    return ast.unparse(node)

def build_binding_graph(snapshot: SourceSnapshot) -> BindingGraph:
    bindings=[]; references=[]; unresolved=[]; scope_parents={}; scope_kinds={}; modules={f.path[:-3].replace('/','.') for f in snapshot.files if f.path.endswith('.py')}
    for sf,data in zip(snapshot.files,snapshot.contents):
        try: tree=ast.parse(data.decode(),filename=sf.path)
        except SyntaxError as e:
            unresolved.append(f'{sf.path}: syntax error {e.lineno}'); continue
        counter=0; stack=[(tree,'module',None)]; scope_parents[(sf.path,'module')]=None; scope_kinds[(sf.path,'module')]='module'
        while stack:
            node,scope,scope_override=stack.pop(); scope=scope_override or scope; counter+=1; node_id=f'{sf.path}#{counter}'
            if isinstance(node,ast.Import):
                for a in node.names:
                    name=a.asname or a.name.split('.')[0]
                    state='resolved_cross_file' if a.name in modules or any(m.startswith(a.name+'.') for m in modules) else ('resolved_external_known' if a.name.split('.')[0] in sys.stdlib_module_names else 'external_unknown')
                    bindings.append(BindingFact(f'{node_id}:{name}',sf.path,scope,name,'import',a.name,state,node.lineno))
            elif isinstance(node,ast.ImportFrom):
                mod=node.module or ''
                for a in node.names:
                    name=a.asname or a.name
                    state='resolved_cross_file' if (node.level and any(m.endswith('.'+mod) or m==mod for m in modules)) or mod in modules else ('resolved_external_known' if mod.split('.')[0] in sys.stdlib_module_names else 'external_unknown')
                    bindings.append(BindingFact(f'{node_id}:{name}',sf.path,scope,name,'from_import',f'{mod}.{a.name}',state,node.lineno))
            elif isinstance(node,(ast.FunctionDef,ast.AsyncFunctionDef,ast.ClassDef)):
                bindings.append(BindingFact(f'{node_id}:{node.name}',sf.path,scope,node.name,type(node).__name__,node.name,'resolved_local',node.lineno))
            elif isinstance(node,(ast.Assign,ast.AnnAssign,ast.AugAssign)):
                targets=node.targets if isinstance(node,ast.Assign) else [node.target]
                value=getattr(node,'value',None)
                target=ast.unparse(value) if value else ''
                kind='alias' if isinstance(value,(ast.Name,ast.Attribute)) else 'assignment'
                state='resolved_local' if kind=='alias' else 'not_applicable'
                def emit_targets(tt):
                    if isinstance(tt,(ast.Tuple,ast.List)):
                        for e in tt.elts: emit_targets(e)
                    else:
                        name=_target_name(tt)
                        bindings.append(BindingFact(f'{node_id}:{name}',sf.path,scope,name,kind,target,state,node.lineno))
                for t in targets: emit_targets(t)
            if isinstance(node,(ast.ListComp,ast.SetComp,ast.DictComp,ast.GeneratorExp)) and node.generators:
                node.generators[0]._first_iter_scope=scope
            extra=[]
            if isinstance(node,(ast.For,ast.AsyncFor)): extra=[node.target]
            elif isinstance(node,(ast.With,ast.AsyncWith)): extra=[i.optional_vars for i in node.items if i.optional_vars]
            elif isinstance(node,ast.ExceptHandler) and node.name: extra=[ast.Name(id=node.name,ctx=ast.Store())]
            elif isinstance(node,ast.NamedExpr): extra=[node.target]
            elif isinstance(node,ast.comprehension): extra=[node.target]
            for tt in extra:
                def emit_extra(x):
                    if isinstance(x,(ast.Tuple,ast.List)):
                        for e in x.elts: emit_extra(e)
                    elif isinstance(x,ast.Name):
                        bindings.append(BindingFact(f'{node_id}:{x.id}',sf.path,scope,x.id,type(node).__name__,'','resolved_local',getattr(node,'lineno',None)))
                emit_extra(tt)
            if isinstance(node,(ast.FunctionDef,ast.AsyncFunctionDef,ast.Lambda)):
                args=node.args
                for a in list(args.posonlyargs)+list(args.args)+list(args.kwonlyargs)+([args.vararg] if args.vararg else [])+([args.kwarg] if args.kwarg else []):
                    bindings.append(BindingFact(f'{node_id}:param:{a.arg}',sf.path,node_id,a.arg,'parameter','','resolved_local',getattr(node,'lineno',None)))
            if isinstance(node,ast.Name) and isinstance(node.ctx,ast.Load):
                references.append(ReferenceFact(sf.path,scope,node.id,node.lineno,'pending',None))
            for child in reversed(list(ast.iter_child_nodes(node))):
                child_scope=node_id if isinstance(node,(ast.FunctionDef,ast.AsyncFunctionDef,ast.ClassDef,ast.Lambda)) and child in getattr(node,'body',[]) else scope
                if isinstance(node,ast.Lambda) and child is node.body: child_scope=node_id
                if isinstance(node,(ast.ListComp,ast.SetComp,ast.DictComp,ast.GeneratorExp)):
                    # First iterable evaluates enclosing; rest comprehension scope.
                    child_scope=scope if node.generators and child is node.generators[0].iter else node_id
                parent_scope=scope
                if child_scope!=scope and isinstance(node,(ast.FunctionDef,ast.AsyncFunctionDef,ast.Lambda)) and scope_kinds.get((sf.path,scope))=='class':
                    parent_scope=scope_parents.get((sf.path,scope))
                if child_scope!=scope:
                    scope_kinds.setdefault((sf.path,child_scope),'class' if isinstance(node,ast.ClassDef) else 'function' if isinstance(node,(ast.FunctionDef,ast.AsyncFunctionDef,ast.Lambda)) else 'comprehension')
                scope_parents.setdefault((sf.path,child_scope),parent_scope if child_scope!=scope else scope_parents.get((sf.path,scope))); child_override=None
                if isinstance(node,ast.comprehension) and child is node.iter:
                    # Determine first generator by parent scope kind: comprehension scope parent is enclosing; use override marker stored in scope_parents? first iter handled below via node flag
                    child_override=getattr(node,'_first_iter_scope',None)
                stack.append((child,child_scope,child_override))
    resolved_refs=[]
    for r in references:
        scopes=[]; cur=r.scope_id
        while cur and cur not in scopes:
            scopes.append(cur); cur=scope_parents.get((r.path,cur))
        if 'module' not in scopes: scopes.append('module')
        matches=[]
        for sc in scopes:
            matches=[b for b in bindings if b.path==r.path and b.name==r.name and b.scope_id==sc]
            if matches: break
        match=matches[0] if matches else None
        if len(matches)>1: resolved_refs.append(ReferenceFact(r.path,r.scope_id,r.name,r.line,'ambiguous_multiple_definitions',None,tuple(b.binding_id for b in matches)))
        elif match: resolved_refs.append(ReferenceFact(r.path,r.scope_id,r.name,r.line,'resolved_local' if match.scope_id!='module' else match.state,match.binding_id,(match.binding_id,)))
        elif hasattr(builtins,r.name) or r.name in ('__file__','__name__','__package__'): resolved_refs.append(ReferenceFact(r.path,r.scope_id,r.name,r.line,'resolved_builtin',None))
        else:
            resolved_refs.append(ReferenceFact(r.path,r.scope_id,r.name,r.line,'unresolved',None)); unresolved.append(f'{r.path}:{r.line} unresolved reference {r.name}')
    return BindingGraph(tuple(bindings),tuple(resolved_refs),tuple(sorted(set(unresolved))))
