"""AST fact extraction and reconciliation for Phase 1."""
from __future__ import annotations
import ast, sys
from dataclasses import dataclass, asdict
from .snapshot import SourceSnapshot

RELEVANT={'Call','Import','ImportFrom','Attribute','Name','Assign','AnnAssign','AugAssign','FunctionDef','AsyncFunctionDef','ClassDef','Lambda','Subscript','Starred','keyword','comprehension','Global','Nonlocal','Delete','Raise','Try','With','AsyncWith','Await','Yield','YieldFrom'}
KNOWN=set(dir(ast))

@dataclass(frozen=True)
class AstNodeFact:
    node_id: str
    path: str
    node_type: str
    line: int|None
    column: int|None
    parent_id: str|None
    scope_id: str
    relevance: str
    reason: str

@dataclass(frozen=True)
class AstFacts:
    python_version: str
    nodes: tuple[AstNodeFact,...]
    total_nodes: int
    relevant_nodes: int
    non_relevant_nodes: int
    unrecognized_nodes: int
    unresolved: tuple[str,...]
    def to_dict(self): return asdict(self)

def extract_ast_facts(snapshot: SourceSnapshot) -> AstFacts:
    nodes=[]; unresolved=[]
    for source_file,data in zip(snapshot.files,snapshot.contents):
        try:
            tree=ast.parse(data.decode('utf-8'), filename=source_file.path)
        except SyntaxError as e:
            unresolved.append(f'{source_file.path}: syntax error line {e.lineno}: {e.msg}')
            continue
        counter=0
        stack=[(tree,None,'module')]
        while stack:
            node,parent,scope=stack.pop()
            counter+=1
            node_id=f'{source_file.path}#{counter}'
            node_type=type(node).__name__
            if node_type not in KNOWN:
                relevance='unrecognized'; reason='unknown AST node type'; unresolved.append(f'{node_id}: unrecognized {node_type}')
            elif node_type in RELEVANT:
                relevance='relevant'; reason='mechanism or binding relevant construct'
            else:
                relevance='non_relevant'; reason='structural or literal construct'
            nodes.append(AstNodeFact(node_id,source_file.path,node_type,getattr(node,'lineno',None),getattr(node,'col_offset',None),parent,scope,relevance,reason))
            children=list(ast.iter_child_nodes(node))
            for child in reversed(children):
                child_scope=scope
                if isinstance(node,(ast.FunctionDef,ast.AsyncFunctionDef)):
                    # Decorators, defaults, annotations execute in enclosing scope; body in function scope.
                    if child in node.body:
                        child_scope=node_id
                elif isinstance(node,ast.ClassDef):
                    if child in node.body:
                        child_scope=node_id
                elif isinstance(node,ast.Lambda):
                    if child is node.body:
                        child_scope=node_id
                stack.append((child,node_id,child_scope))
    relevant=sum(n.relevance=='relevant' for n in nodes)
    non=sum(n.relevance=='non_relevant' for n in nodes)
    unrec=sum(n.relevance=='unrecognized' for n in nodes)
    if len(nodes)!=relevant+non+unrec:
        unresolved.append('AST reconciliation mismatch')
    return AstFacts(sys.version,tuple(nodes),len(nodes),relevant,non,unrec,tuple(unresolved))
