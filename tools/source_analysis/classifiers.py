"""Mechanism classifiers and relevant-node accounting for Phase 2."""
from __future__ import annotations
import ast, re
from dataclasses import dataclass, asdict
from .snapshot import SourceSnapshot
from .ast_facts import extract_ast_facts

CLASSES=[
'direct_eval_exec_compile','dynamic_import','reflection_attribute_access','subprocess_execution','filesystem_mutation','network_access','serialization_deserialization','native_interface','code_generation','monkeypatching','global_mutable_state','environment_configuration','model_ticket_controlled_strings','unsafe_parsing','privilege_authority_boundary']

@dataclass(frozen=True)
class Occurrence:
    occurrence_id: str
    mechanism_class: str
    path: str
    node_id: str
    line: int|None
    expression: str
    evidence_basis: str

@dataclass(frozen=True)
class ClassificationResult:
    occurrences: tuple[Occurrence,...]
    counts_by_class: dict[str,int]
    relevant_nodes: int
    mechanism_associated_relevant_nodes: int
    evaluated_none_relevant_nodes: int
    unresolved_relevant_nodes: int
    unresolved: tuple[str,...]
    def to_dict(self): return asdict(self)

def _call_name(node):
    if not isinstance(node,ast.Call): return ''
    return ast.unparse(node.func)

def _classes_for(node):
    out=[]; expr=ast.unparse(node) if isinstance(node,(ast.Call,ast.Attribute,ast.Name,ast.Import,ast.ImportFrom,ast.Assign,ast.Global,ast.Nonlocal,ast.JoinedStr)) else ''
    low=expr.lower(); call=_call_name(node); cl=call.lower()
    if cl in ('eval','exec','compile','builtins.eval','builtins.exec','builtins.compile','__builtins__.eval','__builtins__.exec','__builtins__.compile'): out.append('direct_eval_exec_compile')
    if '__import__' in cl or 'import_module' in cl: out.append('dynamic_import')
    if re.search(r'(^|\.)(getattr|setattr|delattr|hasattr|vars|globals|locals)$',cl): out.append('reflection_attribute_access')
    if any(x in cl for x in ['subprocess.','os.system','os.popen','commands.']): out.append('subprocess_execution')
    if any(x in cl for x in ['os.remove','os.unlink','os.rename','shutil.','write_text','write_bytes','mkdir','rmdir']): out.append('filesystem_mutation')
    if isinstance(node,ast.Call) and cl=='open' and len(node.args)>1 and isinstance(node.args[1],ast.Constant) and any(m in str(node.args[1].value) for m in 'wax+'): out.append('filesystem_mutation')
    if isinstance(node,ast.Call) and any(x in cl for x in ['socket.','requests.','httpx.','urllib.request','http.client']): out.append('network_access')
    if any(x in cl for x in ['pickle.','marshal.','shelve.','yaml.load','yaml.unsafe_load']): out.append('serialization_deserialization')
    if isinstance(node,ast.Call) and any(x in cl for x in ['ctypes','cffi']): out.append('native_interface')
    if cl in ('compile','builtins.compile','__builtins__.compile') or 'jinja' in low or 'template(' in cl: out.append('code_generation')
    if isinstance(node,ast.Assign) and any(isinstance(t,ast.Attribute) and not (isinstance(t.value,ast.Name) and t.value.id=='self') for t in node.targets): out.append('monkeypatching')
    if isinstance(node,(ast.Global,ast.Nonlocal)): out.append('global_mutable_state')
    if isinstance(node,ast.Call) and any(x in cl for x in ['os.getenv','getenv','environ.get']): out.append('environment_configuration')
    if isinstance(node,ast.JoinedStr) and any(isinstance(v,ast.FormattedValue) and re.search(r'ticket|model|prompt|response',ast.unparse(v).lower()) for v in node.values): out.append('model_ticket_controlled_strings')
    if any(x in cl for x in ['yaml.load','yaml.unsafe_load','xml.etree','minidom.parse','sax.parse']): out.append('unsafe_parsing')
    if isinstance(node,ast.Call) and re.search(r'approve|approval|permission|authorize|escalat|send_ready|human_review',low): out.append('privilege_authority_boundary')
    return out,expr

def classify_mechanisms(snapshot: SourceSnapshot) -> ClassificationResult:
    facts=extract_ast_facts(snapshot); relevant_ids={n.node_id for n in facts.nodes if n.relevance=='relevant'}
    occurrences=[]; associated=set()
    for sf,data in zip(snapshot.files,snapshot.contents):
        try: tree=ast.parse(data.decode(),filename=sf.path)
        except SyntaxError: continue
        counter=0; stack=[tree]
        while stack:
            node=stack.pop(); counter+=1; node_id=f'{sf.path}#{counter}'
            classes,expr=_classes_for(node)
            for cls in classes:
                occurrences.append(Occurrence(f'{node_id}:{cls}',cls,sf.path,node_id,getattr(node,'lineno',None),expr[:240],'ast_classifier'))
                if node_id in relevant_ids: associated.add(node_id)
            for child in reversed(list(ast.iter_child_nodes(node))): stack.append(child)
    counts={c:sum(o.mechanism_class==c for o in occurrences) for c in CLASSES}
    unresolved=facts.unresolved
    unresolved_relevant=facts.unrecognized_nodes
    evaluated_none=facts.relevant_nodes-len(associated)-unresolved_relevant
    return ClassificationResult(tuple(occurrences),counts,facts.relevant_nodes,len(associated),evaluated_none,unresolved_relevant,unresolved)
