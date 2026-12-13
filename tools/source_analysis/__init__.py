"""Unified source analysis core, Phase 1 external implementation."""
from .snapshot import create_snapshot, create_snapshot_from_bytes, SnapshotError, SourceSnapshot
from .ast_facts import extract_ast_facts, AstFacts
__all__=['create_snapshot','create_snapshot_from_bytes','SnapshotError','SourceSnapshot','extract_ast_facts','AstFacts']
from .bindings import build_binding_graph, BindingGraph
from .classifiers import classify_mechanisms, ClassificationResult, CLASSES
__all__ += ['build_binding_graph','BindingGraph','classify_mechanisms','ClassificationResult','CLASSES']
from .policies import provenance_policy,security_policy,evidence_bundle,render_report
__all__ += ['provenance_policy','security_policy','evidence_bundle','render_report']
from .differential import existing_detector_scope,unified_detector_scope,compare_provenance
__all__ += ['existing_detector_scope','unified_detector_scope','compare_provenance']
