import sys,tempfile,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[2]/'tools'))
from source_analysis import create_snapshot, build_binding_graph, classify_mechanisms

class Phase2Tests(unittest.TestCase):
    def snap(self,text):
        d=tempfile.TemporaryDirectory(); root=Path(d.name); (root/'a.py').write_text(text); self.addCleanup(d.cleanup); return create_snapshot(root,['a.py'])
    def test_bindings_import_alias_assignment(self):
        s=self.snap('import os as operating\nfrom collections import Counter\nx=operating.getcwd\ny=1\n')
        g=build_binding_graph(s); names={b.name:b for b in g.bindings}
        self.assertEqual(names['operating'].target,'os'); self.assertEqual(names['x'].kind,'alias'); self.assertIn('Counter',names)
    def test_classifier_positive_classes(self):
        s=self.snap('import subprocess, pickle, os\nx=eval("1")\ny=getattr(os,"getcwd")\nsubprocess.run(["ls"])\npickle.loads(b"x")\nz=os.environ.get("HOME")\n')
        r=classify_mechanisms(s)
        for c in ['direct_eval_exec_compile','reflection_attribute_access','subprocess_execution','serialization_deserialization','environment_configuration']:
            self.assertGreater(r.counts_by_class[c],0,c)
        self.assertEqual(r.relevant_nodes,r.mechanism_associated_relevant_nodes+r.evaluated_none_relevant_nodes+r.unresolved_relevant_nodes)
    def test_all_classifier_classes_positive(self):
        s=self.snap('import importlib, os, pickle, ctypes, yaml\nimport subprocess\nx=__import__("os")\ny=importlib.import_module("os")\nsubprocess.run(["ls"],shell=True)\nopen("x","w")\nimport socket\nsocket.socket()\nctypes.CDLL("x")\ncompile("1","<s>","eval")\nobj.attr=1\nglobal g\nz=os.getenv("HOME")\nw=f"Ticket: {ticket_text}"\nyaml.load("a: 1")\ngetattr(os,"getcwd")\npickle.loads(b"x")\napprove_request()\n')
        r=classify_mechanisms(s)
        for c,count in r.counts_by_class.items(): self.assertGreater(count,0,c)
    def test_binding_forms_and_references(self):
        s=self.snap('a,b=1,2\nfor item in []:\n    print(item)\nwith open("x") as fh:\n    print(fh)\ntry:\n    pass\nexcept ValueError as err:\n    print(err)\nif (n:=1):\n    print(n,a,b,missing_name)\n')
        g=build_binding_graph(s); names={b.name for b in g.bindings}
        self.assertTrue({'a','b','item','fh','err','n'}<=names)
        states={r.name:r.state for r in g.references}
        self.assertEqual(states['missing_name'],'unresolved'); self.assertNotEqual(states['item'],'unresolved')
    def test_comprehension_scope(self):
        s=self.snap('items=[x for x in range(3)]\nprint(x)\n')
        g=build_binding_graph(s); refs=[r for r in g.references if r.name=='x']
        self.assertTrue(any(r.state=='resolved_local' for r in refs)); self.assertTrue(any(r.state=='unresolved' for r in refs))
    def test_class_scope_not_visible_in_method(self):
        s=self.snap('class C:\n    value=1\n    def m(self):\n        return value\n')
        g=build_binding_graph(s); refs=[r for r in g.references if r.name=='value']
        self.assertEqual(refs[0].state,'unresolved')
    def test_first_iterable_enclosing_scope(self):
        s=self.snap('x=[1,2,3]\nresult=[x for x in x]\n')
        g=build_binding_graph(s); refs=[r for r in g.references if r.name=='x']
        self.assertTrue(any(r.scope_id=='module' and len(r.candidate_binding_ids)==1 for r in refs))
        self.assertTrue(any(r.scope_id!='module' for r in refs))
    def test_multiple_definitions_ambiguous(self):
        s=self.snap('status="pending"\nstatus="approved"\nprint(status)\n')
        g=build_binding_graph(s); ref=[r for r in g.references if r.name=='status'][0]
        self.assertEqual(ref.state,'ambiguous_multiple_definitions'); self.assertEqual(len(ref.candidate_binding_ids),2); self.assertIsNone(ref.binding_id)
    def test_parameter_shadows_module(self):
        s=self.snap('status="module"\ndef process(status):\n    print(status)\n')
        g=build_binding_graph(s); ref=[r for r in g.references if r.name=='status'][0]
        self.assertEqual(ref.state,'resolved_local'); self.assertEqual(len(ref.candidate_binding_ids),1)
    def test_classifier_negatives(self):
        s=self.snap('import re, yaml\nre.compile("x")\nd={}; d["x"]=1\nopen("x","r")\nyaml.safe_load("a: 1")\ns="eval(1)"\n')
        r=classify_mechanisms(s)
        for c in ['direct_eval_exec_compile','code_generation','monkeypatching','filesystem_mutation','serialization_deserialization','unsafe_parsing']:
            self.assertEqual(r.counts_by_class[c],0,c)
    def test_negative_strings_comments(self):
        s=self.snap('# eval("x")\ns="subprocess.run"\n')
        r=classify_mechanisms(s); self.assertEqual(sum(r.counts_by_class.values()),0)
    def test_zero_accounting(self):
        s=self.snap('x=1\n'); r=classify_mechanisms(s)
        self.assertEqual(len(r.counts_by_class),15); self.assertEqual(r.mechanism_associated_relevant_nodes,0)
if __name__=='__main__': unittest.main()
