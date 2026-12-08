#!/usr/bin/env python3
"""Golden model of traversal rules, plus read-only production wiring contracts."""
import importlib.util
from pathlib import Path
import subprocess
import sys
import unittest

ROOT=Path(__file__).resolve().parents[2]
spec=importlib.util.spec_from_file_location("fixture",ROOT/"tools/generate-synthetic-callgraph.py")
fixture=importlib.util.module_from_spec(spec)
spec.loader.exec_module(fixture)

def paths(start, depth):
    found=[]
    cycles=0
    cuts=0
    reachable=set()
    def visit(node, stack, calls):
        nonlocal cycles,cuts
        reachable.add(node)
        if node in (3,8,13,18):
            found.append((tuple(stack),tuple(calls),node))
        if node not in fixture.EDGES:
            return
        next_node=fixture.EDGES[node]
        if next_node in stack:
            cycles+=1
        elif len(calls)>=depth:
            cuts+=1
        else:
            visit(next_node,stack+[next_node],calls+[fixture.BASE+node*0x30])
    visit(start,[start],[])
    return found,reachable,cycles,cuts

class Traversal(unittest.TestCase):
    def test_reset_root_and_disconnected_writers(self):
        hits,reached,cycles,cuts=paths(0,8)
        self.assertEqual(reached,set(range(6)))
        self.assertEqual(cycles,1)
        self.assertEqual(cuts,0)
        self.assertEqual(len(hits),1)
        self.assertEqual(hits[0][0],(0,1,2,3))
        self.assertEqual(hits[0][1],(0x100,0x130,0x160))
        self.assertEqual(hits[0][2],3)

    def test_alternative_roots_depth_and_pagination(self):
        hits,reached,cycles,cuts=paths(6,20)
        self.assertEqual(reached,set(range(6,20)))
        self.assertEqual([h[2] for h in hits],[8,13,18])
        self.assertEqual([h[2] for h in hits[1:2]],[13])
        shallow,reachable,cycle,depth_cut=paths(0,2)
        self.assertEqual(shallow,[])
        self.assertEqual(reachable,{0,1,2})
        self.assertEqual(cycle,0)
        self.assertEqual(depth_cut,1)

    def test_production_readonly_wiring(self):
        java=(ROOT/"src/main/java/ghidrassist/automation/AutomationCallPaths.java").read_text()
        server=(ROOT/"src/main/java/ghidrassist/automation/AutomationServer.java").read_text()
        cli=(ROOT/"tools/ghidrassist-agent").read_text()
        self.assertIn('AutomationCallPaths.queryPage(',server)
        self.assertIn('"analysis.paths".equals(method)',server)
        self.assertIn('"paths": "analysis.paths"',cli)
        for token in ('isCall()', 'isWrite()', 'MAX_FUNCTIONS', 'MAX_STEPS',
                      'stack.contains(edge.target)', 'maxDepth>32',
                      'queryPage(Program program', 'Paths revision mismatch',
                      'Paths root mismatch', 'Paths origin mismatch',
                      'Paths max_depth mismatch',
                      'Subsequent paths page requires revision, root, origin and max_depth',
                      'total_paths_known', 'total_paths_is_lower_bound',
                      'returned', 'next_offset', 'has_more', 'scan_truncated',
                      'STALE_REVISION: Program or root function changed during paths collection',
                      'reachable_entries', 'unreachable_entries',
                      'write_site', 'call_sites', 'budget_exceeded',
                      'unresolved_call_sites', 'getFlowType().isCall()'):
            self.assertIn(token,java)
        for mutation in ('startTransaction(', 'createFunction(', 'setBytes(', 'removeFunction('):
            self.assertNotIn(mutation,java)

        self.assertIn('"expected_root"',server)
        self.assertIn('"expected_origin"',server)
        self.assertIn('"expected_max_depth"',server)
        self.assertIn('"--expected-root"',cli)
        self.assertIn('"--expected-origin"',cli)
        self.assertIn('"--expected-max-depth"',cli)

    def test_paths_continuation_requires_all_first_page_anchors_before_session(self):
        cli=ROOT/"tools/ghidrassist-agent"
        cases=[
            ["paths","--offset","1"],
            ["paths","--offset","1","--expected-revision","7",
             "--expected-root","00000100","--expected-origin","reset"],
            ["paths","--offset","1","--expected-revision","7",
             "--expected-root","00000100","--expected-max-depth","8"],
            ["paths","--offset","1","--expected-root","00000100",
             "--expected-origin","reset","--expected-max-depth","8"],
        ]
        for args in cases:
            with self.subTest(args=args):
                completed=subprocess.run([sys.executable,str(cli),*args],
                    capture_output=True,text=True,check=False)
                self.assertEqual(2,completed.returncode)
                self.assertIn(
                    "paths: nonzero offset requires --expected-revision, "
                    "--expected-root, --expected-origin and --expected-max-depth "
                    "from the first page",completed.stderr)

if __name__=="__main__":
    unittest.main()
