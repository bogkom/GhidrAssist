#!/usr/bin/env python3
"""Deterministic client-side report pagination / UTF-16 transport regressions."""
import importlib.machinery
import importlib.util
from pathlib import Path
import unittest

ROOT=Path(__file__).resolve().parents[2]
LOADER=importlib.machinery.SourceFileLoader(
    "ghidrassist_agent_report_unicode",str(ROOT/"tools/ghidrassist-agent"))
SPEC=importlib.util.spec_from_loader(LOADER.name,LOADER)
AGENT=importlib.util.module_from_spec(SPEC)
LOADER.exec_module(AGENT)

IDENTITY={
    "format":"markdown",
    "revision":"r1",
    "program_revision":7,
    "generation":"00000000-0000-0000-0000-000000000001",
    "stage_epoch":3,
    "import_sha256":"a"*64,
    "profile":"MC68332_USER_SELECTED",
    "program_path":"/synthetic.bin",
    "total_characters":4,
    "scope":"STATIC EVIDENCE ONLY; NO EXECUTION OR PHYSICAL MAPPING",
}

def page(offset,limit,text,next_offset,more):
    result=dict(IDENTITY)
    result.update(offset=offset,limit=limit,text=text,
                  returned_characters=AGENT._utf16_units(text),
                  next_offset=next_offset,more=more)
    return result

class ReportUnicodeTransport(unittest.TestCase):
    def test_supplementary_character_uses_two_utf16_units(self):
        emoji="\U0001F600"
        self.assertEqual(2,AGENT._utf16_units(emoji))
        middle=page(1,2,emoji,3,True)
        self.assertEqual(2,AGENT._report_page_check(
            middle,dict(IDENTITY),1,2))

    def test_cursor_metadata_is_exact_not_advisory(self):
        valid=page(1,2,"\U0001F600",3,True)
        for field,value in (
            ("returned_characters",1),
            ("next_offset",2),
            ("more",False),
        ):
            corrupt=dict(valid)
            corrupt[field]=value
            with self.subTest(field=field):
                with self.assertRaisesRegex(
                        ValueError,"Incomplete or overlong report fragment"):
                    AGENT._report_page_check(
                        corrupt,dict(IDENTITY),1,2)

    def test_isolated_surrogates_fail_before_checkpoint_stitching(self):
        for text in ("\ud83d","\ude00"):
            with self.subTest(text=repr(text)):
                with self.assertRaisesRegex(
                        ValueError,"Malformed UTF-16 report text"):
                    AGENT._utf16_units(text)

    def test_zero_progress_nonterminal_page_is_refused(self):
        current=page(1,2,"",1,True)
        with self.assertRaisesRegex(ValueError,"Report page made no progress"):
            AGENT._report_page_check(current,dict(IDENTITY),1,2)

if __name__=="__main__":
    unittest.main()
