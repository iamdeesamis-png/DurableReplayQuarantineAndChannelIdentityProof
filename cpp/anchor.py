"""Independent anchor interface and local test adapter.
A local file detects journal rollback only while its separate anchor survives.
Production requires an independently controlled remote/WORM/board anchor; not implemented.
"""
from pathlib import Path
from .atomic import read_json,write_json
from .canonical import digest
from .errors import RollbackDetected
class LocalAnchor:
 def __init__(self,path):self.path=Path(path)
 def read(self):
  if not self.path.exists():return {"sequence":0,"head":"0"*64,"anchor_digest":digest({"sequence":0,"head":"0"*64})}
  try:
   x=read_json(self.path)
   if not isinstance(x,dict):raise ValueError()
   seq=x.get("sequence");head=x.get("head")
   if not isinstance(seq,int) or seq<0 or not isinstance(head,str) or len(head)!=64:raise ValueError()
   d=x.get("anchor_digest")
   if d!=digest({"sequence":seq,"head":head}):raise ValueError()
   return x
  except Exception as e:raise RollbackDetected("ANCHOR_RECORD_INTEGRITY_FAILURE") from e
 def advance(self,sequence,head):
  old=self.read()
  if sequence!=old["sequence"]+1:raise RollbackDetected("ANCHOR_SEQUENCE_NOT_MONOTONIC")
  x={"sequence":sequence,"head":head};x["anchor_digest"]=digest(x);write_json(self.path,x);return x
 def assert_head(self,sequence,head):
  x=self.read()
  if sequence<x["sequence"]:raise RollbackDetected("JOURNAL_ROLLBACK_BELOW_ANCHOR")
  if sequence>x["sequence"]:raise RollbackDetected("JOURNAL_AHEAD_OF_ANCHOR_CRASH_WINDOW")
  if head!=x["head"]:raise RollbackDetected("JOURNAL_HEAD_DIFFERS_FROM_ANCHOR")
  return x
