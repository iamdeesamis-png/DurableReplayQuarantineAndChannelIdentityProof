"""Append-only hash-chain event journal with fsync, atomic anchor and monotonic sequence."""
import fcntl,json,os
from pathlib import Path
from .canonical import canonical,digest
from .errors import ChainIntegrityError,RollbackDetected,ReplayDetected
from .anchor import LocalAnchor
ZERO="0"*64
class DurableJournal:
 def __init__(self,path,anchor_path):
  self.path=Path(path);self.anchor=LocalAnchor(anchor_path);self.lock_path=self.path.with_suffix(self.path.suffix+".lock")
  self.path.parent.mkdir(parents=True,exist_ok=True)
 def _rows(self):
  if not self.path.exists():return []
  rows=[]
  try:
   with self.path.open("r",encoding="utf-8") as f:
    for line in f:
     x=json.loads(line)
     if not isinstance(x,dict):raise ValueError()
     rows.append(x)
  except Exception as e:raise ChainIntegrityError("JOURNAL_PARSE_FAILURE") from e
  return rows
 @staticmethod
 def _validate(rows):
  prev=ZERO
  for i,x in enumerate(rows,1):
   body={k:v for k,v in x.items() if k!="event_digest"}
   if x.get("sequence")!=i or x.get("previous_digest")!=prev or x.get("event_digest")!=digest(body):
    raise ChainIntegrityError("JOURNAL_CHAIN_INVALID_AT_SEQUENCE_"+str(i))
   prev=x["event_digest"]
  return len(rows),prev
 def verify(self):
  rows=self._rows();seq,head=self._validate(rows);self.anchor.assert_head(seq,head)
  return {"valid":True,"sequence":seq,"head":head,"anchor_sequence":seq}
 def _append_locked(self,event):
  rows=self._rows();seq,head=self._validate(rows)
  self.anchor.assert_head(seq,head)
  body={"sequence":seq+1,"previous_digest":head,"event":event}
  entry={**body,"event_digest":digest(body)}
  with self.path.open("ab") as f:
   f.write(canonical(entry)+bytes([10]));f.flush();os.fsync(f.fileno())
  self.anchor.advance(seq+1,entry["event_digest"])
  d=os.open(self.path.parent,os.O_RDONLY)
  try:os.fsync(d)
  finally:os.close(d)
  return entry
 def append(self,event):
  with self.lock_path.open("a+") as lock:
   fcntl.flock(lock,fcntl.LOCK_EX)
   return self._append_locked(event)
 def seen(self,kind,value):
  for x in self._rows():
   ev=x.get("event",{})
   if ev.get("kind")==kind and ev.get("value")==value:return True
  return False
 def append_once(self,kind,value,event):
  with self.lock_path.open("a+") as lock:
   fcntl.flock(lock,fcntl.LOCK_EX)
   for x in self._rows():
    ev=x.get("event",{})
    if ev.get("kind")==kind and ev.get("value")==value:raise ReplayDetected("DUPLICATE_"+kind)
   return self._append_locked(event)
 def snapshot(self):return self._rows()
