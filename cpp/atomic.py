"""Crash-conscious local atomic persistence; not a hardware or external trust anchor."""
import json,os,tempfile
from pathlib import Path
def atomic_write(path,data,mode=0o600):
 p=Path(path);p.parent.mkdir(parents=True,exist_ok=True)
 fd,tmp=tempfile.mkstemp(prefix="."+p.name+".",dir=p.parent)
 try:
  os.fchmod(fd,mode)
  if isinstance(data,str):data=data.encode("utf-8")
  with os.fdopen(fd,"wb") as f:
   f.write(data);f.flush();os.fsync(f.fileno())
  os.replace(tmp,p)
  d=os.open(p.parent,os.O_RDONLY)
  try:os.fsync(d)
  finally:os.close(d)
 except BaseException:
  try:os.unlink(tmp)
  except FileNotFoundError:pass
  raise
def write_json(path,obj):atomic_write(path,json.dumps(obj,sort_keys=True,indent=2)+"\n")
def read_json(path):
 with Path(path).open("r",encoding="utf-8") as f:return json.load(f)
