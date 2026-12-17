"""Test-only adapter invoking Repo40's actual synthetic signature/channel protocol."""
import importlib,importlib.util,sys
from pathlib import Path
from datetime import datetime,timezone
def get_confirmation(repo40_root,now,source_fingerprint=None,source_reference="SYNTHETIC:source-record"):
 root=Path(repo40_root).resolve();pkgname="repo40_synthetic_adapter"
 spec=importlib.util.spec_from_file_location(pkgname,root/"cpp/__init__.py",submodule_search_locations=[str(root/"cpp")])
 pkg=importlib.util.module_from_spec(spec);sys.modules[pkgname]=pkg;spec.loader.exec_module(pkg)
 try:
  module=importlib.import_module(pkgname+".simulation")
  from datetime import datetime,timezone
  engine,source,att,receipts,scope=module.scenario(root/"fixtures/synthetic",now or datetime.now(timezone.utc),source_fingerprint=source_fingerprint,source_reference=source_reference)
  result=engine.confirm(source["source_id"],att,receipts,scope)
  if not result.get("valid"):raise RuntimeError("Repo40 synthetic cross-channel confirmation failed")
  return {"valid":True,"verdict":"PASS","confirmation":result["confirmation"]}
 finally:
  for name in list(sys.modules):
   if name==pkgname or name.startswith(pkgname+"."):del sys.modules[name]
