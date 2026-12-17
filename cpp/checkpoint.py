"""Create a checkpoint proposal for an independent board/LIVE_LOG anchor."""
import hashlib
from pathlib import Path
from .journal import DurableJournal
from .canonical import digest
def proposal(journal_path,anchor_path):
 j=DurableJournal(journal_path,anchor_path);v=j.verify()
 raw=Path(journal_path).read_bytes() if Path(journal_path).exists() else b""
 body={"schema":"Repo41ExternalAnchorProposal/1","sequence":v["sequence"],
  "journal_head":v["head"],"journal_sha256":hashlib.sha256(raw).hexdigest(),
  "local_anchor_sequence":v["anchor_sequence"],
  "external_anchor_required":True,
  "external_anchor_status":"NOT_SUBMITTED",
  "production_assurance":False}
 body["proposal_digest"]=digest(body)
 return body
