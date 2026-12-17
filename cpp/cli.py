import argparse,json
from pathlib import Path
from datetime import datetime,timezone
from .live import evaluate
from .simulation import run
from .journal import DurableJournal
from .checkpoint import proposal
ROOT=Path(__file__).resolve().parents[1]
def dump(path,obj):
 p=Path(path);p.parent.mkdir(parents=True,exist_ok=True);p.write_text(json.dumps(obj,indent=2,sort_keys=True)+"\n")
def main():
 ap=argparse.ArgumentParser(prog="durable-replay-quarantine-identity")
 sp=ap.add_subparsers(dest="command",required=True)
 for n in ("live-evaluate","simulate","verify-live-store","checkpoint-proposal"):sp.add_parser(n)
 a=ap.parse_args()
 if a.command=="live-evaluate":
  x=evaluate();dump(ROOT/"examples/live-evaluation.json",x);print(json.dumps(x,indent=2))
 elif a.command=="verify-live-store":
  j=DurableJournal(ROOT/"examples/live-state/journal.jsonl",ROOT/"examples/live-state/independent-anchor.json")
  x=j.verify();print(json.dumps(x,indent=2))
 elif a.command=="checkpoint-proposal":
  x=proposal(ROOT/"examples/live-state/journal.jsonl",ROOT/"examples/live-state/independent-anchor.json")
  dump(ROOT/"examples/external-anchor-proposal.json",x);print(json.dumps(x,indent=2))
 elif a.command=="simulate":
  repo40=Path.home()/"work/IndependentEvidenceSourceAuthenticationAndCrossChannelProof"
  x=run(repo40,datetime.now(timezone.utc));dump(ROOT/"examples/synthetic-durability-decision.json",x)
  print(json.dumps(x,indent=2))
if __name__=="__main__":main()
