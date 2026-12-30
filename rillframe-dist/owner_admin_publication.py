"""Separate local owner-admin publication entry; never invoked by hosted CI."""
import argparse,os
from pathlib import Path
import android_0111_frozen_hosted_promotion as H

def main(argv=None):
    p=argparse.ArgumentParser()
    p.add_argument("--expected-head",required=True)
    p.add_argument("--expected-tree",required=True)
    p.add_argument("--candidate-wrapper",required=True,type=Path)
    p.add_argument("--output",required=True,type=Path)
    a=p.parse_args(argv)
    return H.owner_publish(a.expected_head,a.expected_tree,os.environ,a.output,a.candidate_wrapper)

if __name__=="__main__":
    raise SystemExit(main())
