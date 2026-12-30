"""Fail-closed public diagnostic workflow gate (pure functions, no network)."""
import os,re,subprocess,sys
BRANCH="refs/heads/codex/nsh-0111-generic-nested-view"
REPO="blastmann/rillframe-nsh"
def validate(e,head,tree):
 def need(ok,label):
  if not ok:raise ValueError(label)
 need(e.get("GITHUB_ACTIONS")=="true" and e.get("RUNNER_ENVIRONMENT")=="github-hosted" and e.get("GITHUB_REPOSITORY")==REPO and e.get("GITHUB_EVENT_NAME")=="workflow_dispatch","wrong workflow context")
 need(e.get("GITHUB_REF")==BRANCH and e.get("GITHUB_RUN_ATTEMPT")=="1" and e.get("CANDIDATE")=="true","wrong ref/attempt/flag")
 need(re.fullmatch("[0-9a-f]{40}",e.get("EXPECTED_HEAD","")) and re.fullmatch("[0-9a-f]{40}",e.get("EXPECTED_TREE","")),"invalid hash input")
 need(e["GITHUB_SHA"]==e["EXPECTED_HEAD"]==head and e["EXPECTED_TREE"]==tree,"checkout identity mismatch")
def main():
 get=lambda expr:subprocess.check_output(["git","rev-parse",expr],text=True).strip()
 validate(os.environ,get("HEAD"),get("HEAD^{tree}"))
 if subprocess.check_output(["git","status","--porcelain","--untracked-files=no"],text=True):raise ValueError("tracked worktree changed")
 print("Exact branch/head/tree/manual attempt1 gate PASS")
if __name__=="__main__":main()
