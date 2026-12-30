"""Pure check of the actual package workflow role expressions; never invoke Actions."""
import ast,re,unittest
from pathlib import Path
WF=Path(__file__).resolve().parents[1]/".github/workflows/packages.yml"
def condition(role):
    raw=WF.read_text();part=raw.split("  "+role+":\n",1)[1]
    lines=part.splitlines()
    i=next(i for i,line in enumerate(lines) if line.startswith("    if:"))
    expr=lines[i].split(":",1)[1].strip()
    if expr==">-":
        tail=[]
        for line in lines[i+1:]:
            if not line.startswith("      "):break
            tail.append(line.strip())
        expr=" ".join(tail)
    return expr
def check(role,repo,event,tag="",prerelease=False,ref="refs/heads/main",fork_result="success",cancelled=False):
    expr=condition(role)
    for a,b in (("github.event.release.tag_name","tag"),("github.event.release.prerelease","prerelease"),("github.event_name","event"),("github.repository","repo"),("github.ref","ref"),("needs.fork_pr_inputs.result","fork_result"),("cancelled()","cancelled"),("startsWith","starts"),("&&"," and "),("||"," or ")):
        expr=expr.replace(a,b)
    expr=re.sub(r"!(?!=)"," not ",expr).strip()
    values=dict(repo=repo,event=event,tag=tag,prerelease=prerelease,ref=ref,fork_result=fork_result,cancelled=cancelled)
    def evaluate(n):
        if isinstance(n,ast.Constant):return n.value
        if isinstance(n,ast.Name):return values[n.id]
        if isinstance(n,ast.UnaryOp) and isinstance(n.op,ast.Not):return not evaluate(n.operand)
        if isinstance(n,ast.BoolOp):return (all if isinstance(n.op,ast.And) else any)(evaluate(x) for x in n.values)
        if isinstance(n,ast.Compare) and len(n.ops)==len(n.comparators)==1:
            a,b=evaluate(n.left),evaluate(n.comparators[0])
            if isinstance(n.ops[0],ast.Eq):return a==b
            if isinstance(n.ops[0],ast.NotEq):return a!=b
        if isinstance(n,ast.Call) and isinstance(n.func,ast.Name) and n.func.id=="starts" and len(n.args)==2 and not n.keywords:return evaluate(n.args[0]).startswith(evaluate(n.args[1]))
        raise ValueError("unexpected role expression node")
    return evaluate(ast.parse(expr,mode="eval").body)
class TestPackageGuard(unittest.TestCase):
    fork="blastmann/rillframe-nsh"
    upstream="longbridge/nsh"
    def test_actual_independent_android_release_skips_all_package_roles(self):
        for tag in ("nsh-android-v0.11.1-r1","nsh-android-v0.11.1-r2"):
            for role in ("fork_pr_inputs","check","homebrew"):
                self.assertFalse(check(role,self.fork,"release",tag))
    def test_prior_windows_conditions_unchanged(self):
        for tag,inputs in (("nsh-windows-desktop-v1-r3",True),("nsh-0.9.0-windows-desktop-v1-r4",False)):
            self.assertEqual(check("fork_pr_inputs",self.fork,"release",tag),inputs)
            self.assertFalse(check("check",self.fork,"release",tag))
            self.assertFalse(check("homebrew",self.fork,"release",tag))
    def test_upstream_release_and_manual_role_unchanged(self):
        self.assertFalse(check("fork_pr_inputs",self.upstream,"release","v0.11.1"))
        self.assertTrue(check("check",self.upstream,"release","v0.11.1"))
        self.assertTrue(check("homebrew",self.upstream,"release","v0.11.1"))
        self.assertFalse(check("check",self.upstream,"release","v0.11.1",prerelease=True))
        self.assertTrue(check("homebrew",self.upstream,"workflow_dispatch"))
        self.assertFalse(check("homebrew",self.upstream,"push"))
    def test_fork_pr_and_push_still_classified_no_tap(self):
        for event in ("pull_request","push"):
            self.assertTrue(check("fork_pr_inputs",self.fork,event))
            self.assertTrue(check("check",self.fork,event))
            self.assertFalse(check("check",self.fork,event,fork_result="failure"))
            self.assertFalse(check("homebrew",self.fork,event))
        self.assertFalse(check("homebrew",self.fork,"workflow_dispatch"))
        self.assertFalse(check("homebrew","another/fork","release","v0.11.1"))
    def test_tap_destination_is_only_under_explicit_upstream_role(self):
        raw=WF.read_text();homebrew=raw.split("  homebrew:\n",1)[1];before=raw.split("  homebrew:\n",1)[0]
        self.assertIn("repository: longbridge/homebrew-tap",homebrew)
        self.assertIn("git push",homebrew)
        self.assertNotIn("HOMEBREW_TAP_TOKEN",before.split("jobs:",1)[1])
        self.assertNotIn("git push",before)
        self.assertIn("github.repository == 'longbridge/nsh'",condition("homebrew"))
if __name__=="__main__":unittest.main()
