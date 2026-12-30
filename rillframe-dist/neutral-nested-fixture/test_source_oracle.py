"""Source oracle checks only; no Java compiler, APK or emulator."""
from pathlib import Path
import unittest
P=Path(__file__).parent
J=(P/"java/org/example/nsh/nestedvideo/NestedFixture.java").read_text()
C=(P/"child/App.tsx").read_text()
class OracleTests(unittest.TestCase):
    def test_fatal_cannot_credit_video_error(self):
        fatal=J[J.index("child.setErrorListener("):J.index("child.handle(CHANNEL")]
        self.assertIn("fatalErrors.incrementAndGet()",fatal)
        self.assertIn("problem.compareAndSet",fatal)
        self.assertNotIn("videoErrors.incrementAndGet()",fatal)
        self.assertEqual(J.count("videoErrors.incrementAndGet()"),1)
    def test_authenticated_event(self):
        event=J[J.index("child.handle(CHANNEL"):J.index("void control")]
        for predicate in ('!current||owner.lease!=this','!reply.isPost()', '"event".equals(m.get("kind"))','longValue()!=generation','"source-unavailable".equals'):
            self.assertIn(predicate,event)
        self.assertIn('onError={e=>event("error",{kind:"source-unavailable",',C)
        self.assertIn('test(e.message)?"media-player":"other"',C)
    def test_every_negative_checks_explicit_video_error(self):
        for label in ("wrong declaration denied","wrong grant denied","empty grant denied","old path denied","content denial "):
            self.assertIn('expectVideoDenial("'+label+'"',J)
        body=J[J.index("void expectVideoDenial"):J.index("Lease install(")]
        for predicate in ("videoErrors.get()>0","fatalErrors.get()==0","loads.get()==0","late.get()==0","problem.get()==null"):
            self.assertIn(predicate,body)
    def test_actual_pending_witness_before_release(self):
        case=J[J.index('Origin stalled='):J.index('passes.add("pending_prepare_replaced")')]
        ordered=['stalled.started.await','stalled.waiting.get()','pending.loads.get()==0','surface.get().retire()','!pending.current','stalled.completed.getCount()==1','stalled.release.getCount()==1','stalled.release.countDown()','replacement.loads.get()>0','stalled.completed.await','pending.late.get()==0']
        pos=0
        for token in ordered:
            pos=case.index(token,pos)+len(token)
        self.assertIn('pending.fatalErrors.get()==0',case)
        self.assertIn('pending.videoErrors.get()==0',case)
    def test_worker_waits_for_explicit_release(self):
        worker=J[J.index('if("stall".equals(mode)){'):J.index('if(!progressive(mode,mp4))')]
        self.assertIn("waiting.set(true);started.countDown()",worker)
        self.assertIn("release.await(25,TimeUnit.SECONDS)",worker)
        self.assertNotIn("Thread.sleep",worker)
        self.assertIn("finally{waiting.set(false);}",worker)
    def test_parent_or_child_fatal_fails_final_result(self):
        self.assertIn('if(problem.get()!=null)throw new AssertionError',J)
        self.assertIn('check(problem.get()==null,"fatal runtime callback during fixture")',J)
    def test_retired_a_split_preserves_all_strict_terms(self):
        for t in ("first.progress.get()!=oldProgress","first.loads.get()!=oldLoads","first.videoErrors.get()!=oldErrors","first.late.get()!=0","a.hits.get()!=oldHits","!staleProgress&&!staleLoads&&!staleErrors&&!staleLate&&!staleHits"):
            self.assertIn(t,J)
    def test_content_denial_preserves_error_and_proves_415_no_body(self):
        body=J[J.index("void expectContentDenial"):J.index("Lease install(")]
        for token in ('expectVideoDenial("content denial "+mode,lease)',"denied.hits.get()>0","denied.deniedResponses.get()>0","denied.delivered.get()==0","denied.headersSent.get()==0","lease.loads.get()==0","lease.progress.get()==0"):
            self.assertIn(token,body)
        self.assertIn('write(out,"415 Unsupported Media Type",0,"",false);deniedResponses.incrementAndGet();return;',J)
        self.assertIn('catch(AssertionError e)',body)
        self.assertIn('throw new AssertionError("content denial terms:',body)
        self.assertNotIn("e.getMessage()",body)
    def test_diagnostic_callback_category_does_not_replace_authentication(self):
        event=J[J.index("child.handle(CHANNEL"):J.index("void control")]
        self.assertLess(event.index("longValue()!=generation"),event.index("videoErrors.incrementAndGet()"))
        self.assertLess(event.index("videoErrors.incrementAndGet()"),event.index("mediaErrors.incrementAndGet()"))
        self.assertIn("else invalidErrors.incrementAndGet()",event)
        self.assertNotIn("message:e.message",C)
if __name__=="__main__":unittest.main(verbosity=2)
