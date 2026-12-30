package org.example.nsh.nestedvideo;
import android.app.*;
import android.content.*;
import android.os.Bundle;
import android.media.session.MediaSession;
import android.view.*;
import android.widget.*;
import com.longbridge.nsh.*;
import org.json.*;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.net.*;
import java.security.SecureRandom;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.*;

public final class NestedFixture extends Instrumentation {
  static final String CHANNEL="fixture.player";
  final AtomicInteger back=new AtomicInteger(), created=new AtomicInteger(), destroyed=new AtomicInteger();
  final AtomicReference<Surface> surface=new AtomicReference<>();
  final AtomicReference<Throwable> problem=new AtomicReference<>();
  final CountDownLatch ready=new CountDownLatch(1);
  HostActivity activity;
  MediaSession parentMediaSession;
  final AtomicReference<Integer> initialFlags=new AtomicReference<>(), initialVisibility=new AtomicReference<>();
  final ArrayList<String> passes=new ArrayList<>();
  final ArrayList<Origin> origins=new ArrayList<>();
  @Override public void onCreate(Bundle arguments){super.onCreate(arguments);start();}
  static void check(boolean ok,String msg){if(!ok)throw new AssertionError(msg);}
  interface Test { boolean yes(); }
  void until(String msg,Test test,long millis)throws Exception{
    long end=android.os.SystemClock.elapsedRealtime()+millis;
    while(android.os.SystemClock.elapsedRealtime()<end){
      if(problem.get()!=null)throw new AssertionError("fixture parent",problem.get());
      if(test.yes())return;
      Thread.sleep(30);
    }
    throw new AssertionError(msg);
  }
  byte[] asset(String path)throws Exception{
    try(InputStream in=getTargetContext().getAssets().open(path)){return in.readAllBytes();}
  }
  File stage(String prefix,String capabilities)throws Exception{
    File directory=Files.createTempDirectory(getTargetContext().getCacheDir().toPath(), "nested-fixture-"+prefix).toFile();
    Files.write(new File(directory,"bundle.js").toPath(),asset(prefix+"/bundle.js"));
    Files.write(new File(directory,"app.json").toPath(),asset(prefix+"/app.json"));
    Files.write(new File(directory,"capabilities.json").toPath(),capabilities.getBytes(StandardCharsets.UTF_8));
    return new File(directory,"bundle.js");
  }
  static String grant(Origin origin)throws Exception{
    JSONObject rule=new JSONObject().put("host","127.0.0.1").put("methods",new JSONArray().put("GET"))
      .put("schemes",new JSONArray().put("http")).put("port",origin.port()).put("paths",new JSONArray().put(origin.path));
    return new JSONObject().put("host",new JSONArray().put(CHANNEL))
      .put("network",new JSONObject().put("http",new JSONArray().put(rule))).toString();
  }
  static String deny()throws Exception{return new JSONObject().put("host",new JSONArray().put(CHANNEL)).put("network",new JSONObject().put("http",new JSONArray())).toString();}
  void onUi(Runnable fn){runOnMainSync(fn);}
  final class Surface implements NshComponent {
    final FrameLayout box;
    volatile Lease lease;
    Surface(){box=new FrameLayout(activity);box.setFocusable(false);box.setDescendantFocusability(ViewGroup.FOCUS_BLOCK_DESCENDANTS);created.incrementAndGet();surface.set(this);}
    public View view(){return box;}
    public void setProp(String key,Object value){}
    public void destroy(){retire();surface.compareAndSet(this,null);destroyed.incrementAndGet();}
    void retire(){
      Lease old=lease;lease=null;
      if(old!=null){old.current=false;old.child.destroy();box.removeView(old.child);}
    }
    void install(Lease next){
      retire();lease=next;box.addView(next.child,new FrameLayout.LayoutParams(-1,-1));
      check(next.child.setGrantedCapabilities(next.ceiling),"grant rejected");
      check(next.child.loadBundleFile(next.bundle),"bundle load failed");
    }
  }
  final class Lease {
    final File bundle; final String ceiling,source; final long generation;
    final AtomicInteger loads=new AtomicInteger(),videoErrors=new AtomicInteger(),fatalErrors=new AtomicInteger(),boot=new AtomicInteger(),progress=new AtomicInteger(),late=new AtomicInteger();
    final AtomicInteger starts=new AtomicInteger(),mediaErrors=new AtomicInteger(),otherErrors=new AtomicInteger(),invalidErrors=new AtomicInteger();
    final AtomicReference<Double> seconds=new AtomicReference<>(0d);
    volatile boolean current=true;
    NshView child;
    Lease(File b,String c,String s,long g){bundle=b;ceiling=c;source=s;generation=g;}
    void create(Surface owner){
      child=new NshView(activity);
      child.setFocusable(false);child.setFocusableInTouchMode(false);
      child.setDescendantFocusability(ViewGroup.FOCUS_BLOCK_DESCENDANTS);
      child.setStorageDirectory(new File(bundle.getParentFile(),"storage"));
      child.setErrorListener(message->{fatalErrors.incrementAndGet();problem.compareAndSet(null,new IllegalStateException("child fatal runtime error"));});
      child.handle(CHANNEL,(data,reply)->{
        if(!(data instanceof Map)){reply.reject("invalid");return;}
        Map<?,?> m=(Map<?,?>)data;
        if(!current||owner.lease!=this){late.incrementAndGet();reply.reject("stale");return;}
        if("bootstrap".equals(m.get("kind"))&&!reply.isPost()&&boot.incrementAndGet()==1){
          reply.resolve(Map.of("sourceGeneration",generation,"source",source));return;
        }
        if(!reply.isPost()) {reply.reject("invalid");return;}
        if(!"event".equals(m.get("kind"))||!(m.get("sourceGeneration") instanceof Number)||((Number)m.get("sourceGeneration")).longValue()!=generation)return;
        String name=String.valueOf(m.get("name"));
        if("load".equals(name))loads.incrementAndGet();
        if("loadStart".equals(name))starts.incrementAndGet();
        if("error".equals(name)){
          if(m.get("data") instanceof Map&&"source-unavailable".equals(((Map<?,?>)m.get("data")).get("kind"))){
            videoErrors.incrementAndGet();
            if("media-player".equals(((Map<?,?>)m.get("data")).get("category")))mediaErrors.incrementAndGet();
            else otherErrors.incrementAndGet();
          }else invalidErrors.incrementAndGet();
        }
        if("progress".equals(name)){
          progress.incrementAndGet();
          if(m.get("data") instanceof Map){
            Object n=((Map<?,?>)m.get("data")).get("currentTime");
            if(n instanceof Number)seconds.set(((Number)n).doubleValue());
          }
        }
      });
    }
    void control(String kind,Object value){child.send("fixture.control",Map.of("sourceGeneration",generation,"kind",kind,"value",value));}
  }
  void expectVideoDenial(String label,Lease lease)throws Exception{
    until(label,()->lease.videoErrors.get()>0,8000);
    check(lease.videoErrors.get()>0&&lease.fatalErrors.get()==0&&lease.loads.get()==0&&lease.late.get()==0&&problem.get()==null,"not authenticated video denial: "+label);
  }
  // All diagnostic fields are finite booleans; never include the URL, native message or token.
  void expectContentDenial(String mode,Origin denied,Lease lease)throws Exception{
    try{
      expectVideoDenial("content denial "+mode,lease);
      check(denied.hits.get()>0&&denied.deniedResponses.get()>0&&denied.delivered.get()==0&&denied.headersSent.get()==0&&lease.loads.get()==0&&lease.progress.get()==0,"non-progressive leaked");
    }catch(AssertionError e){
      Surface owner=surface.get();
      throw new AssertionError("content denial terms: "+mode+",hit="+(denied.hits.get()>0)+",sent415="+(denied.deniedResponses.get()>0)
          +",body="+(denied.delivered.get()>0)+",mediaHeaders="+(denied.headersSent.get()>0)+",wrong="+(denied.wrong.get()>0)
          +",io="+(denied.ioFailures.get()>0)+",boot="+(lease.boot.get()==1)+",start="+(lease.starts.get()>0)+",load="+(lease.loads.get()>0)
          +",progress="+(lease.progress.get()>0)+",error="+(lease.videoErrors.get()>0)+",mediaError="+(lease.mediaErrors.get()>0)
          +",otherError="+(lease.otherErrors.get()>0)+",invalidError="+(lease.invalidErrors.get()>0)+",fatal="+(lease.fatalErrors.get()>0)
          +",late="+(lease.late.get()>0)+",current="+(lease.current&&owner!=null&&owner.lease==lease)+",problem="+(problem.get()!=null),e);
    }
  }
  Lease install(Origin declared,Origin granted,Origin requested,long generation)throws Exception{
    return installSource(declared,granted,requested.url(),generation);
  }
  Lease installSource(Origin declared,Origin granted,String requested,long generation)throws Exception{
    Surface owner=surface.get();check(owner!=null,"surface missing");
    Lease lease=new Lease(stage("child",declared==null?deny():grant(declared)),granted==null?deny():grant(granted),requested,generation);
    onUi(()->{lease.create(owner);owner.install(lease);});
    until("child bootstrap",()->lease.boot.get()==1,5000);check(lease.fatalErrors.get()==0,"child fatal after bootstrap");
    return lease;
  }
  Origin origin(String mode,byte[] mp4)throws Exception{Origin o=new Origin(mode,mp4);origins.add(o);return o;}
  public void onStart(){
    Bundle result=new Bundle();int status=Activity.RESULT_CANCELED;
    try{
      byte[] mp4=asset("silent.mp4");check(mp4.length>16&&new String(mp4,4,4,StandardCharsets.US_ASCII).equals("ftyp"),"invalid synthetic asset");
      Intent intent=new Intent(getTargetContext(),HostActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
      activity=(HostActivity)startActivitySync(intent);waitForIdleSync();
      File parentFile=stage("parent",new JSONObject().put("host",new JSONArray().put("fixture.parent")).toString());
      onUi(()->{
        activity.parent=new NshView(activity);
        activity.parent.setErrorListener(m->problem.set(new IllegalStateException("parent fatal")));
        activity.parent.handle("fixture.parent",(data,reply)->{
          if(data instanceof Map){Object e=((Map<?,?>)data).get("event");if("ready".equals(e))ready.countDown();if("back".equals(e))back.incrementAndGet();}
        });
        activity.parent.registerComponent("fixture.surface",ctx->new Surface());
        activity.root.addView(activity.parent,new FrameLayout.LayoutParams(-1,-1));
        check(activity.parent.loadBundleFile(parentFile),"parent load");
        activity.parent.requestFocus();
        parentMediaSession=new MediaSession(activity,"fixture-parent");
        parentMediaSession.setActive(true);
        initialFlags.set(activity.getWindow().getAttributes().flags);
        initialVisibility.set(activity.getWindow().getDecorView().getSystemUiVisibility());
      });
      check(ready.await(5,TimeUnit.SECONDS),"parent ready");
      until("native component mounted",()->surface.get()!=null,5000);
      Origin a=origin("mp4",mp4);
      Lease first=install(a,a,a,1);
      until("real progressive load",()->first.loads.get()>0,15000);
      onUi(()->first.control("pause",false));
      until("progress advancing",()->first.seconds.get()>0.25,10000);
      check(a.hits.get()>0&&a.wrong.get()==0,"progressive origin counters");
      passes.add("progressive_load_progress");
      AtomicReference<Integer> oldWidth=new AtomicReference<>();
      onUi(()->oldWidth.set(first.child.getWidth()));
      onUi(()->activity.parent.send("fixture.resize",false));
      until("child resize",()->first.child.getWidth()>0&&first.child.getWidth()<oldWidth.get(),5000);
      check(created.get()==1&&destroyed.get()==0,"resize re-created surface");
      onUi(()->{
        View focus=activity.getCurrentFocus();check(focus!=null&&!within(focus,first.child),"child stole parent focus");
        check(parentMediaSession.isActive(),"parent session inactive");
        check(initialFlags.get()==activity.getWindow().getAttributes().flags&&initialVisibility.get()==activity.getWindow().getDecorView().getSystemUiVisibility(),"child changed window chrome");
      });
      // Instrumentation KEYCODE_BACK is only classic key evidence, not predictive gesture.
      sendKeyDownUpSync(KeyEvent.KEYCODE_BACK);
      until("parent back",()->back.get()==1,5000);
      Thread.sleep(250);check(back.get()==1&&!activity.isFinishing(),"double/unowned back");
      passes.add("nested_resize_parent_focus_back_key_window_local_session");
      onUi(()->surface.get().retire());
      int oldProgress=first.progress.get(), oldLoads=first.loads.get(), oldErrors=first.videoErrors.get(), oldHits=a.hits.get();
      Origin b=origin("mp4",mp4);Lease second=install(b,b,b,2);
      until("fresh B progressive load",()->second.loads.get()>0,15000);
      Thread.sleep(400);
      // All counters are monotonic. This is the same strict retire boundary,
      // now reporting every failing term without URL, path or account data.
      boolean staleProgress=first.progress.get()!=oldProgress, staleLoads=first.loads.get()!=oldLoads,
          staleErrors=first.videoErrors.get()!=oldErrors, staleLate=first.late.get()!=0, staleHits=a.hits.get()!=oldHits;
      check(!staleProgress&&!staleLoads&&!staleErrors&&!staleLate&&!staleHits,
          "retired A stale terms: progress="+staleProgress+",loads="+staleLoads+",errors="+staleErrors+",late="+staleLate+",hits="+staleHits);
      check(b.hits.get()>0,"B did not fetch");
      passes.add("retire_A_fresh_B");
      // Both directions of the declared AND granted intersection. Deliberately wrong
      // media source is a different loopback endpoint only, never a real destination.
      Origin c=origin("mp4",mp4),sink=origin("mp4",mp4);
      Lease wrongDeclaration=install(c,sink,sink,3);
      expectVideoDenial("wrong declaration denied",wrongDeclaration);
      check(sink.hits.get()==0&&wrongDeclaration.loads.get()==0,"declaration did not deny");
      Lease wrongGrant=install(sink,c,sink,4);
      expectVideoDenial("wrong grant denied",wrongGrant);
      check(sink.hits.get()==0&&wrongGrant.loads.get()==0,"host ceiling did not deny");
      Lease zeroGrant=install(sink,null,sink,5);
      expectVideoDenial("empty grant denied",zeroGrant);
      check(sink.hits.get()==0&&zeroGrant.loads.get()==0,"empty host ceiling did not deny");
      Lease oldPath=installSource(b,b,"http://127.0.0.1:"+b.port()+a.path,6);
      expectVideoDenial("old path denied",oldPath);
      check(b.wrong.get()==0&&oldPath.loads.get()==0,"old A path reached B");
      passes.add("intersection_empty_ceiling_old_path");
      Origin stalled=origin("stall",mp4); Lease pending=install(stalled,stalled,stalled,7);
      check(stalled.started.await(8,TimeUnit.SECONDS),"pending request not admitted");
      check(stalled.waiting.get()&&stalled.delivered.get()==0&&stalled.headersSent.get()==0&&pending.loads.get()==0&&pending.videoErrors.get()==0&&pending.fatalErrors.get()==0,"not a pending prepare");
      onUi(()->surface.get().retire());
      check(!pending.current&&surface.get().lease==null&&pending.loads.get()==0&&pending.videoErrors.get()==0&&pending.fatalErrors.get()==0&&stalled.waiting.get()&&stalled.completed.getCount()==1&&stalled.headersSent.get()==0&&stalled.release.getCount()==1,"pending retired before reply");
      int pendingEvents=pending.loads.get()+pending.videoErrors.get()+pending.progress.get();
      stalled.release.countDown();
      Lease replacement=install(b,b,b,8);
      until("replacement after pending prepare",()->replacement.loads.get()>0,15000);
      check(stalled.completed.await(5,TimeUnit.SECONDS),"stalled worker did not complete");
      Thread.sleep(500);check(pendingEvents==pending.loads.get()+pending.videoErrors.get()+pending.progress.get()&&pending.fatalErrors.get()==0&&pending.late.get()==0,"retired prepare callback");
      passes.add("pending_prepare_replaced");
      // Fixture admission endpoint refuses non-progressive mode before reaching any
      // bytes/redirect; does not establish general MediaPlayer egress confinement.
      for(String mode:List.of("hls","unknown","redirect","spoof")){
        Origin denied=origin(mode,mp4); Lease lease=install(denied,denied,denied,6+passes.size());
        expectContentDenial(mode,denied,lease);
      }
      passes.add("progressive_gate_refuses_4_modes");
      onUi(()->activity.parent.send("fixture.visibility",false));
      until("component destroyed",()->destroyed.get()==1&&surface.get()==null,5000);
      sendKeyDownUpSync(KeyEvent.KEYCODE_BACK);until("parent survives child",()->back.get()==2,5000);
      passes.add("component_destroy_parent_survives");
      check(problem.get()==null,"fatal runtime callback during fixture");
      status=Activity.RESULT_OK;result.putString("stream","NestedFixture PASS "+passes+"\n");
    }catch(Throwable e){result.putString("stream","NestedFixture FAIL "+passes+" reason="+e.getClass().getSimpleName()+":"+e.getMessage()+"\n");}
    finally{
      if(activity!=null)try{onUi(()->{if(parentMediaSession!=null){parentMediaSession.release();parentMediaSession=null;} activity.finish();});}catch(Throwable ignored){}
      for(Origin o:origins)o.close();
      finish(status,result);
    }
  }
  static boolean within(View candidate,View ancestor){
    for(View v=candidate;v!=null;){if(v==ancestor)return true;ViewParent p=v.getParent();v=p instanceof View?(View)p:null;}
    return false;
  }
  // Synthetic loopback only. Modes represent the response classifier, not a
  // proof that arbitrary progressive containers have no external references.
  static final class Origin implements AutoCloseable {
    final ServerSocket server;final Thread worker;final String path,mode;final byte[] mp4;
    final AtomicInteger hits=new AtomicInteger(),wrong=new AtomicInteger(),delivered=new AtomicInteger(),headersSent=new AtomicInteger();
    final AtomicInteger deniedResponses=new AtomicInteger(),ioFailures=new AtomicInteger();
    final CountDownLatch started=new CountDownLatch(1),release=new CountDownLatch(1),completed=new CountDownLatch(1);
    final AtomicBoolean waiting=new AtomicBoolean();
    volatile boolean closing=false;
    Origin(String mode,byte[] data)throws Exception{
      this.mode=mode;mp4=data;byte[] token=new byte[32];new SecureRandom().nextBytes(token);
      path="/"+Base64.getUrlEncoder().withoutPadding().encodeToString(token)+"/resource";
      server=new ServerSocket();server.bind(new InetSocketAddress(InetAddress.getByName("127.0.0.1"),0));
      worker=new Thread(this::loop,"fixture-origin");worker.setDaemon(true);worker.start();
    }
    int port(){return server.getLocalPort();}
    String url(){return "http://127.0.0.1:"+port()+path;}
    void loop(){
      while(!closing)try(Socket s=server.accept()){s.setSoTimeout(1500);try{serve(s);}finally{if("stall".equals(mode)&&started.getCount()==0)completed.countDown();}}catch(IOException e){if(closing)return;ioFailures.incrementAndGet();}
    }
    void serve(Socket s)throws IOException{
      BufferedReader in=new BufferedReader(new InputStreamReader(s.getInputStream(),StandardCharsets.US_ASCII));
      OutputStream out=s.getOutputStream();String line=in.readLine();if(line==null)return;
      String[] start=line.split(" ");String range=null;
      for(int i=0;i<64;i++){line=in.readLine();if(line==null||line.isEmpty())break;if(line.toLowerCase(Locale.ROOT).startsWith("range: "))range=line.substring(7);}
      if(start.length!=3||!path.equals(start[1])||!("GET".equals(start[0])||"HEAD".equals(start[0]))){wrong.incrementAndGet();write(out,"404 Not Found",0,"",false);return;}
      hits.incrementAndGet();
      if("stall".equals(mode)){
        waiting.set(true);started.countDown();
        try{if(!release.await(25,TimeUnit.SECONDS))return;}catch(InterruptedException e){Thread.currentThread().interrupt();return;}finally{waiting.set(false);}
      }
      if(!progressive(mode,mp4)){write(out,"415 Unsupported Media Type",0,"",false);deniedResponses.incrementAndGet();return;}
      int offset=0,end=mp4.length-1;
      if(range!=null){
        try{String[] pair=range.substring(6).split("-",-1);if(!range.startsWith("bytes=")||pair.length!=2)throw new NumberFormatException();offset=Integer.parseInt(pair[0]);if(!pair[1].isEmpty())end=Math.min(end,Integer.parseInt(pair[1]));if(offset<0||end<offset||offset>=mp4.length)throw new NumberFormatException();}
        catch(RuntimeException e){write(out,"416 Range Not Satisfiable",0,"",false);return;}
      }
      int count=end-offset+1;
      String extra="Content-Type: video/mp4\r\nAccept-Ranges: bytes\r\n"+(range==null?"":"Content-Range: bytes "+offset+"-"+end+"/"+mp4.length+"\r\n");
      write(out,range==null?"200 OK":"206 Partial Content",count,extra,true);headersSent.incrementAndGet();
      if("GET".equals(start[0])){out.write(mp4,offset,count);out.flush();delivered.addAndGet(count);}
    }
    static boolean progressive(String mode,byte[] proof){
      String mime; int code=200; byte[] prefix=proof;
      switch(mode){
        case "stall":case "mp4":mime="video/mp4";break;
        case "hls":mime="application/vnd.apple.mpegurl";prefix="#EXTM3U".getBytes(StandardCharsets.US_ASCII);break;
        case "unknown":mime="application/octet-stream";break;
        case "redirect":mime="video/mp4";code=302;break;
        case "spoof":mime="video/mp4";prefix="#EXTM3U".getBytes(StandardCharsets.US_ASCII);break;
        default:return false;
      }
      return code==200&&"video/mp4".equals(mime)&&prefix.length>=12&&"ftyp".equals(new String(prefix,4,4,StandardCharsets.US_ASCII));
    }
    static void write(OutputStream out,String status,int count,String extra,boolean body)throws IOException{
      out.write(("HTTP/1.1 "+status+"\r\nContent-Length: "+count+"\r\nConnection: close\r\n"+extra+"\r\n").getBytes(StandardCharsets.US_ASCII));out.flush();
    }
    public void close(){closing=true;release.countDown();try{server.close();worker.join(2000);}catch(Exception ignored){}}
  }
}
