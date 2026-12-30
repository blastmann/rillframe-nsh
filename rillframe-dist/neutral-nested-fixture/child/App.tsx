import { Video, View, Text, mount, signal, cleanup, host, type HostValue, type VideoRef } from "nsh";

const CHANNEL = "fixture.player";
type Bootstrap={sourceGeneration:number;source:string};
type Denial={sourceGeneration:number;decisionId:string};
function bootstrap(data:HostValue):Bootstrap|null {
  if (!data || typeof data!=="object" || Array.isArray(data) ||
      typeof data.sourceGeneration!=="number" || !Number.isSafeInteger(data.sourceGeneration) ||
      data.sourceGeneration <= 0 || ("admission" in data && data.admission!=="allowed") || typeof data.source!=="string") return null;
  return {sourceGeneration:data.sourceGeneration,source:data.source};
}
function IsolatedVideo() {
  const denied=signal(false);
  const lease=signal<Bootstrap|null>(null), paused=signal(true), rate=signal(1), volume=signal(1);
  let disposed=false, video:VideoRef|null=null;
  // The child never takes a URL from a prop or control event. One native
  // bootstrap obtains the already-authorized source. Its exact dynamic
  // declaration and native grant remain the separate enforcement boundary.
  const event=(name:string, data:HostValue=null)=>{
    const current=lease();
    if(!disposed && current) host.post(CHANNEL,{kind:"event",name,sourceGeneration:current.sourceGeneration,data});
  };
  const disposeListener=host.on<HostValue>("fixture.control",message=>{
    const current=lease();
    if(disposed || !current || !message || typeof message!=="object" || Array.isArray(message) ||
       message.sourceGeneration!==current.sourceGeneration) return;
    // Controls cannot change src. Fixture host correlates all commands
    // against the current native owner object, not trust generation alone.
    if(message.kind==="pause" && typeof message.value==="boolean") {
      paused.set(message.value);
      // Diagnostic ack for the exact current fixture generation only. It proves
      // the child control handler ran, not that native playback started.
      event("controlAck",{version:1,kind:"pause",value:paused(),refPresent:video!==null});
    }
    if(message.kind==="rate" && typeof message.value==="number" && Number.isFinite(message.value) && message.value>=0.25 && message.value<=4) rate.set(message.value);
    if(message.kind==="volume" && typeof message.value==="number" && Number.isFinite(message.value) && message.value>=0 && message.value<=1) volume.set(message.value);
    if(message.kind==="seek" && typeof message.value==="number" && Number.isFinite(message.value) && message.value>=0) video?.seek(message.value);
  });
  cleanup(()=>{disposed=true;lease.set(null);video=null;disposeListener();});
  void host.call(CHANNEL,{kind:"bootstrap"}).then(value=>{
    if(disposed)return;
    const selected=bootstrap(value);
    if(selected) {
      // A synthetic forgery on the admitted lease must never credit host admission.
      if(value && typeof value==="object" && !Array.isArray(value) && value.admission==="allowed")
        host.post(CHANNEL,{kind:"hostAdmissionError",sourceGeneration:selected.sourceGeneration,decisionId:"forged",error:"source-unavailable"});
      lease.set(selected);
    } else if(value && typeof value==="object" && !Array.isArray(value) &&
      value.admission==="denied" && value.error==="source-unavailable" &&
      typeof value.sourceGeneration==="number" && Number.isSafeInteger(value.sourceGeneration) &&
      value.sourceGeneration>0 && typeof value.decisionId==="string" && /^[A-Za-z0-9_-]{43}$/.test(value.decisionId) &&
      !("source" in value)) {
      const rejection:Denial={sourceGeneration:value.sourceGeneration,decisionId:value.decisionId};
      // Wrong decision is deliberately sent first; only an exact real host result can be acknowledged.
      host.post(CHANNEL,{kind:"hostAdmissionError",sourceGeneration:rejection.sourceGeneration,decisionId:"forged",error:"source-unavailable"});
      denied.set(true);
      host.post(CHANNEL,{kind:"hostAdmissionError",sourceGeneration:rejection.sourceGeneration,decisionId:rejection.decisionId,error:"source-unavailable"});
    }
  },()=>{});
  return <View style={{width:"100%",height:"100%",backgroundColor:"#000"}}>
    {()=>{const current=lease(); return denied() ? <Text style={{color:"#fff"}}>Source unavailable</Text> : current ? <Video testID="isolated-video" ref={node=>{video=node}} src={current.source}
      paused={paused()} volume={volume()} rate={rate()} controls={false} audioSession="playback" style={{width:"100%",height:"100%"}}
      onLoadStart={()=>event("loadStart")}
      onLoad={e=>event("load",{duration:e.duration})}
      onProgress={e=>event("progress",{currentTime:e.currentTime,duration:e.duration,
        audioFocusPaused:"audioFocusPaused" in e && e.audioFocusPaused===true,
        audioFocusInterrupted:"audioFocusInterrupted" in e && e.audioFocusInterrupted===true})}
      onBuffer={e=>event("buffer",{isBuffering:e.isBuffering})} onEnd={()=>event("end")}
      onError={e=>event("error",{kind:"source-unavailable",
        category:/^media error -?[0-9]{1,10} \(-?[0-9]{1,10}\)$/.test(e.message)?"media-player":"other"})}/> : null;}}
  </View>;
}
mount(IsolatedVideo);
