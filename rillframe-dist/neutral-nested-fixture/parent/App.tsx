import { View, Text, mount, nativeComponent, host, signal, cleanup } from "nsh";
import { BackHandler } from "nsh/mobile";
const Surface=nativeComponent("fixture.surface",{props:[],events:[]});
function Parent(){
 const visible=signal(true),wide=signal(true);
 const offA=host.on("fixture.visibility",v=>visible.set(v===true));
 const offB=host.on("fixture.resize",v=>wide.set(v===true));
 const offC=BackHandler.on("press",()=>{host.post("fixture.parent",{event:"back"});return true;});
 cleanup(()=>{offA();offB();offC();});
 host.post("fixture.parent",{event:"ready"});
 return <View style={{width:"100%",height:"100%",backgroundColor:"#202020"}}>
 <Text>Neutral native fixture</Text>
 {()=>visible() ? <Surface style={{width:wide()?"100%":"60%",height:200}}/> : null}
 </View>;
}
mount(Parent);
