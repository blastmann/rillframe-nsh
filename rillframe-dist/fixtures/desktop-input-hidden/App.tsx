import { host, mount, View, Text } from "nsh";
import { Input } from "nsh/base";

mount(() => (
  <View style={{ width: 320, height: 240, padding: 24, backgroundColor: "#141820" }}>
    <Text style={{ color: "#ffffff", fontSize: 20 }}>Neutral input fixture</Text>
    <Input
      autoFocus={false}
      defaultValue="Synthetic text"
      onFocus={() => host.post("unexpectedFocus", null)}
      style={{ width: 240, height: 48, marginTop: 24, color: "#ffffff", backgroundColor: "#424a58", fontSize: 18 }}
    />
  </View>
));
setTimeout(() => host.post("ready", { inputMounted: true }), 50);
