// Isolated compatibility case for a pointer-only Popover backdrop. Keep
// the existing base-popups case untouched: its open default popovers are
// part of the original tooltip and overlay test topology.
import { Text, View, signal } from "nsh";
import { Popover } from "nsh/base";

export default function App() {
  const defaultOpen = signal(false);
  const hiddenOpen = signal(false);
  const log = signal("Backdrop: none");
  return <View style={{ flex: 1, paddingTop: 60, paddingHorizontal: 20, gap: 30 }}>
    <Popover open={defaultOpen()} onOpenChange={({ open }) => defaultOpen.set(open)}
      popupStyle={{ width: 120 }}
      trigger={<View testID="ax-default-trigger" style={{ minHeight: 44 }}><Text>Default backdrop</Text></View>}>
      <View testID="ax-default-close" role="button" accessibilityLabel="Close default popover"
        onPress={() => defaultOpen.set(false)} style={{ minHeight: 44 }}><Text>Close default popover</Text></View>
    </Popover>
    <Popover open={hiddenOpen()} onOpenChange={({ open, reason }) => {
      hiddenOpen.set(open);
      log.set(`Backdrop: ${open} ${reason}`);
    }} backdropAccessibilityHidden popupStyle={{ width: 120 }}
      trigger={<View testID="ax-popover-trigger" style={{ minHeight: 44 }}><Text>AXTrigger</Text></View>}>
      <View testID="ax-popover-close" role="button" accessibilityLabel="Close popover"
        onPress={() => hiddenOpen.set(false)} style={{ minHeight: 44 }}><Text>Close popover</Text></View>
    </Popover>
    <Text>{log()}</Text>
  </View>;
}
