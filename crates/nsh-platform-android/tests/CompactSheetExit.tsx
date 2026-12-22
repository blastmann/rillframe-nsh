import { Sheet } from "nsh/base";
import { mount, signal, Text, View } from "nsh";

function App() {
  const open = signal(false);
  const opens = signal(0), closes = signal(0), cancels = signal(0);
  const changes = signal(0), reason = signal("none"), hits = signal(0);
  const status = () =>
    `Opens: ${opens()}, closes: ${closes()}, cancels: ${cancels()}, requests: ${changes()} (${reason()})`;

  return (
    <View style={{ flex: 1, justifyContent: "flex-end", backgroundColor: "#1261a0" }}>
      <Text>{status()}</Text>
      <View testID="show-sheet" onPress={() => open.set(true)} style={{ height: 64 }}>
        <Text>Show sheet</Text>
      </View>
      <Sheet open={open()} compactExitMotion={{ lift: 13, durationMs: 149, curve: [0.2, 0.76, 0.25, 1] }}
        closeOnSwipe closeOnEscape
        onOpenChange={event => {
          changes.set(changes() + 1);
          reason.set(event.reason);
          // The owner accepts swipe requests but vetoes the system Back request.
          if (event.reason === "swipe") open.set(event.open);
        }}
        onCancel={() => cancels.set(cancels() + 1)}
        onOpen={() => opens.set(opens() + 1)}
        onClose={() => closes.set(closes() + 1)}
        backdropStyle={{ backgroundColor: "#0006" }}
        popupStyle={{ backgroundColor: "#a63825" }}>
        <Text>{status()}</Text>
        <View testID="close-sheet" onPress={() => open.set(false)} style={{ height: 44 }}>
          <Text>Close sheet</Text>
        </View>
        <View testID="sheet-gesture" onPress={() => hits.set(hits() + 1)}
          style={{ height: 144 }}>
          <Text>{`Sheet hits: ${hits()}`}</Text>
        </View>
      </Sheet>
    </View>
  );
}
mount(App);
