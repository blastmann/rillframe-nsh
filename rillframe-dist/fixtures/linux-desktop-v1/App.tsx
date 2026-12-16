import { host, mount, signal, Text } from "nsh";

const epoch = host.params.epoch;
const status = signal("Waiting for the local test host");
host.on("probe.progress", value => {
  status.set("Received local progress");
  host.post("probe.seen", value);
});
host.call("probe.echo", { epoch }).then(async value => {
  status.set("Native echo returned");
  let denied = false;
  try {
    await host.call("probe.disallowed");
  } catch {
    denied = true;
  }
  host.post("probe.seen", { ...value, denied });
});
mount(() => <Text>{status()}</Text>);
