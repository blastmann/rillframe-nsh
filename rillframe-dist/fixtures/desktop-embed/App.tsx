import { host, mount, Text } from "nsh";
import { Select } from "nsh/base";
host.on("tick", (data) => host.post("ack", data));
mount(() => <Text>Generic desktop ABI</Text>);
setTimeout(() => host.call("echo", { value: 4, hasSelect: Select != null }).then((data) => host.post("ack", data)), 20);
