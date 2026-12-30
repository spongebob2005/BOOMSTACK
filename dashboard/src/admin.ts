// Who may read the dashboard and which machines may send to it.
import { mongoUrl, wholeNumber } from "./settings.ts";
import { Store } from "./store.ts";

const USAGE = `usage: node src/admin.ts <command>
  add-user NAME         a person who may log in; again for a new password
  remove-user NAME
  add-machine NAME      a machine that may send events; again for a new key
  remove-machine NAME   its events stay
  list`;

const [command, name = ""] = process.argv.slice(2);
const named = /^[A-Za-z0-9][A-Za-z0-9 ._@-]{0,59}$/.test(name);
if (command !== "list" && !(named && /^(add|remove)-(user|machine)$/.test(command ?? ""))) {
  console.error(USAGE);
  process.exit(2);
}

const store = await Store.open(mongoUrl(), wholeNumber("BOOMSTACK_KEEP_DAYS", 365, 1, 3650));
try {
  if (command === "add-user") console.log(`Password of ${name}, shown only now: ${await store.setUser(name)}`);
  else if (command === "add-machine") console.log(`Key of ${name}, shown only now: ${await store.setMachine(name)}`);
  else if (command === "list") {
    console.log(`Users:    ${(await store.users()).join(", ") || "none"}`);
    const machines = (await store.machines()).map((m) => `${m.name} (${m.lastSeen?.toISOString() ?? "never seen"})`);
    console.log(`Machines: ${machines.join(", ") || "none"}`);
  } else {
    const removed = await (command === "remove-user" ? store.removeUser(name) : store.removeMachine(name));
    console.log(removed ? `Removed ${name}.` : `There is no ${name}.`);
    process.exitCode = removed ? 0 : 1;
  }
} finally {
  await store.close();
}
