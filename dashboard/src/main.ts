import { fileURLToPath } from "node:url";
import { dashboard } from "./server.ts";
import { mongoUrl, wholeNumber } from "./settings.ts";
import { Store } from "./store.ts";

const host = process.env.HOST ?? "127.0.0.1";
const port = wholeNumber("PORT", 8390, 0, 65_535);
const secure = process.env.BOOMSTACK_HTTPS === "1";
const store = await Store.open(mongoUrl(), wholeNumber("BOOMSTACK_KEEP_DAYS", 365, 1, 3650));
const pages = fileURLToPath(new URL("../public/", import.meta.url));

const server = dashboard({ store, pages, secure, log: console.error });
server.listen(port, host, () => console.log(`BOOM STACK dashboard on http://${host}:${port}`));

for (const signal of ["SIGINT", "SIGTERM"] as const)
  process.once(signal, () => {
    server.close(() => void store.close());
    server.closeIdleConnections();
  });
