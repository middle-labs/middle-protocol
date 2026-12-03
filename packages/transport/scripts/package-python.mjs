import { copyFile, mkdir } from "node:fs/promises";

const target = new URL("../python/", import.meta.url);
const source = new URL("../../../offchain/", import.meta.url);

await mkdir(target, { recursive: true });
await Promise.all(
  ["attested_http.py", "provider.py", "tee.py", "tee-nitro-root.pem", "provider.requirements.txt"].map(
    (name) => copyFile(new URL(name, source), new URL(name, target)),
  ),
);
