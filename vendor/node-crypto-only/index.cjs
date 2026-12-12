// @phala/dcap-qvl 0.6.6 imports its browser-only dependency eagerly.
// Its Node branch uses native X509Certificate and createVerify. Fail closed
// if the SDK ever selects its browser implementation in this server build.
const crypto = require("node:crypto");
if (typeof window !== "undefined" || typeof crypto.X509Certificate !== "function")
  throw new Error("Quote verification requires Node crypto");
Object.defineProperty(exports, "ec", {
  value: class {
    constructor() {
      throw new Error("Browser quote verification is disabled on the server");
    }
  },
});
