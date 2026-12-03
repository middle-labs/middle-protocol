import OpenAI from "openai";
import { createRouterFetch, type RouterClientOptions } from "@untethered-router/client";

export default OpenAI;
export * from "openai";
export type { RouterClientOptions, BuyerWallet } from "@untethered-router/client";

export function createOpenAI(options: RouterClientOptions): OpenAI {
  return new OpenAI({
    apiKey: "router-local", baseURL: new URL("/v1", options.manifest.endpoint).href,
    fetch: createRouterFetch(options), maxRetries: 0,
  });
}
