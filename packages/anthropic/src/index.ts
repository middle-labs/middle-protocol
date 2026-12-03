import Anthropic from "@anthropic-ai/sdk";
import { createRouterFetch, type RouterClientOptions } from "@untethered-router/client";

export default Anthropic;
export * from "@anthropic-ai/sdk";
export type { RouterClientOptions, BuyerWallet } from "@untethered-router/client";

export function createAnthropic(options: RouterClientOptions): Anthropic {
  return new Anthropic({
    apiKey: "router-local", baseURL: options.manifest.endpoint,
    fetch: createRouterFetch(options), maxRetries: 0,
  });
}
