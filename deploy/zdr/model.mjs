#!/usr/local/bin/node
import { stdin, stdout } from "node:process";
import { text as readText } from "node:stream/consumers";

// A source-only sentiment model for checking the deployed provider path.
const positive = new Set("excellent great fantastic wonderful perfect helpful reliable pleasant happy pleased clear easy".split(" "));
const negative = new Set("terrible awful horrible poor disappointing useless frustrating unreliable unhappy upset difficult failed".split(" "));

try {
  const { operation, request } = JSON.parse(await readText(stdin));
  if (request.tools.length || request.messages.some((message) => message.content.some((part) => part.type !== "text"))) {
    throw new Error("Text only");
  }
  const text = request.messages.flatMap((message) => message.content.map((part) => part.text)).join(" ");
  const tokens = text.toLowerCase().match(/[a-z]+|[^a-z\s]+/g) ?? [];
  if (operation === "count") {
    stdout.write(JSON.stringify(tokens.length));
  } else if (operation === "infer") {
    const score = tokens.reduce((sum, token) => sum + Number(positive.has(token)) - Number(negative.has(token)), 0);
    const label = score > 0 ? "positive" : score < 0 ? "negative" : "neutral";
    stdout.write(JSON.stringify({
      content: [{ type: "text", text: label }],
      stopReason: "end_turn",
      usage: { input: tokens.length, output: 1, cacheRead: 0, cacheWrite: 0 },
    }));
  } else {
    throw new Error("Unknown operation");
  }
} catch {
  process.exitCode = 1;
}
