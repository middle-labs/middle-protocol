import assert from "node:assert/strict"
import test from "node:test"
import Anthropic from "@anthropic-ai/sdk"
import OpenAI from "openai"
import {
  formatError, parseRequest, parseTokenCountRequest,
  renderModels, renderResult, renderTokenCount, type Dialect, type InferenceResult,
} from "./wire.js"

const response: InferenceResult = {
  content: [
    { type: "text", text: "I'll check." },
    { type: "tool_call", id: "call_1", name: "lookup", input: { item: "ticket" } },
  ],
  stopReason: "tool_use",
  usage: { input: 10, output: 11, cacheRead: 13, cacheWrite: 17 },
}
const tool = { name: "lookup", schema: { type: "object", properties: { item: { type: "string" } } } }

function decodeSse(value: string) {
  return value.trimEnd().split("\n\n").map((chunk) => {
    const data = chunk.split("\n").find((line) => line.startsWith("data: "))?.slice(6)
    if (!data) throw new Error("Missing SSE data")
    return data === "[DONE]" ? "[DONE]" : JSON.parse(data)
  })
}

test("Anthropic text and caller-run tools round-trip with native usage", async () => {
  const request = parseRequest("anthropic", {
    model: "test-model", system: [{ type: "text", text: "Use named tools." }], max_tokens: 64,
    tools: [{ name: tool.name, input_schema: tool.schema, strict: true }],
    tool_choice: { type: "tool", name: tool.name, disable_parallel_tool_use: true },
    messages: [
      { role: "assistant", content: [{ type: "tool_use", id: "call_1", name: tool.name, input: { item: "ticket" } }] },
      { role: "user", content: [{ type: "tool_result", tool_use_id: "call_1", content: "done", is_error: false }] },
    ],
  })
  assert.deepEqual(request.messages[0], { role: "system", content: [{ type: "text", text: "Use named tools." }] })
  assert.deepEqual(request.messages[1]?.content[0], response.content[1])
  assert.deepEqual(request.messages[2]?.content[0], { type: "tool_result", id: "call_1", output: "done", isError: false })
  assert.deepEqual(request.toolChoice, { name: tool.name })
  assert.equal(request.parallelToolCalls, false)
  const result = renderResult("anthropic", request, response)
  assert.equal(result.headers.get("cache-control"), "no-store")
  const message = await result.json()
  assert.deepEqual(message.content[1], { type: "tool_use", id: "call_1", name: "lookup", input: { item: "ticket" } })
  assert.deepEqual(message.usage, {
    input_tokens: 10, output_tokens: 11, cache_read_input_tokens: 13, cache_creation_input_tokens: 17,
  })
  const stream = decodeSse(await renderResult("anthropic", { ...request, stream: true }, response).text())
  assert.deepEqual(stream.map((entry) => entry.type), [
    "message_start", "content_block_start", "content_block_delta", "content_block_stop",
    "content_block_start", "content_block_delta", "content_block_stop", "message_delta", "message_stop",
  ])
  assert.equal(stream[5].delta.partial_json, '{"item":"ticket"}')
  assert.equal(stream[7].delta.stop_reason, "tool_use")
})

test("OpenAI Chat Completions preserves tool rounds and collects SSE usage", async () => {
  const request = parseRequest("chat", {
    model: "test-model", max_completion_tokens: 128, stream: true, stream_options: { include_usage: true },
    tools: [{ type: "function", function: { name: tool.name, parameters: tool.schema } }],
    messages: [
      { role: "developer", content: "Use tools." },
      { role: "assistant", content: null, tool_calls: [{ id: "call_1", type: "function", function: { name: tool.name, arguments: '{"item":"ticket"}' } }] },
      { role: "tool", tool_call_id: "call_1", content: "done" },
    ],
  })
  assert.equal(request.maxOutputTokens, 128)
  assert.deepEqual(request.messages[1]?.content[0], response.content[1])
  assert.deepEqual(request.messages[2]?.content[0], { type: "tool_result", id: "call_1", output: "done" })
  const json = await renderResult("chat", { ...request, stream: false }, response).json()
  assert.equal(json.choices[0].finish_reason, "tool_calls")
  assert.equal(json.choices[0].message.tool_calls[0].function.arguments, '{"item":"ticket"}')
  assert.equal(json.usage.prompt_tokens, 40)
  assert.equal(json.usage.total_tokens, 51)
  assert.equal(json.usage.prompt_tokens_details.cached_tokens, 13)
  const stream = decodeSse(await renderResult("chat", request, response).text())
  assert.equal(stream[0].choices[0].delta.role, "assistant")
  assert.equal(stream[2].choices[0].delta.tool_calls[0].index, 0)
  assert.equal(stream[3].choices[0].finish_reason, "tool_calls")
  assert.deepEqual(stream[4].choices, [])
  assert.equal(stream[4].usage.completion_tokens, 11)
  assert.equal(stream[5], "[DONE]")
})

test("Responses preserves function items and emits correctly indexed native events", async () => {
  const request = parseRequest("responses", {
    model: "test-model", max_output_tokens: 128, stream: true, store: false, instructions: "Use tools.",
    input: [
      { role: "user", content: [{ type: "input_text", text: "look up the ticket" }] },
      { type: "function_call", id: "fc_1", call_id: "call_1", name: "lookup", arguments: '{"item":"ticket"}' },
      { type: "function_call_output", call_id: "call_1", output: "done" },
    ],
    tools: [{ type: "function", name: tool.name, parameters: tool.schema, strict: false }],
  })
  assert.deepEqual(request.messages[2]?.content[0], response.content[1])
  assert.deepEqual(request.messages[3]?.content[0], { type: "tool_result", id: "call_1", output: "done" })
  const json = await renderResult("responses", { ...request, stream: false }, response).json()
  assert.equal(json.object, "response")
  assert.equal(json.store, false)
  assert.equal(json.usage.input_tokens, 40)
  assert.equal(json.output[1].call_id, "call_1")
  const stream = decodeSse(await renderResult("responses", request, response).text())
  for (const [i, entry] of stream.entries()) assert.equal(entry.sequence_number, i)
  assert.deepEqual(stream.map((entry) => entry.type), [
    "response.created", "response.in_progress", "response.output_item.added", "response.content_part.added",
    "response.output_text.delta", "response.output_text.done", "response.content_part.done", "response.output_item.done",
    "response.output_item.added", "response.function_call_arguments.delta", "response.function_call_arguments.done",
    "response.output_item.done", "response.completed",
  ])
  assert.equal(stream[9].output_index, 1)
  assert.equal(stream[9].item_id, stream[8].item.id)
  assert.equal(stream[12].response.usage.input_tokens_details.cache_write_tokens, 17)
  const limited = decodeSse(await renderResult("responses", request, { ...response, stopReason: "max_tokens" }).text())
  assert.equal(limited.at(-1).type, "response.incomplete")
  assert.equal(limited.at(-1).response.incomplete_details.reason, "max_output_tokens")
})

test("stateful features and unsafe or unsupported request forms fail before execution", () => {
  const request = { model: "test-model", input: "text" }
  for (const feature of [
    { store: true }, { background: true }, { previous_response_id: "resp_1" }, { conversation: "conv_1" },
    { context_management: [{}] }, { tools: [{ type: "web_search" }] },
    { input: [{ role: "user", content: [{ type: "input_image", file_id: "file_123" }] }] },
    { input: [{ role: "user", content: [{ type: "input_image", image_url: "http://example.com/a.png" }] }] },
    { input: [{ role: "user", content: [{ type: "input_image", image_url: "https://cdn.example.com\\@169.254.169.254/latest/meta-data" }] }] },
    { input: [{ role: "user", content: [{ type: "input_image", image_url: "https://@cdn.example.com/a.png" }] }] },
    { input: [{ role: "user", content: [{ type: "input_image", image_url: "https://127.0.0.1/a.png" }] }] },
    { input: [{ role: "user", content: [{ type: "input_image", image_url: "https://127.0.0.1../a.png" }] }] },
    { input: [{ role: "user", content: [{ type: "input_image", image_url: "https://169.254.169.254../latest/meta-data" }] }] },
    { input: [{ role: "user", content: [{ type: "input_image", image_url: "https://.foo/a.png" }] }] },
    { input: [{ role: "user", content: [{ type: "input_image", image_url: "https://192.0.0.1/a.png" }] }] },
    { input: [{ role: "user", content: [{ type: "input_image", image_url: "https://[fdaa:0:1::2]/a.png" }] }] },
    { input: [{ role: "user", content: [{ type: "input_image", image_url: "https://[2002:7f00:0001::1]/a.png" }] }] },
    { input: [{ role: "user", content: [{ type: "input_image", image_url: "https://[2001:0::1]/a.png" }] }] },
    { input: [{ role: "user", content: [{ type: "input_image", image_url: "https://[3fff::1]/a.png" }] }] },
    { input: [{ role: "user", content: [{ type: "input_image", image_url: "data:image/svg+xml;base64,PHN2Zz48L3N2Zz4=" }] }] },
  ]) {
    assert.throws(() => parseRequest("responses", { ...request, ...feature }))
  }
  assert.throws(() => parseRequest("chat", { model: "test", messages: [{ role: "user", content: "text" }], max_tokens: -1 }))
  assert.throws(() => parseRequest("anthropic", { model: "test", messages: [{ role: "user", content: "text" }] }))
})

test("image inputs parse and validate identically across Chat, Responses, and Anthropic dialects", () => {
  const pngB64 = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg=="
  const dataUri = `data:image/png;base64,${pngB64}`

  const chat = parseRequest("chat", {
    model: "deepseek-v4.1-flash",
    messages: [{
      role: "user",
      content: [
        { type: "image_url", image_url: { url: `data:IMAGE/PNG;base64,${pngB64}`, detail: "high" } },
        { type: "text", text: "What is in this image?" },
      ],
    }],
  })
  assert.deepEqual(chat.messages[0]?.content, [
    { type: "image", url: dataUri, detail: "high" },
    { type: "text", text: "What is in this image?" },
  ])

  const responses = parseRequest("responses", {
    model: "deepseek-v4.1-flash",
    input: [{
      role: "user",
      content: [
        { type: "input_image", image_url: "https://cdn.example.com/photo.jpg", detail: "low" },
        { type: "input_text", text: "Describe it." },
      ],
    }],
  })
  assert.deepEqual(responses.messages[0]?.content, [
    { type: "image", url: "https://cdn.example.com/photo.jpg", detail: "low" },
    { type: "text", text: "Describe it." },
  ])

  const anthropic = parseRequest("anthropic", {
    model: "deepseek-v4.1-flash",
    max_tokens: 64,
    messages: [{
      role: "user",
      content: [
        { type: "image", source: { type: "base64", media_type: "image/png", data: pngB64 } },
        { type: "image", source: { type: "url", url: "https://cdn.example.com/chart.webp" } },
        { type: "text", text: "Compare both." },
      ],
    }],
  })
  assert.deepEqual(anthropic.messages[0]?.content, [
    { type: "image", url: dataUri },
    { type: "image", url: "https://cdn.example.com/chart.webp" },
    { type: "text", text: "Compare both." },
  ])

  assert.throws(() => parseRequest("chat", {
    model: "m",
    messages: [{ role: "system", content: [{ type: "image_url", image_url: { url: dataUri } }] }],
  }))
  assert.throws(() => parseRequest("chat", {
    model: "m",
    messages: [{ role: "user", content: Array.from({ length: 17 }, () => ({ type: "image_url", image_url: { url: dataUri } })) }],
  }), /Too many images/)
})

test("count, models, and payment errors use dialect-native bodies", async () => {
  const count = parseTokenCountRequest("anthropic", { model: "test", messages: [{ role: "user", content: "data" }] })
  assert.equal(count.stream, false)
  assert.deepEqual(await renderTokenCount("anthropic", 19).json(), { input_tokens: 19 })
  assert.deepEqual(await renderTokenCount("responses", 19).json(), { object: "response.input_tokens", input_tokens: 19 })
  assert.equal((await renderModels("anthropic", ["test"]).json()).data[0].display_name, "test")
  assert.equal((await renderModels("chat", ["test"]).json()).data[0].object, "model")
  const error = formatError("anthropic", 409, "Payment requires reconciliation")
  assert.equal(error.headers.get("x-should-retry"), "false")
  assert.equal((await error.json()).type, "error")
})

test("official SDKs reconstruct text and tool calls from all three native SSE dialects", async () => {
  const paths: Record<string, Dialect> = {
    "/v1/messages": "anthropic",
    "/v1/chat/completions": "chat",
    "/v1/responses": "responses",
  }
  const dispatched: Dialect[] = []
  const fakeFetch: typeof fetch = async (resource, options) => {
    const incoming = new Request(resource, options)
    const dialect = paths[new URL(incoming.url).pathname]
    assert.ok(dialect)
    const request = parseRequest(dialect, await incoming.json())
    assert.equal(request.stream, true)
    assert.equal(request.tools[0]?.name, tool.name)
    dispatched.push(dialect)
    return renderResult(dialect, request, response)
  }
  const anthropic = new Anthropic({
    apiKey: "fixture", baseURL: "https://fixture.invalid", fetch: fakeFetch, maxRetries: 0,
  })
  const openai = new OpenAI({
    apiKey: "fixture", baseURL: "https://fixture.invalid/v1", fetch: fakeFetch, maxRetries: 0,
  })

  const anthropicMessage = await anthropic.messages.stream({
    model: "test-model", max_tokens: 16, messages: [{ role: "user", content: "Look up the ticket." }],
    tools: [{ name: tool.name, input_schema: { type: "object", properties: tool.schema.properties } }],
  }).finalMessage()
  assert.equal(anthropicMessage.stop_reason, "tool_use")
  assert.equal(anthropicMessage.usage.output_tokens, 11)
  const anthropicCall = anthropicMessage.content[1]
  assert.equal(anthropicCall?.type, "tool_use")
  assert.deepEqual(anthropicCall.input, { item: "ticket" })

  const chat = await openai.chat.completions.stream({
    model: "test-model", messages: [{ role: "user", content: "Look up the ticket." }],
    tools: [{ type: "function", function: { name: tool.name, parameters: tool.schema } }],
    stream_options: { include_usage: true },
  }).finalChatCompletion()
  assert.equal(chat.choices[0]?.finish_reason, "tool_calls")
  assert.equal(chat.usage?.total_tokens, 51)
  const chatCall = chat.choices[0]?.message.tool_calls?.[0]
  assert.equal(chatCall?.type, "function")
  assert.deepEqual(JSON.parse(chatCall.function.arguments), { item: "ticket" })

  const result = await openai.responses.stream({
    model: "test-model", input: "Look up the ticket.", store: false,
    tools: [{ type: "function", name: tool.name, parameters: tool.schema, strict: false }],
  }).finalResponse()
  assert.equal(result.output_text, "I'll check.")
  assert.equal(result.usage?.total_tokens, 51)
  const responsesCall = result.output[1]
  assert.equal(responsesCall?.type, "function_call")
  assert.equal(responsesCall.call_id, "call_1")
  assert.deepEqual(JSON.parse(responsesCall.arguments), { item: "ticket" })
  assert.deepEqual(dispatched, ["anthropic", "chat", "responses"])
})
