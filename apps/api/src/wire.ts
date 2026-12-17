import { randomUUID } from "node:crypto"
import { isIPv4, isIPv6 } from "node:net"
import type { TokenUsage } from "@untethered-router/protocol"

const MAX_IMAGES = 16
const MAX_IMAGE_URL_LEN = 2048
const MAX_IMAGE_DATA_URI_LEN = 8 * 1024 * 1024
const ALLOWED_IMAGE_MIMES = new Set(["image/jpeg", "image/png", "image/webp", "image/gif"])
const ALLOWED_IMAGE_DETAILS = new Set<ImageDetail>(["auto", "low", "high", "original"])

export type Dialect = "anthropic" | "chat" | "responses"
export type ImageDetail = "auto" | "low" | "high" | "original"
export type TextBlock = { readonly type: "text"; readonly text: string }
export type ImageBlock = {
  readonly type: "image"
  readonly url: string
  readonly detail?: ImageDetail
}
export type ToolCallBlock = {
  readonly type: "tool_call"
  readonly id: string
  readonly name: string
  readonly input: Readonly<Record<string, unknown>>
}
export type ToolResultBlock = {
  readonly type: "tool_result"
  readonly id: string
  readonly output: string
  readonly isError?: boolean
}
export type ContentBlock = TextBlock | ImageBlock | ToolCallBlock | ToolResultBlock
export type Message = {
  readonly role: "system" | "user" | "assistant" | "tool"
  readonly content: readonly ContentBlock[]
}
export type Tool = {
  readonly name: string
  readonly description?: string
  readonly inputSchema: Readonly<Record<string, unknown>>
  readonly strict?: boolean
}
export type ToolChoice = "auto" | "none" | "required" | { readonly name: string }

export type InferenceRequest = {
  readonly model: string
  readonly messages: readonly Message[]
  readonly tools: readonly Tool[]
  readonly maxOutputTokens: number
  readonly stream: boolean
  readonly includeUsage?: boolean
  readonly temperature?: number
  readonly topP?: number
  readonly stopSequences?: readonly string[]
  readonly toolChoice?: ToolChoice
  readonly parallelToolCalls?: boolean
}
export type InferenceResult = {
  readonly content: readonly (TextBlock | ToolCallBlock)[]
  readonly usage: TokenUsage
  readonly stopReason: "end_turn" | "max_tokens" | "tool_use" | "stop_sequence" | "refusal"
  readonly stopSequence?: string
}

type JsonObject = Record<string, unknown>

function bad(message: string): never {
  throw new Error(message)
}

function object(value: unknown, name: string): JsonObject {
  if (typeof value !== "object" || value === null || Array.isArray(value)) bad(`${name} must be an object`)
  return value as JsonObject
}

function array(value: unknown, name: string): unknown[] {
  if (!Array.isArray(value)) bad(`${name} must be an array`)
  return value
}

function string(value: unknown, name: string): string {
  if (typeof value !== "string") bad(`${name} must be a string`)
  return value
}

function identifier(value: unknown, name: string): string {
  const result = string(value, name)
  if (!result.trim() || result.length > 1024) bad(`${name} is invalid`)
  return result
}

function optionalBoolean(value: unknown, name: string): boolean | undefined {
  if (value === undefined) return undefined
  if (typeof value !== "boolean") bad(`${name} must be a boolean`)
  return value
}

function optionalNumber(value: unknown, name: string, maximum: number): number | undefined {
  if (value === undefined || value === null) return undefined
  if (typeof value !== "number" || !Number.isFinite(value) || value < 0 || value > maximum) {
    bad(`${name} is outside the supported range`)
  }
  return value
}

function tokenLimit(value: unknown): number {
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value <= 0 || value > 1_000_000) {
    bad("Maximum output tokens must be an integer from 1 to 1000000")
  }
  return value
}

function text(value: unknown, name = "Text"): TextBlock {
  return { type: "text", text: string(value, name) }
}

function hasControlOrSpace(value: string): boolean {
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i)
    if (code <= 0x20 || code === 0x7f) return true
  }
  return false
}

function isPublicIpv4(ip: string): boolean {
  const parts = ip.split(".").map(Number)
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return false
  const [a, b, c] = parts as [number, number, number, number]
  if (a === 0 || a === 10 || a === 127 || a >= 224) return false
  if (a === 100 && (b & 0xc0) === 64) return false
  if (a === 169 && b === 254) return false
  if (a === 172 && b >= 16 && b <= 31) return false
  if (a === 192 && b === 0 && (c === 0 || c === 2)) return false
  if (a === 192 && b === 88 && c === 99) return false
  if (a === 192 && b === 168) return false
  if (a === 198 && (b === 18 || b === 19)) return false
  if (a === 198 && b === 51 && c === 100) return false
  if (a === 203 && b === 0 && c === 113) return false
  return true
}

function parseIpv6Segments(ip: string): number[] | null {
  const lower = ip.toLowerCase()
  const doubleColon = lower.split("::")
  if (doubleColon.length > 2) return null
  const parsePart = (part: string): number[] | null => {
    if (!part) return []
    const items = part.split(":")
    const segs: number[] = []
    for (let i = 0; i < items.length; i += 1) {
      const item = items[i]!
      if (item.includes(".")) {
        if (i !== items.length - 1 || !isIPv4(item)) return null
        const octets = item.split(".").map(Number)
        segs.push(((octets[0]! << 8) | octets[1]!) >>> 0, ((octets[2]! << 8) | octets[3]!) >>> 0)
      } else {
        if (!/^[0-9a-f]{1,4}$/.test(item)) return null
        segs.push(parseInt(item, 16))
      }
    }
    return segs
  }
  const head = parsePart(doubleColon[0]!)
  if (!head) return null
  if (doubleColon.length === 1) return head.length === 8 ? head : null
  const tail = parsePart(doubleColon[1]!)
  if (!tail || head.length + tail.length >= 8) return null
  return [...head, ...new Array<number>(8 - head.length - tail.length).fill(0), ...tail]
}

function isPublicIpv6(ip: string): boolean {
  const segs = parseIpv6Segments(ip)
  if (!segs) return false
  // IPv4-mapped ::ffff:a.b.c.d
  if (segs[0] === 0 && segs[1] === 0 && segs[2] === 0 && segs[3] === 0 && segs[4] === 0 && segs[5] === 0xffff) {
    const mapped = `${segs[6]! >> 8}.${segs[6]! & 0xff}.${segs[7]! >> 8}.${segs[7]! & 0xff}`
    return isPublicIpv4(mapped)
  }
  const isGlobalUnicast = (segs[0]! & 0xe000) === 0x2000
  const is6to4 = segs[0] === 0x2002
  const isIetfSpecial = segs[0] === 0x2001 && (segs[1]! & 0xfe00) === 0
  const isDoc2001 = segs[0] === 0x2001 && segs[1] === 0x0db8
  const isDoc3fff = segs[0] === 0x3fff && (segs[1]! & 0xf000) === 0
  return isGlobalUnicast && !is6to4 && !isIetfSpecial && !isDoc2001 && !isDoc3fff
}

function isAllowedPublicDomain(domain: string): boolean {
  const lower = domain.toLowerCase()
  if (!lower || lower.startsWith(".") || lower.endsWith(".") || lower.includes("..")) return false
  if (
    lower === "localhost" ||
    lower.endsWith(".localhost") ||
    lower.endsWith(".local") ||
    lower.endsWith(".internal") ||
    lower.endsWith(".localdomain") ||
    lower.endsWith(".home.arpa")
  ) {
    return false
  }
  const labels = lower.split(".")
  if (labels.length < 2) return false
  for (const label of labels) {
    if (!label || label.length > 63 || label.startsWith("-") || label.endsWith("-") || !/^[a-z0-9-]+$/.test(label)) {
      return false
    }
  }
  const tld = labels[labels.length - 1]!
  if (/^[0-9]+$/.test(tld) || /^0x[0-9a-f]+$/.test(tld)) return false
  return true
}

function validateHttpsImageUrl(raw: string): string {
  if (raw.length > MAX_IMAGE_URL_LEN || hasControlOrSpace(raw) || raw.includes("\\")) bad("Image URL is invalid")
  if (raw.length < 8 || raw.slice(0, 8).toLowerCase() !== "https://") {
    bad("Image URL must use https:// on the default port without credentials")
  }
  const afterScheme = raw.slice(8)
  const authorityEnd = afterScheme.search(/[/?#]/)
  const rawAuthority = authorityEnd === -1 ? afterScheme : afterScheme.slice(0, authorityEnd)
  if (!rawAuthority || rawAuthority.includes("@")) {
    bad("Image URL must use https:// on the default port without credentials")
  }
  let parsed: URL
  try {
    parsed = new URL(raw)
  } catch {
    bad("Image URL is invalid")
  }
  if (parsed.protocol !== "https:" || parsed.username || parsed.password || parsed.port !== "") {
    bad("Image URL must use https:// on the default port without credentials")
  }
  const rawHost = parsed.hostname
  const unbracketed = rawHost.startsWith("[") && rawHost.endsWith("]") ? rawHost.slice(1, -1) : rawHost
  if (isIPv4(unbracketed)) {
    if (!isPublicIpv4(unbracketed)) bad("Image URL host is not allowed")
  } else if (isIPv6(unbracketed)) {
    if (!isPublicIpv6(unbracketed)) bad("Image URL host is not allowed")
  } else if (!isAllowedPublicDomain(unbracketed)) {
    bad("Image URL host is not allowed")
  }
  const canonical = parsed.href
  if (canonical.length > MAX_IMAGE_URL_LEN) bad("Image URL is invalid")
  return canonical
}

function validateBase64Image(mime: string, data: string): string {
  const mimeLower = mime.toLowerCase()
  if (!ALLOWED_IMAGE_MIMES.has(mimeLower)) {
    bad("Unsupported image media type; expected image/jpeg, image/png, image/webp, or image/gif")
  }
  const prefixLen = "data:".length + mimeLower.length + ";base64,".length
  const maxDataLen = Math.max(0, MAX_IMAGE_DATA_URI_LEN - prefixLen)
  if (
    !data ||
    data.length > maxDataLen ||
    data.length % 4 !== 0 ||
    hasControlOrSpace(data) ||
    !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(data)
  ) {
    bad("Image base64 data is invalid")
  }
  const decoded = Buffer.from(data, "base64")
  if (decoded.length === 0 || decoded.toString("base64") !== data) {
    bad("Image base64 data is invalid")
  }
  return `data:${mimeLower};base64,${data}`
}

function validateImageUrl(raw: string): string {
  if (raw.length > MAX_IMAGE_DATA_URI_LEN || hasControlOrSpace(raw)) bad("Image URL is invalid")
  if (raw.startsWith("data:")) {
    const rest = raw.slice(5)
    const comma = rest.indexOf(",")
    if (comma === -1) bad("Image data URI must be base64-encoded")
    const meta = rest.slice(0, comma)
    const data = rest.slice(comma + 1)
    if (!meta.endsWith(";base64")) bad("Image data URI must be base64-encoded")
    return validateBase64Image(meta.slice(0, -7), data)
  }
  return validateHttpsImageUrl(raw)
}

function parseImageDetail(value: unknown): ImageDetail | undefined {
  if (value === undefined || value === null) return undefined
  if (typeof value !== "string" || !ALLOWED_IMAGE_DETAILS.has(value as ImageDetail)) {
    bad("Unsupported image detail")
  }
  return value as ImageDetail
}

function imageBlock(url: string, detail?: ImageDetail): ImageBlock {
  return detail === undefined ? { type: "image", url } : { type: "image", url, detail }
}

function toolCall(id: unknown, name: unknown, input: unknown): ToolCallBlock {
  return { type: "tool_call", id: identifier(id, "Tool call ID"), name: identifier(name, "Tool name"), input: object(input, "Tool input") }
}

function toolResult(id: unknown, output: string, isError?: boolean): ToolResultBlock {
  return {
    type: "tool_result",
    id: identifier(id, "Tool result ID"),
    output,
    ...(isError === undefined ? {} : { isError }),
  }
}

function parseArguments(value: unknown): unknown {
  const encoded = string(value, "Tool arguments")
  try {
    return JSON.parse(encoded)
  } catch {
    return bad("Tool arguments must be a JSON object")
  }
}

function textContent(value: unknown, allowed: readonly string[]): TextBlock[] {
  if (typeof value === "string") return [text(value)]
  return array(value, "Message content").map((entry) => {
    const part = object(entry, "Content part")
    if (typeof part.type !== "string" || !allowed.includes(part.type)) {
      bad("This content type is unsupported")
    }
    return text(part.text)
  })
}

function reserveImageSlot(counter: { count: number }): void {
  counter.count += 1
  if (counter.count > MAX_IMAGES) bad("Too many images in request")
}

function anthropicContent(value: unknown, role: "user" | "assistant", images: { count: number }): ContentBlock[] {
  if (typeof value === "string") return [text(value)]
  return array(value, "Message content").map((entry) => {
    const part = object(entry, "Content part")
    if (part.type === "text") return text(part.text)
    if (part.type === "image") {
      if (role !== "user") bad("Images are only supported in user messages")
      reserveImageSlot(images)
      const source = object(part.source, "Image source")
      if (source.type === "base64") {
        return imageBlock(validateBase64Image(string(source.media_type, "Image media_type"), string(source.data, "Image data")))
      }
      if (source.type === "url") {
        return imageBlock(validateHttpsImageUrl(string(source.url, "Image URL")))
      }
      return bad("This Anthropic image source is unsupported")
    }
    if (part.type === "tool_use" && role === "assistant") return toolCall(part.id, part.name, part.input)
    if (part.type === "tool_result" && role === "user") {
      const output = textContent(part.content ?? "", ["text"]).map((item) => item.text).join("")
      return toolResult(part.tool_use_id, output, optionalBoolean(part.is_error, "is_error"))
    }
    return bad("This Anthropic content type is unsupported")
  })
}

function chatContent(value: unknown, role: "system" | "user" | "assistant", images: { count: number }): ContentBlock[] {
  if (typeof value === "string") return [text(value)]
  return array(value, "Message content").map((entry) => {
    const part = object(entry, "Content part")
    if (part.type === "text") return text(part.text)
    if (part.type === "image_url") {
      if (role !== "user") bad("Images are only supported in user messages")
      reserveImageSlot(images)
      const img = object(part.image_url, "Image URL object")
      return imageBlock(validateImageUrl(string(img.url, "Image URL")), parseImageDetail(img.detail))
    }
    return bad("This content type is unsupported")
  })
}

function responsesContent(value: unknown, role: "system" | "user" | "assistant", images: { count: number }): ContentBlock[] {
  if (typeof value === "string") return [text(value)]
  return array(value, "Message content").map((entry) => {
    const part = object(entry, "Content part")
    if (part.type === "input_text" || part.type === "output_text") return text(part.text)
    if (part.type === "input_image") {
      if (role !== "user") bad("Images are only supported in user messages")
      reserveImageSlot(images)
      if (part.file_id !== undefined && part.file_id !== null) {
        bad("Image file_id references are unsupported; provide image_url")
      }
      return imageBlock(validateImageUrl(string(part.image_url, "Image URL")), parseImageDetail(part.detail))
    }
    return bad("This content type is unsupported")
  })
}

function anthropicMessages(body: JsonObject): Message[] {
  const messages: Message[] = []
  const images = { count: 0 }
  if (body.system !== undefined) messages.push({ role: "system", content: textContent(body.system, ["text"]) })
  for (const value of array(body.messages, "Messages")) {
    const item = object(value, "Message")
    const role = item.role
    if (role !== "user" && role !== "assistant") bad("Anthropic message roles must be user or assistant")
    messages.push({ role, content: anthropicContent(item.content, role, images) })
  }
  return messages
}

function chatMessages(body: JsonObject): Message[] {
  const images = { count: 0 }
  return array(body.messages, "Messages").map((entry): Message => {
    const item = object(entry, "Message")
    if (item.role === "tool") {
      const output = textContent(item.content, ["text"]).map((part) => part.text).join("")
      return { role: "tool", content: [toolResult(item.tool_call_id, output)] }
    }
    const role = item.role === "developer" ? "system" : item.role
    if (role !== "system" && role !== "user" && role !== "assistant") bad("This message role is unsupported")
    if (item.function_call !== undefined && item.function_call !== null) {
      bad("Use tool_calls for Chat Completions function calls")
    }
    const content: ContentBlock[] =
      role === "assistant" && item.content == null ? [] : chatContent(item.content, role, images)
    if (item.tool_calls !== undefined) {
      if (role !== "assistant") bad("Only assistant messages may include tool calls")
      for (const value of array(item.tool_calls, "Tool calls")) {
        const call = object(value, "Tool call")
        if (call.type !== "function") bad("Only function tools are supported")
        const fn = object(call.function, "Function")
        content.push(toolCall(call.id, fn.name, parseArguments(fn.arguments)))
      }
    }
    if (!content.length) bad("Message content or tool calls are required")
    return { role, content }
  })
}

function responsesMessages(body: JsonObject): Message[] {
  const messages: Message[] = []
  const images = { count: 0 }
  if (body.instructions != null) messages.push({ role: "system", content: [text(body.instructions)] })
  if (typeof body.input === "string") return [...messages, { role: "user", content: [text(body.input)] }]
  for (const value of array(body.input, "Input")) {
    const item = object(value, "Input item")
    if (item.type === "function_call") {
      const call = toolCall(item.call_id, item.name, parseArguments(item.arguments))
      messages.push({ role: "assistant", content: [call] })
      continue
    }
    if (item.type === "function_call_output") {
      const output = textContent(item.output, ["input_text", "output_text"]).map((part) => part.text).join("")
      messages.push({ role: "tool", content: [toolResult(item.call_id, output)] })
      continue
    }
    if (item.type !== undefined && item.type !== "message") bad("This Responses input item type is unsupported")
    const role = item.role === "developer" ? "system" : item.role
    if (role !== "system" && role !== "user" && role !== "assistant") bad("This message role is unsupported")
    messages.push({ role, content: responsesContent(item.content, role, images) })
  }
  return messages
}

function parseTools(dialect: Dialect, value: unknown): Tool[] {
  if (value === undefined) return []
  return array(value, "Tools").map((entry): Tool => {
    const tool = object(entry, "Tool")
    if (dialect === "anthropic" ? tool.type !== undefined && tool.type !== "custom" : tool.type !== "function") {
      bad("Only caller-executed function tools are supported")
    }
    const definition = dialect === "chat" ? object(tool.function, "Function") : tool
    const description = definition.description == null ? undefined : string(definition.description, "Tool description")
    const strict = definition.strict == null ? undefined : optionalBoolean(definition.strict, "strict")
    return {
      name: identifier(definition.name, "Tool name"),
      inputSchema: object((dialect === "anthropic" ? definition.input_schema : definition.parameters) ?? { type: "object" }, "Tool input schema"),
      ...(description === undefined ? {} : { description }),
      ...(strict === undefined ? {} : { strict }),
    }
  })
}

function parseToolChoice(dialect: Dialect, value: unknown): ToolChoice | undefined {
  if (value == null) return undefined
  if (value === "auto" || value === "none" || value === "required") return value
  const choice = object(value, "Tool choice")
  if (dialect === "anthropic") {
    if (choice.type === "auto" || choice.type === "none") return choice.type
    if (choice.type === "any") return "required"
    if (choice.type === "tool") return { name: identifier(choice.name, "Tool name") }
  } else if (choice.type === "function") {
    const selection = dialect === "chat" ? object(choice.function, "Function selection") : choice
    return { name: identifier(selection.name, "Tool name") }
  }
  return bad("This tool choice is unsupported")
}

function verifyStateless(body: JsonObject): void {
  if (
    optionalBoolean(body.store, "store") === true ||
    optionalBoolean(body.background, "background") === true ||
    body.previous_response_id != null || body.conversation != null ||
    body.container != null || body.context_management != null
  ) {
    bad("This API requires stateless requests. Resend the complete conversation with store disabled.")
  }
  if (body.n !== undefined && body.n !== 1) bad("One completion per request is supported")
  if (
    body.audio != null || body.modalities != null || body.prediction != null || body.web_search_options != null ||
    body.response_format != null || (body.text != null && object(body.text, "Response text").format != null &&
      object(object(body.text, "Response text").format, "Response text format").type !== "text")
  ) {
    bad("Only text responses and caller-executed function tools are supported")
  }
}

function request(dialect: Dialect, raw: unknown, countOnly: boolean): InferenceRequest {
  const body = object(raw, "Request")
  verifyStateless(body)
  const messages = dialect === "anthropic" ? anthropicMessages(body)
    : dialect === "chat" ? chatMessages(body) : responsesMessages(body)
  if (!messages.length) bad("At least one message is required")
  const tools = parseTools(dialect, body.tools)
  const toolChoice = parseToolChoice(dialect, body.tool_choice)
  if (typeof toolChoice === "object" && !tools.some((tool) => tool.name === toolChoice.name)) {
    bad("The selected tool is undefined")
  }
  const streamOptions = body.stream_options == null ? {} : object(body.stream_options, "Stream options")
  const includeUsage = optionalBoolean(streamOptions.include_usage, "include_usage")
  const temperature = optionalNumber(body.temperature, "temperature", dialect === "anthropic" ? 1 : 2)
  const topP = optionalNumber(body.top_p, "top_p", 1)
  const disableParallel = dialect === "anthropic" && typeof body.tool_choice === "object" && body.tool_choice !== null
    ? optionalBoolean(object(body.tool_choice, "Tool choice").disable_parallel_tool_use, "disable_parallel_tool_use")
    : undefined
  const parallelToolCalls = disableParallel === undefined
    ? optionalBoolean(body.parallel_tool_calls, "parallel_tool_calls")
    : !disableParallel
  const stop = body.stop ?? body.stop_sequences
  const stopSequences = stop == null ? undefined : typeof stop === "string" ? [stop]
    : array(stop, "Stop sequences").map((part) => string(part, "Stop sequence"))
  const limit = dialect === "anthropic" ? body.max_tokens
    : dialect === "chat" ? body.max_completion_tokens ?? body.max_tokens ?? 1024 : body.max_output_tokens ?? 1024
  return {
    model: identifier(body.model, "Model"),
    messages,
    tools,
    maxOutputTokens: countOnly ? 1 : tokenLimit(limit),
    stream: !countOnly && (optionalBoolean(body.stream, "stream") ?? false),
    ...(includeUsage === undefined ? {} : { includeUsage }),
    ...(temperature === undefined ? {} : { temperature }),
    ...(topP === undefined ? {} : { topP }),
    ...(stopSequences === undefined ? {} : { stopSequences }),
    ...(toolChoice === undefined ? {} : { toolChoice }),
    ...(parallelToolCalls === undefined ? {} : { parallelToolCalls }),
  }
}

export function parseRequest(dialect: Dialect, payload: unknown): InferenceRequest {
  return request(dialect, payload, false)
}

export function parseTokenCountRequest(dialect: Dialect, payload: unknown): InferenceRequest {
  return request(dialect, payload, true)
}

const noCache = { "cache-control": "no-store" }

function json(value: unknown, status = 200, headers: HeadersInit = {}): Response {
  return Response.json(value, { status, headers: { ...noCache, ...headers } })
}

type Event = { readonly name?: string; readonly data: unknown }
const event = (type: string, data: JsonObject = {}): Event => ({ name: type, data: { type, ...data } })

function events(items: readonly Event[]): Response {
  const encoder = new TextEncoder()
  const iterator = items[Symbol.iterator]()
  return new Response(new ReadableStream<Uint8Array>({
    pull(controller) {
      const item = iterator.next()
      if (item.done) {
        controller.close()
        return
      }
      const value = item.value
      const name = value.name ? `event: ${value.name}\n` : ""
      const data = value.data === "[DONE]" ? "[DONE]" : JSON.stringify(value.data)
      controller.enqueue(encoder.encode(`${name}data: ${data}\n\n`))
    },
    cancel() {
      iterator.return?.()
    },
  }), { headers: { ...noCache, "content-type": "text/event-stream; charset=utf-8", "x-accel-buffering": "no" } })
}

const unixTime = () => Math.floor(Date.now() / 1000)
const id = (prefix: string) => prefix + randomUUID().replaceAll("-", "")

function anthropicUsage(usage: TokenUsage) {
  return {
    input_tokens: usage.input,
    output_tokens: usage.output,
    cache_creation_input_tokens: usage.cacheWrite,
    cache_read_input_tokens: usage.cacheRead,
  }
}

function openaiUsage(usage: TokenUsage) {
  const input = usage.input + usage.cacheRead + usage.cacheWrite
  return {
    input_tokens: input,
    output_tokens: usage.output,
    total_tokens: input + usage.output,
    input_tokens_details: { cached_tokens: usage.cacheRead, cache_write_tokens: usage.cacheWrite },
    output_tokens_details: { reasoning_tokens: 0 },
  }
}

function anthropicAnswer(request: InferenceRequest, result: InferenceResult): Response {
  const content = result.content.map((item) => item.type === "text" ? item : { type: "tool_use", id: item.id, name: item.name, input: item.input } as const)
  const message = {
    id: id("msg_"), type: "message", role: "assistant", model: request.model, content,
    stop_reason: result.stopReason, stop_sequence: result.stopSequence ?? null,
    usage: anthropicUsage(result.usage),
  }
  if (!request.stream) return json(message)
  const output = [event("message_start", {
    message: { ...message, content: [], stop_reason: null, stop_sequence: null, usage: { ...message.usage, output_tokens: 0 } },
  })]
  for (const [index, part] of content.entries()) {
    const start = part.type === "text" ? { ...part, text: "" } : { ...part, input: {} }
    const delta = part.type === "text" ? { type: "text_delta", text: part.text }
      : { type: "input_json_delta", partial_json: JSON.stringify(part.input) }
    output.push(
      event("content_block_start", { index, content_block: start }),
      event("content_block_delta", { index, delta }),
      event("content_block_stop", { index }),
    )
  }
  output.push(event("message_delta", {
    delta: { stop_reason: message.stop_reason, stop_sequence: message.stop_sequence },
    usage: { output_tokens: result.usage.output },
  }), event("message_stop"))
  return events(output)
}

function chatAnswer(request: InferenceRequest, result: InferenceResult): Response {
  const blocks = result.content.filter((item): item is TextBlock => item.type === "text")
  const calls = result.content.filter((item): item is ToolCallBlock => item.type === "tool_call")
  const toolCalls = calls.map((item) => ({
    id: item.id, type: "function", function: { name: item.name, arguments: JSON.stringify(item.input) },
  }))
  const common = { id: id("chatcmpl-"), created: unixTime(), model: request.model }
  const finish = result.stopReason === "max_tokens" ? "length"
    : result.stopReason === "tool_use" ? "tool_calls" : result.stopReason === "refusal" ? "content_filter" : "stop"
  const normalized = openaiUsage(result.usage)
  const usage = {
    prompt_tokens: normalized.input_tokens,
    completion_tokens: normalized.output_tokens,
    total_tokens: normalized.total_tokens,
    prompt_tokens_details: normalized.input_tokens_details,
    completion_tokens_details: normalized.output_tokens_details,
  }
  if (!request.stream) {
    return json({
      ...common, object: "chat.completion", usage,
      choices: [{
        index: 0, finish_reason: finish, logprobs: null,
        message: {
          role: "assistant", content: blocks.length ? blocks.map((item) => item.text).join("") : null,
          ...(toolCalls.length ? { tool_calls: toolCalls } : {}),
          refusal: null,
        },
      }],
    })
  }
  const chunk = (delta: JsonObject, reason: string | null = null): Event => ({
    data: {
      ...common, object: "chat.completion.chunk", choices: [{ index: 0, delta, finish_reason: reason, logprobs: null }],
      ...(request.includeUsage ? { usage: null } : {}),
    },
  })
  const output = [chunk({ role: "assistant", content: "" })]
  for (const block of blocks) output.push(chunk({ content: block.text }))
  for (const [index, call] of toolCalls.entries()) output.push(chunk({ tool_calls: [{ index, ...call }] }))
  output.push(chunk({}, finish))
  if (request.includeUsage) output.push({ data: { ...common, object: "chat.completion.chunk", choices: [], usage } })
  output.push({ data: "[DONE]" })
  return events(output)
}

function responsesAnswer(request: InferenceRequest, result: InferenceResult): Response {
  const limited = result.stopReason === "max_tokens"
  const output = result.content.map((part) => part.type === "text" ? {
    id: id("msg_"), type: "message" as const, role: "assistant", status: limited ? "incomplete" : "completed",
    content: [{ type: "output_text" as const, text: part.text, annotations: [], logprobs: [] }],
  } : {
    id: id("fc_"), type: "function_call" as const, call_id: part.id, name: part.name,
    arguments: JSON.stringify(part.input), status: "completed",
  })
  const response = {
    id: id("resp_"), object: "response", created_at: unixTime(), model: request.model, output,
    status: limited ? "incomplete" : "completed",
    incomplete_details: limited ? { reason: "max_output_tokens" } : null,
    error: null, instructions: null, metadata: {}, store: false, background: false,
    previous_response_id: null, max_output_tokens: request.maxOutputTokens,
    parallel_tool_calls: request.parallelToolCalls ?? true,
    temperature: request.temperature ?? 1, top_p: request.topP ?? 1,
    tool_choice: typeof request.toolChoice === "object" ? { type: "function", name: request.toolChoice.name }
      : request.toolChoice ?? "auto",
    tools: request.tools.map((tool) => ({
      type: "function", name: tool.name, description: tool.description ?? null,
      parameters: tool.inputSchema, strict: tool.strict ?? false,
    })),
    text: { format: { type: "text" } }, truncation: "disabled",
    usage: openaiUsage(result.usage),
  }
  if (!request.stream) return json(response)
  const pending = { ...response, status: "in_progress", output: [], usage: null, incomplete_details: null }
  const outputEvents: Event[] = []
  const push = (type: string, data: JsonObject) => outputEvents.push(event(type, { ...data, sequence_number: outputEvents.length }))
  push("response.created", { response: pending })
  push("response.in_progress", { response: pending })
  for (const [output_index, item] of output.entries()) {
    const item_id = item.id
    if (item.type === "message") {
      push("response.output_item.added", { output_index, item: { ...item, status: "in_progress", content: [] } })
      const part = item.content[0]!
      const indexes = { item_id, output_index, content_index: 0 }
      push("response.content_part.added", { ...indexes, part: { ...part, text: "" } })
      push("response.output_text.delta", { ...indexes, delta: part.text, logprobs: [] })
      push("response.output_text.done", { ...indexes, text: part.text, logprobs: [] })
      push("response.content_part.done", { ...indexes, part })
    } else {
      push("response.output_item.added", { output_index, item: { ...item, status: "in_progress", arguments: "" } })
      push("response.function_call_arguments.delta", { item_id, output_index, delta: item.arguments })
      push("response.function_call_arguments.done", { item_id, output_index, arguments: item.arguments, name: item.name })
    }
    push("response.output_item.done", { output_index, item })
  }
  push(limited ? "response.incomplete" : "response.completed", { response })
  return events(outputEvents)
}

export function renderResult(dialect: Dialect, request: InferenceRequest, result: InferenceResult): Response {
  switch (dialect) {
    case "anthropic": return anthropicAnswer(request, result)
    case "chat": return chatAnswer(request, result)
    case "responses": return responsesAnswer(request, result)
  }
}

export function renderTokenCount(dialect: Dialect, inputTokens: number): Response {
  return json(dialect === "responses" ? { object: "response.input_tokens", input_tokens: inputTokens }
    : { input_tokens: inputTokens })
}

export function renderModels(dialect: Dialect, models: string[]): Response {
  if (dialect === "anthropic") {
    return json({
      data: models.map((model) => ({ id: model, type: "model", display_name: model, created_at: "1970-01-01T00:00:00Z" })),
      has_more: false, first_id: models[0] ?? null, last_id: models.at(-1) ?? null,
    })
  }
  return json({ object: "list", data: models.map((model) => ({ id: model, object: "model", created: 0, owned_by: "untethered-router" })) })
}

export function formatError(dialect: Dialect, status: number, message: string): Response {
  const type = status === 401 ? "authentication_error" : status === 403 ? "permission_error"
    : status === 404 ? "not_found_error" : status === 429 ? "rate_limit_error"
      : status >= 500 ? "api_error" : "invalid_request_error"
  const headers = status === 402 || status === 409 ? { "x-should-retry": "false" } : undefined
  return dialect === "anthropic" ? json({ type: "error", error: { type, message } }, status, headers)
    : json({ error: { type, message, param: null, code: null } }, status, headers)
}
