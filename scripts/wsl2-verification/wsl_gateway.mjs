#!/usr/bin/env node
// Loopback-only fake gateway for the disposable WSL2 acceptance lane.
//
// This is a harness fixture, not a product component. It runs inside the
// disposable test distribution because the product's synthetic test-endpoint
// config points the client at the literal loopback address `127.0.0.1:<port>`.
// The Windows-side Alloto process uses the repository's Python
// `loopback_server.py` fixture on the same numeric port for its model-list
// request; WSL2 and Windows have separate loopback namespaces, so both servers
// can bind the same loopback port without crossing the VM boundary.
//
// Boundaries:
//   * binds only the literal 127.0.0.1 on a configured nonzero port;
//   * reads its synthetic key/model and evidence paths from one JSON file whose
//     path is the only command-line argument (the key is never in argv);
//   * serves only GET /v1/models, POST /v1/messages, POST /v1/responses and
//     POST /v1/chat/completions, with exact synthetic bearer key and model;
//   * records only method, path, whether the key matched, the fixed model,
//     status and rejection reason in an append-only JSONL evidence file;
//   * never logs or stores the Authorization value or raw request body and
//     never opens an outbound connection.

import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";

const CONFIG_PATH = process.argv[2];
if (!CONFIG_PATH) {
  process.stderr.write("wsl_gateway: config path argument required\n");
  process.exit(2);
}

function failConfig(code) {
  process.stderr.write(`wsl_gateway: ${code}\n`);
  process.exit(2);
}

let config;
try {
  config = JSON.parse(fs.readFileSync(CONFIG_PATH, "utf8"));
} catch {
  failConfig("config_unreadable");
}

const port = config?.port;
const apiKey = config?.apiKey;
const model = config?.model;
const outputText = config?.outputText;
const stateFile = config?.stateFile;
const evidenceFile = config?.evidenceFile;
if (
  !Number.isInteger(port) ||
  port <= 0 ||
  port > 65535 ||
  typeof apiKey !== "string" ||
  apiKey.length === 0 ||
  typeof model !== "string" ||
  model.length === 0 ||
  typeof outputText !== "string" ||
  typeof stateFile !== "string" ||
  typeof evidenceFile !== "string"
) {
  failConfig("config_invalid");
}

const EXPECTED_KEY = Buffer.from(apiKey, "utf8");
const MAX_BODY_BYTES = 2 * 1024 * 1024;
const REQUEST_TIMEOUT_MS = 5000;
const PATHS = new Map([
  ["/v1/models", "GET"],
  ["/v1/messages", "POST"],
  ["/v1/responses", "POST"],
  ["/v1/chat/completions", "POST"],
]);

let nextRequestId = 0;
try {
  // A restarted disposable gateway continues the existing ledger's numbering.
  nextRequestId = fs
    .readFileSync(evidenceFile, "utf8")
    .split("\n")
    .filter((line) => line.trim().length > 0).length;
} catch {
  nextRequestId = 0;
}

function writeState(value) {
  const pending = `${stateFile}.pending.${process.pid}`;
  fs.writeFileSync(pending, JSON.stringify(value));
  fs.renameSync(pending, stateFile);
}

function record(row) {
  nextRequestId += 1;
  const line = `${JSON.stringify({ request_id: nextRequestId, ...row })}\n`;
  const fd = fs.openSync(evidenceFile, "a", 0o600);
  try {
    fs.writeSync(fd, line);
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
}

function sendJson(response, status, payload) {
  const body = Buffer.from(JSON.stringify(payload), "utf8");
  response.writeHead(status, {
    "Content-Type": "application/json",
    "Content-Length": String(body.length),
    Connection: "close",
  });
  response.end(body);
}

function sendError(response, status, code, message) {
  sendJson(response, status, { error: { type: code, message } });
}

function sendSse(response, events) {
  response.writeHead(200, {
    "Content-Type": "text/event-stream; charset=utf-8",
    "Cache-Control": "no-cache",
    Connection: "close",
    "X-Accel-Buffering": "no",
  });
  for (const [event, payload] of events) {
    response.write(`event: ${event}\ndata: ${JSON.stringify(payload)}\n\n`);
  }
  response.end();
}

function modelsPayload() {
  return {
    object: "list",
    data: [{ id: model, object: "model", created: 0, owned_by: "alloto-loopback" }],
  };
}

function messagesEvents() {
  const messageId = "msg_alloto_wsl_loopback";
  return [
    [
      "message_start",
      {
        type: "message_start",
        message: {
          id: messageId,
          type: "message",
          role: "assistant",
          model,
          content: [],
          stop_reason: null,
          stop_sequence: null,
          usage: { input_tokens: 1, output_tokens: 0 },
        },
      },
    ],
    [
      "content_block_start",
      { type: "content_block_start", index: 0, content_block: { type: "text", text: "" } },
    ],
    [
      "content_block_delta",
      {
        type: "content_block_delta",
        index: 0,
        delta: { type: "text_delta", text: outputText },
      },
    ],
    ["content_block_stop", { type: "content_block_stop", index: 0 }],
    [
      "message_delta",
      {
        type: "message_delta",
        delta: { stop_reason: "end_turn", stop_sequence: null },
        usage: { output_tokens: 1 },
      },
    ],
    ["message_stop", { type: "message_stop" }],
  ];
}

function responsesEvents() {
  const responseId = "resp_alloto_wsl_loopback";
  const outputItemId = "msg_alloto_wsl_loopback_output";
  const base = {
    id: responseId,
    object: "response",
    created_at: 0,
    status: "in_progress",
    error: null,
    incomplete_details: null,
    instructions: null,
    max_output_tokens: null,
    model,
    parallel_tool_calls: true,
    previous_response_id: null,
    reasoning: { effort: null, summary: null },
    store: false,
    temperature: 1.0,
    text: { format: { type: "text" } },
    tool_choice: "auto",
    tools: [],
    top_p: 1.0,
    truncation: "disabled",
    usage: null,
    user: null,
    metadata: {},
  };
  const item = {
    id: outputItemId,
    type: "message",
    status: "in_progress",
    role: "assistant",
    content: [],
  };
  const doneItem = {
    id: outputItemId,
    type: "message",
    status: "completed",
    role: "assistant",
    content: [{ type: "output_text", text: outputText, annotations: [] }],
  };
  return [
    ["response.created", { type: "response.created", sequence_number: 0, response: base }],
    [
      "response.output_item.added",
      { type: "response.output_item.added", sequence_number: 1, output_index: 0, item },
    ],
    [
      "response.content_part.added",
      {
        type: "response.content_part.added",
        sequence_number: 2,
        item_id: outputItemId,
        output_index: 0,
        content_index: 0,
        part: { type: "output_text", text: "", annotations: [] },
      },
    ],
    [
      "response.output_text.delta",
      {
        type: "response.output_text.delta",
        sequence_number: 3,
        item_id: outputItemId,
        output_index: 0,
        content_index: 0,
        delta: outputText,
      },
    ],
    [
      "response.output_text.done",
      {
        type: "response.output_text.done",
        sequence_number: 4,
        item_id: outputItemId,
        output_index: 0,
        content_index: 0,
        text: outputText,
      },
    ],
    [
      "response.content_part.done",
      {
        type: "response.content_part.done",
        sequence_number: 5,
        item_id: outputItemId,
        output_index: 0,
        content_index: 0,
        part: { type: "output_text", text: outputText, annotations: [] },
      },
    ],
    [
      "response.output_item.done",
      {
        type: "response.output_item.done",
        sequence_number: 6,
        output_index: 0,
        item: doneItem,
      },
    ],
    [
      "response.completed",
      {
        type: "response.completed",
        sequence_number: 7,
        response: {
          ...base,
          status: "completed",
          output: [doneItem],
          usage: {
            input_tokens: 1,
            input_tokens_details: { cached_tokens: 0 },
            output_tokens: 1,
            output_tokens_details: { reasoning_tokens: 0 },
            total_tokens: 2,
          },
        },
      },
    ],
  ];
}

function chatCompletionsEvents() {
  const base = {
    id: "chatcmpl_alloto_wsl_loopback",
    object: "chat.completion.chunk",
    created: 0,
    model,
  };
  return [
    { ...base, choices: [{ index: 0, delta: { role: "assistant", content: "" }, finish_reason: null }] },
    { ...base, choices: [{ index: 0, delta: { content: outputText }, finish_reason: null }] },
    { ...base, choices: [{ index: 0, delta: {}, finish_reason: "stop" }] },
  ];
}

function keyMatches(headerValue) {
  if (typeof headerValue !== "string") return false;
  const match = /^Bearer (.+)$/.exec(headerValue);
  if (!match) return false;
  const supplied = Buffer.from(match[1], "utf8");
  return supplied.length === EXPECTED_KEY.length && crypto.timingSafeEqual(supplied, EXPECTED_KEY);
}

function bodyModel(body) {
  if (!body || typeof body !== "object" || Array.isArray(body)) return null;
  return typeof body.model === "string" ? body.model : null;
}

function reject(response, method, path, authenticated, status, reason) {
  record({ method, path, authenticated, model: null, status, rejected: reason });
  if (status === 401) {
    sendError(response, 401, "authentication_error", "The loopback fixture rejected this API key.");
  } else if (status === 404) {
    sendError(response, 404, "not_found", "The loopback fixture serves only the fixed routes.");
  } else if (status === 405) {
    sendError(response, 405, "method_not_allowed", "The loopback fixture rejected this method.");
  } else if (status === 431) {
    sendError(response, 431, "request_header_fields_too_large", "The loopback fixture rejected oversized headers.");
  } else if (status === 413) {
    sendError(response, 413, "request_too_large", "The loopback fixture rejected an oversized body.");
  } else {
    sendError(response, 400, "invalid_request_error", "The loopback fixture rejected this request body.");
  }
}

const server = http.createServer((request, response) => {
  request.setTimeout(REQUEST_TIMEOUT_MS, () => request.destroy());
  const rawPath = (request.url || "").split("?")[0];
  const expectedMethod = PATHS.get(rawPath);
  const method = ["GET", "POST"].includes(request.method || "") ? request.method : "unexpected";
  const path = expectedMethod ? rawPath : "unexpected";
  const authenticated = keyMatches(request.headers.authorization);

  if (!expectedMethod) {
    reject(response, method, path, authenticated, 404, "path");
    request.resume();
    return;
  }
  if (method !== expectedMethod) {
    reject(response, method, path, authenticated, 405, "method");
    request.resume();
    return;
  }
  if (!authenticated) {
    reject(response, method, path, false, 401, "auth");
    request.resume();
    return;
  }
  if (method === "GET") {
    record({ method, path, authenticated: true, model, status: 200, rejected: null });
    sendJson(response, 200, modelsPayload());
    return;
  }

  const chunks = [];
  let total = 0;
  let oversized = false;
  request.on("data", (chunk) => {
    total += chunk.length;
    if (total > MAX_BODY_BYTES) {
      oversized = true;
      return;
    }
    chunks.push(chunk);
  });
  request.on("end", () => {
    if (oversized) {
      reject(response, method, path, true, 413, "body");
      return;
    }
    let body;
    try {
      body = JSON.parse(Buffer.concat(chunks).toString("utf8"));
    } catch {
      reject(response, method, path, true, 400, "body");
      return;
    }
    const suppliedModel = bodyModel(body);
    if (suppliedModel === null) {
      reject(response, method, path, true, 400, "body");
      return;
    }
    if (suppliedModel !== model) {
      reject(response, method, path, true, 400, "model");
      return;
    }
    record({ method, path, authenticated: true, model, status: 200, rejected: null });
    if (rawPath === "/v1/messages") {
      sendSse(response, messagesEvents());
    } else if (rawPath === "/v1/responses") {
      sendSse(response, responsesEvents());
    } else {
      const chunksOut = chatCompletionsEvents();
      response.writeHead(200, {
        "Content-Type": "text/event-stream; charset=utf-8",
        "Cache-Control": "no-cache",
        Connection: "close",
      });
      for (const payload of chunksOut) {
        response.write(`data: ${JSON.stringify(payload)}\n\n`);
      }
      response.end();
    }
  });
  request.on("error", () => {
    response.destroy();
  });
});

server.on("error", () => {
  try {
    writeState({ ready: false, error: "listen_failed" });
  } catch {
    // The state file is diagnostic only; the process exit is the signal.
  }
  process.exit(1);
});

server.listen(port, "127.0.0.1", () => {
  writeState({ ready: true, pid: process.pid, port });
});

function shutdown() {
  server.close(() => process.exit(0));
  setTimeout(() => process.exit(0), 1000).unref();
}
process.on("SIGTERM", shutdown);
process.on("SIGINT", shutdown);
