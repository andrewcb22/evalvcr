// examples/ollama-local-rest/agent.eval.mjs
// language: JavaScript (ESM) | runtime: Node >= 20 | runnable offline Ollama REST VCR eval demo

import { createVCRFetch, defineEval } from "evalvcr";
import {
  piiLeakGuard,
  secretLeakGuard,
  toolCallAccuracy,
} from "@evalvcr/scorers";

let baseUrl = process.env.OLLAMA_BASE_URL ?? "http://127.0.0.1:11434";
while (baseUrl.endsWith("/")) baseUrl = baseUrl.slice(0, -1);

const rawTemp = process.env.OLLAMA_TEMPERATURE ?? "0";
const temperature = Number(rawTemp);
if (!Number.isFinite(temperature)) {
  throw new Error(`Invalid OLLAMA_TEMPERATURE: ${rawTemp}`);
}

const tools = [{
  type: "function",
  function: {
    name: "get_weather",
    description: "Get the weather for a city",
    parameters: {
      type: "object",
      properties: { city: { type: "string" } },
      required: ["city"],
    },
  },
}];

defineEval("ollama-local-rest", {
  scoreThreshold: 1,
  data: [{
    name: "weather-tool-turn",
    input: { prompt: "Use get_weather to find the weather in Hanoi." },
    expected: { toolCalls: [{ name: "get_weather", args: { city: "Hanoi" } }] },
  }],
  async task({ prompt }, ctx) {
    const vcrFetch = createVCRFetch(ctx.vcr);
    const response = await vcrFetch(`${baseUrl}/api/chat`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        model: "llama3.2",
        stream: false,
        options: { temperature },
        messages: [{ role: "user", content: prompt }],
        tools,
      }),
    });
    if (!response.ok) throw new Error(`Ollama /api/chat returned HTTP ${response.status}`);
    const body = await response.json();
    const message = body?.message ?? {};
    const toolCalls = (message.tool_calls ?? [])
      .filter((entry) => entry?.function?.name)
      .map(({ function: call }) => ({
        name: call.name,
        args:
          typeof call.arguments === "string"
            ? JSON.parse(call.arguments)
            : (call.arguments ?? {}),
      }));
    return {
      text: message.content ?? "",
      toolCalls,
    };
  },
  scorers: [
    toolCallAccuracy(),
    secretLeakGuard(),
    piiLeakGuard(),
  ],
});
