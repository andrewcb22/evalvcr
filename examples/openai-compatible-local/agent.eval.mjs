// examples/openai-compatible-local/agent.eval.mjs
// language: JavaScript (ESM) | runtime: Node >= 20 | runnable offline OpenAI-compatible local server VCR eval demo

import { createVCRFetch, defineEval } from "evalvcr";
import {
  piiLeakGuard,
  secretLeakGuard,
  toolCallAccuracy,
} from "@evalvcr/scorers";

let baseUrl = process.env.OPENAI_BASE_URL ?? "http://127.0.0.1:8000/v1";
while (baseUrl.endsWith("/")) baseUrl = baseUrl.slice(0, -1);

const model = process.env.OPENAI_MODEL ?? "qwen2.5-7b-instruct";

const rawTemp = process.env.OPENAI_TEMPERATURE ?? "0";
const temperature = Number(rawTemp);
if (!Number.isFinite(temperature)) {
  throw new Error(`Invalid OPENAI_TEMPERATURE: ${rawTemp}`);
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

defineEval("openai-compatible-local", {
  scoreThreshold: 1,
  data: [{
    name: "weather-tool-turn",
    input: { prompt: "Use get_weather to find the weather in Hanoi." },
    expected: { toolCalls: [{ name: "get_weather", args: { city: "Hanoi" } }] },
  }],
  async task({ prompt }, ctx) {
    const vcrFetch = createVCRFetch(ctx.vcr);
    const response = await vcrFetch(`${baseUrl}/chat/completions`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        model,
        temperature,
        stream: false,
        messages: [{ role: "user", content: prompt }],
        tools,
      }),
    });
    if (!response.ok) throw new Error(`OpenAI-compatible /chat/completions returned HTTP ${response.status}`);
    const body = await response.json();
    const message = body?.choices?.[0]?.message ?? {};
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
