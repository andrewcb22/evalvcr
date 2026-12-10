// examples/azure-openai/agent.eval.mjs
// language: JavaScript (ESM) | runtime: Node >= 20 | runnable offline Azure OpenAI chat/completions VCR eval demo

import { createVCRFetch, defineEval } from "evalvcr";
import {
  piiLeakGuard,
  secretLeakGuard,
  toolCallAccuracy,
} from "@evalvcr/scorers";

let endpoint = process.env.AZURE_OPENAI_ENDPOINT ?? "https://my-resource.openai.azure.com";
while (endpoint.endsWith("/")) endpoint = endpoint.slice(0, -1);

const deployment = process.env.AZURE_OPENAI_DEPLOYMENT ?? "gpt-4o-mini";
const apiVersion = process.env.AZURE_OPENAI_API_VERSION ?? "2024-10-21";
// Only `--mode record` talks to Azure. Strict replay never sends this header.
const apiKey = process.env.AZURE_OPENAI_API_KEY ?? "";

const rawTemp = process.env.AZURE_OPENAI_TEMPERATURE ?? "0";
const temperature = Number(rawTemp);
if (!Number.isFinite(temperature)) {
  throw new Error(`Invalid AZURE_OPENAI_TEMPERATURE: ${rawTemp}`);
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

defineEval("azure-openai", {
  scoreThreshold: 1,
  data: [{
    name: "weather-tool-turn",
    input: { prompt: "Use get_weather to find the weather in Hanoi." },
    expected: { toolCalls: [{ name: "get_weather", args: { city: "Hanoi" } }] },
  }],
  async task({ prompt }, ctx) {
    const vcrFetch = createVCRFetch(ctx.vcr);
    const url =
      `${endpoint}/openai/deployments/${encodeURIComponent(deployment)}/chat/completions` +
      `?api-version=${encodeURIComponent(apiVersion)}`;
    const response = await vcrFetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json", "api-key": apiKey },
      body: JSON.stringify({
        temperature,
        stream: false,
        messages: [{ role: "user", content: prompt }],
        tools,
      }),
    });
    if (!response.ok) throw new Error(`Azure OpenAI chat/completions returned HTTP ${response.status}`);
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
