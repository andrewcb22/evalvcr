// examples/aws-bedrock/agent.eval.mjs
// language: JavaScript (ESM) | runtime: Node >= 20 | runnable offline AWS Bedrock Converse VCR eval demo

import { createHash, createHmac } from "node:crypto";
import { createVCRFetch, defineEval } from "evalvcr";
import {
  piiLeakGuard,
  secretLeakGuard,
  toolCallAccuracy,
} from "@evalvcr/scorers";

const region = process.env.AWS_REGION ?? "us-east-1";
const modelId = process.env.BEDROCK_MODEL_ID ?? "anthropic.claude-3-5-haiku-20241022-v1:0";

const rawTemp = process.env.BEDROCK_TEMPERATURE ?? "0";
const temperature = Number(rawTemp);
if (!Number.isFinite(temperature)) {
  throw new Error(`Invalid BEDROCK_TEMPERATURE: ${rawTemp}`);
}

// Only `--mode record` talks to AWS. Strict replay never sends these headers,
// and headers are not part of the request fingerprint.
const credentials = {
  bearerToken: process.env.AWS_BEARER_TOKEN_BEDROCK ?? "",
  accessKeyId: process.env.AWS_ACCESS_KEY_ID ?? "",
  secretAccessKey: process.env.AWS_SECRET_ACCESS_KEY ?? "",
  sessionToken: process.env.AWS_SESSION_TOKEN ?? "",
};

const toolConfig = {
  tools: [{
    toolSpec: {
      name: "get_weather",
      description: "Get the weather for a city",
      inputSchema: {
        json: {
          type: "object",
          properties: { city: { type: "string" } },
          required: ["city"],
        },
      },
    },
  }],
};

const sha256Hex = (data) => createHash("sha256").update(data, "utf8").digest("hex");
const hmac = (key, data) => createHmac("sha256", key).update(data, "utf8").digest();

// SigV4 orders header names by code point, not by locale.
const byCodePoint = (a, b) => (a < b ? -1 : a > b ? 1 : 0);

// RFC 3986 encoding, as SigV4 expects (encodeURIComponent leaves !'()* alone).
const awsEncode = (value) =>
  encodeURIComponent(value).replace(/[!'()*]/g, (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`);

// Bedrock API keys use a Bearer token. Access keys use Signature Version 4,
// done here with node:crypto so the example needs no @aws-sdk/* package.
function authHeaders(url, body) {
  if (credentials.bearerToken) {
    return { Authorization: `Bearer ${credentials.bearerToken}` };
  }
  if (!credentials.accessKeyId || !credentials.secretAccessKey) return {};

  const amzDate = new Date().toISOString().replace(/[-:]/g, "").replace(/\.\d{3}/, "");
  const date = amzDate.slice(0, 8);
  const scope = `${date}/${region}/bedrock/aws4_request`;
  const headers = {
    "content-type": "application/json",
    host: url.host,
    "x-amz-date": amzDate,
    ...(credentials.sessionToken ? { "x-amz-security-token": credentials.sessionToken } : {}),
  };
  const headerNames = Object.keys(headers).sort(byCodePoint);
  const signedHeaders = headerNames.join(";");
  // Outside S3, every path segment is URI-encoded a second time.
  const canonicalPath = url.pathname
    .split("/")
    .map((segment) => awsEncode(decodeURIComponent(segment)))
    .map(awsEncode)
    .join("/");
  const canonicalRequest = [
    "POST",
    canonicalPath,
    "",
    ...headerNames.map((name) => `${name}:${headers[name]}`),
    "",
    signedHeaders,
    sha256Hex(body),
  ].join("\n");
  const stringToSign = ["AWS4-HMAC-SHA256", amzDate, scope, sha256Hex(canonicalRequest)].join("\n");
  let key = hmac(`AWS4${credentials.secretAccessKey}`, date);
  for (const part of [region, "bedrock", "aws4_request"]) key = hmac(key, part);
  const signature = createHmac("sha256", key).update(stringToSign, "utf8").digest("hex");

  return {
    "X-Amz-Date": amzDate,
    ...(credentials.sessionToken ? { "X-Amz-Security-Token": credentials.sessionToken } : {}),
    Authorization:
      `AWS4-HMAC-SHA256 Credential=${credentials.accessKeyId}/${scope}, ` +
      `SignedHeaders=${signedHeaders}, Signature=${signature}`,
  };
}

defineEval("aws-bedrock", {
  scoreThreshold: 1,
  data: [{
    name: "weather-tool-turn",
    input: { prompt: "Use get_weather to find the weather in Hanoi." },
    expected: { toolCalls: [{ name: "get_weather", args: { city: "Hanoi" } }] },
  }],
  async task({ prompt }, ctx) {
    const vcrFetch = createVCRFetch(ctx.vcr);
    const url = new URL(
      `https://bedrock-runtime.${region}.amazonaws.com/model/${encodeURIComponent(modelId)}/converse`
    );
    const body = JSON.stringify({
      messages: [{ role: "user", content: [{ text: prompt }] }],
      inferenceConfig: { temperature },
      toolConfig,
    });
    const response = await vcrFetch(url.href, {
      method: "POST",
      headers: { "Content-Type": "application/json", ...authHeaders(url, body) },
      body,
    });
    if (!response.ok) throw new Error(`Bedrock Converse returned HTTP ${response.status}`);
    const result = await response.json();
    const content = result?.output?.message?.content ?? [];
    const toolCalls = content
      .filter((block) => block?.toolUse?.name)
      .map(({ toolUse }) => ({ name: toolUse.name, args: toolUse.input ?? {} }));
    const text = content
      .filter((block) => typeof block?.text === "string")
      .map((block) => block.text)
      .join("");
    return { text, toolCalls };
  },
  scorers: [
    toolCallAccuracy(),
    secretLeakGuard(),
    piiLeakGuard(),
  ],
});
