import assert from "node:assert/strict";
import { createHmac } from "node:crypto";
import test from "node:test";
import { Fileverity, FileverityError, verifyWebhook, WebhookVerificationError } from "../dist/index.js";

function mock(...replies) {
  const calls = [];
  const fetch = async (url, init = {}) => {
    calls.push({ url: String(url), method: init.method, headers: init.headers ?? {}, body: init.body });
    const reply = replies.shift();
    if (!reply) throw new Error(`Unexpected request ${init.method} ${url}`);
    const { status = 200, body = {}, headers = {} } = typeof reply === "function" ? reply(calls.at(-1)) : reply;
    return new Response(body instanceof Uint8Array ? body : JSON.stringify(body), { status, headers: { "content-type": "application/json", ...headers } });
  };
  return { calls, client: new Fileverity({ apiKey: "fv_test_" + "a".repeat(40), fetch }) };
}

const json = (call) => JSON.parse(call.body);

test("requires an API key", () => {
  const saved = process.env.FILEVERITY_API_KEY;
  delete process.env.FILEVERITY_API_KEY;
  assert.throws(() => new Fileverity(), /Missing API key/);
  if (saved) process.env.FILEVERITY_API_KEY = saved;
});

test("text detection sends JSON with the key, an idempotency key and the library version", async () => {
  const { client, calls } = mock({ body: { id: "tdt_1", verdict: "human" } });
  const result = await client.text.detect({ text: "hello world" }, { language: "en" });
  assert.equal(result.verdict, "human");
  assert.equal(calls[0].url, "https://api.fileverity.com/v1/text/detections");
  assert.equal(calls[0].headers.Authorization, "Bearer fv_test_" + "a".repeat(40));
  assert.match(calls[0].headers["Idempotency-Key"], /^[0-9a-f-]{36}$/);
  assert.match(calls[0].headers["User-Agent"], /^fileverity-node\//);
  assert.deepEqual(json(calls[0]), { text: "hello world", language: "en" });
});

test("retries rate limits and server errors with the same idempotency key", async () => {
  const { client, calls } = mock(
    { status: 429, body: { error: { code: "rate_limited", type: "rate_limit_error" } }, headers: { "retry-after": "0.01" } },
    { status: 503, body: { error: { code: "service_unavailable" } }, headers: { "retry-after": "0.01" } },
    { body: { id: "tgr_1" } },
  );
  await client.text.grammar("Some text to check.");
  assert.equal(calls.length, 3);
  assert.equal(new Set(calls.map((call) => call.headers["Idempotency-Key"])).size, 1);
});

test("client errors are thrown at once with code, type and request ID", async () => {
  const { client, calls } = mock({ status: 400, body: { error: { type: "invalid_request_error", code: "text_too_short", message: "Too short", param: "text", request_id: "req_1" } } });
  await assert.rejects(client.text.detect({ text: "hi" }), (error) => error instanceof FileverityError && error.code === "text_too_short" && error.status === 400 && error.requestId === "req_1" && error.param === "text");
  assert.equal(calls.length, 1);
});

test("small files go straight to the check as multipart", async () => {
  const { client, calls } = mock({ body: { id: "imd_1", verdict: "no_ai_signs" } });
  const png = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 1, 2, 3]);
  await client.images.detect(png, { filename: "photo.png" });
  assert.equal(calls.length, 1);
  assert.ok(calls[0].body instanceof FormData);
  assert.equal(calls[0].body.get("file").name, "photo.png");
  assert.equal(calls[0].body.get("file").type, "image/png");
});

test("links are imported as files, then checked by ID", async () => {
  const { client, calls } = mock({ status: 201, body: { id: "file_" + "b".repeat(24), status: "uploaded" } }, { body: { id: "aud_1" } });
  await client.audio.detect("https://example.com/call.mp3");
  assert.deepEqual(json(calls[0]), { url: "https://example.com/call.mp3" });
  assert.deepEqual(json(calls[1]), { file: "file_" + "b".repeat(24) });
  assert.ok(calls[1].url.endsWith("/audio/detections"));
});

test("file IDs are passed through without an upload", async () => {
  const { client, calls } = mock({ body: { id: "imd_1" } });
  await client.images.detect("file_" + "c".repeat(24));
  assert.deepEqual(json(calls[0]), { file: "file_" + "c".repeat(24) });
});

test("files over 4 MB use the pre-signed upload", async () => {
  const pdf = new Uint8Array(4 * 1024 * 1024 + 1);
  pdf.set(new TextEncoder().encode("%PDF-1.7"));
  const { client, calls } = mock(
    { status: 201, body: { id: "file_" + "d".repeat(24), status: "pending", upload: { url: "https://storage.example/put", method: "PUT", headers: { "content-type": "application/pdf" }, expires_at: 1 } } },
    { body: {} },
    { status: 202, body: { id: "an_1", status: "processing" } },
    { body: { id: "an_1", status: "succeeded", summary: { level: "L1" } } },
  );
  const analysis = await client.documents.verify(pdf, { locale: "fr" });
  assert.deepEqual(json(calls[0]), { content_type: "application/pdf", bytes: pdf.byteLength });
  assert.equal(calls[1].url, "https://storage.example/put");
  assert.equal(calls[1].headers.Authorization, undefined);
  assert.deepEqual(json(calls[2]), { model: "veread-1", file: "file_" + "d".repeat(24), options: { locale: "fr" } });
  assert.equal(calls[2].headers.Prefer, "wait=60");
  assert.equal(analysis.status, "succeeded");
});

test("analyses.iterate follows the cursor", async () => {
  const { client, calls } = mock({ body: { data: [{ id: "an_1" }, { id: "an_2" }], has_more: true, next_cursor: "an_2" } }, { body: { data: [{ id: "an_3" }], has_more: false, next_cursor: null } });
  const ids = [];
  for await (const analysis of client.analyses.iterate({ limit: 2 })) ids.push(analysis.id);
  assert.deepEqual(ids, ["an_1", "an_2", "an_3"]);
  assert.ok(calls[1].url.includes("starting_after=an_2"));
});

test("reports download as bytes and the balance reads", async () => {
  const { client } = mock({ body: new TextEncoder().encode("%PDF-1.7") }, { body: { object: "balance", credits: 40 } });
  const pdf = await client.analyses.report("an_1", { locale: "de" });
  assert.equal(new TextDecoder().decode(pdf), "%PDF-1.7");
  assert.equal((await client.balance.retrieve()).credits, 40);
});

test("webhook signatures are verified", () => {
  const secret = "whsec_" + Buffer.from("secret-key-bytes").toString("base64");
  const body = JSON.stringify({ id: "evt_1", type: "analysis.completed" });
  const timestamp = String(Math.floor(Date.now() / 1000));
  const signature = createHmac("sha256", Buffer.from("secret-key-bytes")).update(`evt_1.${timestamp}.${body}`).digest("base64");
  const headers = { "Webhook-Id": "evt_1", "webhook-timestamp": timestamp, "webhook-signature": `v1,bogus v1,${signature}` };
  assert.equal(verifyWebhook(body, headers, secret).type, "analysis.completed");
  assert.throws(() => verifyWebhook(body + " ", headers, secret), WebhookVerificationError);
  assert.throws(() => verifyWebhook(body, { ...headers, "webhook-timestamp": String(Number(timestamp) - 3600) }, secret), /tolerance/);
});
