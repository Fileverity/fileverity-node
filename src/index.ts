import { createHmac, randomUUID, timingSafeEqual } from "node:crypto";
import { readFile } from "node:fs/promises";
import { basename, extname } from "node:path";
import type { components } from "./schema.js";

type Schemas = components["schemas"];
export type TextDetection = Schemas["TextDetection"];
export type GrammarCheck = Schemas["GrammarCheck"];
export type PlagiarismCheck = Schemas["PlagiarismCheck"];
export type ImageDetection = Schemas["ImageDetection"];
export type AudioDetection = Schemas["AudioDetection"];
export type FileObject = Schemas["File"];
export type Analysis = Schemas["Analysis"];
export type AnalysisList = Schemas["AnalysisList"];
export type Model = Schemas["Model"];
export type ModelList = Schemas["ModelList"];
export type Balance = Schemas["Balance"];
export type WebhookEvent = Schemas["Event"];
export type Language = "en" | "fr" | "de" | "es" | "zh" | "vi" | "ar";

export const VERSION = "0.1.0";

export type FileInput = string | URL | Blob | Uint8Array | ArrayBuffer;
export type FileOptions = { filename?: string; contentType?: string };
export type ClientOptions = { apiKey?: string; baseURL?: string; timeout?: number; maxRetries?: number; fetch?: typeof fetch };
type RequestOptions = { json?: unknown; form?: FormData; query?: Record<string, string | number | undefined>; headers?: Record<string, string>; binary?: boolean };

const directBytes = 4 * 1024 * 1024;
const fileId = /^file_[0-9A-Za-z]{24}$/;
const terminal = new Set(["succeeded", "failed", "canceled"]);
const contentTypes: Record<string, string> = {
  jpg: "image/jpeg", jpeg: "image/jpeg", png: "image/png", webp: "image/webp",
  pdf: "application/pdf", docx: "application/vnd.openxmlformats-officedocument.wordprocessingml.document", doc: "application/msword", rtf: "application/rtf",
  odt: "application/vnd.oasis.opendocument.text", pptx: "application/vnd.openxmlformats-officedocument.presentationml.presentation", txt: "text/plain",
  mp3: "audio/mpeg", wav: "audio/wav", m4a: "audio/mp4", aac: "audio/aac", ogg: "audio/ogg", oga: "audio/ogg", opus: "audio/ogg", flac: "audio/flac",
  webm: "audio/webm", amr: "audio/amr", "3gp": "audio/3gpp", mp4: "video/mp4", mov: "video/quicktime", mkv: "video/x-matroska",
};

export class FileverityError extends Error {
  readonly status: number;
  readonly type: string;
  readonly code: string;
  readonly param: string | null;
  readonly requestId: string | null;
  constructor(status: number, body: { type?: string; code?: string; message?: string; param?: string | null; request_id?: string | null }) {
    super(body.message ?? `Request failed with status ${status}`);
    this.name = "FileverityError";
    this.status = status;
    this.type = body.type ?? (status ? "api_error" : "connection_error");
    this.code = body.code ?? (status ? String(status) : "connection_error");
    this.param = body.param ?? null;
    this.requestId = body.request_id ?? null;
  }
}

export class WebhookVerificationError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "WebhookVerificationError";
  }
}

const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));

function sniff(bytes: Uint8Array) {
  const ascii = (start: number, end: number) => String.fromCharCode(...bytes.subarray(start, end));
  if (bytes[0] === 0xff && bytes[1] === 0xd8) return "image/jpeg";
  if (ascii(1, 4) === "PNG") return "image/png";
  if (ascii(0, 4) === "RIFF" && ascii(8, 12) === "WEBP") return "image/webp";
  if (ascii(0, 4) === "RIFF" && ascii(8, 12) === "WAVE") return "audio/wav";
  if (ascii(0, 4) === "%PDF") return "application/pdf";
  if (ascii(0, 3) === "ID3" || (bytes[0] === 0xff && (bytes[1] & 0xe0) === 0xe0)) return "audio/mpeg";
  if (ascii(0, 4) === "fLaC") return "audio/flac";
  if (ascii(0, 4) === "OggS") return "audio/ogg";
  if (ascii(4, 8) === "ftyp") return "video/mp4";
  return undefined;
}

function headerValue(headers: Headers | Record<string, string | string[] | undefined>, name: string) {
  if (headers instanceof Headers) return headers.get(name) ?? undefined;
  const key = Object.keys(headers).find((item) => item.toLowerCase() === name);
  const value = key === undefined ? undefined : headers[key];
  return Array.isArray(value) ? value[0] : value;
}

export function verifyWebhook(payload: string | Uint8Array, headers: Headers | Record<string, string | string[] | undefined>, secret: string, { tolerance = 300 }: { tolerance?: number } = {}): WebhookEvent {
  const id = headerValue(headers, "webhook-id");
  const timestamp = headerValue(headers, "webhook-timestamp");
  const signatures = headerValue(headers, "webhook-signature");
  if (!id || !timestamp || !signatures) throw new WebhookVerificationError("Missing webhook-id, webhook-timestamp or webhook-signature header");
  if (!/^\d+$/.test(timestamp) || Math.abs(Date.now() / 1000 - Number(timestamp)) > tolerance) throw new WebhookVerificationError("Timestamp outside the tolerance");
  const body = typeof payload === "string" ? payload : new TextDecoder().decode(payload);
  const key = Buffer.from(secret.replace(/^whsec_/, ""), "base64");
  const expected = createHmac("sha256", key).update(`${id}.${timestamp}.${body}`).digest();
  const valid = signatures.split(" ").some((entry) => {
    const [version, signature] = entry.split(",");
    const given = Buffer.from(signature ?? "", "base64");
    return version === "v1" && given.length === expected.length && timingSafeEqual(given, expected);
  });
  if (!valid) throw new WebhookVerificationError("No matching signature");
  return JSON.parse(body) as WebhookEvent;
}

export class Fileverity {
  readonly baseURL: string;
  readonly timeout: number;
  readonly maxRetries: number;
  readonly text: Text;
  readonly images: Images;
  readonly documents: Documents;
  readonly audio: Audio;
  readonly files: Files;
  readonly analyses: Analyses;
  readonly models: Models;
  readonly balance: BalanceResource;
  readonly fetch: typeof fetch;
  #apiKey: string;

  constructor({ apiKey = process.env.FILEVERITY_API_KEY, baseURL = process.env.FILEVERITY_BASE_URL ?? "https://api.fileverity.com/v1", timeout = 180_000, maxRetries = 2, fetch: fetcher = globalThis.fetch }: ClientOptions = {}) {
    if (!apiKey) throw new Error("Missing API key. Pass apiKey or set FILEVERITY_API_KEY. Create a key at https://fileverity.com/console/keys");
    this.#apiKey = apiKey;
    this.fetch = (input, init) => fetcher(input, init);
    this.baseURL = baseURL.replace(/\/+$/, "");
    this.timeout = timeout;
    this.maxRetries = maxRetries;
    this.text = new Text(this);
    this.images = new Images(this);
    this.documents = new Documents(this);
    this.audio = new Audio(this);
    this.files = new Files(this);
    this.analyses = new Analyses(this);
    this.models = new Models(this);
    this.balance = new BalanceResource(this);
  }

  async request<T>(method: string, path: string, { json, form, query, headers = {}, binary = false }: RequestOptions = {}): Promise<T> {
    const url = new URL(this.baseURL + path);
    for (const [name, value] of Object.entries(query ?? {})) if (value !== undefined) url.searchParams.set(name, String(value));
    const sent: Record<string, string> = { Authorization: `Bearer ${this.#apiKey}`, "User-Agent": `fileverity-node/${VERSION}`, ...headers };
    if (method === "POST" && !Object.keys(sent).some((name) => name.toLowerCase() === "idempotency-key")) sent["Idempotency-Key"] = randomUUID();
    if (json !== undefined) sent["Content-Type"] = "application/json";
    const body = json !== undefined ? JSON.stringify(json) : form;
    for (let attempt = 0; ; attempt++) {
      let response: Response | undefined;
      let problem: ConstructorParameters<typeof FileverityError>[1];
      try {
        response = await this.fetch(url, { method, headers: sent, body, signal: AbortSignal.timeout(this.timeout) });
        if (response.ok) return (binary ? new Uint8Array(await response.arrayBuffer()) : await response.json()) as T;
        problem = ((await response.json().catch(() => ({}))) as { error?: typeof problem }).error ?? {};
        problem.request_id ??= response.headers.get("x-request-id");
      } catch (error) {
        problem = { message: error instanceof Error ? error.message : String(error) };
      }
      const status = response?.status ?? 0;
      const retry = status === 0 || status >= 500 || problem.code === "rate_limited" || problem.code === "idempotency_in_progress";
      if (!retry || attempt >= this.maxRetries) throw new FileverityError(status, problem);
      const after = Number(response?.headers.get("retry-after"));
      await sleep(after > 0 ? after * 1000 : Math.min(8000, 500 * 2 ** attempt) * (0.75 + Math.random() / 2));
    }
  }

  async read(input: Exclude<FileInput, string | URL> | string, options: FileOptions = {}) {
    if (typeof input === "string") return { bytes: new Uint8Array(await readFile(input)), filename: options.filename ?? basename(input), contentType: options.contentType ?? contentTypes[extname(input).slice(1).toLowerCase()] };
    const bytes = input instanceof Blob ? new Uint8Array(await input.arrayBuffer()) : input instanceof ArrayBuffer ? new Uint8Array(input) : input;
    const named = options.filename ?? (typeof File !== "undefined" && input instanceof File ? input.name : undefined);
    const type = options.contentType ?? (input instanceof Blob && input.type ? input.type : undefined) ?? (named ? contentTypes[extname(named).slice(1).toLowerCase()] : undefined) ?? sniff(bytes);
    return { bytes, filename: named, contentType: type };
  }

  async fileReference(input: FileInput, options: FileOptions = {}, endpoint?: string, fields: Record<string, string | undefined> = {}): Promise<{ file: string } | { result: unknown }> {
    if (typeof input === "string" && fileId.test(input)) return { file: input };
    if (input instanceof URL || (typeof input === "string" && /^https?:\/\//i.test(input))) return { file: (await this.files.create(input, options)).id };
    const file = await this.read(input, options);
    if (endpoint && file.bytes.byteLength <= directBytes) {
      const form = new FormData();
      form.append("file", new Blob([file.bytes as Uint8Array<ArrayBuffer>], file.contentType ? { type: file.contentType } : {}), file.filename ?? "upload");
      for (const [name, value] of Object.entries(fields)) if (value !== undefined) form.append(name, value);
      return { result: await this.request("POST", endpoint, { form }) };
    }
    return { file: (await this.files.upload(file)).id };
  }
}

class Resource {
  constructor(protected client: Fileverity) {}
}

class Text extends Resource {
  async detect(input: { text: string; file?: never } | { file: FileInput; text?: never }, options: { language?: Language; model?: string } & FileOptions = {}): Promise<TextDetection> {
    const { language, model, ...fileOptions } = options;
    if (typeof input.text === "string") return this.client.request("POST", "/text/detections", { json: { text: input.text, language, model } });
    const reference = await this.client.fileReference(input.file as FileInput, fileOptions, "/text/detections", { language, model });
    if ("result" in reference) return reference.result as TextDetection;
    return this.client.request("POST", "/text/detections", { json: { file: reference.file, language, model } });
  }

  grammar(text: string, options: { language?: "en" | "es" | "fr" | "ar"; model?: string } = {}): Promise<GrammarCheck> {
    return this.client.request("POST", "/text/grammar", { json: { text, ...options } });
  }

  plagiarism(text: string, options: { language?: "en" | "es" | "fr" | "ar"; model?: string } = {}): Promise<PlagiarismCheck> {
    return this.client.request("POST", "/text/plagiarism", { json: { text, ...options } });
  }
}

type VerifyOptions = FileOptions & { metadata?: Record<string, string>; password?: string; locale?: Language; wait?: number };

class Images extends Resource {
  async detect(file: FileInput, options: FileOptions & { model?: string } = {}): Promise<ImageDetection> {
    const { model, ...fileOptions } = options;
    const reference = await this.client.fileReference(file, fileOptions, "/images/detections", { model });
    if ("result" in reference) return reference.result as ImageDetection;
    return this.client.request("POST", "/images/detections", { json: { file: reference.file, model } });
  }

  verify(file: FileInput, options: VerifyOptions = {}): Promise<Analysis> {
    return this.client.analyses.createAndWait({ model: "vereye-2", file, ...options });
  }
}

class Documents extends Resource {
  verify(file: FileInput, options: VerifyOptions = {}): Promise<Analysis> {
    return this.client.analyses.createAndWait({ model: "veread-1", file, ...options });
  }
}

class Audio extends Resource {
  async detect(file: FileInput, options: FileOptions & { model?: string } = {}): Promise<AudioDetection> {
    const { model, ...fileOptions } = options;
    const reference = await this.client.fileReference(file, fileOptions, "/audio/detections", { model });
    if ("result" in reference) return reference.result as AudioDetection;
    return this.client.request("POST", "/audio/detections", { json: { file: reference.file, model } });
  }
}

class Files extends Resource {
  async create(file: FileInput, options: FileOptions = {}): Promise<FileObject> {
    if (file instanceof URL || (typeof file === "string" && /^https?:\/\//i.test(file))) return this.client.request("POST", "/files", { json: { url: String(file), filename: options.filename } });
    return this.upload(await this.client.read(file, options));
  }

  async upload({ bytes, filename, contentType }: { bytes: Uint8Array; filename?: string; contentType?: string }): Promise<FileObject> {
    if (bytes.byteLength <= directBytes) {
      const form = new FormData();
      form.append("file", new Blob([bytes as Uint8Array<ArrayBuffer>], contentType ? { type: contentType } : {}), filename ?? "upload");
      return this.client.request("POST", "/files", { form });
    }
    if (!contentType) throw new Error("Cannot tell the file type. Pass contentType, for example application/pdf.");
    const created = await this.client.request<FileObject>("POST", "/files", { json: { filename, content_type: contentType, bytes: bytes.byteLength } });
    if (!created.upload || created.upload.test) return created;
    const response = await this.client.fetch(created.upload.url, { method: "PUT", headers: created.upload.headers as Record<string, string>, body: bytes as Uint8Array<ArrayBuffer> });
    if (!response.ok) throw new FileverityError(response.status, { code: "upload_failed", message: `The upload to storage failed with status ${response.status}` });
    return { ...created, status: "uploaded" };
  }

  retrieve(id: string): Promise<FileObject> {
    return this.client.request("GET", `/files/${encodeURIComponent(id)}`);
  }

  delete(id: string): Promise<{ id: string; object: "file"; deleted: true }> {
    return this.client.request("DELETE", `/files/${encodeURIComponent(id)}`);
  }
}

class Analyses extends Resource {
  async create({ model, file, metadata, password, locale, wait = 60, ...fileOptions }: VerifyOptions & { model: string; file: FileInput }): Promise<Analysis> {
    const reference = await this.client.fileReference(file, fileOptions);
    const options = password || locale ? { password, locale } : undefined;
    return this.client.request("POST", "/analyses", { json: { model, file: (reference as { file: string }).file, metadata, options }, headers: wait > 0 ? { Prefer: `wait=${Math.min(60, wait)}` } : {} });
  }

  async createAndWait(params: VerifyOptions & { model: string; file: FileInput }, { interval = 3000, timeout = 900_000 } = {}): Promise<Analysis> {
    const analysis = await this.create(params);
    return terminal.has(analysis.status) ? analysis : this.wait(analysis.id, { interval, timeout });
  }

  async wait(id: string, { interval = 3000, timeout = 900_000 } = {}): Promise<Analysis> {
    const deadline = Date.now() + timeout;
    for (;;) {
      const analysis = await this.retrieve(id);
      if (terminal.has(analysis.status)) return analysis;
      if (Date.now() + interval > deadline) throw new FileverityError(0, { code: "wait_timeout", message: `Analysis ${id} is still processing; call analyses.wait again later` });
      await sleep(interval);
    }
  }

  retrieve(id: string): Promise<Analysis> {
    return this.client.request("GET", `/analyses/${encodeURIComponent(id)}`);
  }

  list(params: { limit?: number; type?: "image" | "document"; starting_after?: string } = {}): Promise<AnalysisList> {
    return this.client.request("GET", "/analyses", { query: params });
  }

  async *iterate(params: { limit?: number; type?: "image" | "document" } = {}): AsyncGenerator<Analysis> {
    let cursor: string | undefined;
    do {
      const page = await this.list({ ...params, starting_after: cursor });
      yield* page.data;
      cursor = page.has_more && page.next_cursor ? page.next_cursor : undefined;
    } while (cursor);
  }

  cancel(id: string): Promise<Analysis> {
    return this.client.request("POST", `/analyses/${encodeURIComponent(id)}/cancel`);
  }

  report(id: string, { locale }: { locale?: Language } = {}): Promise<Uint8Array> {
    return this.client.request("GET", `/analyses/${encodeURIComponent(id)}/report.pdf`, { query: { locale }, binary: true });
  }
}

class Models extends Resource {
  list(): Promise<ModelList> {
    return this.client.request("GET", "/models");
  }

  retrieve(id: string): Promise<Model> {
    return this.client.request("GET", `/models/${encodeURIComponent(id)}`);
  }
}

class BalanceResource extends Resource {
  retrieve(): Promise<Balance> {
    return this.client.request("GET", "/balance");
  }
}

export default Fileverity;
