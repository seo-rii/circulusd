import { getModel, getModels, stream } from "@earendil-works/pi-ai/compat";
import type { Api, AssistantMessage, Context, Model } from "@earendil-works/pi-ai";
import type { PiAgentCoreModelConfiguration } from "@circulusd/pi-runtime";

import {
  ModelProviderError,
  sanitizeAssistantMessage,
  withoutUrlCredentials,
  type ModelCompletionInput,
  type ModelProvider,
  type ModelProviderDescription,
  type ModelProviderKind,
} from "./types.ts";

export interface PiAiProviderOptions {
  readonly kind: Exclude<ModelProviderKind, "mock">;
  readonly modelId: string;
  /** Required for every kind except `anthropic` (which uses pi-ai's catalog). */
  readonly baseUrl?: string;
  /** pi-ai provider id used for OpenAI-compatible servers (e.g. "openai", "ollama"). */
  readonly providerId?: string;
  readonly apiKeyEnv: string;
  readonly apiKeyRequired: boolean;
  /** Sent when the env var is unset and the server ignores the key (Ollama). */
  readonly placeholderApiKey?: string;
  readonly contextWindow?: number;
  readonly maxOutputTokens?: number;
  readonly reasoning?: boolean;
  /** When false, tool definitions are withheld from the request (the server would reject them). */
  readonly supportsTools?: boolean;
  /** Milliseconds without a stream event before the request is given up (see DEFAULT_STALL_TIMEOUT_MS). */
  readonly stallTimeoutMs?: number;
}

const DEFAULT_MAX_OUTPUT_TOKENS = 4_096;
/**
 * A model server that accepts the request and then never answers (a wedged
 * Ollama, a proxy holding the connection) would otherwise hold the turn until
 * someone aborts it. Measured between stream events, so a slow but live
 * stream is fine; the first token of a large local model can take a while.
 */
export const DEFAULT_STALL_TIMEOUT_MS = 120_000;

/**
 * Real model provider backed by the same pinned pi-ai 1.8.0 that
 * circulusd's Pi adapter is built against. Streams text (and thinking)
 * deltas to the caller and returns the final sanitized AssistantMessage.
 */
export class PiAiModelProvider implements ModelProvider {
  readonly configuration: PiAgentCoreModelConfiguration;
  readonly #model: Model<Api>;
  readonly #options: PiAiProviderOptions;

  constructor(options: PiAiProviderOptions) {
    this.#options = options;
    if (options.kind === "anthropic") {
      const model = getModel("anthropic", options.modelId as never) as Model<Api> | undefined;
      if (model === undefined) {
        const known = getModels("anthropic")
          .map((entry) => entry.id)
          .join(", ");
        throw new ModelProviderError(
          "UNKNOWN_MODEL",
          `unknown anthropic model id "${options.modelId}"; known ids: ${known}`,
        );
      }
      this.#model = model;
    } else {
      if (options.baseUrl === undefined) {
        throw new ModelProviderError("INVALID_CONFIGURATION", `${options.kind} requires a base URL`);
      }
      const contextWindow = options.contextWindow ?? 128_000;
      this.#model = {
        id: options.modelId,
        name: options.modelId,
        api: "openai-completions",
        provider: options.providerId ?? "openai",
        baseUrl: options.baseUrl,
        reasoning: options.reasoning ?? false,
        input: ["text"],
        cost: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0 },
        contextWindow,
        maxTokens: Math.min(8_192, contextWindow),
      };
    }
    this.configuration = Object.freeze({
      id: this.#model.id,
      api: this.#model.api,
      provider: this.#model.provider,
      reasoning: this.#model.reasoning,
      input: [...this.#model.input],
      contextWindow: this.#model.contextWindow,
      // History injection reserves this many tokens for the reply. Use the
      // same output limit here and on the wire, including the default cap.
      maxTokens: Math.min(
        this.#model.maxTokens,
        this.#model.contextWindow,
        options.maxOutputTokens ?? DEFAULT_MAX_OUTPUT_TOKENS,
      ),
    });
  }

  describe(): ModelProviderDescription {
    return {
      kind: this.#options.kind,
      modelId: this.configuration.id,
      api: this.configuration.api,
      provider: this.configuration.provider,
      baseUrl: withoutUrlCredentials(this.#model.baseUrl),
      streaming: true,
      apiKeyEnv: this.#options.apiKeyEnv,
      apiKeyPresent: Boolean(process.env[this.#options.apiKeyEnv]),
      contextWindow: this.configuration.contextWindow,
      reasoning: this.configuration.reasoning,
      supportsTools: this.#options.supportsTools ?? true,
    };
  }

  async complete({ context, signal, onDelta, onThinking }: ModelCompletionInput): Promise<AssistantMessage> {
    const apiKey = process.env[this.#options.apiKeyEnv] ?? this.#options.placeholderApiKey;
    if (this.#options.apiKeyRequired && !apiKey) {
      throw new ModelProviderError(
        "API_KEY_MISSING",
        `${this.#options.apiKeyEnv} is not set; export it before starting the backend or use CIRCULUSD_TEST_MODEL=mock`,
      );
    }
    let requestContext: Context = context;
    if (this.#options.supportsTools === false && context.tools !== undefined) {
      const { tools: _withheld, ...withoutTools } = context;
      requestContext = withoutTools;
    }
    const stallTimeoutMs = this.#options.stallTimeoutMs ?? DEFAULT_STALL_TIMEOUT_MS;
    const stall = new AbortController();
    let stalled = false;
    let timer: NodeJS.Timeout | undefined;
    const armStallTimer = (): void => {
      clearTimeout(timer);
      timer = setTimeout(() => {
        stalled = true;
        stall.abort();
      }, stallTimeoutMs);
    };
    armStallTimer();
    try {
      const events = stream(this.#model, requestContext, {
        ...(apiKey ? { apiKey } : {}),
        signal: AbortSignal.any([signal, stall.signal]),
        maxTokens: this.configuration.maxTokens,
      });
      for await (const event of events) {
        armStallTimer();
        if (event.type === "text_delta") onDelta(event.delta);
        else if (event.type === "thinking_delta") onThinking?.(event.delta);
      }
      const message = await events.result();
      if (stalled) {
        throw new ModelProviderError(
          "MODEL_STALLED",
          `no response from ${this.#model.provider} (${this.#model.id}) for ${stallTimeoutMs} ms; the request was given up`,
        );
      }
      if (message.stopReason === "error") {
        throw new ModelProviderError(
          "MODEL_REQUEST_FAILED",
          message.errorMessage ?? "model request failed",
        );
      }
      if (message.stopReason === "aborted") {
        throw new ModelProviderError("MODEL_ABORTED", "model request aborted");
      }
      return sanitizeAssistantMessage(message, this.configuration);
    } finally {
      clearTimeout(timer);
    }
  }
}
