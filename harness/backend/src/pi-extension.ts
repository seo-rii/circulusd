import { isAbsolute } from "node:path";
import { pathToFileURL } from "node:url";

import { BASE_TOOL_DEFINITIONS, type ToolDefinition, type ToolExecution } from "./tools.ts";

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

const supportedToolFields = new Set(["name", "label", "description", "parameters", "execute", "exposure", "defaultActive"]);

function adaptTool(tool: unknown): ToolDefinition {
  if (!isRecord(tool) || typeof tool.name !== "string" || !/^[A-Za-z0-9_-]{1,64}$/.test(tool.name)) {
    throw new Error("Pi extension tool needs a name of 1–64 ASCII letters, digits, underscores, or hyphens");
  }
  const { name, description, parameters, execute } = tool;
  for (const field of Object.keys(tool)) {
    if (!supportedToolFields.has(field)) throw new Error(`Pi tool ${name}: unsupported field ${field}`);
  }
  if ((tool.exposure !== undefined && tool.exposure !== "direct") ||
      (tool.defaultActive !== undefined && tool.defaultActive !== true)) {
    throw new Error(`Pi tool ${name}: harness imports only active, directly exposed tools`);
  }
  if (typeof description !== "string" || description.trim() === "" ||
      !isRecord(parameters) || parameters.type !== "object" || typeof execute !== "function") {
    throw new Error(`Pi tool ${name}: expected description, object parameter schema, and execute function`);
  }
  return {
    name, description, source: "pi-extension",
    // Keep the schema's JSON fields. Builders such as TypeBox also attach symbol metadata.
    parameters: structuredClone(parameters),
    replayPolicy: "never",
    async run(args, context) {
      // The Pi adapter validates/coerces arguments against this schema before effect dispatch.
      const result: unknown = await execute.call(tool, context.toolCallId, args, context.signal);
      return textResult(name, result);
    },
  };
}

function textResult(name: string, result: unknown): ToolExecution {
  if (!isRecord(result) || !Array.isArray(result.content) ||
      (result.isError !== undefined && typeof result.isError !== "boolean")) {
    throw new Error(`Pi tool ${name}: expected text content and an optional boolean isError`);
  }
  for (const key of Object.keys(result)) {
    if (!["content", "details", "isError"].includes(key)) throw new Error(`Pi tool ${name}: unsupported result field ${key}`);
  }
  const lines = result.content.map((block: unknown) => {
    if (!isRecord(block) || block.type !== "text" || typeof block.text !== "string") {
      throw new Error(`Pi tool ${name}: harness supports only text result blocks`);
    }
    return block.text;
  });
  return { text: lines.join("\n"), isError: result.isError === true };
}

/** Loads one explicitly configured, trusted local module in the development backend process. */
export async function loadPiExtension(file: string): Promise<readonly ToolDefinition[]> {
  if (!isAbsolute(file)) throw new Error("CIRCULUSD_TEST_PI_EXTENSION must be an absolute local file path");
  const { default: register } = await import(pathToFileURL(file).href);
  if (typeof register !== "function") throw new Error("Pi extension needs a default registration function");
  const tools: ToolDefinition[] = [];
  const names = new Set([...BASE_TOOL_DEFINITIONS.map(({ name }) => name), "python"]);
  await register(Object.freeze({
    registerTool(raw: unknown) {
      if (Object.isFrozen(tools)) throw new Error("Pi tools can only be registered at startup");
      const tool = adaptTool(raw);
      if (names.has(tool.name)) throw new Error(`Pi tool name is reserved or already registered: ${tool.name}`);
      names.add(tool.name);
      tools.push(tool);
    },
  }));
  if (tools.length === 0) throw new Error("Pi extension did not register any tools");
  return Object.freeze(tools);
}
