// A tool-only Pi extension for the local development harness.
export default function greeting(pi) {
  pi.registerTool({
    name: "greet",
    label: "Greet",
    description: "Greet a person by name.",
    parameters: {
      type: "object",
      properties: { name: { type: "string" } },
      required: ["name"],
      additionalProperties: false,
    },
    async execute(_toolCallId, { name }) {
      return { content: [{ type: "text", text: `Hello, ${name}!` }], details: {} };
    },
  });
}
