import type { McpToolDefinition } from "../core/pinning.js";
import { assertSafeUpstreamUrl } from "../core/ssrf.js";
import type {
  UpstreamClient,
  UpstreamToolCallResult,
} from "../demo/playground.js";
import type { UpstreamServerRecord } from "../store/types.js";

export interface HttpUpstreamOptions {
  timeoutMs: number;
  maxResponseBytes: number;
}

/**
 * SSRF-guarded Streamable HTTP JSON-RPC 2.0 client for external remote MCP servers.
 * Enforces HTTPS + DNS IP validation on every request, disables HTTP redirects,
 * and enforces strict timeout and response byte ceilings.
 */
export class HttpUpstreamClient implements UpstreamClient {
  constructor(
    private readonly server: UpstreamServerRecord,
    private readonly options: HttpUpstreamOptions,
  ) {}

  async listTools(): Promise<McpToolDefinition[]> {
    const rpc = await this.rpcCall("tools/list", {});
    const tools = (rpc.result as { tools?: unknown })?.tools;
    if (!Array.isArray(tools)) {
      throw new Error("Upstream tools/list returned invalid response");
    }
    return tools as McpToolDefinition[];
  }

  async callTool(
    toolName: string,
    args: Record<string, unknown>,
  ): Promise<UpstreamToolCallResult> {
    const rpc = await this.rpcCall("tools/call", {
      name: toolName,
      arguments: args,
    });
    const result = rpc.result as
      | { content?: Array<{ type: string; text?: string }>; isError?: boolean }
      | undefined;

    if (!result || !Array.isArray(result.content)) {
      return {
        content: [
          {
            type: "text",
            text: JSON.stringify(result ?? {}),
          },
        ],
      };
    }

    return {
      isError: result.isError,
      content: result.content.map((item) => ({
        type: "text" as const,
        text: typeof item.text === "string" ? item.text : JSON.stringify(item),
      })),
    };
  }

  private async rpcCall(
    method: string,
    params: Record<string, unknown>,
  ): Promise<{ result?: unknown; error?: { code: number; message: string } }> {
    const safeUrl = await assertSafeUpstreamUrl(this.server.upstreamUrl);
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.options.timeoutMs);

    try {
      const headers: Record<string, string> = {
        "Content-Type": "application/json",
        Accept: "application/json, text/event-stream",
      };
      if (this.server.authHeaderName && this.server.authHeaderValue) {
        headers[this.server.authHeaderName] = this.server.authHeaderValue;
      }

      const response = await fetch(safeUrl, {
        method: "POST",
        headers,
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: `pc_${Date.now()}`,
          method,
          params,
        }),
        redirect: "error",
        signal: controller.signal,
      });

      if (!response.ok) {
        throw new Error(`Upstream MCP returned HTTP ${response.status}`);
      }

      const rawText = await readBoundedText(
        response,
        this.options.maxResponseBytes,
      );

      // Support both application/json and single-event text/event-stream Streamable HTTP responses
      const contentType = response.headers.get("content-type") ?? "";
      let parsedJson: unknown;
      if (contentType.includes("text/event-stream")) {
        const dataLine = rawText
          .split(/\r?\n/)
          .filter((l) => l.startsWith("data:"))
          .map((l) => l.slice("data:".length).trim())
          .filter(Boolean)
          .pop();
        if (!dataLine) {
          throw new Error("Upstream SSE response contained no JSON-RPC data");
        }
        parsedJson = JSON.parse(dataLine);
      } else {
        parsedJson = JSON.parse(rawText);
      }

      const rpc = parsedJson as {
        result?: unknown;
        error?: { code: number; message: string };
      };
      if (rpc.error) {
        throw new Error(
          `Upstream MCP error (${rpc.error.code}): ${rpc.error.message}`,
        );
      }
      return rpc;
    } finally {
      clearTimeout(timer);
    }
  }
}

async function readBoundedText(
  response: Response,
  maxBytes: number,
): Promise<string> {
  if (!response.body) {
    return "";
  }
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;

  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    if (value) {
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel();
        throw new Error(`Upstream response exceeded ${maxBytes} byte ceiling`);
      }
      chunks.push(value);
    }
  }

  return Buffer.concat(chunks).toString("utf8");
}
