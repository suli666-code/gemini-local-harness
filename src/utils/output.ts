import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";

export interface TruncationResult {
  text: string;
  truncated: boolean;
  totalBytes: number;
  totalLines: number;
  overflowFile?: string;
}

export function truncateOutput(
  text: string,
  maxBytes: number,
  overflowDir: string,
  prefix: string,
): TruncationResult {
  const totalBytes = Buffer.byteLength(text, "utf8");
  const totalLines = text.length === 0 ? 0 : text.split(/\r?\n/).length;

  if (totalBytes <= maxBytes) {
    return { text, truncated: false, totalBytes, totalLines };
  }

  let overflowFile: string | undefined;
  try {
    fs.mkdirSync(overflowDir, { recursive: true });
    const stamp = new Date().toISOString().replace(/[:.]/g, "-");
    const rand = crypto.randomBytes(4).toString("hex");
    const safePrefix = prefix.replace(/[^a-zA-Z0-9_-]/g, "_");
    overflowFile = path.join(overflowDir, `${safePrefix}-${stamp}-${rand}.txt`);
    fs.writeFileSync(overflowFile, text, "utf8");
  } catch {
    // Still truncate safely even if disk write fails.
    overflowFile = undefined;
  }

  const headBudget = Math.floor(maxBytes * 0.65);
  const tailBudget = Math.floor(maxBytes * 0.25);

  const head = sliceUtf8Start(text, headBudget);
  const tail = sliceUtf8End(text, tailBudget);
  const omittedBytes = Math.max(0, totalBytes - Buffer.byteLength(head, "utf8") - Buffer.byteLength(tail, "utf8"));

  const note = overflowFile
    ? `\n\n... [TRUNCATED: omitted ~${omittedBytes} bytes; total ${totalBytes} bytes / ${totalLines} lines. Full output saved to: ${overflowFile}] ...\n\n`
    : `\n\n... [TRUNCATED: omitted ~${omittedBytes} bytes; total ${totalBytes} bytes / ${totalLines} lines.] ...\n\n`;

  return {
    text: `${head}${note}${tail}`,
    truncated: true,
    totalBytes,
    totalLines,
    overflowFile,
  };
}

function sliceUtf8Start(input: string, maxBytes: number): string {
  const buf = Buffer.from(input, "utf8");
  if (buf.length <= maxBytes) return input;
  let end = maxBytes;
  // Walk back from continuation bytes (0b10xxxxxx) to keep valid UTF-8 boundary.
  while (end > 0 && (buf[end]! & 0b1100_0000) === 0b1000_0000) {
    end -= 1;
  }
  return buf.subarray(0, end).toString("utf8");
}

function sliceUtf8End(input: string, maxBytes: number): string {
  const buf = Buffer.from(input, "utf8");
  if (buf.length <= maxBytes) return input;
  let start = buf.length - maxBytes;
  while (start < buf.length && (buf[start]! & 0b1100_0000) === 0b1000_0000) {
    start += 1;
  }
  return buf.subarray(start).toString("utf8");
}
