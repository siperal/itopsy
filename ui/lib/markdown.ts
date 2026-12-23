// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
// Block structure of the assistant's answers: headings, paragraphs, lists and ``` blocks.
// Inline markup (**bold**, `code`) is left in the text for the component that renders it.

export type MarkdownBlock =
  | { type: "heading" | "paragraph" | "code"; text: string }
  | { type: "bullets"; items: string[] }
  | { type: "numbers"; start: number; items: string[] };

type ListBlock = Extract<MarkdownBlock, { items: string[] }>;

export function parseMarkdown(text: string): MarkdownBlock[] {
  const blocks: MarkdownBlock[] = [];
  let list: ListBlock | null = null;
  let code: string[] | null = null;
  // Bullets, blank lines or code between numbered items split the list. Remember where it
  // stopped, because models often write "1." for every item and leave counting to the renderer.
  let last: { number: number; indent: number } | null = null;

  for (const line of text.split("\n")) {
    if (line.trim().startsWith("```")) {
      if (code) {
        blocks.push({ type: "code", text: code.join("\n") });
        code = null;
      } else {
        list = null;
        code = [];
      }
      continue;
    }
    if (code) {
      code.push(line);
      continue;
    }
    const bullet = /^(\s*)[-*•]\s+(.*)$/.exec(line);
    if (bullet) {
      // Back out of a list nested under a bullet: the next one starts over.
      if (last && bullet[1].length < last.indent) last = null;
      if (list?.type !== "bullets")
        blocks.push((list = { type: "bullets", items: [] }));
      list.items.push(bullet[2]);
      continue;
    }
    const numbered = /^(\s*)(\d+)[.)]\s+(.*)$/.exec(line);
    if (numbered) {
      const written = Number(numbered[2]);
      const number: number =
        last && written <= last.number ? last.number + 1 : written;
      if (list?.type !== "numbers")
        blocks.push((list = { type: "numbers", start: number, items: [] }));
      list.items.push(numbered[3]);
      last = {
        number: list.start + list.items.length - 1,
        indent: numbered[1].length,
      };
      continue;
    }
    list = null;
    if (!line.trim()) continue;
    last = null;
    const heading = /^#{1,4}\s+(.*)$/.exec(line);
    blocks.push(
      heading
        ? { type: "heading", text: heading[1] }
        : { type: "paragraph", text: line },
    );
  }
  // A block that is still streaming has no closing fence yet.
  if (code) blocks.push({ type: "code", text: code.join("\n") });
  return blocks;
}
