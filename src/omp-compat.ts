/**
 * Local patch for omp 19.4+, which replaced `@earendil-works/pi-tui` with `@oh-my-pi/pi-tui`.
 * Rows objects shown through `ctx.ui.custom` receive raw terminal input, and `@oh-my-pi/pi-tui` exports no
 * key parser, so this decodes the legacy sequences and the Kitty CSI-u forms the panels use.
 * Key release events decode to `undefined`.
 */
import { wrap } from "@oh-my-pi/pi-tui/text/width";

const LEGACY = new Map<string, string>([
  ["\x03", "ctrl+c"], ["\x1b", "escape"], ["\r", "enter"], ["\n", "enter"], ["\x7f", "backspace"], ["\b", "backspace"],
  ["\x1b[A", "up"], ["\x1bOA", "up"], ["\x1b[B", "down"], ["\x1bOB", "down"],
  ["\x1b[C", "right"], ["\x1bOC", "right"], ["\x1b[D", "left"], ["\x1bOD", "left"],
  ["\x1b[5~", "pageUp"], ["\x1b[6~", "pageDown"],
  ["\x1b[H", "home"], ["\x1bOH", "home"], ["\x1b[1~", "home"], ["\x1b[7~", "home"],
  ["\x1b[F", "end"], ["\x1bOF", "end"], ["\x1b[4~", "end"], ["\x1b[8~", "end"],
]);
const CSI_U = new Map<number, string>([[27, "escape"], [13, "enter"], [127, "backspace"], [8, "backspace"]]);
const CSI_LETTER: Record<string, string> = { A: "up", B: "down", C: "right", D: "left", H: "home", F: "end" };
const CSI_TILDE: Record<string, string> = { 1: "home", 7: "home", 4: "end", 8: "end", 5: "pageUp", 6: "pageDown" };
const KITTY_U = /^\x1b\[(\d+)(?::\d*)*(?:;(\d+)(?::(\d))?)?u$/;
const KITTY_LETTER = /^\x1b\[1;(\d+)(?::(\d))?([ABCDHF])$/;
const KITTY_TILDE = /^\x1b\[(\d+);(\d+)(?::(\d))?~$/;
const RELEASE = "3";

/** The key id of one raw input chunk (`"ctrl+c"`, `"escape"`, `"up"`, …), or `undefined` for text and unknown keys. */
export function keyId(data: string): string | undefined {
  const legacy = LEGACY.get(data);
  if (legacy) return legacy;
  let match = KITTY_U.exec(data);
  if (match) {
    if (match[3] === RELEASE) return undefined;
    const code = Number(match[1]);
    const mods = Number(match[2] ?? 1) - 1;
    if (mods === 4 && code === 99) return "ctrl+c";
    return mods === 0 ? CSI_U.get(code) : undefined;
  }
  match = KITTY_LETTER.exec(data);
  if (match) return match[2] === RELEASE || match[1] !== "1" ? undefined : CSI_LETTER[match[3]!];
  match = KITTY_TILDE.exec(data);
  if (match) return match[3] === RELEASE || match[2] !== "1" ? undefined : CSI_TILDE[match[1]!];
  return undefined;
}

/** A Kitty CSI-u press of an unmodified printable key becomes its character; any other input is returned as is. */
export function normalizeInput(data: string): string {
  const match = KITTY_U.exec(data);
  if (!match || match[3] === RELEASE || Number(match[2] ?? 1) !== 1) return data;
  const code = Number(match[1]);
  return code >= 32 && code !== 127 ? String.fromCodePoint(code) : data;
}

/** The pi-tui `Key` names the panels compare against, as key ids. */
export const Key = {
  escape: "escape", up: "up", down: "down", left: "left", right: "right",
  pageUp: "pageUp", pageDown: "pageDown", home: "home", end: "end",
  return: "enter", backspace: "backspace",
  ctrl: (key: string): string => `ctrl+${key}`,
} as const;

export function matchesKey(data: string, id: string): boolean {
  return keyId(data) === id;
}

/** Replacement for pi-tui's `Text`: a rows object that wraps each line of `value` to the width it is given. */
export function textBlock(value: string): { render(width: number): string[]; invalidate(): void } {
  return {
    render: width => value.split("\n").flatMap(line => {
      const rows = wrap(line, Math.max(1, width));
      return rows.length ? rows : [""];
    }),
    invalidate: () => {},
  };
}
