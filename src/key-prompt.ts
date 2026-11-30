import type { ExtensionCommandContext } from "@earendil-works/pi-coding-agent";
import { truncate } from "@oh-my-pi/pi-tui/text/width";
import { keyId, normalizeInput } from "./omp-compat.js";

export type KeyPromptState =
  | { readonly status: "editing" }
  | { readonly status: "submitted"; readonly value: string }
  | { readonly status: "cancelled" };

export type KeyPromptEvent =
  | { readonly type: "submit"; readonly value: string }
  | { readonly type: "cancel" };

export interface KeyPromptTransition {
  readonly state: KeyPromptState;
  readonly settledNow: boolean;
}

/** Terminal UIs can deliver trailing keystrokes after Enter or Escape; settle at most once. */
export function transitionKeyPrompt(state: KeyPromptState, event: KeyPromptEvent): KeyPromptTransition {
  if (state.status !== "editing") return { state, settledNow: false };
  if (event.type === "submit") return { state: { status: "submitted", value: event.value }, settledNow: true };
  return { state: { status: "cancelled" }, settledNow: true };
}

/** Bracketed-paste markers and control characters; neither belongs in a key. */
const PASTE_MARKERS = /\x1b\[20[01]~/g;
const CONTROL = /[\x00-\x1f\x7f]/g;

/** Single-line prompt that renders bullets instead of the typed value. A rows object: omp passes it raw input. */
class KeyPrompt {
  private value = "";
  private state: KeyPromptState = { status: "editing" };

  constructor(
    private readonly theme: { fg(color: string, text: string): string; bold(text: string): string },
    private readonly label: string,
    private readonly done: (value: string | undefined) => void,
  ) {}

  render(width: number): string[] {
    const { theme } = this;
    const bullets = "•".repeat(Math.min([...this.value].length, Math.max(0, width - 2)));
    return [
      truncate(` ${theme.fg("accent", theme.bold(`${this.label} API key`))}`, width, ""),
      truncate(` ${theme.fg("muted", "Paste the key. Input is hidden. Enter saves, Esc cancels.")}`, width, ""),
      truncate(`${bullets}\x1b[7m \x1b[27m`, width, ""),
    ];
  }

  invalidate(): void {}

  private settle(event: KeyPromptEvent): void {
    const next = transitionKeyPrompt(this.state, event);
    this.state = next.state;
    if (!next.settledNow) return;
    this.done(next.state.status === "submitted" ? next.state.value : undefined);
  }

  handleInput(data: string): void {
    if (this.state.status !== "editing") return;
    const key = keyId(data);
    if (key === "escape") {
      this.settle({ type: "cancel" });
      return;
    }
    if (key === "enter") {
      this.settle({ type: "submit", value: this.value });
      return;
    }
    if (key === "backspace") {
      this.value = [...this.value].slice(0, -1).join("");
      return;
    }
    if (key !== undefined) return;
    this.value += normalizeInput(data).replace(PASTE_MARKERS, "").replace(CONTROL, "");
  }
}

/** Hidden input in the TUI; falls back to Pi's plain input dialog where custom components are unavailable. */
export async function promptForApiKey(ctx: ExtensionCommandContext, label = "TypeSafe"): Promise<string | undefined> {
  if (typeof ctx.ui.custom === "function") {
    return ctx.ui.custom<string | undefined>((_ui, theme, _keybindings, done) => new KeyPrompt(theme, label, done));
  }
  return ctx.ui.input(`${label} API key (visible while typing)`, "Paste the key, then press Enter");
}
