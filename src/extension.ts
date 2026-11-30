import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";
import { textBlock } from "./omp-compat.js";
import { loginWithPrompt } from "./ui.js";
import typesafeExtension from "./extension-core.js";
export * from "./extension-core.js";

/**
 * Stand-in for pi-tui's `Text` component, which omp 19.4+ no longer provides: a rows object that wraps the text to
 * the width it is given. The core only constructs it as `new Text(text, 0, 0)` and hands the result to the host.
 */
class Text {
  readonly render: (width: number) => string[];
  constructor(text: string) {
    this.render = textBlock(text).render;
  }
  invalidate(): void {}
}

/** Native Pi registration; importing the root library does not load this module. */
export default function piTypeSafe(pi: ExtensionAPI): void {
  typesafeExtension(pi, { Text, loginWithPrompt });
}
