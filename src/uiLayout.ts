/**
 * Independent Structural UI Layout Modes for CipherPass (Synced with CipherOne v1.6.0).
 * - "classic": Original Base UI untouched (preserves all existing GUI styles & themes).
 * - "vault-pro": Bitwarden / 1Password inspired — circular initial avatars, spacious rows, crisp contrast & big controls.
 * - "touch-bento": Oversized ergonomic buttons (52px+), spacious touch cards & 1-handed mobile dock.
 * - "neo-studio": Modern Apple / Linear inspired studio surfaces & floating capsule bottom dock.
 */
export type UiLayoutId = "classic" | "vault-pro" | "touch-bento" | "neo-studio";

export interface UiLayoutOption {
  id: UiLayoutId;
  name: string;
  shortName: string;
  badge: string;
  description: string;
  highlights: string[];
}

export const UI_LAYOUT_STORAGE_KEY = "cipherpass_ui_layout_v1";

export const UI_LAYOUT_OPTIONS: UiLayoutOption[] = [
  {
    id: "classic",
    name: "Base Original (Liquid Glass)",
    shortName: "Base",
    badge: "BASE UI",
    description:
      "Preserves the original CipherPass interface untouched with all your existing themes and sliding dock.",
    highlights: ["Original design", "Zero changes", "All 9 palettes"],
  },
  {
    id: "vault-pro",
    name: "Bitwarden Pro",
    shortName: "Bitwarden Pro",
    badge: "CLEAN & CLEAR",
    description:
      "Bitwarden / 1Password inspired layout: circular initial avatars, crisp solid rows, zero cyber grid & big legible inputs.",
    highlights: ["Bitwarden style", "Initial avatars", "High legibility"],
  },
  {
    id: "touch-bento",
    name: "Touch Pro (Bento XL)",
    shortName: "Touch XL",
    badge: "BIG BUTTONS",
    description:
      "Oversized ergonomic 52px+ buttons, spacious rounded touch cards & oversized bottom dock for rapid 1-handed use.",
    highlights: ["52px+ buttons", "Touch cards", "1-hand mobile"],
  },
  {
    id: "neo-studio",
    name: "Neo Studio",
    shortName: "Neo Studio",
    badge: "MODERN & STYLISH",
    description:
      "Contemporary Apple / Linear inspired surfaces, sleek floating capsule dock & refined pill buttons.",
    highlights: ["Floating dock", "Sleek surfaces", "Modern look"],
  },
];

export function isValidUiLayout(value: unknown): value is UiLayoutId {
  return (
    value === "classic" ||
    value === "vault-pro" ||
    value === "touch-bento" ||
    value === "neo-studio"
  );
}

export function loadSavedUiLayout(): UiLayoutId {
  try {
    const raw = localStorage.getItem(UI_LAYOUT_STORAGE_KEY);
    if (isValidUiLayout(raw)) return raw;
  } catch {
    // ignore
  }
  return "classic";
}

export function applyUiLayout(layout: UiLayoutId): void {
  if (typeof document !== "undefined") {
    document.documentElement.setAttribute("data-pass-layout", layout);
  }
  try {
    localStorage.setItem(UI_LAYOUT_STORAGE_KEY, layout);
  } catch {
    // ignore
  }
}
