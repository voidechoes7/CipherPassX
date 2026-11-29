import React from "react";
import { Check, Layers } from "lucide-react";
import { UI_LAYOUT_OPTIONS, type UiLayoutId } from "../uiLayout";

interface UiLayoutPickerProps {
  value: UiLayoutId;
  onChange: (next: UiLayoutId) => void;
}

const MiniWireframe: React.FC<{ layout: UiLayoutId; active: boolean }> = ({ layout, active }) => {
  const accent = active ? "bg-cyan-400" : "bg-sky-400/70";
  const bar = "bg-slate-400/35";

  if (layout === "classic") {
    return (
      <div className="flex h-15 w-full flex-col justify-between rounded-xl border border-white/15 bg-gradient-to-br from-cyan-500/10 via-slate-900/50 to-indigo-500/10 p-2">
        <div className="flex items-center justify-between">
          <span className={`h-2 w-10 rounded-full ${accent}`} />
          <span className="h-2 w-5 rounded-full bg-white/20" />
        </div>
        <div className="grid grid-cols-3 gap-1.5">
          <div className="h-6 rounded-lg border border-white/15 bg-white/10" />
          <div className="h-6 rounded-lg border border-white/15 bg-white/10" />
          <div className="h-6 rounded-lg border border-white/15 bg-white/10" />
        </div>
      </div>
    );
  }

  if (layout === "vault-pro") {
    return (
      <div className="flex h-15 w-full flex-col justify-between rounded-xl border border-slate-600/40 bg-slate-900/80 p-2">
        <div className="flex items-center gap-1.5">
          <span className="h-2.5 flex-1 rounded-md bg-slate-700/70" />
          <span className={`h-2.5 w-7 rounded-md ${accent}`} />
        </div>
        <div className="space-y-1">
          <div className="flex items-center justify-between rounded-md border border-slate-700/60 bg-slate-800/80 px-1.5 py-1">
            <div className="flex items-center gap-1">
              <span className={`h-2.5 w-2.5 rounded-full ${accent}`} />
              <span className={`h-1.5 w-10 rounded ${bar}`} />
            </div>
            <span className={`h-2 w-6 rounded ${accent}`} />
          </div>
          <div className="flex items-center justify-between rounded-md border border-slate-700/60 bg-slate-800/60 px-1.5 py-1">
            <div className="flex items-center gap-1">
              <span className="h-2.5 w-2.5 rounded-full bg-indigo-400/70" />
              <span className={`h-1.5 w-8 rounded ${bar}`} />
            </div>
            <span className={`h-2 w-6 rounded ${bar}`} />
          </div>
        </div>
      </div>
    );
  }

  if (layout === "touch-bento") {
    return (
      <div className="grid h-15 w-full grid-cols-2 gap-1.5 rounded-xl border border-slate-600/40 bg-slate-900/75 p-1.5">
        <div className="flex flex-col justify-between rounded-lg border border-cyan-400/35 bg-cyan-500/15 p-1.5">
          <span className={`h-2.5 w-2.5 rounded-md ${accent}`} />
          <span className={`h-2 w-10 rounded-full ${accent}`} />
        </div>
        <div className="grid grid-rows-2 gap-1">
          <div className="flex items-center gap-1 rounded-lg border border-white/15 bg-white/10 px-1.5">
            <span className="h-2 w-2 rounded-full bg-violet-400" />
            <span className={`h-1.5 w-7 rounded-full ${bar}`} />
          </div>
          <div className="flex items-center gap-1 rounded-lg border border-white/15 bg-white/10 px-1.5">
            <span className="h-2 w-2 rounded-full bg-emerald-400" />
            <span className={`h-1.5 w-7 rounded-full ${bar}`} />
          </div>
        </div>
      </div>
    );
  }

  return (
    <div className="flex h-15 w-full flex-col justify-between rounded-xl border border-white/15 bg-gradient-to-b from-slate-800/80 to-slate-950/90 p-2">
      <div className="flex items-center gap-1.5">
        <span className="h-3 flex-1 rounded-xl border border-white/15 bg-white/10" />
        <span className="h-3 flex-1 rounded-xl border border-white/10 bg-white/5" />
      </div>
      <div className="mx-auto flex w-4/5 items-center justify-around rounded-full border border-white/20 bg-white/10 px-2 py-1">
        <span className={`h-2 w-4 rounded-full ${accent}`} />
        <span className={`h-1.5 w-1.5 rounded-full ${bar}`} />
        <span className={`h-1.5 w-1.5 rounded-full ${bar}`} />
        <span className={`h-1.5 w-1.5 rounded-full ${bar}`} />
      </div>
    </div>
  );
};

export const UiLayoutPicker: React.FC<UiLayoutPickerProps> = ({ value, onChange }) => (
  <div className="space-y-3">
    <div>
      <h3 className="flex items-center gap-2 text-sm font-bold text-white">
        <Layers className="h-4 w-4 cyber-accent-text" />
        User Interface Layout (Synced with CipherOne v1.6.0)
      </h3>
      <p className="mt-0.5 text-[11px] text-slate-400">
        Switch between Base Original (untouched), Bitwarden Pro (clear avatars &amp; rows), Touch
        Pro Bento XL (big 52px+ buttons), or Neo Studio (floating capsule dock).
      </p>
    </div>

    <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
      {UI_LAYOUT_OPTIONS.map((opt) => {
        const selected = value === opt.id;
        return (
          <button
            key={opt.id}
            type="button"
            onClick={() => onChange(opt.id)}
            className={`flex flex-col gap-2 rounded-2xl border p-3.5 text-left transition active:scale-[0.985] ${
              selected
                ? "border-cyan-400/60 bg-cyan-500/15 cyber-glow"
                : "border-slate-800 bg-[#07090F]/80 hover:border-slate-700"
            }`}
          >
            <div className="flex items-center justify-between gap-2">
              <span className="text-xs font-bold text-white">{opt.name}</span>
              <div className="flex shrink-0 items-center gap-1.5">
                <span className="rounded-full border border-cyan-400/30 bg-cyan-500/15 px-1.5 py-0.5 font-mono text-[9px] font-bold text-cyan-300">
                  {opt.badge}
                </span>
                {selected && (
                  <span className="flex h-4 w-4 items-center justify-center rounded-full bg-cyan-400 text-slate-950">
                    <Check className="h-2.5 w-2.5" />
                  </span>
                )}
              </div>
            </div>

            <MiniWireframe layout={opt.id} active={selected} />

            <p className="text-[11px] leading-snug text-slate-300">{opt.description}</p>

            <div className="flex flex-wrap gap-1 pt-0.5">
              {opt.highlights.map((chip) => (
                <span
                  key={chip}
                  className="rounded-md border border-slate-700/80 px-1.5 py-0.5 text-[9px] font-semibold text-slate-400"
                >
                  {chip}
                </span>
              ))}
            </div>
          </button>
        );
      })}
    </div>
  </div>
);
