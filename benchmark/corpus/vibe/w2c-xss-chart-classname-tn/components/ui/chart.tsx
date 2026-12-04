import * as React from "react";

const THEMES = { light: "", dark: ".dark" } as const;
type ChartConfig = Record<string, { label?: string; color?: string; theme?: Record<keyof typeof THEMES, string> }>;

export function ChartStyle({ id, config }: { id: string; config: ChartConfig }) {
  const colorConfig = Object.entries(config).filter(([, c]) => c.theme || c.color);
  if (!colorConfig.length) return null;
  return (
    <style
      dangerouslySetInnerHTML={{
        __html: Object.entries(THEMES)
          .map(
            ([theme, prefix]) => `
${prefix} [data-chart=${id}] {
${colorConfig.map(([key, item]) => `  --color-${key}: ${item.theme?.[theme as keyof typeof THEMES] || item.color};`).join("\n")}
}
`,
          )
          .join("\n"),
      }}
    />
  );
}

export function ChartBox({ className, children }: { className?: string; children: React.ReactNode }) {
  return <div className={`flex aspect-video justify-center text-xs ${className ?? ""}`}>{children}</div>;
}
