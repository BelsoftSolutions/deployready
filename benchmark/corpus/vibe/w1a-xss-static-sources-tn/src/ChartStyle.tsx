const THEMES = { light: '', dark: '.dark' } as const;

export const ChartStyle = ({ id, config }: { id: string; config: Record<string, { color?: string }> }) => {
  const colorConfig = Object.entries(config).filter(([, c]) => c.color);
  if (!colorConfig.length) return null;
  return (
    <style
      dangerouslySetInnerHTML={{
        __html: Object.entries(THEMES)
          .map(([theme, prefix]) => `${prefix} [data-chart=${id}] {\n${colorConfig.map(([key, c]) => `  --color-${key}: ${c.color};`).join('\n')}\n}`)
          .join('\n'),
      }}
    />
  );
};
