import tokens from '../../../../../docs/design/assets/tokens.json';

export function applyTheme(theme: 'light' | 'dark'): void {
  const root = document.documentElement;
  const values = theme === 'light' ? tokens.light : { ...tokens.light, ...tokens.dark_overrides };
  for (const [key, value] of Object.entries(values)) root.style.setProperty(key, value);
  root.style.setProperty('--font-interface', `"${tokens.fonts.interface}"`);
  root.style.setProperty('--font-technical', `"${tokens.fonts.technical}"`);
  root.dataset.theme = theme;
}
