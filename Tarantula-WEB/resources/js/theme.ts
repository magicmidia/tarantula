// Os valores dos tokens vivem em resources/css/app.css (:root, [data-theme], [data-density]) e a
// aplicação inicial acontece em resources/views/app.blade.php, antes da primeira pintura.
// Este módulo só troca os atributos e persiste a escolha; localStorage pode falhar (janela privada, bloqueio).
export type Theme = 'light' | 'dark';
export type Density = 'confortavel' | 'compact';

const THEME_KEY = 'tarantula-theme';
const DENSITY_KEY = 'tarantula-density';

function write(key: string, value: string): void {
  try {
    window.localStorage.setItem(key, value);
  } catch {
    // Sem armazenamento a escolha vale só para esta página.
  }
}

export function currentTheme(): Theme {
  return document.documentElement.dataset.theme === 'dark' ? 'dark' : 'light';
}

export function currentDensity(): Density {
  return document.documentElement.dataset.density === 'compact' ? 'compact' : 'confortavel';
}

export function applyTheme(theme: Theme): void {
  document.documentElement.dataset.theme = theme;
  write(THEME_KEY, theme);
}

export function applyDensity(density: Density): void {
  document.documentElement.dataset.density = density;
  write(DENSITY_KEY, density);
}
