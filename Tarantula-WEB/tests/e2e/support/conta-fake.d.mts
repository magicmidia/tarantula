// Tipos do SERVER falso de ensaio (conta-fake.mjs), usado só pelos testes de navegador.
export declare const CODE: string;
export declare const PASSWORD: string;
export declare const state: Record<string, unknown>;
export declare const reset: () => void;
export declare function totp(secret: string, atSeconds?: number): string;
export declare function contaRest(method: string, path: string, admin: unknown, headers: unknown, raw: unknown): unknown;
