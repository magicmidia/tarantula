// Tipos mínimos do d3-force 3.0.0 (que não traz tipos próprios): só o que layoutForce.ts usa. Evita uma segunda dependência (@types/d3-force).
declare module 'd3-force' {
  type Datum = { x?: number; y?: number };
  interface Force { (alpha: number): void }
  interface Simulation<N extends Datum> {
    randomSource(source: () => number): this;
    force(name: string, force: Force | null): this;
    stop(): this;
    tick(iterations?: number): this;
  }
  interface LinkForce<N, L> extends Force {
    id(accessor: (node: N) => string): this;
    distance(value: number): this;
    strength(value: number): this;
  }
  export function forceSimulation<N extends Datum>(nodes: N[]): Simulation<N>;
  export function forceLink<N, L>(links: L[]): LinkForce<N, L>;
  export function forceManyBody(): Force & { strength(value: number): any; theta(value: number): any; distanceMax(value: number): any };
  export function forceCollide(radius: number): Force;
  export function forceCenter(x: number, y: number): Force;
}
