import type { IStaticMethods } from 'flyonui/flyonui';

interface OverlayInstance {
  element: {
    close(forceClose?: boolean): Promise<unknown>;
    destroy(): void;
  };
}

declare global {
  interface Window {
    HSStaticMethods: IStaticMethods;
    HSOverlay: {
      getInstance(target: Element, isInstance: true): OverlayInstance | null;
    };
  }
}

export {};
