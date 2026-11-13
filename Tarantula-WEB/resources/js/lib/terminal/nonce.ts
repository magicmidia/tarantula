// CSP sem `style-src 'unsafe-inline'` (05-T9, M-7): o renderizador DOM do xterm cria elementos `<style>` por código (dimensões, tema,
// barra de rolagem) e o `@xterm/xterm` 6.0.0 não aceita nonce. Durante a abertura do terminal, os `<style>` criados recebem o nonce da
// página (a política só aceita estilo com ele); a função devolve `document.createElement` ao que era, mesmo se `fn` lançar.
// shortcut: cobre só a abertura; um `<style>` criado depois (outra versão do xterm) seria bloqueado e o terminal apareceria sem
// estilo (falha visível, nunca aberta): a versão do xterm é fixa e o teste `terminal_nonce` confere.

export function withStyleNonce<T>(doc: { createElement: (tag: string, ...rest: never[]) => unknown }, nonce: string | undefined, fn: () => T): T {
  if (!nonce) return fn();
  const original = doc.createElement;
  doc.createElement = function (tag: string, ...rest: never[]) {
    const element = original.call(doc, tag, ...rest) as { nonce?: string };
    if (typeof tag === 'string' && tag.toLowerCase() === 'style') element.nonce = nonce;
    return element;
  };
  try {
    return fn();
  } finally {
    doc.createElement = original;
  }
}
