// Tabela declarativa de pares de componentes mockup × WEB (auditoria de geometria e estilo, DEC-099 / F5).
// Cada par diz onde achar o elemento nos dois lados e o que medir. O mockup usa estilos inline: seus elementos são
// localizados por caminho estrutural a partir da raiz da tela (`P(2,1,1)` = :scope > :nth-child(2) > :nth-child(1) > :nth-child(1)).
// A WEB usa classes. Sem equivalente por decisão aprovada: ver SEM_EQUIVALENTE no fim do arquivo.
import type { Page } from '@playwright/test';
import type { Group, Sel } from './measure';

export type State = 'hover' | 'focus';

export interface Pair {
  /** identificador estável (tela/componente) */
  id: string;
  /** nome do componente para o relatório */
  component: string;
  screen: 'visao-geral' | 'dispositivos' | 'usuarios-permissoes' | 'configuracoes' | 'login';
  mockup: Sel;
  /** seletor do mockup no móvel (390 px), quando a estrutura muda (ex.: sem coluna de seleção nem cabeçalho) */
  mockupMobile?: Sel;
  web: Sel;
  /** prepara a página da WEB antes de medir (ex.: habilitar um botão que só ativa com alteração no formulário); não envia nada */
  prepareWeb?: (page: Page) => Promise<void>;
  /** se a WEB não renderiza o elemento no laboratório (ex.: paginação com uma só página), insere este HTML com as classes de produção */
  ensureWeb?: { parent: string; html: string };
  groups: Group[];
  /** viewports em que o par existe nos dois lados (omitido = ambos) */
  viewports?: ('1440x1000' | '390x844')[];
  /** estados medidos além do repouso (hover/foco) */
  states?: State[];
  /**
   * Diferenças justificadas: propriedade (ou 'propriedade:estado') → motivo/decisão. Só valem se a propriedade divergir;
   * se for igual, o par fica "igual". Não é isenção: aparece no relatório como "justificado" com o motivo.
   */
  justify?: Record<string, string>;
  note?: string;
}

const DESK: Pair['viewports'] = ['1440x1000'];

/** Caminho estrutural no mockup, a partir da raiz da tela. */
export const P = (...indices: number[]): string => ':scope' + indices.map((i) => ` > :nth-child(${i})`).join('');

/** Caminho dentro da área de conteúdo de Configurações (no desktop há a coluna de navegação antes; no móvel não). */
const C = (...indices: number[]): Sel => ({ css: P(...indices), in: ':scope > :last-child' });

const TEXT: Group[] = ['font', 'color'];
const CONTROL: Group[] = ['padding', 'border', 'bg', 'color', 'font', 'shadow', 'opacity', 'height'];
const CARD: Group[] = ['padding', 'border', 'bg', 'shadow'];

/** Foco de botões: o mockup usa o contorno padrão do navegador; a WEB usa o anel do design (foco visível exigido em DESIGN.md). */
const BTN_FOCUS = Object.fromEntries(['outline-width', 'outline-style', 'outline-color', 'outline-offset'].map((k) => [`${k}:focus`, 'foco visível em botões (DESIGN.md: foco visível): contorno sólido 2 px em --pri (DEC-100: >= 3:1 sobre fundo e cartão, claro e escuro) em vez do contorno padrão do navegador usado pelo mockup']));
/** Hover que o mockup não define no controle (os controles equivalentes do mockup usam --sec/--prih, como a WEB). */
const NO_HOVER = (...props: string[]) => Object.fromEntries(props.map((k) => [`${k}:hover`, 'o mockup não define hover neste controle; a WEB dá retorno visual de interatividade (mesmas cores dos controles equivalentes do mockup)']));

/** DEC-100 (contraste WCAG AA): no tema claro o botão primário usa --prih (4,53:1 com o texto branco) no lugar de --pri (3,30:1); o hover escurece um passo (#097A6E, 5,22:1). Escuro inalterado. */
const DEC100_BTN = { 'background-color': 'DEC-100: fundo --prih (#0B8577, 4,53:1 com texto branco) no lugar de --pri (#0E9F8E, 3,30:1) no tema claro' };
const DEC100_BTN_HOVER = { 'background-color:hover': 'DEC-100: hover um passo mais escuro (#097A6E, 5,22:1) que o repouso derivado; no mockup o hover é --prih' };

const DEC093 = 'DEC-093: tela com dados reais do SERVER e estados vazios "Em breve" no lugar dos blocos sem backend; o conteúdo difere, não o componente';
const DEC092 = 'DEC-092: a WEB usa o texto/rótulos reais da instalação; largura/altura dependem do texto';

export const PAIRS: Pair[] = [
  // ============================================================ Visão geral
  { id: 'vg/botao-secundario', component: 'Botão secundário da barra de filtros', screen: 'visao-geral',
    mockup: P(1, 2), web: '.ov-toolbar .ui-btn-outline', groups: CONTROL, states: ['hover', 'focus'],
    note: 'mockup "Todos os sites" × WEB "Atualizar" (mesmo estilo de botão com contorno)',
    justify: { ...BTN_FOCUS, ...NO_HOVER('background-color') } },
  { id: 'vg/atualizado', component: 'Texto "Atualizado …"', screen: 'visao-geral',
    mockup: P(1, 3), web: '.ov-updated', groups: [...TEXT, 'gap', 'height'] },
  { id: 'vg/ponto-sync', component: 'Ponto de sincronização', screen: 'visao-geral',
    mockup: P(1, 3, 1), web: '.ov-dot', groups: ['box', 'border', 'bg'] },
  { id: 'vg/kpi-cartao', component: 'Cartão KPI', screen: 'visao-geral',
    mockup: P(2, 1), web: '.ov-kpis > :nth-child(1)', groups: [...CARD, 'gap', 'width', 'layout'], states: ['hover'],
    note: 'cartão "Dispositivos"' },
  { id: 'vg/kpi-rotulo', component: 'KPI: rótulo', screen: 'visao-geral',
    mockup: P(2, 1, 1), web: '.ov-kpis > :nth-child(1) .ov-kpi-label', groups: [...TEXT, 'height'] },
  { id: 'vg/kpi-numero', component: 'KPI: número grande', screen: 'visao-geral',
    mockup: P(2, 1, 2), web: '.ov-kpis > :nth-child(1) .ov-kpi-value', groups: [...TEXT, 'height'] },
  { id: 'vg/kpi-nota', component: 'KPI: nota inferior', screen: 'visao-geral',
    mockup: P(2, 1, 4), web: '.ov-kpis > :nth-child(1) .ov-kpi-note', groups: TEXT },
  { id: 'vg/kpi-pendente-numero', component: 'KPI sem dados: número', screen: 'visao-geral',
    mockup: P(2, 2, 2), web: '.ov-kpis > :nth-child(2) .ov-kpi-value', groups: ['font', 'height'],
    note: 'só tipografia: a cor do "—" é a cor mudo (sem número inventado)' },
  { id: 'vg/grafico-cartao', component: 'Cartão de gráfico (largo)', screen: 'visao-geral',
    mockup: P(3, 1), web: '.ov-span2', groups: [...CARD, 'width'], viewports: DESK,
    note: 'no móvel a coluna do cartão vem da grade; só largura útil no desktop' },
  { id: 'vg/grafico-titulo', component: 'Cartão: título', screen: 'visao-geral',
    mockup: P(3, 1, 1, 1, 1), web: '.ov-span2 .ov-title', groups: [...TEXT, 'height'] },
  { id: 'vg/grafico-subtitulo', component: 'Cartão: subtítulo/nota', screen: 'visao-geral',
    mockup: P(3, 1, 1, 1, 2), web: '.ov-footnote', groups: TEXT,
    note: 'mockup "612 coletas · …" × WEB nota da Saúde da frota (mesmo papel tipográfico: 11 px mudo)' },
  { id: 'vg/saude-cartao', component: 'Cartão "Saúde da frota"', screen: 'visao-geral',
    mockup: P(3, 2), web: '.ov-card:not(.ov-span2):not([data-flush])', groups: [...CARD, 'gap'] },
  { id: 'vg/rosca', component: 'Rosca: tamanho', screen: 'visao-geral',
    mockup: P(3, 2, 2, 1), web: '.ov-donut', groups: ['box'] },
  { id: 'vg/rosca-conteiner', component: 'Rosca + legenda: contêiner', screen: 'visao-geral',
    mockup: P(3, 2, 2), web: '.ov-health', groups: ['gap', 'layout'] },
  { id: 'vg/rosca-total', component: 'Rosca: número central', screen: 'visao-geral',
    mockup: { css: 'div', own: '248', in: P(3, 2, 2, 1) }, web: '.ov-donut-total', groups: TEXT },
  { id: 'vg/rosca-unidade', component: 'Rosca: legenda central', screen: 'visao-geral',
    mockup: { css: 'div', own: 'dispositivos', in: P(3, 2, 2, 1) }, web: '.ov-donut-unit', groups: TEXT },
  { id: 'vg/legenda-lista', component: 'Legenda: lista', screen: 'visao-geral',
    mockup: P(3, 2, 2, 2), web: '.ov-legend', groups: ['gap', 'font', 'layout'] },
  { id: 'vg/legenda-linha', component: 'Legenda: linha', screen: 'visao-geral',
    mockup: P(3, 2, 2, 2, 1), web: '.ov-legend-row', groups: ['gap', 'height', 'layout', 'font'], states: ['hover'] },
  { id: 'vg/legenda-marcador', component: 'Legenda: marcador', screen: 'visao-geral',
    mockup: P(3, 2, 2, 2, 1, 1), web: '.ov-legend-row .ov-swatch', groups: ['box', 'border', 'bg'] },
  { id: 'vg/legenda-rotulo', component: 'Legenda: rótulo', screen: 'visao-geral',
    mockup: P(3, 2, 2, 2, 1, 2), web: '.ov-legend-label', groups: ['font', 'color'] },
  { id: 'vg/legenda-contagem', component: 'Legenda: contagem', screen: 'visao-geral',
    mockup: P(3, 2, 2, 2, 1, 3), web: '.ov-legend-n', groups: ['font', 'color', 'text', 'height'] },
  { id: 'vg/legenda-percentual', component: 'Legenda: percentual', screen: 'visao-geral',
    mockup: P(3, 2, 2, 2, 1, 4), web: '.ov-legend-pct', groups: ['font', 'color', 'text', 'width'] },
  { id: 'vg/lista-cartao', component: 'Cartão de lista (cabeçalho separado)', screen: 'visao-geral',
    mockup: P(4, 2), web: '.ov-card[data-flush]', groups: [...CARD, 'layout'], note: 'mockup "Fila de sincronização" × WEB cartão "flush" equivalente' },
  { id: 'vg/lista-cabecalho', component: 'Cartão de lista: cabeçalho', screen: 'visao-geral',
    mockup: P(4, 2, 1), web: '.ov-card[data-flush] .ov-head', groups: ['padding', 'border', 'layout', 'height'] },
  { id: 'vg/lista-titulo', component: 'Cartão de lista: título', screen: 'visao-geral',
    mockup: P(4, 2, 1, 1), web: '.ov-card[data-flush] .ov-title', groups: [...TEXT, 'height'] },
  { id: 'vg/lista-aside', component: 'Cartão de lista: rótulo à direita', screen: 'visao-geral',
    mockup: P(5, 3, 1, 2), web: '.ov-aside', groups: TEXT, note: '"auditoria" (mockup e WEB)' },
  { id: 'vg/fabricante-linha', component: 'Barra de fabricante: linha', screen: 'visao-geral',
    mockup: P(4, 3, 2), web: '.ov-vendor', groups: ['gap', 'font', 'height', 'layout'] },
  { id: 'vg/fabricante-colunas', component: 'Barra de fabricante: colunas', screen: 'visao-geral',
    mockup: P(4, 3, 2), web: '.ov-vendor', groups: ['grid'],
    justify: { 'grid-template-columns': 'DEC-093: nomes reais de fabricantes (ex.: Fortinet, Huawei) são mais longos que os do mockup; a coluna do nome cresce até 120 px em vez de truncar em 70 px; barra e contagem seguem a mesma ordem' } },
  { id: 'vg/fabricante-nome', component: 'Barra de fabricante: nome', screen: 'visao-geral',
    mockup: P(4, 3, 2, 1), web: '.ov-vendor-name', groups: [...TEXT, 'height'] },
  { id: 'vg/fabricante-barra', component: 'Barra de fabricante: trilho', screen: 'visao-geral',
    mockup: P(4, 3, 2, 2), web: '.ov-bar', groups: ['height', 'border', 'bg', 'layout'] },
  { id: 'vg/fabricante-contagem', component: 'Barra de fabricante: contagem', screen: 'visao-geral',
    mockup: P(4, 3, 2, 3), web: '.ov-vendor-n', groups: ['font', 'color', 'text', 'width', 'height'] },

  // ============================================================ Dispositivos
  { id: 'dsp/barra', component: 'Barra de ferramentas', screen: 'dispositivos',
    mockup: P(1), web: '.toolbar', groups: ['gap', 'layout', 'height'] },
  { id: 'dsp/busca-caixa', component: 'Busca: caixa', screen: 'dispositivos',
    mockup: P(1, 1), web: '.search', groups: ['padding', 'border', 'bg', 'gap', 'height', 'layout'], states: ['focus'],
    justify: { 'border-color:focus': 'foco visível da busca (acessibilidade): o mockup não destaca o foco da caixa', 'box-shadow:focus': 'idem' } },
  { id: 'dsp/busca-icone', component: 'Busca: ícone', screen: 'dispositivos',
    mockup: P(1, 1, 1), web: '.search > svg', groups: ['box'] },
  { id: 'dsp/busca-campo', component: 'Busca: campo de texto', screen: 'dispositivos',
    mockup: P(1, 1, 2), web: '.search input', groups: ['padding', 'border', 'bg', 'font', 'color', 'height'] },
  { id: 'dsp/botao-filtro', component: 'Botão tracejado "Filtro"', screen: 'dispositivos',
    mockup: P(1, 3), web: '.ui-btn-dashed', groups: [...CONTROL, 'width', 'gap'], states: ['hover', 'focus'],
    justify: { ...BTN_FOCUS } },
  { id: 'dsp/botao-novo', component: 'Botão primário "Novo"', screen: 'dispositivos',
    mockup: P(1, 7), mockupMobile: P(1, 5), web: '.toolbar > .ui-btn-primary', groups: [...CONTROL, 'width', 'gap'], states: ['hover', 'focus'],
    justify: { ...BTN_FOCUS, ...DEC100_BTN, ...DEC100_BTN_HOVER } },
  { id: 'dsp/chips', component: 'Chips: contêiner', screen: 'dispositivos',
    mockup: P(2), web: '.chips', groups: ['gap', 'layout', 'height'],
    justify: { height: 'no móvel o mockup tem 5 chips que quebram em 2 linhas (64 px); a WEB tem "Todos" e os 6 estados observados reais do SERVER (mais "Em uso"/"Excluídos" para administradores), que ocupariam 3 linhas: a barra rola na horizontal em UMA linha (29 px). No desktop a altura é igual' } },
  { id: 'dsp/chip-ativo', component: 'Chip ativo', screen: 'dispositivos',
    mockup: P(2, 1), web: '.chip[aria-pressed="true"]', groups: ['padding', 'border', 'bg', 'color', 'font', 'height', 'gap', 'layout'] },
  { id: 'dsp/chip-inativo', component: 'Chip inativo', screen: 'dispositivos',
    mockup: P(2, 2), web: '.chip[aria-pressed="false"]', groups: ['padding', 'border', 'bg', 'color', 'font', 'height', 'gap', 'layout'], states: ['hover'],
    justify: NO_HOVER('background-color') },
  { id: 'dsp/tabela-cartao', component: 'Cartão da tabela', screen: 'dispositivos',
    mockup: P(3), web: '.list-card', groups: [...CARD, 'width'] },
  { id: 'dsp/cabecalho-linha', component: 'Tabela: linha de cabeçalho', screen: 'dispositivos',
    mockup: P(3, 1), web: '.row-head', groups: ['padding', 'bg', 'color', 'font', 'text', 'gap', 'layout'], viewports: DESK },
  { id: 'dsp/cabecalho-altura', component: 'Tabela: altura do cabeçalho', screen: 'dispositivos',
    mockup: P(3, 1), web: '.row-head', groups: ['height'], viewports: DESK,
    note: 'o mockup tem 36 px por causa da caixa de seleção de 18 px; a WEB fixa min-height 36 px sem a coluna de seleção (DEC-093)' },
  { id: 'dsp/cabecalho-celula', component: 'Tabela: célula de cabeçalho', screen: 'dispositivos',
    mockup: P(3, 1, 3), web: '.row-head .c-ip', groups: ['font', 'color', 'text', 'height'], viewports: DESK, note: '"Endereço IP"' },
  { id: 'dsp/linha', component: 'Tabela: linha', screen: 'dispositivos',
    mockup: P(3, 2), web: '.asset-grid .row:not(.row-head)', groups: ['padding', 'border', 'bg', 'gap', 'height', 'layout', 'font'], states: ['hover'], viewports: DESK },
  { id: 'dsp/linha-movel', component: 'Tabela: linha (móvel)', screen: 'dispositivos',
    mockup: P(3, 1), web: '.asset-grid .row:not(.row-head)', groups: ['padding', 'border', 'bg', 'gap', 'layout', 'font'], viewports: ['390x844'],
    note: 'no móvel a linha da WEB tem duas fileiras (estados) por decisão DEC-093; altura não comparada',
    justify: { gap: 'DEC-093: no móvel a WEB tem segunda fileira para os estados administrativo e observado (espaço de 8 px entre fileiras)' } },
  { id: 'dsp/icone', component: 'Linha: ícone do dispositivo', screen: 'dispositivos',
    mockup: P(3, 2, 2, 1), mockupMobile: P(3, 1, 1, 1), web: '.row .device-icon', groups: ['box', 'border', 'bg', 'color', 'layout'] },
  { id: 'dsp/host', component: 'Linha: hostname (mono)', screen: 'dispositivos',
    mockup: P(3, 2, 2, 2, 1), mockupMobile: P(3, 1, 1, 2, 1), web: '.row .device-host', groups: ['font', 'color', 'height', 'text', 'layout'] },
  { id: 'dsp/sub', component: 'Linha: texto secundário', screen: 'dispositivos',
    mockup: P(3, 2, 2, 2, 2), web: '.row .device-sub', groups: ['font', 'color', 'height'], viewports: DESK,
    note: 'mockup "modelo · IP" × WEB nome de exibição (mesma tipografia)' },
  { id: 'dsp/ip', component: 'Linha: endereço IP (mono)', screen: 'dispositivos',
    mockup: P(3, 2, 3), web: '.row:not(.row-head) .c-ip', groups: ['font', 'color', 'height', 'text'], viewports: DESK },
  { id: 'dsp/site', component: 'Linha: célula de texto (site/fabricante)', screen: 'dispositivos',
    mockup: P(3, 2, 4), web: '.row:not(.row-head) .c-site', groups: ['font', 'color', 'height'], viewports: DESK },
  { id: 'dsp/selo', component: 'Selo de estado', screen: 'dispositivos',
    mockup: P(3, 2, 6), mockupMobile: P(3, 1, 2), web: '.row .c-obs .pill[data-tone="ok"]', groups: ['height', 'padding', 'border', 'bg', 'color', 'font', 'gap', 'layout'],
    note: 'mockup "Conforme" × WEB "Alcançável" (tom ok)',
    justify: { display: 'o selo do mockup é item direto da grade (blockificado); na WEB está dentro da célula (inline-flex); largura ajustada ao texto nos dois; sem efeito visual',
      color: 'DEC-100: no tema claro o texto do selo escurece (ok #1D7A50, 4,69:1 sobre #E3F5EC; mockup #2FB37A, 2,36:1); fundo, borda e ponto seguem o mockup. warn #8A5A10, info #1F6FA8 e err #B23434 pelo mesmo critério' } },
  { id: 'dsp/selo-ponto', component: 'Selo de estado: ponto', screen: 'dispositivos',
    mockup: P(3, 2, 6, 1), mockupMobile: P(3, 1, 2, 1), web: { css: '.row .c-obs .pill[data-tone="ok"]', pseudo: '::before' }, groups: ['box', 'border', 'bg'] },
  { id: 'dsp/menu', component: 'Linha: botão de menu', screen: 'dispositivos',
    mockup: P(3, 2, 8), web: '.row .row-menu', groups: ['box', 'border', 'bg', 'color'], viewports: DESK },
  { id: 'dsp/rodape', component: 'Rodapé de paginação', screen: 'dispositivos',
    mockup: { css: ':scope > :nth-child(3) > :last-child' }, web: '.list-foot', groups: ['padding', 'border', 'font', 'color', 'gap', 'layout'] },
  { id: 'dsp/rodape-texto', component: 'Rodapé: contagem', screen: 'dispositivos',
    mockup: { css: ':scope > :nth-child(3) > :last-child > :first-child' }, web: '.list-foot > span', groups: TEXT },
  { id: 'dsp/pagina-botao', component: 'Rodapé: botão de página (›)', screen: 'dispositivos',
    mockup: { css: ':scope > :nth-child(3) > :last-child > div > :last-child' }, web: '.list-foot .page-btn', ensureWeb: { parent: '.list-foot .foot-actions', html: '<a class="page-btn" href="#">Próxima página ›</a>' }, groups: ['height', 'border', 'bg', 'color', 'font'],
    states: ['hover'], note: 'mockup "›" × WEB "Próxima página ›"; largura depende do texto',
    justify: NO_HOVER('background-color') },

  // ============================================================ Usuários e permissões
  { id: 'usr/papel-cartao', component: 'Cartão de papel', screen: 'usuarios-permissoes',
    mockup: P(1, 1), web: '.role-card', groups: [...CARD, 'gap', 'layout'],
    note: 'a WEB tem 4 papéis (o mockup 3): a largura do cartão difere por isso' },
  { id: 'usr/papel-nome', component: 'Papel: nome', screen: 'usuarios-permissoes',
    mockup: P(1, 1, 1, 1), web: '.role-card .role-name', groups: [...TEXT, 'height'] },
  { id: 'usr/papel-cabecalho', component: 'Papel: cabeçalho', screen: 'usuarios-permissoes',
    mockup: P(1, 1, 1), web: '.role-head', groups: ['layout', 'height'] },
  { id: 'usr/papel-contagem', component: 'Papel: contagem', screen: 'usuarios-permissoes',
    mockup: P(1, 1, 1, 2), web: '.role-count', groups: ['padding', 'border', 'bg', 'color', 'font', 'height'] },
  { id: 'usr/papel-descricao', component: 'Papel: descrição', screen: 'usuarios-permissoes',
    mockup: P(1, 1, 2), web: '.role-card .role-desc', groups: TEXT },
  { id: 'usr/papel-lista', component: 'Papel: lista de permissões', screen: 'usuarios-permissoes',
    mockup: P(1, 1, 3), web: '.role-perms', groups: ['gap', 'margin', 'font', 'layout'] },
  { id: 'usr/papel-item', component: 'Papel: item de permissão', screen: 'usuarios-permissoes',
    mockup: P(1, 1, 3, 1), web: '.role-perms li', groups: ['font', 'color', 'gap'], note: 'primeiro item (concedido)' },
  { id: 'usr/papel-icone', component: 'Papel: ícone de permissão', screen: 'usuarios-permissoes',
    mockup: P(1, 1, 3, 1, 1), web: '.role-perms li svg', groups: ['box'] },
  { id: 'usr/secao-cabecalho', component: 'Cabeçalho da lista', screen: 'usuarios-permissoes',
    mockup: P(2), web: '.section-head', groups: ['gap', 'layout'] },
  { id: 'usr/secao-titulo', component: 'Título "Usuários / Contas"', screen: 'usuarios-permissoes',
    mockup: P(2, 1), web: '.section-title', groups: ['font', 'color', 'height'] },
  { id: 'usr/secao-contagem', component: 'Título: contagem "· N"', screen: 'usuarios-permissoes',
    mockup: P(2, 1, 1), web: '.section-count', groups: TEXT },
  { id: 'usr/botao-nova', component: 'Botão "Nova conta" (mockup "Convidar")', screen: 'usuarios-permissoes',
    mockup: P(2, 2), web: '.section-head .ui-btn-primary', groups: [...CONTROL], states: ['hover', 'focus'],
    justify: { ...BTN_FOCUS, ...NO_HOVER('background-color'), ...DEC100_BTN } },
  { id: 'usr/lista-cartao', component: 'Cartão da lista de contas', screen: 'usuarios-permissoes',
    mockup: P(3), web: '.list-card', groups: [...CARD, 'width'] },
  { id: 'usr/linha', component: 'Linha de usuário', screen: 'usuarios-permissoes',
    mockup: P(3, 1), web: '.user-grid .row:not(.row-head)', groups: ['padding', 'border', 'gap', 'height', 'layout'], states: ['hover'], viewports: DESK },
  { id: 'usr/linha-movel', component: 'Linha de usuário (móvel)', screen: 'usuarios-permissoes',
    mockup: P(3, 1), web: '.user-grid .row:not(.row-head)', groups: ['padding', 'border', 'gap', 'layout'], viewports: ['390x844'],
    note: 'no móvel a linha da WEB tem duas fileiras (papel e estado), por decisão DEC-093; altura não comparada' },
  { id: 'usr/avatar', component: 'Linha: avatar 30 px', screen: 'usuarios-permissoes',
    mockup: P(3, 1, 1, 1), web: '.person-avatar', groups: ['box', 'border', 'bg', 'color', 'font', 'layout'] },
  { id: 'usr/nome', component: 'Linha: nome', screen: 'usuarios-permissoes',
    mockup: P(3, 1, 1, 2, 1), web: '.person-name', groups: [...TEXT, 'height'] },
  { id: 'usr/email', component: 'Linha: e-mail/login', screen: 'usuarios-permissoes',
    mockup: P(3, 1, 1, 2, 2), web: '.person-sub', groups: [...TEXT, 'height'] },
  { id: 'usr/selo-papel', component: 'Linha: selo de papel', screen: 'usuarios-permissoes',
    mockup: P(3, 1, 2), web: '.pill-role:not(.muted)', groups: ['height', 'padding', 'border', 'bg', 'color', 'font'], viewports: DESK },
  { id: 'usr/menu', component: 'Linha: botão de menu', screen: 'usuarios-permissoes',
    mockup: P(3, 1, 5), web: '.user-grid .row-menu', groups: ['box', 'border', 'bg', 'color'], viewports: DESK },

  // ============================================================ Configurações
  { id: 'cfg/nav', component: 'Navegação de seções', screen: 'configuracoes',
    mockup: P(1), web: '.settings-nav', groups: ['gap', 'layout', 'width'], viewports: DESK },
  { id: 'cfg/nav-ativo', component: 'Seção ativa', screen: 'configuracoes',
    mockup: P(1, 1), web: '.settings-link[aria-current="page"]', groups: ['padding', 'border', 'bg', 'color', 'font', 'height', 'width'], viewports: DESK },
  { id: 'cfg/nav-inativo', component: 'Seção inativa', screen: 'configuracoes',
    mockup: P(1, 5), web: 'a.settings-link:not([aria-current])', groups: ['padding', 'border', 'bg', 'color', 'font', 'height', 'width'], viewports: DESK, states: ['hover'],
    justify: { 'border-radius': 'raio no item inativo para o realce de hover/foco, que o mockup (item inativo sem fundo) não tem; invisível em repouso', 'background-color:hover': 'hover do item inativo (estado interativo): o mockup não define hover' } },
  { id: 'cfg/cartao', component: 'Cartão de configuração', screen: 'configuracoes',
    mockup: C(1), web: '.settings-body > .panel', groups: [...CARD, 'gap', 'layout', 'width'] },
  { id: 'cfg/titulo', component: 'Cartão: título', screen: 'configuracoes',
    mockup: C(1, 1, 1), web: '.panel-title', groups: [...TEXT, 'height'] },
  { id: 'cfg/subtitulo', component: 'Cartão: subtítulo', screen: 'configuracoes',
    mockup: C(1, 1, 2), web: '.panel-desc', groups: [...TEXT, 'height'] },
  { id: 'cfg/grade-campos', component: 'Grade de campos', screen: 'configuracoes',
    mockup: C(1, 2), web: '.form-grid', groups: ['gap', 'layout', 'width'] },
  { id: 'cfg/campo-rotulo', component: 'Campo: rótulo', screen: 'configuracoes',
    mockup: C(1, 2, 1), web: '.form-grid > .field:nth-child(1) > label', groups: [...TEXT], note: 'rótulo "Nome da instância" (no mockup o rótulo é o próprio contêiner)' },
  { id: 'cfg/campo-conteiner', component: 'Campo: contêiner (rótulo + controle)', screen: 'configuracoes',
    mockup: C(1, 2, 1), web: '.form-grid > .field:nth-child(1)', groups: ['gap', 'layout', 'width'] },
  { id: 'cfg/entrada', component: 'Entrada de texto', screen: 'configuracoes',
    mockup: C(1, 2, 1, 1), web: '#instance-name', groups: [...CONTROL, 'width', 'outline'], states: ['hover', 'focus'] },
  { id: 'cfg/entrada-mono', component: 'Entrada monoespaçada', screen: 'configuracoes',
    mockup: C(1, 2, 2, 1), web: '#instance-url', groups: [...CONTROL, 'width'], states: ['focus'],
    note: 'mockup "URL pública"; no mockup só a primeira entrada define foco (style-focus)',
    justify: { 'border-color:focus': 'o mockup não define o estado de foco desta entrada; a WEB aplica o foco padrão (acessibilidade)', 'box-shadow:focus': 'idem' } },
  { id: 'cfg/seletor-fuso', component: 'Seletor "Fuso horário"', screen: 'configuracoes',
    mockup: C(1, 2, 3, 1), web: '#instance-timezone', groups: ['padding', 'border', 'bg', 'color', 'font', 'height', 'width'],
    note: 'mockup caixa com seta; WEB entrada com lista de sugestões (nome IANA digitável)',
    justify: { 'background-color': 'fundo --card explícito na WEB; no mockup a caixa é transparente sobre o cartão (--card): renderização idêntica' } },
  { id: 'cfg/seletor-idioma', component: 'Seletor "Idioma"', screen: 'configuracoes',
    mockup: C(1, 2, 4, 1), web: '#instance-locale', groups: ['padding', 'border', 'bg', 'color', 'font', 'height', 'width'],
    justify: { padding: 'select nativo: a seta ocupa o padding direito (30 px) em vez de um elemento irmão; caixa externa idêntica em largura e altura',
      'background-color': 'fundo --card explícito na WEB; no mockup a caixa é transparente sobre o cartão (--card): renderização idêntica' } },
  { id: 'cfg/botao-salvar', component: 'Botão primário grande "Salvar alterações"', screen: 'configuracoes',
    mockup: { css: ':scope > :last-child > button:last-child', in: ':scope > :last-child' }, web: '.panel-actions .ui-btn-primary',
    // O botão só habilita com alteração no formulário (nada é enviado): digita um caractere no nome da instância.
    prepareWeb: async (page) => { await page.locator('#instance-name').pressSequentially('x'); await page.locator('#instance-name').blur(); }, groups: [...CONTROL, 'width'], states: ['hover', 'focus'],
    justify: { ...BTN_FOCUS, ...NO_HOVER('background-color'), ...DEC100_BTN,
      'box-shadow': 'o mockup dá sombra ao botão da barra fixa (sticky) de salvar; a WEB posiciona o botão no rodapé do cartão, sem barra sobreposta' } },

  // ============================================================ Login
  { id: 'lgn/painel', component: 'Painel de marca', screen: 'login',
    mockup: P(1), web: '.login-panel', groups: ['padding', 'bg', 'box', 'layout'] },
  { id: 'lgn/marca', component: 'Marca: logotipo', screen: 'login',
    mockup: P(1, 2, 1), web: '.login-brand > svg', groups: ['box'] },
  { id: 'lgn/marca-nome', component: 'Marca: nome', screen: 'login',
    mockup: P(1, 2, 2, 1), web: '.login-brand-name', groups: [...TEXT, 'height'] },
  { id: 'lgn/marca-sub', component: 'Marca: subtítulo', screen: 'login',
    mockup: P(1, 2, 2, 2), web: '.login-brand-sub', groups: [...TEXT, 'margin', 'height'] },
  { id: 'lgn/manchete', component: 'Manchete do painel', screen: 'login',
    mockup: P(1, 3, 1), web: '.login-headline', groups: [...TEXT, 'margin'], viewports: DESK, note: 'texto diferente (copy neutra); só tipografia' },
  { id: 'lgn/item-icone', component: 'Item do painel: ícone', screen: 'login',
    mockup: P(1, 3, 2, 1, 1), web: '.login-feature-icon', groups: ['box', 'border', 'bg', 'color'], viewports: DESK },
  { id: 'lgn/item-titulo', component: 'Item do painel: título', screen: 'login',
    mockup: P(1, 3, 2, 1, 2, 1), web: '.login-feature-title', groups: [...TEXT, 'height'], viewports: DESK },
  { id: 'lgn/item-texto', component: 'Item do painel: texto', screen: 'login',
    mockup: P(1, 3, 2, 1, 2, 2), web: '.login-feature-text', groups: TEXT, viewports: DESK },
  { id: 'lgn/lado', component: 'Lado do formulário', screen: 'login',
    mockup: P(2), web: '.login-side', groups: ['padding', 'bg', 'box', 'layout'] },
  { id: 'lgn/form', component: 'Formulário: bloco', screen: 'login',
    mockup: P(2, 1), web: '.login-form', groups: ['width', 'gap', 'layout'],
    note: 'altura: a WEB fixa min-height 508 px (o mockup tem SSO e divisor); ver nota no CSS' },
  { id: 'lgn/titulo', component: 'Título "Entrar"', screen: 'login',
    mockup: P(2, 1, 1, 1), web: '.login-title', groups: [...TEXT, 'height'] },
  { id: 'lgn/intro', component: 'Texto de apoio', screen: 'login',
    mockup: P(2, 1, 1, 2), web: '.login-intro', groups: [...TEXT, 'margin'] },
  { id: 'lgn/rotulo', component: 'Rótulo do campo', screen: 'login',
    mockup: P(2, 1, 4), web: '.field > label[for="username"]', groups: TEXT, note: 'mockup "E-mail" × WEB "Nome de usuário"' },
  { id: 'lgn/campo-conteiner', component: 'Campo: contêiner', screen: 'login',
    mockup: P(2, 1, 4), web: '.login-form > .field', groups: ['gap', 'layout'], note: 'contêiner do primeiro campo' },
  { id: 'lgn/entrada', component: 'Entrada de texto', screen: 'login',
    mockup: P(2, 1, 4, 1), web: '#username', groups: [...CONTROL, 'width', 'outline'], states: ['hover', 'focus'] },
  { id: 'lgn/senha-caixa', component: 'Entrada de senha: caixa', screen: 'login',
    mockup: P(2, 1, 5, 2), web: '.input-with-action', groups: ['padding', 'border', 'bg', 'gap', 'height', 'width', 'layout'] },
  { id: 'lgn/senha-campo', component: 'Entrada de senha: campo', screen: 'login',
    mockup: P(2, 1, 5, 2, 1), web: '.input-with-action input', groups: ['padding', 'border', 'bg', 'font', 'color', 'height'] },
  { id: 'lgn/totp', component: 'Entrada de código (TOTP)', screen: 'login',
    mockup: P(2, 1, 4, 1), web: '#totp', groups: ['padding', 'border', 'bg', 'color', 'font', 'height', 'width', 'text'],
    note: 'sem equivalente no mockup (campo exigido pelo SERVER); comparado com a entrada de texto',
    justify: { 'font-family': 'campo do código TOTP em fonte técnica (legibilidade dos 6 dígitos); mesmo tamanho/altura da entrada de texto', 'letter-spacing': 'idem (espaçamento de dígitos)', height: 'consequência da fonte técnica (altura de linha normal da JetBrains Mono: 42 px em vez de 43 px)', 'font-variant-numeric': 'idem (algarismos tabulares)', 'text-align': 'idem' } },
  { id: 'lgn/botao-entrar', component: 'Botão primário "Entrar"', screen: 'login',
    mockup: P(2, 1, 7), web: '.ui-btn-login', groups: [...CONTROL, 'width', 'gap', 'layout'], states: ['hover', 'focus'],
    justify: { ...BTN_FOCUS, ...DEC100_BTN, ...DEC100_BTN_HOVER } },
  { id: 'lgn/meta', component: 'Rodapé do formulário', screen: 'login',
    mockup: P(2, 1, 8), web: '.login-meta', groups: ['font', 'color', 'gap', 'layout', 'height', 'margin'],
    justify: { margin: 'margin-top:auto empurra o rodapé até o fim do bloco de 508 px (o mockup tem SSO e divisor que a WEB não tem), mantendo o rodapé na mesma posição' } },
  { id: 'lgn/tema', component: 'Alternador de tema', screen: 'login',
    mockup: P(2, 1, 8, 2), web: '.theme-pill', groups: ['padding', 'border', 'bg', 'color', 'font', 'height', 'width', 'gap', 'layout'], states: ['hover'] },
];

/**
 * Elementos do mockup sem equivalente na WEB por decisão aprovada (não há par; registrados no relatório).
 */
export const SEM_EQUIVALENTE: { screen: Pair['screen']; elemento: string; motivo: string }[] = [
  { screen: 'visao-geral', elemento: 'Seletor de período (24 h / 7 d / 30 d), "Todos os sites", "Sincronizar tudo"', motivo: 'DEC-093: sem sites/jobs/período na API desta fatia; "Atualizar" substitui a ação. "Todos os sites" é pareado com "Atualizar" só como botão com contorno' },
  { screen: 'visao-geral', elemento: 'Sparkline, barras de progresso e chips dos KPIs; gráfico de barras de backups; barras de conformidade por site', motivo: 'DEC-093: sem dados de conformidade/backup/jobs; blocos "Em breve"' },
  { screen: 'visao-geral', elemento: 'Linhas de lista (Fila de sincronização, Alertas abertos, Divergências, Atividade) e botão "Corrigir"', motivo: 'DEC-093: estados vazios rotulados "Em breve" no lugar das linhas' },
  { screen: 'dispositivos', elemento: 'Chip de filtro "Site: DC1" (botão acc), "Colunas", "Exportar", coluna "Último backup"/"Versões", checkbox de seleção, ícone de ordenação', motivo: 'DEC-093: sem ações em lote/exportação/coleta nesta fatia; o chip acc só aparece com filtro de estado ativo' },
  { screen: 'dispositivos', elemento: 'Botões de página numerados (1, 2, 3, …)', motivo: 'API usa paginação por cursor (DEC-034); só "Próxima página"/"Início"' },
  { screen: 'usuarios-permissoes', elemento: 'Colunas 2FA e "Último acesso"; botão "Convidar"', motivo: 'DEC-093: sem convite nem último acesso na API; "Nova conta" (DEC-064/065) é pareado com "Convidar"' },
  { screen: 'configuracoes', elemento: 'Cartões Retenção, Notificações, Integrações e Segurança (SSO/2FA/Telnet), toggles, rádios, barra fixa "Descartar/Salvar"', motivo: 'DEC-094: seções sem backend ficam desabilitadas "Em breve"; Segurança da WEB é troca de senha/TOTP (não os toggles do mockup)' },
  { screen: 'configuracoes', elemento: 'Interruptor (toggle 36×20) das linhas "Ignorar linhas voláteis", SSO, 2FA e Telnet', motivo: 'DEC-108: a WEB usa o mesmo interruptor (mesmas medidas e cores) em Configurações > Organizações (consulta remota de senhas), que não é a tela "configuracoes" do harness (Geral); medido à mão no navegador e registrado em docs/design/REFERENCIA-VISUAL.md, com um desvio de acessibilidade no estado desligado (DEC-100)' },
  { screen: 'login', elemento: 'Botão SSO, divisor "ou com e-mail e senha", link "Esqueci a senha", caixa "Lembrar neste dispositivo", indicador "todos os coletores online"', motivo: 'DEC-095: login normalizado (usuário, senha, TOTP) sem SSO/recuperação por link nesta fatia; sem dado de coletores' },
];
