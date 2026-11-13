//! O desenho (06-T5): so le o `App` e escreve no *buffer*; nenhum estado muda aqui. Tamanho minimo 80x24; abaixo disso so
//! o aviso. Estado nunca so por cor: o rotulo textual (`[OK]`, `[FALHA]`...) vem no proprio texto e a cor so o reforca.
//! A ultima passada (`scrub`) garante que nenhuma celula leva ESC ou controle ao terminal.

use ratatui_core::{
    layout::{Constraint, Layout, Position, Rect},
    style::Style,
    symbols::border,
    terminal::Frame,
    text::{Line, Span},
};
use ratatui_widgets::{block::Block, borders::Borders, clear::Clear, paragraph::Paragraph};

use super::{
    app::{
        App, Confirm, Conn, DocData, Focus, ListData, Notice, NoticeKind, Overlay, Picker, State,
        View,
    },
    forms::{Field, Form},
    text::{Theme, ascii_fold, safe, scrub},
};

pub const MIN_WIDTH: u16 = 80;
pub const MIN_HEIGHT: u16 = 24;

const ASCII_BORDER: border::Set<'static> = border::Set {
    top_left: "+",
    top_right: "+",
    bottom_left: "+",
    bottom_right: "+",
    vertical_left: "|",
    vertical_right: "|",
    horizontal_top: "-",
    horizontal_bottom: "-",
};

fn block(theme: Theme, title: &str) -> Block<'static> {
    let set = if theme.unicode {
        border::PLAIN
    } else {
        ASCII_BORDER
    };
    let mut block = Block::new().borders(Borders::ALL).border_set(set);
    if !title.is_empty() {
        block = block.title(Line::from(format!(" {title} ")).style(theme.bold()));
    }
    block
}

fn ellipsis(theme: Theme) -> &'static str {
    if theme.unicode { "…" } else { "~" }
}

/// Corta em `width` caracteres, com reticencias.
fn fit(text: &str, width: usize, theme: Theme) -> String {
    let count = text.chars().count();
    if count <= width {
        return text.to_owned();
    }
    if width == 0 {
        return String::new();
    }
    let mut out: String = text.chars().take(width - 1).collect();
    out.push_str(ellipsis(theme));
    out
}

/// Quebra `text` em linhas de ate `width` caracteres (por palavra; palavra maior que a linha e partida): um aviso
/// importante nunca sai cortado na borda do quadro.
fn wrap(text: &str, width: usize) -> Vec<String> {
    let width = width.max(8);
    let mut lines = Vec::new();
    let mut current = String::new();
    for word in text.split_whitespace() {
        let mut word = word;
        loop {
            let used = current.chars().count();
            let len = word.chars().count();
            let gap = usize::from(used > 0);
            if used + gap + len <= width {
                if gap == 1 {
                    current.push(' ');
                }
                current.push_str(word);
                break;
            }
            if used > 0 {
                lines.push(std::mem::take(&mut current));
                continue;
            }
            let cut = word
                .char_indices()
                .nth(width)
                .map_or(word.len(), |(i, _)| i);
            lines.push(word[..cut].to_owned());
            word = &word[cut..];
        }
    }
    if !current.is_empty() || lines.is_empty() {
        lines.push(current);
    }
    lines
}

fn pad(text: &str, width: usize) -> String {
    let count = text.chars().count();
    format!("{text}{}", " ".repeat(width.saturating_sub(count)))
}

fn centered(area: Rect, width: u16, height: u16) -> Rect {
    let width = width.min(area.width);
    let height = height.min(area.height);
    Rect::new(
        area.x + (area.width - width) / 2,
        area.y + (area.height - height) / 2,
        width,
        height,
    )
}

pub fn draw(frame: &mut Frame<'_>, app: &App) {
    let area = frame.area();
    let theme = app.theme;
    if area.width < MIN_WIDTH || area.height < MIN_HEIGHT {
        let text = format!(
            "terminal pequeno: {MIN_WIDTH}x{MIN_HEIGHT} ou mais (agora {}x{})",
            area.width, area.height
        );
        frame.render_widget(Paragraph::new(text), area);
        finish(frame, theme);
        return;
    }
    let rows = Layout::vertical([
        Constraint::Length(1),
        Constraint::Min(3),
        Constraint::Length(1),
    ])
    .split(area);
    draw_header(frame, app, rows[0]);
    let cols = Layout::horizontal([Constraint::Length(20), Constraint::Min(20)]).split(rows[1]);
    draw_menu(frame, app, cols[0]);
    draw_content(frame, app, cols[1]);
    draw_status(frame, app, rows[2]);
    match &app.overlay {
        Overlay::None => {}
        Overlay::Help => draw_help(frame, theme, area),
        Overlay::Picker(picker) => draw_picker(frame, theme, area, picker),
        Overlay::Form(form) => draw_form(frame, theme, area, form),
        Overlay::Confirm(confirm) => draw_confirm(frame, theme, area, confirm),
        Overlay::Notice(notice) => draw_notice(frame, theme, area, notice),
    }
    finish(frame, theme);
}

/// Ultimas passadas sobre o buffer: o tema ASCII e a barreira contra controle.
fn finish(frame: &mut Frame<'_>, theme: Theme) {
    if !theme.unicode {
        ascii_fold(frame.buffer_mut());
    }
    scrub(frame.buffer_mut());
}

fn draw_header(frame: &mut Frame<'_>, app: &App, area: Rect) {
    let org = app.org.as_ref().map_or("(todas)", |o| o.name.as_str());
    let login = app.identity.as_ref().map_or("-", |i| i.login.as_str());
    let bell = app
        .unread
        .map_or_else(|| "sino [-]".to_owned(), |n| format!("sino [{n}]"));
    let conn = match app.conn {
        Conn::Ok => "conexão: ok",
        Conn::Offline => "conexão: OFFLINE [FALHA]",
        Conn::Unknown => "conexão: -",
    };
    let text = format!(" Tarantula · org: {org} (o) · {login} · {bell} · {conn}");
    let text = fit(&safe(&text), area.width as usize, app.theme);
    frame.render_widget(
        Paragraph::new(pad(&text, area.width as usize)).style(app.theme.bar()),
        area,
    );
}

fn draw_menu(frame: &mut Frame<'_>, app: &App, area: Rect) {
    let theme = app.theme;
    let mut lines = Vec::new();
    for (index, label) in app.menu() {
        let cursor = index == app.menu_cursor && app.focus == Focus::Menu;
        let active = index == app.group && !app.stack.is_empty();
        let marker = if cursor {
            ">"
        } else if active {
            "*"
        } else {
            " "
        };
        let text = format!("{marker} {label}");
        let style = if cursor {
            theme.selected()
        } else if active {
            theme.bold()
        } else {
            theme.base()
        };
        lines.push(Line::from(Span::styled(
            pad(
                &fit(&text, area.width.saturating_sub(2) as usize, theme),
                area.width.saturating_sub(2) as usize,
            ),
            style,
        )));
    }
    frame.render_widget(Paragraph::new(lines).block(block(theme, "Menu")), area);
}

fn section_bar(app: &App, width: usize) -> Option<String> {
    let screens = super::registry::sections(super::registry::GROUPS[app.group].0);
    if screens.len() < 2 || app.stack.len() != 1 {
        return None;
    }
    let text = screens
        .iter()
        .enumerate()
        .map(|(i, s)| {
            if i == app.section {
                format!("[{}]", s.title)
            } else {
                s.title.to_owned()
            }
        })
        .collect::<Vec<_>>()
        .join("  ");
    Some(fit(&format!("{text}   ([ ] seções)"), width, app.theme))
}

fn draw_content(frame: &mut Frame<'_>, app: &App, area: Rect) {
    let theme = app.theme;
    let Some(view) = app.top() else {
        frame.render_widget(
            Paragraph::new("Escolha um item do menu (Enter).").block(block(theme, "")),
            area,
        );
        return;
    };
    let mut title = view.title.clone();
    if matches!(view.state, State::List(_)) {
        title.push_str(&format!(" · página {}", view.page()));
        if !view.filter.is_empty() {
            let filter = view
                .filter
                .iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect::<Vec<_>>()
                .join(" ");
            title.push_str(&format!(" · filtro: {filter}"));
        }
    }
    let outer = block(theme, &safe(&title));
    let inner = outer.inner(area);
    frame.render_widget(outer, area);
    let mut body = inner;
    if let Some(bar) = section_bar(app, inner.width as usize) {
        frame.render_widget(
            Paragraph::new(safe(&bar)).style(theme.dim()),
            Rect::new(inner.x, inner.y, inner.width, 1),
        );
        body = Rect::new(
            inner.x,
            inner.y + 1,
            inner.width,
            inner.height.saturating_sub(1),
        );
    }
    match &view.state {
        State::Waiting(message) => {
            frame.render_widget(Paragraph::new(safe(message)), body);
        }
        State::Loading => {
            frame.render_widget(Paragraph::new("carregando…"), body);
        }
        State::Failed(report) => {
            let mut lines = vec![Line::from(Span::styled(
                format!("[FALHA] {}", safe(&report.title)),
                theme.error(),
            ))];
            if !report.detail.is_empty() {
                lines.push(Line::from(safe(&report.detail)));
            }
            if let Some(status) = report.status {
                lines.push(Line::from(format!(
                    "status HTTP {status} · código {}",
                    safe(&report.code)
                )));
            }
            lines.push(Line::from("Enter ou r tenta de novo."));
            frame.render_widget(Paragraph::new(lines), body);
        }
        State::List(list) => draw_list(frame, theme, view, list, body),
        State::Doc(doc) => draw_doc(frame, theme, doc, body),
    }
}

fn draw_list(frame: &mut Frame<'_>, theme: Theme, view: &View, list: &ListData, area: Rect) {
    let width = area.width as usize;
    let mut lines: Vec<Line<'static>> = Vec::new();
    if list.items.is_empty() {
        lines.push(Line::from("(nenhum item)"));
        if !view.filter.is_empty() {
            lines.push(Line::from(
                "O filtro aplicado não devolveu itens (/ muda o filtro).",
            ));
        }
    } else if list.columns.is_empty() {
        for (i, item) in list.items.iter().enumerate() {
            let text = format!(
                "{} {}",
                if i == list.selected { ">" } else { " " },
                safe(&item.to_string())
            );
            lines.push(Line::from(fit(&text, width, theme)));
        }
    } else {
        // Larguras: o natural de cada coluna; se passar, as maiores encolhem.
        let mut widths: Vec<usize> = (0..list.columns.len())
            .map(|c| {
                list.rows
                    .iter()
                    .map(|r| r[c].chars().count())
                    .chain([list.columns[c].chars().count()])
                    .max()
                    .unwrap_or(1)
            })
            .collect();
        let gaps = 2 * widths.len().saturating_sub(1) + 2;
        while widths.iter().sum::<usize>() + gaps > width {
            let (widest, _) = widths
                .iter()
                .enumerate()
                .max_by_key(|(_, w)| **w)
                .unwrap_or((0, &0));
            if widths[widest] <= 4 {
                break;
            }
            widths[widest] -= 1;
        }
        let row_text = |cells: &[String]| {
            cells
                .iter()
                .enumerate()
                .map(|(i, c)| pad(&fit(c, widths[i], theme), widths[i]))
                .collect::<Vec<_>>()
                .join("  ")
        };
        lines.push(Line::from(Span::styled(
            format!("  {}", row_text(&list.columns)),
            theme.bold(),
        )));
        let visible = area.height.saturating_sub(3) as usize;
        let start = list.selected.saturating_sub(visible.saturating_sub(1));
        for (i, row) in list
            .rows
            .iter()
            .enumerate()
            .skip(start)
            .take(visible.max(1))
        {
            let selected = i == list.selected;
            let marker = if selected { "> " } else { "  " };
            let text = format!("{marker}{}", row_text(row));
            let style = if selected {
                theme.selected()
            } else {
                theme.for_text(&text)
            };
            lines.push(Line::from(Span::styled(text, style)));
        }
    }
    let footer_y = area.height.saturating_sub(1);
    frame.render_widget(
        Paragraph::new(lines),
        Rect::new(area.x, area.y, area.width, footer_y.max(1)),
    );
    if area.height > 1 {
        let more = if list.next.is_some() {
            "há mais itens: n próxima página"
        } else {
            "última página"
        };
        let back = if list.cursors.len() > 1 {
            " · p anterior"
        } else {
            ""
        };
        frame.render_widget(
            Paragraph::new(format!(
                "{} itens nesta página · {more}{back}",
                list.items.len()
            ))
            .style(theme.dim()),
            Rect::new(area.x, area.y + footer_y, area.width, 1),
        );
    }
}

fn draw_doc(frame: &mut Frame<'_>, theme: Theme, doc: &DocData, area: Rect) {
    let width = area.width.max(1) as usize;
    // Quebra de linha propria: a rolagem e em linhas de tela.
    let mut wrapped: Vec<String> = Vec::new();
    for line in &doc.lines {
        let chars: Vec<char> = line.chars().collect();
        if chars.is_empty() {
            wrapped.push(String::new());
        }
        for chunk in chars.chunks(width) {
            wrapped.push(chunk.iter().collect());
        }
    }
    let height = area.height as usize;
    let start = doc.scroll.min(wrapped.len().saturating_sub(1));
    let lines: Vec<Line<'static>> = wrapped
        .iter()
        .skip(start)
        .take(height)
        .map(|l| Line::from(Span::styled(l.clone(), theme.for_text(l))))
        .collect();
    frame.render_widget(Paragraph::new(lines), area);
}

fn draw_status(frame: &mut Frame<'_>, app: &App, area: Rect) {
    let width = area.width as usize;
    let hints = match (&app.overlay, app.focus) {
        (Overlay::None, Focus::Menu) => {
            "↑↓ item · Enter abrir · o org · b sino · l sair · ? ajuda · q"
        }
        (Overlay::None, Focus::Content) => {
            "Enter abrir · a ações · n/p página · / filtro · r recarrega · ? ajuda"
        }
        _ => "",
    };
    let hints = if app.theme.unicode {
        hints.to_owned()
    } else {
        hints.replace('↑', "^").replace('↓', "v").replace('·', "|")
    };
    let left = match &app.busy {
        Some(what) => format!("carregando: {what}…"),
        None => app.status.clone(),
    };
    let left = safe(&left);
    // A mensagem tem prioridade: se nao cabe com as dicas, as dicas saem (ficam em `?`).
    let text = if left.is_empty() {
        hints
    } else if left.chars().count() + hints.chars().count() + 2 <= width {
        let gap = width - left.chars().count() - hints.chars().count();
        format!("{left}{}{hints}", " ".repeat(gap))
    } else {
        left.clone()
    };
    let style = if left.contains("[FALHA]") {
        app.theme.error()
    } else {
        app.theme.base()
    };
    frame.render_widget(
        Paragraph::new(fit(&text, width, app.theme)).style(style),
        area,
    );
}

fn popup(
    frame: &mut Frame<'_>,
    theme: Theme,
    area: Rect,
    title: &str,
    lines: Vec<Line<'static>>,
) -> Rect {
    let width = lines
        .iter()
        .map(Line::width)
        .max()
        .unwrap_or(20)
        .max(title.chars().count() + 4)
        .min(area.width.saturating_sub(4) as usize) as u16
        + 4;
    let height = (lines.len() as u16 + 2).min(area.height.saturating_sub(2));
    let rect = centered(area, width.max(40), height);
    frame.render_widget(Clear, rect);
    let outer = block(theme, title);
    let inner = outer.inner(rect);
    frame.render_widget(outer, rect);
    frame.render_widget(Paragraph::new(lines), inner);
    inner
}

fn draw_help(frame: &mut Frame<'_>, theme: Theme, area: Rect) {
    let lines = [
        "MENU        ↑/↓ item · Enter abre · Esc/← volta ao menu",
        "LISTA       ↑/↓ linha · Enter abre o item · n/p próxima/anterior página",
        "            / filtro (enviado ao SERVER) · r recarrega · PgUp/PgDn rola",
        "TELA        a ações · s seções · [ ] troca de seção · Esc volta",
        "GLOBAL      o organização · b sino · l sair da sessão · ? ajuda · q sai",
        "FORMULÁRIO  Tab/↓ próximo · Shift+Tab/↑ anterior · Ctrl+S envia · Esc cancela",
        "            com segredo, TOTP ou confirmação só Ctrl+S envia (Enter apenas avança)",
        "            Espaço/←/→ muda bool e enum · Ctrl+U apaga o campo",
        "CONFIRMAR   [s/N]: só 's' confirma; Enter ou qualquer outra tecla recusa",
        "SEGREDO     campos mascarados (*): nada vai a arquivo, log ou área de transferência",
        "SAIR        Ctrl+C ou q: o terminal é restaurado; nada em andamento é enviado",
        "",
        "Estado sempre com texto: [OK] [ALERTA] [CRIT] [FALHA] [INCERTO] [PAUSADO] [REVOGADO].",
        "NO_COLOR, TARANTULA_ASCII e TARANTULA_HIGH_CONTRAST ajustam o desenho.",
        "A CLI (`tarantula --help`) é o caminho para leitor de tela e automação.",
    ];
    let lines: Vec<Line<'static>> = lines
        .iter()
        .map(|l| {
            Line::from(if theme.unicode {
                (*l).to_owned()
            } else {
                l.replace('↑', "^")
                    .replace('↓', "v")
                    .replace('←', "<")
                    .replace('→', ">")
                    .replace('·', "|")
            })
        })
        .collect();
    popup(frame, theme, area, "Ajuda (qualquer tecla fecha)", lines);
}

fn draw_picker(frame: &mut Frame<'_>, theme: Theme, area: Rect, picker: &Picker) {
    let visible = area.height.saturating_sub(6) as usize;
    let start = picker.selected.saturating_sub(visible.saturating_sub(1));
    let mut lines: Vec<Line<'static>> = Vec::new();
    for (i, item) in picker
        .items
        .iter()
        .enumerate()
        .skip(start)
        .take(visible.max(1))
    {
        let selected = i == picker.selected;
        let text = format!("{} {}", if selected { ">" } else { " " }, safe(&item.label));
        let style = if selected {
            theme.selected()
        } else {
            theme.base()
        };
        lines.push(Line::from(Span::styled(text, style)));
    }
    let footer = if picker.orgs {
        "↑/↓ · Enter escolhe · n/p página · / por id · Esc fecha"
    } else {
        "↑/↓ · Enter escolhe · Esc fecha"
    };
    lines.push(Line::from(Span::styled(footer, theme.dim())));
    popup(frame, theme, area, &picker.title, lines);
}

fn field_line(
    theme: Theme,
    field: &Field,
    focused: bool,
    label_width: usize,
) -> Vec<Line<'static>> {
    let required = if field.required { "*" } else { " " };
    let value = if field.is_cycle() {
        let text = field.input.text();
        if text.is_empty() {
            "(vazio)".to_owned()
        } else {
            text.to_owned()
        }
    } else {
        field.input.shown()
    };
    let cursor = if focused { ">" } else { " " };
    let text = format!(
        "{cursor} {}{required} : {value}{}",
        pad(&field.label, label_width),
        if field.is_cycle() && focused {
            "   (Espaço troca)"
        } else {
            ""
        }
    );
    let style = if focused { theme.bold() } else { theme.base() };
    let mut lines = vec![Line::from(Span::styled(safe(&text), style))];
    if let Some(error) = &field.error {
        lines.push(Line::from(Span::styled(
            format!("    [FALHA] {}", safe(error)),
            theme.error(),
        )));
    }
    lines
}

fn draw_form(frame: &mut Frame<'_>, theme: Theme, area: Rect, form: &Form) {
    let mut lines: Vec<Line<'static>> = Vec::new();
    for note in &form.notes {
        for line in wrap(&safe(note), area.width.saturating_sub(8) as usize) {
            lines.push(Line::from(line));
        }
    }
    if let Some(secret) = &form.generated_totp {
        lines.push(Line::from(Span::styled(
            "Segredo TOTP novo (UMA vez; cadastre no autenticador):",
            theme.bold(),
        )));
        lines.push(Line::from(format!("  base32: {}", secret.as_str())));
    }
    if !lines.is_empty() {
        lines.push(Line::from(""));
    }
    let label_width = form
        .fields
        .iter()
        .map(|f| f.label.chars().count())
        .max()
        .unwrap_or(8)
        .min(34);
    let mut focus_line = lines.len();
    for (i, field) in form.fields.iter().enumerate() {
        if i == form.focus {
            focus_line = lines.len();
        }
        lines.extend(field_line(theme, field, i == form.focus, label_width));
    }
    if let Some(error) = &form.error {
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(safe(error), theme.error())));
    }
    // Formulario maior que a tela: a janela acompanha o campo em foco (as ultimas linhas, com a revisao e o TOTP,
    // continuam alcancaveis com Tab). O rodape (dicas) fica sempre.
    let room = area.height.saturating_sub(6) as usize;
    let mut scrolled = 0;
    if lines.len() > room.max(6) {
        let window = room.max(6) - 1;
        scrolled = focus_line
            .saturating_sub(window - 2)
            .min(lines.len() - window);
        lines = lines.split_off(scrolled);
        lines.truncate(window);
        lines.push(Line::from(Span::styled(
            "(mais campos: Tab/Shift+Tab percorre)",
            theme.dim(),
        )));
    }
    let focus_line = focus_line - scrolled;
    lines.push(Line::from(""));
    let hint = if form.kind == super::forms::FormKind::Login {
        "Tab próximo · Ctrl+S entra · Esc fecha · Ctrl+C sai"
    } else if form.only_ctrl_s_submits() {
        "Tab/Enter próximo · só Ctrl+S envia · Esc cancela (nada é enviado)"
    } else {
        "Tab próximo · Ctrl+S envia · Esc cancela (nada é enviado)"
    };
    lines.push(Line::from(Span::styled(hint, theme.dim())));
    let inner = popup(frame, theme, area, &safe(&form.title), lines);
    // O cursor fica no campo em foco (texto digitado; nos mascarados, ao fim dos asteriscos).
    if let Some(field) = form.fields.get(form.focus)
        && !field.is_cycle()
    {
        let x = inner.x + 4 + label_width as u16 + 4 + field.input.cursor() as u16;
        let y = inner.y + focus_line as u16;
        if y < inner.y + inner.height && x < inner.x + inner.width {
            frame.set_cursor_position(Position::new(x, y));
        }
    }
}

fn draw_confirm(frame: &mut Frame<'_>, theme: Theme, area: Rect, confirm: &Confirm) {
    let mut lines: Vec<Line<'static>> = confirm.lines.iter().map(|l| Line::from(safe(l))).collect();
    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        "Confirma? [s/N]  só 's' confirma; qualquer outra tecla recusa",
        theme.bold(),
    )));
    popup(frame, theme, area, &safe(&confirm.title), lines);
}

fn draw_notice(frame: &mut Frame<'_>, theme: Theme, area: Rect, notice: &Notice) {
    let visible = area.height.saturating_sub(10).max(4) as usize;
    let mut lines: Vec<Line<'static>> = Vec::new();
    let after_warnings = 1.min(notice.lines.len().saturating_sub(1));
    for (i, line) in notice
        .lines
        .iter()
        .enumerate()
        .skip(notice.scroll)
        .take(visible)
    {
        let line = safe(line);
        let style = theme.for_text(&line);
        for part in wrap(&line, area.width.saturating_sub(6) as usize) {
            lines.push(Line::from(Span::styled(part, style)));
        }
        if i == after_warnings
            && let Some(secret) = &notice.secret
        {
            // O segredo emitido: aparece aqui UMA vez (a copia some quando o aviso fecha). Em linha propria, sem prefixo,
            // e partido na largura do quadro se for maior: nunca cortado na borda (um token cortado e um token perdido).
            lines.push(Line::from(Span::styled("VALOR (UMA vez):", theme.bold())));
            let width = area.width.saturating_sub(2).max(1) as usize;
            let secret: Vec<char> = safe(secret).chars().collect();
            for chunk in secret.chunks(width) {
                lines.push(Line::from(Span::styled(
                    chunk.iter().collect::<String>(),
                    theme.bold(),
                )));
            }
        }
    }
    if notice.lines.len() > visible + notice.scroll {
        lines.push(Line::from(Span::styled("↓ mais", theme.dim())));
    }
    lines.push(Line::from(""));
    let mut hint = String::from("Enter/Esc fecha");
    if notice.retry.is_some() {
        hint.push_str(" · t repete com a mesma chave");
    }
    lines.push(Line::from(Span::styled(hint, theme.dim())));
    let style_error = notice.kind == NoticeKind::Error;
    let title = if style_error {
        format!("[FALHA] {}", notice.title)
    } else {
        notice.title.clone()
    };
    popup(frame, theme, area, &safe(&title), lines);
}

/// So para os testes: o texto de cada linha do *buffer*, sem estilo.
pub fn rows_of(buffer: &ratatui_core::buffer::Buffer) -> Vec<String> {
    let area = buffer.area;
    (area.y..area.y + area.height)
        .map(|y| {
            (area.x..area.x + area.width)
                .map(|x| buffer[(x, y)].symbol().to_owned())
                .collect::<String>()
                .trim_end()
                .to_owned()
        })
        .collect()
}

#[allow(dead_code)]
const fn _style_check(_: Style) {}
