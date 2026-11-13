//! O terminal real: modo cru e tela alternativa, e a garantia de que saem **em qualquer saida** (retorno, erro,
//! `Ctrl+C`, panico): o `Guard` restaura no `Drop` (que tambem roda ao desenrolar um panico) e o *panic hook*
//! restaura antes de imprimir a mensagem do panico, para ela aparecer na tela normal. O que entra e sai do terminal e
//! um trait (`Control`) para a restauracao se provar sem terminal.

use std::{
    io,
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};

use crossterm::{
    cursor::Show,
    event::{self, DisableBracketedPaste, EnableBracketedPaste, Event},
    execute,
    terminal::{EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode},
};

pub trait Control {
    fn enter(&mut self) -> io::Result<()>;
    /// Deixa o terminal como estava; nunca falha (nao ha o que fazer se falhar).
    fn leave(&mut self);
}

/// Restaura o terminal ao sair, de qualquer jeito.
pub struct Guard<C: Control> {
    control: C,
    active: bool,
}

impl<C: Control> Guard<C> {
    pub fn enter(mut control: C) -> io::Result<Self> {
        control.enter()?;
        Ok(Self {
            control,
            active: true,
        })
    }
}

impl<C: Control> Drop for Guard<C> {
    fn drop(&mut self) {
        if std::mem::replace(&mut self.active, false) {
            self.control.leave();
        }
    }
}

/// Ha um terminal em modo TUI (para o *panic hook* saber se tem o que restaurar).
static ACTIVE: AtomicBool = AtomicBool::new(false);

pub struct CrosstermControl;

fn restore() {
    // Separado: onde o pedido nao e suportado (console legado) ele falha e nao pode impedir a saida da tela alternativa.
    let _ = execute!(io::stdout(), DisableBracketedPaste);
    let _ = execute!(io::stdout(), LeaveAlternateScreen, Show);
    let _ = disable_raw_mode();
}

impl Control for CrosstermControl {
    fn enter(&mut self) -> io::Result<()> {
        enable_raw_mode()?;
        ACTIVE.store(true, Ordering::SeqCst);
        if let Err(error) = execute!(io::stdout(), EnterAlternateScreen) {
            self.leave();
            return Err(error);
        }
        // Colagem delimitada: o terminal que a suporta entrega o texto colado como UM evento (nunca como teclas). Onde
        // nao ha suporte (console legado do Windows) o pedido falha e a colagem chega como teclas: as defesas de
        // `forms` (so Ctrl+S envia) e do laco (entrada pendente descartada) cobrem esse caso.
        let _ = execute!(io::stdout(), EnableBracketedPaste);
        Ok(())
    }

    fn leave(&mut self) {
        if ACTIVE.swap(false, Ordering::SeqCst) {
            restore();
        }
    }
}

/// Um panico restaura o terminal ANTES de a mensagem sair (senao ela se perde na tela alternativa).
pub fn install_panic_hook() {
    let previous = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        if ACTIVE.swap(false, Ordering::SeqCst) {
            restore();
        }
        previous(info);
    }));
}

/// De onde vem as teclas (os testes trocam por um roteiro).
pub trait Events {
    fn next(&mut self, wait: Duration) -> io::Result<Option<Event>>;

    /// Descarta o que ja chegou e ainda nao foi lido (teclas digitadas ou coladas durante uma chamada ao SERVER, ou
    /// antes de uma confirmacao aparecer: nunca valem como resposta a ela). Devolve `true` se entre elas havia um
    /// Ctrl+C (a pessoa quis sair; esse pedido nao se perde).
    fn discard_pending(&mut self) -> io::Result<bool> {
        Ok(false)
    }
}

pub struct CrosstermEvents;

impl Events for CrosstermEvents {
    fn next(&mut self, wait: Duration) -> io::Result<Option<Event>> {
        if event::poll(wait)? {
            Ok(Some(event::read()?))
        } else {
            Ok(None)
        }
    }

    fn discard_pending(&mut self) -> io::Result<bool> {
        let mut quit = false;
        while event::poll(Duration::ZERO)? {
            quit |= super::app::is_ctrl_c(&event::read()?);
        }
        Ok(quit)
    }
}

#[cfg(test)]
mod tests {
    use std::{cell::Cell, panic::AssertUnwindSafe, rc::Rc};

    use super::*;

    struct Fake {
        entered: Rc<Cell<u32>>,
        left: Rc<Cell<u32>>,
    }

    impl Control for Fake {
        fn enter(&mut self) -> io::Result<()> {
            self.entered.set(self.entered.get() + 1);
            Ok(())
        }

        fn leave(&mut self) {
            self.left.set(self.left.get() + 1);
        }
    }

    fn fake() -> (Fake, Rc<Cell<u32>>, Rc<Cell<u32>>) {
        let entered = Rc::new(Cell::new(0));
        let left = Rc::new(Cell::new(0));
        (
            Fake {
                entered: entered.clone(),
                left: left.clone(),
            },
            entered,
            left,
        )
    }

    #[test]
    fn the_terminal_is_restored_on_a_normal_exit_exactly_once() {
        let (control, entered, left) = fake();
        {
            let _guard = Guard::enter(control).unwrap();
            assert_eq!((entered.get(), left.get()), (1, 0));
        }
        assert_eq!((entered.get(), left.get()), (1, 1));
    }

    #[test]
    fn the_terminal_is_restored_when_a_panic_unwinds_through_the_guard() {
        let (control, _, left) = fake();
        let result = std::panic::catch_unwind(AssertUnwindSafe(|| {
            let _guard = Guard::enter(control).unwrap();
            panic!("falha no meio da tela");
        }));
        assert!(result.is_err());
        assert_eq!(left.get(), 1, "o Drop do guarda restaura mesmo com panico");
    }
}
