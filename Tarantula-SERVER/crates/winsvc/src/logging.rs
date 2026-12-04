//! Log do servico: stderr/stdout vao para um arquivo (o SCM nao tem console) e o ciclo de vida
//! vai tambem ao Event Log do Windows (Application), sem arquivo de mensagens registrado: o texto
//! aparece como "string de insercao" do evento.

use std::{
    ffi::OsStr,
    fs::{self, OpenOptions},
    os::windows::{ffi::OsStrExt, io::AsRawHandle},
    path::Path,
    ptr,
};

use windows_sys::Win32::System::{
    Console::{STD_ERROR_HANDLE, STD_OUTPUT_HANDLE, SetStdHandle},
    EventLog::{
        DeregisterEventSource, EVENTLOG_ERROR_TYPE, EVENTLOG_INFORMATION_TYPE,
        RegisterEventSourceW, ReportEventW,
    },
};

use crate::Error;

/// Acima disto o arquivo anterior vira `<arquivo>.1` (uma geracao; sem rotacao continua).
const ROTATE_AT_BYTES: u64 = 10 * 1024 * 1024;

/// Redireciona stderr e stdout para `path` (acrescenta; rotaciona se passou de 10 MiB). O `std`
/// le o handle a cada escrita, entao o `Logger` que ja existe passa a escrever no arquivo.
pub fn redirect_to_file(path: &Path) -> Result<(), Error> {
    if fs::metadata(path).is_ok_and(|metadata| metadata.len() > ROTATE_AT_BYTES) {
        let mut previous = path.as_os_str().to_owned();
        previous.push(".1");
        let _ = fs::rename(path, previous);
    }
    let file = OpenOptions::new().create(true).append(true).open(path)?;
    let handle = file.as_raw_handle();
    // Duas chamadas, um handle: o arquivo fica aberto ate o fim do processo (por isso o `forget`).
    if unsafe { SetStdHandle(STD_ERROR_HANDLE, handle) } == 0
        || unsafe { SetStdHandle(STD_OUTPUT_HANDLE, handle) } == 0
    {
        return Err(Error::Io(std::io::Error::last_os_error()));
    }
    std::mem::forget(file);
    Ok(())
}

/// Evento no Event Log (Application, fonte = nome do servico). Falha em silencio: log nao derruba.
pub fn event(source: &str, is_error: bool, id: u32, text: &str) {
    let source: Vec<u16> = OsStr::new(source).encode_wide().chain(Some(0)).collect();
    let text: Vec<u16> = OsStr::new(text).encode_wide().chain(Some(0)).collect();
    let handle = unsafe { RegisterEventSourceW(ptr::null(), source.as_ptr()) };
    if handle.is_null() {
        return;
    }
    let strings = [text.as_ptr()];
    let kind = if is_error {
        EVENTLOG_ERROR_TYPE
    } else {
        EVENTLOG_INFORMATION_TYPE
    };
    unsafe {
        ReportEventW(
            handle,
            kind,
            0,
            id,
            ptr::null_mut(),
            1,
            0,
            strings.as_ptr(),
            ptr::null(),
        );
        DeregisterEventSource(handle);
    }
}
