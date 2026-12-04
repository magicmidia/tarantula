//! ACL do diretorio de estado/dados: so SYSTEM, Administradores e a conta do servico, SEM heranca
//! (DACL protegida), aplicada no `install` e conferida a cada arranque do servico. A regra do
//! Linux (`state_dir` sem acesso de grupo/outros) e esta: ninguem mais le nem grava.

use std::{ffi::OsStr, io, os::windows::ffi::OsStrExt, path::Path, ptr};

use windows_sys::Win32::{
    Foundation::{CloseHandle, HANDLE, LocalFree},
    Security::{
        ACL,
        Authorization::{
            ConvertSecurityDescriptorToStringSecurityDescriptorW, ConvertSidToStringSidW,
            ConvertStringSecurityDescriptorToSecurityDescriptorW, GetNamedSecurityInfoW,
            SDDL_REVISION_1, SE_FILE_OBJECT, SetNamedSecurityInfoW,
        },
        DACL_SECURITY_INFORMATION, GetSecurityDescriptorDacl, GetTokenInformation,
        LookupAccountNameW, PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
        TOKEN_QUERY, TOKEN_USER, TokenUser,
    },
    System::Threading::{GetCurrentProcess, OpenProcessToken},
};

use crate::Error;

/// SDDL da DACL aplicada: protegida (`P`), controle total a SYSTEM, Administradores e a conta.
/// `OICI`: vale para o que ja existe e para o que for criado dentro.
pub fn dacl_sddl(account_sid: &str) -> String {
    format!("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;{account_sid})")
}

/// Motivos pelos quais a DACL (em SDDL) nao e a esperada. Vazio = confere: DACL presente,
/// protegida e todo ACE de permissao e de SYSTEM, Administradores ou de um SID em `allowed`
/// (negacoes nao concedem nada e sao ignoradas).
pub fn violations(sddl: &str, allowed: &[&str]) -> Vec<String> {
    let Some(start) = sddl.find("D:") else {
        return vec!["no DACL (everyone has access)".to_owned()];
    };
    let dacl = &sddl[start + 2..];
    let dacl = dacl.split("S:").next().unwrap_or(dacl);
    let flags = dacl.split('(').next().unwrap_or("");
    let mut found = Vec::new();
    if !flags.contains('P') {
        found.push("DACL is not protected (inherits from the parent)".to_owned());
    }
    for ace in dacl.split('(').skip(1) {
        let ace = ace.split(')').next().unwrap_or("");
        let fields: Vec<&str> = ace.split(';').collect();
        let (Some(kind), Some(trustee)) = (fields.first(), fields.get(5)) else {
            found.push("unreadable ACE".to_owned());
            continue;
        };
        if !matches!(*kind, "A" | "OA" | "XA") {
            continue;
        }
        let permitted = ["SY", "BA"]
            .iter()
            .chain(allowed)
            .any(|candidate| candidate.eq_ignore_ascii_case(trustee));
        if !permitted {
            found.push(format!("unexpected trustee {trustee} has access"));
        }
    }
    found
}

fn wide(text: &OsStr) -> Vec<u16> {
    text.encode_wide().chain(Some(0)).collect()
}

/// Texto de um `PWSTR` alocado pelo sistema, liberando-o.
unsafe fn take_wide(pointer: *mut u16) -> String {
    let mut length = 0;
    while unsafe { *pointer.add(length) } != 0 {
        length += 1;
    }
    let text = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(pointer, length) });
    unsafe { LocalFree(pointer.cast()) };
    text
}

/// SID (texto `S-1-5-...`) de uma conta por nome (`NT SERVICE\nome`, `NT AUTHORITY\LocalService`).
pub fn account_sid(account: &str) -> Result<String, Error> {
    let name = wide(OsStr::new(account));
    let (mut sid_len, mut domain_len, mut kind) = (0u32, 0u32, 0i32);
    unsafe {
        LookupAccountNameW(
            ptr::null(),
            name.as_ptr(),
            ptr::null_mut(),
            &mut sid_len,
            ptr::null_mut(),
            &mut domain_len,
            &mut kind,
        );
    }
    if sid_len == 0 {
        return Err(Error::Acl(format!(
            "account {account} was not found: {}",
            io::Error::last_os_error()
        )));
    }
    let mut sid = vec![0u8; sid_len as usize];
    let mut domain = vec![0u16; domain_len as usize];
    let ok = unsafe {
        LookupAccountNameW(
            ptr::null(),
            name.as_ptr(),
            sid.as_mut_ptr().cast(),
            &mut sid_len,
            domain.as_mut_ptr(),
            &mut domain_len,
            &mut kind,
        )
    };
    if ok == 0 {
        return Err(Error::Acl(format!(
            "account {account} was not found: {}",
            io::Error::last_os_error()
        )));
    }
    sid_to_string(sid.as_mut_ptr().cast())
}

fn sid_to_string(sid: PSID) -> Result<String, Error> {
    let mut text: *mut u16 = ptr::null_mut();
    if unsafe { ConvertSidToStringSidW(sid, &mut text) } == 0 {
        return Err(Error::Io(io::Error::last_os_error()));
    }
    Ok(unsafe { take_wide(text) })
}

/// SID do usuario do token do processo (a conta do servico quando roda sob o SCM).
pub fn current_sid() -> Result<String, Error> {
    let mut token: HANDLE = ptr::null_mut();
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return Err(Error::Io(io::Error::last_os_error()));
    }
    let mut needed = 0u32;
    unsafe { GetTokenInformation(token, TokenUser, ptr::null_mut(), 0, &mut needed) };
    // 8-aligned: TOKEN_USER holds a pointer.
    let mut buffer = vec![0u64; (needed as usize).div_ceil(8).max(1)];
    let ok = unsafe {
        GetTokenInformation(
            token,
            TokenUser,
            buffer.as_mut_ptr().cast(),
            needed,
            &mut needed,
        )
    };
    let result = if ok == 0 {
        Err(Error::Io(io::Error::last_os_error()))
    } else {
        sid_to_string(unsafe { (*buffer.as_ptr().cast::<TOKEN_USER>()).User.Sid })
    };
    unsafe { CloseHandle(token) };
    result
}

/// Aplica a DACL protegida (SYSTEM, Administradores, `account`) em `path` (arquivo ou diretorio).
pub fn restrict(path: &Path, account: &str) -> Result<(), Error> {
    let sddl = wide(OsStr::new(&dacl_sddl(&account_sid(account)?)));
    let mut descriptor: PSECURITY_DESCRIPTOR = ptr::null_mut();
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut descriptor,
            ptr::null_mut(),
        )
    } == 0
    {
        return Err(Error::Io(io::Error::last_os_error()));
    }
    let (mut present, mut defaulted) = (0i32, 0i32);
    let mut dacl: *mut ACL = ptr::null_mut();
    let mut result = if unsafe {
        GetSecurityDescriptorDacl(descriptor, &mut present, &mut dacl, &mut defaulted)
    } == 0
        || present == 0
    {
        Err(Error::Acl("the DACL could not be built".to_owned()))
    } else {
        let mut path = wide(path.as_os_str());
        let status = unsafe {
            SetNamedSecurityInfoW(
                path.as_mut_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                ptr::null_mut(),
                ptr::null_mut(),
                dacl,
                ptr::null_mut(),
            )
        };
        if status == 0 {
            Ok(())
        } else {
            Err(Error::Io(io::Error::from_raw_os_error(status as i32)))
        }
    };
    unsafe { LocalFree(descriptor) };
    if let Err(Error::Io(error)) = &result {
        result = Err(Error::Acl(format!("{}: {error}", path.display())));
    }
    result
}

/// A DACL de `path` e a que `restrict` deixa? Confere SYSTEM, Administradores e o usuario do token
/// atual; qualquer outro com acesso, ou heranca, e erro (falha fechada: servico nao sobe).
pub fn verify(path: &Path) -> Result<(), Error> {
    let me = current_sid()?;
    let mut path_wide = wide(path.as_os_str());
    let mut descriptor: PSECURITY_DESCRIPTOR = ptr::null_mut();
    let status = unsafe {
        GetNamedSecurityInfoW(
            path_wide.as_mut_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            &mut descriptor,
        )
    };
    if status != 0 {
        return Err(Error::Acl(format!(
            "{} cannot be inspected ({status})",
            path.display()
        )));
    }
    let mut text: *mut u16 = ptr::null_mut();
    let ok = unsafe {
        ConvertSecurityDescriptorToStringSecurityDescriptorW(
            descriptor,
            SDDL_REVISION_1,
            DACL_SECURITY_INFORMATION,
            &mut text,
            ptr::null_mut(),
        )
    };
    unsafe { LocalFree(descriptor) };
    if ok == 0 {
        return Err(Error::Io(io::Error::last_os_error()));
    }
    let sddl = unsafe { take_wide(text) };
    match violations(&sddl, &[me.as_str()]).as_slice() {
        [] => Ok(()),
        reasons => Err(Error::Acl(format!(
            "{}: {}",
            path.display(),
            reasons.join("; ")
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SERVICE_SID: &str = "S-1-5-80-1-2-3-4-5";

    #[test]
    fn the_applied_dacl_is_protected_and_names_only_the_three_trustees() {
        let sddl = dacl_sddl(SERVICE_SID);
        assert!(sddl.starts_with("D:P("), "{sddl}");
        assert_eq!(sddl.matches("(A;").count(), 3);
        assert!(violations(&sddl, &[SERVICE_SID]).is_empty());
    }

    #[test]
    fn the_check_refuses_an_extra_trustee_inheritance_and_a_missing_dacl() {
        let allowed = [SERVICE_SID];
        // Users (BU), Everyone (WD) and an unknown SID with access.
        for extra in ["BU", "WD", "S-1-5-21-1-2-3-1001"] {
            let sddl = format!("{}(A;OICI;FR;;;{extra})", dacl_sddl(SERVICE_SID));
            assert!(!violations(&sddl, &allowed).is_empty(), "{extra}");
        }
        // Same ACEs, not protected: a later change in the parent would reach this directory.
        let open = "D:AI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";
        assert!(!violations(open, &allowed).is_empty());
        assert!(!violations("O:BAG:BA", &allowed).is_empty());
        // Deny ACEs grant nothing and do not count.
        let deny = format!("{}(D;OICI;FA;;;BU)", dacl_sddl(SERVICE_SID));
        assert!(violations(&deny, &allowed).is_empty());
        // The service SID is only trusted when the caller lists it.
        assert!(!violations(&dacl_sddl(SERVICE_SID), &[]).is_empty());
    }

    /// Contra o Windows de verdade: um diretorio novo herda do pai (nao protegido) e e recusado;
    /// depois de `restrict` (conta = o proprio usuario) confere, e uma conta de fora nao entra.
    #[test]
    fn restrict_then_verify_round_trips_on_a_real_directory() {
        let me = format!(
            "{}\\{}",
            std::env::var("USERDOMAIN").unwrap_or_default(),
            std::env::var("USERNAME").unwrap_or_default()
        );
        let dir = std::env::temp_dir().join(format!("tarantula-winsvc-acl-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        assert!(verify(&dir).is_err(), "inherited DACL must be refused");
        restrict(&dir, &me).unwrap();
        verify(&dir).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
