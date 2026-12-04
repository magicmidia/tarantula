//! ACL do que o servico protege (diretorio de estado/dados, configuracao, arquivo de ambiente):
//! so SYSTEM, Administradores e o SID do PROPRIO servico (`NT SERVICE\<nome>`, nunca o da conta
//! que ele usa), sem heranca (DACL protegida), dono SYSTEM ou Administradores, e o diretorio pai
//! nao pode ser gravavel/apagavel por quem nao e administrador. A regra e aplicada no `install` e
//! conferida a cada arranque. Os SIDs sao comparados em forma binaria (`EqualSid`), nunca pelo
//! texto SDDL (que troca `S-1-5-19` por `LS`, `S-1-5-18` por `SY`...).

use std::{
    ffi::{OsStr, c_void},
    io,
    os::windows::ffi::OsStrExt,
    path::Path,
    ptr,
};

use windows_sys::Win32::{
    Foundation::LocalFree,
    Security::{
        ACL, ACL_SIZE_INFORMATION, AclSizeInformation,
        Authorization::{
            ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
            ConvertStringSidToSidW, GetNamedSecurityInfoW, SDDL_REVISION_1, SE_FILE_OBJECT,
            SetNamedSecurityInfoW,
        },
        DACL_SECURITY_INFORMATION, EqualSid, GetAce, GetAclInformation, GetLengthSid,
        GetSecurityDescriptorControl, LookupAccountNameW, OWNER_SECURITY_INFORMATION,
        PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES,
    },
    Storage::FileSystem::CreateDirectoryW,
};

use crate::Error;

const SYSTEM: &str = "S-1-5-18";
const ADMINISTRATORS: &str = "S-1-5-32-544";
const TRUSTED_INSTALLER: &str = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";

const FILE_WRITE_DATA: u32 = 0x2; // adicionar arquivo, em diretorio
const FILE_APPEND_DATA: u32 = 0x4; // adicionar subdiretorio, em diretorio
const FILE_WRITE_EA: u32 = 0x10;
const FILE_DELETE_CHILD: u32 = 0x40;
const FILE_WRITE_ATTRIBUTES: u32 = 0x100;
const DELETE: u32 = 0x1_0000;
const WRITE_DAC: u32 = 0x4_0000;
const WRITE_OWNER: u32 = 0x8_0000;
const GENERIC_WRITE: u32 = 0x4000_0000;
const GENERIC_ALL: u32 = 0x1000_0000;
const ANY_ACCESS: u32 = u32::MAX;
/// Executavel e o diretorio dele: qualquer escrita ou exclusao (plantar DLL, trocar o binario).
pub const WRITE_OR_DELETE: u32 = FILE_WRITE_DATA
    | FILE_APPEND_DATA
    | FILE_WRITE_EA
    | FILE_DELETE_CHILD
    | FILE_WRITE_ATTRIBUTES
    | DELETE
    | WRITE_DAC
    | WRITE_OWNER
    | GENERIC_WRITE
    | GENERIC_ALL;
/// Diretorio pai do que protegemos: trocar/apagar o filho. Criar subpastas ou arquivos novos ali
/// (ex.: `C:\ProgramData` deixa `Users` criar pastas) nao troca nada do que ja existe.
const REPLACE_OR_DELETE: u32 = FILE_DELETE_CHILD | DELETE | WRITE_DAC | WRITE_OWNER | GENERIC_ALL;
const INHERIT_ONLY_ACE: u8 = 0x08;
const SE_DACL_PROTECTED: u16 = 0x1000;

/// SID em forma binaria; igualdade por `EqualSid`.
#[derive(Clone, Debug)]
pub struct Sid(Vec<u8>);

impl Sid {
    /// `S-1-5-18` -> SID. `None` se o texto nao for um SID.
    pub fn parse(text: &str) -> Option<Self> {
        let wide: Vec<u16> = OsStr::new(text).encode_wide().chain(Some(0)).collect();
        let mut sid: PSID = ptr::null_mut();
        if unsafe { ConvertStringSidToSidW(wide.as_ptr(), &mut sid) } == 0 {
            return None;
        }
        let copy = unsafe { Self::copy_from(sid) };
        unsafe { LocalFree(sid) };
        Some(copy)
    }

    unsafe fn copy_from(sid: PSID) -> Self {
        let length = unsafe { GetLengthSid(sid) } as usize;
        Self(unsafe { std::slice::from_raw_parts(sid.cast::<u8>(), length) }.to_vec())
    }

    pub fn text(&self) -> String {
        let mut text: *mut u16 = ptr::null_mut();
        if unsafe { ConvertSidToStringSidW(self.0.as_ptr() as PSID, &mut text) } == 0 {
            return "<invalid SID>".to_owned();
        }
        unsafe { take_wide(text) }
    }

    fn is_in(&self, set: &[Sid]) -> bool {
        set.iter().any(
            |other| unsafe { EqualSid(self.0.as_ptr() as PSID, other.0.as_ptr() as PSID) } != 0,
        )
    }
}

impl PartialEq for Sid {
    fn eq(&self, other: &Self) -> bool {
        self.is_in(std::slice::from_ref(other))
    }
}

/// Um ACE de permissao (os de negacao nao concedem nada e nao entram).
#[derive(Clone, Debug)]
pub struct Ace {
    pub sid: Sid,
    pub mask: u32,
    /// So vale para os filhos, nao para o proprio objeto.
    pub inherit_only: bool,
}

/// O que a DACL e o dono de um caminho dizem, ja lidos.
#[derive(Debug)]
pub struct Snapshot {
    /// `false` = DACL nula (qualquer um tem acesso).
    pub present: bool,
    pub protected: bool,
    pub owner: Option<Sid>,
    pub aces: Vec<Ace>,
    /// ACE de tipo que este codigo nao sabe ler: falha fechada.
    pub unreadable: bool,
}

/// Quem pode aparecer e que acesso e proibido a todos os demais.
pub struct Rule<'a> {
    pub trusted: &'a [Sid],
    /// Acesso que ninguem fora de `trusted` pode ter (`ANY_ACCESS` = nenhum acesso).
    pub forbidden: u32,
    /// Exige DACL protegida (so no objeto protegido por nos; nao no pai nem no executavel).
    pub require_protected: bool,
    /// ACEs so de heranca nao se aplicam ao proprio objeto (executavel, pai): ignorar.
    pub skip_inherit_only: bool,
}

/// Motivos pelos quais o objeto fere a regra. Vazio = confere.
pub fn violations(snapshot: &Snapshot, rule: &Rule, owners: Option<&[Sid]>) -> Vec<String> {
    let mut found = Vec::new();
    if !snapshot.present {
        found.push("no DACL (everyone has access)".to_owned());
    }
    if rule.require_protected && !snapshot.protected {
        found.push("DACL is not protected (inherits from the parent)".to_owned());
    }
    if snapshot.unreadable {
        found.push("an ACE of an unsupported type".to_owned());
    }
    if let Some(owners) = owners {
        match &snapshot.owner {
            Some(owner) if owner.is_in(owners) => {}
            Some(owner) => found.push(format!(
                "owner {} is not SYSTEM, Administrators or the service",
                owner.text()
            )),
            None => found.push("owner unknown".to_owned()),
        }
    }
    for ace in &snapshot.aces {
        if (rule.skip_inherit_only && ace.inherit_only) || ace.mask & rule.forbidden == 0 {
            continue;
        }
        if !ace.sid.is_in(rule.trusted) {
            found.push(format!(
                "trustee {} has access (mask {:#x})",
                ace.sid.text(),
                ace.mask
            ));
        }
    }
    found
}

/// DACL aplicada: protegida, controle total a SYSTEM, Administradores e ao servico.
fn dacl_sddl(service_sid: &str) -> String {
    format!("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;{service_sid})")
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

/// SID de uma conta por nome (`NT SERVICE\nome`, `NT AUTHORITY\LocalService`).
pub fn account_sid(account: &str) -> Result<Sid, Error> {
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
    let not_found = || {
        Error::Acl(format!(
            "account {account} was not found: {}",
            io::Error::last_os_error()
        ))
    };
    if sid_len == 0 {
        return Err(not_found());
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
        return Err(not_found());
    }
    Ok(Sid(sid))
}

/// SID do PROPRIO servico (`NT SERVICE\<nome>`): existe para qualquer servico, qualquer que seja a conta.
pub fn service_sid(name: &str) -> Result<Sid, Error> {
    account_sid(&format!("NT SERVICE\\{name}"))
}

fn well_known(text: &str) -> Sid {
    Sid::parse(text).expect("well-known SID")
}

/// SID do usuario do token do processo (so os testes: o servico real usa `service_sid`).
#[cfg(test)]
pub fn current_sid() -> Result<Sid, Error> {
    use windows_sys::Win32::{
        Foundation::{CloseHandle, HANDLE},
        Security::{GetTokenInformation, TOKEN_QUERY, TOKEN_USER, TokenUser},
        System::Threading::{GetCurrentProcess, OpenProcessToken},
    };
    let mut token: HANDLE = ptr::null_mut();
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return Err(Error::Io(io::Error::last_os_error()));
    }
    let mut needed = 0u32;
    unsafe { GetTokenInformation(token, TokenUser, ptr::null_mut(), 0, &mut needed) };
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
        Ok(unsafe { Sid::copy_from((*buffer.as_ptr().cast::<TOKEN_USER>()).User.Sid) })
    };
    unsafe { CloseHandle(token) };
    result
}

/// Le dono e DACL de `path` (binarios, sem passar por texto).
pub fn snapshot(path: &Path) -> Result<Snapshot, Error> {
    let mut path_wide = wide(path.as_os_str());
    let (mut owner, mut dacl): (PSID, *mut ACL) = (ptr::null_mut(), ptr::null_mut());
    let mut descriptor: PSECURITY_DESCRIPTOR = ptr::null_mut();
    let status = unsafe {
        GetNamedSecurityInfoW(
            path_wide.as_mut_ptr(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner,
            ptr::null_mut(),
            &mut dacl,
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
    let (mut control, mut revision) = (0u16, 0u32);
    unsafe { GetSecurityDescriptorControl(descriptor, &mut control, &mut revision) };
    let mut snapshot = Snapshot {
        present: !dacl.is_null(),
        protected: control & SE_DACL_PROTECTED != 0,
        owner: (!owner.is_null()).then(|| unsafe { Sid::copy_from(owner) }),
        aces: Vec::new(),
        unreadable: false,
    };
    if !dacl.is_null() {
        read_aces(dacl, &mut snapshot);
    }
    unsafe { LocalFree(descriptor) };
    Ok(snapshot)
}

fn read_aces(dacl: *mut ACL, snapshot: &mut Snapshot) {
    let mut info = ACL_SIZE_INFORMATION {
        AceCount: 0,
        AclBytesInUse: 0,
        AclBytesFree: 0,
    };
    let size = std::mem::size_of::<ACL_SIZE_INFORMATION>() as u32;
    if unsafe {
        GetAclInformation(
            dacl,
            (&mut info as *mut ACL_SIZE_INFORMATION).cast(),
            size,
            AclSizeInformation,
        )
    } == 0
    {
        snapshot.unreadable = true;
        return;
    }
    for index in 0..info.AceCount {
        let mut raw: *mut c_void = ptr::null_mut();
        if unsafe { GetAce(dacl, index, &mut raw) } == 0 || raw.is_null() {
            snapshot.unreadable = true;
            continue;
        }
        let bytes = raw.cast::<u8>();
        // ACE_HEADER: tipo (u8), flags (u8), tamanho (u16); depois a mascara (u32) em +4.
        let (kind, flags) = unsafe { (*bytes, *bytes.add(1)) };
        let mask = unsafe { bytes.add(4).cast::<u32>().read_unaligned() };
        let sid_at = match kind {
            0 | 9 => 8, // allowed, allowed callback: o SID segue a mascara
            5 | 11 => {
                // object / callback object: `Flags` (u32) e ate dois GUIDs de 16 bytes antes do SID
                let object_flags = unsafe { bytes.add(8).cast::<u32>().read_unaligned() };
                12 + 16 * usize::from(object_flags & 1 != 0)
                    + 16 * usize::from(object_flags & 2 != 0)
            }
            1 | 6 | 10 | 12 => continue, // negacoes: nao concedem nada
            _ => {
                snapshot.unreadable = true;
                continue;
            }
        };
        snapshot.aces.push(Ace {
            sid: unsafe { Sid::copy_from(bytes.add(sid_at) as PSID) },
            mask,
            inherit_only: flags & INHERIT_ONLY_ACE != 0,
        });
    }
}

fn check(path: &Path, rule: &Rule, owners: Option<&[Sid]>) -> Result<(), Error> {
    match violations(&snapshot(path)?, rule, owners).as_slice() {
        [] => Ok(()),
        reasons => Err(Error::Acl(format!(
            "{}: {}",
            path.display(),
            reasons.join("; ")
        ))),
    }
}

fn administrative() -> [Sid; 3] {
    [
        well_known(SYSTEM),
        well_known(ADMINISTRATORS),
        well_known(TRUSTED_INSTALLER),
    ]
}

/// O diretorio pai de `path` nao pode ser gravavel/apagavel (para trocar ou remover o filho) por
/// quem nao e SYSTEM, Administradores ou TrustedInstaller.
pub fn check_parent(path: &Path) -> Result<(), Error> {
    let parent = path
        .parent()
        .ok_or_else(|| Error::Acl(format!("{} has no parent directory", path.display())))?;
    let trusted = administrative();
    let rule = Rule {
        trusted: &trusted,
        forbidden: REPLACE_OR_DELETE,
        require_protected: false,
        skip_inherit_only: true,
    };
    check(parent, &rule, None)
}

/// O executavel e o diretorio dele nao dao escrita/exclusao a ninguem fora de SYSTEM,
/// Administradores e TrustedInstaller (senao quem escreve ali vira a conta do servico).
pub fn check_executable(exe: &Path) -> Result<(), Error> {
    let trusted = administrative();
    let rule = Rule {
        trusted: &trusted,
        forbidden: WRITE_OR_DELETE,
        require_protected: false,
        skip_inherit_only: true,
    };
    check(exe, &rule, None)?;
    match exe.parent() {
        Some(dir) => check(dir, &rule, None),
        None => Err(Error::Acl(format!("{} has no directory", exe.display()))),
    }
}

/// Antes de criar o servico: o caminho existente tem dono SYSTEM/Administradores (e, se for
/// diretorio, esta vazio) e o pai e seguro; o inexistente so precisa de pai seguro.
pub fn preflight(path: &Path, directory: bool) -> Result<(), Error> {
    if directory && let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    check_parent(path)?;
    check_existing(path, directory)
}

/// Se `path` ja existe: e do tipo certo (sem link), tem dono SYSTEM/Administradores e, sendo
/// diretorio, esta vazio. Inexistente so e aceito para diretorio (o `install` o cria).
fn check_existing(path: &Path, directory: bool) -> Result<(), Error> {
    match std::fs::symlink_metadata(path) {
        Ok(metadata) => {
            let kind = if directory { "directory" } else { "file" };
            if metadata.file_type().is_symlink() || metadata.is_dir() != directory {
                return Err(Error::Acl(format!(
                    "{} is not a plain {kind}",
                    path.display()
                )));
            }
            if directory && std::fs::read_dir(path)?.next().is_some() {
                return Err(Error::Acl(format!(
                    "{} already exists and is not empty (use a new directory)",
                    path.display()
                )));
            }
            let owners = [well_known(SYSTEM), well_known(ADMINISTRATORS)];
            match snapshot(path)?.owner {
                Some(owner) if owner.is_in(&owners) => Ok(()),
                _ => Err(Error::Acl(format!(
                    "{}: the owner must be SYSTEM or Administrators (icacls <path> /setowner Administrators)",
                    path.display()
                ))),
            }
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound && directory => Ok(()),
        Err(error) => Err(Error::Io(error)),
    }
}

fn descriptor_from(sddl: &str) -> Result<PSECURITY_DESCRIPTOR, Error> {
    let sddl = wide(OsStr::new(sddl));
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
    Ok(descriptor)
}

/// Cria o diretorio JA com dono e DACL (nunca existe herdado nem com dono errado, nem por um
/// instante). `owner` em texto de SID (producao: Administradores).
pub fn create_dir(path: &Path, owner: &str, service_sid: &Sid) -> Result<(), Error> {
    let descriptor = descriptor_from(&format!("O:{owner}{}", dacl_sddl(&service_sid.text())))?;
    let attributes = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor,
        bInheritHandle: 0,
    };
    let ok = unsafe { CreateDirectoryW(wide(path.as_os_str()).as_ptr(), &attributes) };
    let error = io::Error::last_os_error();
    unsafe { LocalFree(descriptor) };
    if ok == 0 {
        return Err(Error::Acl(format!("{}: {error}", path.display())));
    }
    Ok(())
}

/// Aplica a DACL protegida num caminho que ja existe (arquivo ou diretorio vazio, dono ja conferido).
pub fn restrict(path: &Path, service_sid: &Sid) -> Result<(), Error> {
    let descriptor = descriptor_from(&dacl_sddl(&service_sid.text()))?;
    let (mut present, mut defaulted) = (0i32, 0i32);
    let mut dacl: *mut ACL = ptr::null_mut();
    let found = unsafe {
        windows_sys::Win32::Security::GetSecurityDescriptorDacl(
            descriptor,
            &mut present,
            &mut dacl,
            &mut defaulted,
        )
    };
    let result = if found == 0 || present == 0 {
        Err(Error::Acl("the DACL could not be built".to_owned()))
    } else {
        let mut path_wide = wide(path.as_os_str());
        let status = unsafe {
            SetNamedSecurityInfoW(
                path_wide.as_mut_ptr(),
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
            Err(Error::Acl(format!(
                "{}: {}",
                path.display(),
                io::Error::from_raw_os_error(status as i32)
            )))
        }
    };
    unsafe { LocalFree(descriptor) };
    result
}

/// Confere o que `install` deixou: DACL protegida so com SYSTEM/Administradores/servico, dono
/// SYSTEM/Administradores/servico e pai seguro. Falha fechada: o servico nao sobe.
pub fn verify(path: &Path, service_sid: &Sid) -> Result<(), Error> {
    let trusted = [
        well_known(SYSTEM),
        well_known(ADMINISTRATORS),
        service_sid.clone(),
    ];
    let rule = Rule {
        trusted: &trusted,
        forbidden: ANY_ACCESS,
        require_protected: true,
        skip_inherit_only: false,
    };
    check(path, &rule, Some(&trusted))?;
    check_parent(path)
}

/// Caminhos de uma variavel de ambiente (`TARANTULA_PKI_DIR`, `TARANTULA_ARTIFACT_DIR`) tem de ficar
/// DENTRO do diretorio de dados protegido: fora dele a ACL do servico nao os cobre.
pub fn is_inside(child: &Path, root: &Path) -> bool {
    let parts = |path: &Path| -> Option<Vec<String>> {
        let mut parts = Vec::new();
        for component in path.components() {
            match component {
                std::path::Component::ParentDir | std::path::Component::CurDir => return None,
                other => parts.push(other.as_os_str().to_string_lossy().to_ascii_lowercase()),
            }
        }
        Some(parts)
    };
    match (parts(child), parts(root)) {
        (Some(child), Some(root)) => child.len() >= root.len() && child[..root.len()] == root[..],
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sid(text: &str) -> Sid {
        Sid::parse(text).unwrap()
    }

    fn ace(text: &str, mask: u32, inherit_only: bool) -> Ace {
        Ace {
            sid: sid(text),
            mask,
            inherit_only,
        }
    }

    fn snapshot_of(protected: bool, owner: &str, aces: Vec<Ace>) -> Snapshot {
        Snapshot {
            present: true,
            protected,
            owner: Some(sid(owner)),
            aces,
            unreadable: false,
        }
    }

    const SERVICE: &str = "S-1-5-80-1-2-3-4-5";
    const LOCAL_SERVICE: &str = "S-1-5-19"; // o SDDL escreve `LS`
    const USERS: &str = "S-1-5-32-545";

    #[test]
    fn the_applied_dacl_is_protected_and_names_only_the_three_trustees() {
        let sddl = dacl_sddl(SERVICE);
        assert!(sddl.starts_with("D:P("), "{sddl}");
        assert_eq!(sddl.matches("(A;").count(), 3);
    }

    #[test]
    fn protected_object_accepts_only_system_admins_and_the_service() {
        let trusted = [sid(SYSTEM), sid(ADMINISTRATORS), sid(SERVICE)];
        let rule = Rule {
            trusted: &trusted,
            forbidden: ANY_ACCESS,
            require_protected: true,
            skip_inherit_only: false,
        };
        let good = snapshot_of(
            true,
            ADMINISTRATORS,
            vec![
                ace(SYSTEM, 0x1f01ff, false),
                ace(ADMINISTRATORS, 0x1f01ff, false),
                ace(SERVICE, 0x1f01ff, false),
            ],
        );
        assert!(violations(&good, &rule, Some(&trusted)).is_empty());
        for extra in [USERS, "S-1-1-0", "S-1-5-21-1-2-3-1001"] {
            let mut bad = snapshot_of(true, ADMINISTRATORS, vec![ace(SYSTEM, 0x1f01ff, false)]);
            bad.aces.push(ace(extra, 0x1200a9, false));
            assert!(
                !violations(&bad, &rule, Some(&trusted)).is_empty(),
                "{extra}"
            );
        }
        // Inherited (not protected), a null DACL, an owner outside the set, an unreadable ACE.
        assert!(
            !violations(
                &snapshot_of(false, ADMINISTRATORS, vec![]),
                &rule,
                Some(&trusted)
            )
            .is_empty()
        );
        assert!(!violations(&snapshot_of(true, USERS, vec![]), &rule, Some(&trusted)).is_empty());
        let mut null = snapshot_of(true, ADMINISTRATORS, vec![]);
        null.present = false;
        assert!(!violations(&null, &rule, Some(&trusted)).is_empty());
        let mut odd = snapshot_of(true, ADMINISTRATORS, vec![]);
        odd.unreadable = true;
        assert!(!violations(&odd, &rule, Some(&trusted)).is_empty());
    }

    /// M2: o SID concedido e o do servico, nunca o da conta. Com a conta `LocalService` (`LS` no SDDL)
    /// o ACE do `LS` fere a regra; a comparacao e binaria, entao o `LS` so passa se for de fato confiavel.
    #[test]
    fn the_account_sid_is_not_the_service_sid_and_sids_compare_in_binary_form() {
        let only_service = [sid(SYSTEM), sid(ADMINISTRATORS), sid(SERVICE)];
        let rule = Rule {
            trusted: &only_service,
            forbidden: ANY_ACCESS,
            require_protected: true,
            skip_inherit_only: false,
        };
        let with_account = snapshot_of(
            true,
            ADMINISTRATORS,
            vec![ace(LOCAL_SERVICE, 0x1f01ff, false)],
        );
        assert!(
            !violations(&with_account, &rule, None).is_empty(),
            "the LocalService ACE must be refused"
        );
        // `LS` written as an alias or as the SID string is the same SID.
        let with_ls = [sid(SYSTEM), sid(ADMINISTRATORS), sid(LOCAL_SERVICE)];
        let rule = Rule {
            trusted: &with_ls,
            forbidden: ANY_ACCESS,
            require_protected: true,
            skip_inherit_only: false,
        };
        assert!(violations(&with_account, &rule, None).is_empty());
        assert_eq!(sid("LS"), sid(LOCAL_SERVICE));
    }

    #[test]
    fn executable_and_parent_rules_look_at_write_delete_not_at_read() {
        let admins = [sid(SYSTEM), sid(ADMINISTRATORS), sid(TRUSTED_INSTALLER)];
        let exe = Rule {
            trusted: &admins,
            forbidden: WRITE_OR_DELETE,
            require_protected: false,
            skip_inherit_only: true,
        };
        // Users read+execute (Program Files): fine. Users modify (a dev build under C:\): refused.
        assert!(
            violations(
                &snapshot_of(false, ADMINISTRATORS, vec![ace(USERS, 0x1200a9, false)]),
                &exe,
                None
            )
            .is_empty()
        );
        assert!(
            !violations(
                &snapshot_of(false, ADMINISTRATORS, vec![ace(USERS, 0x1301bf, false)]),
                &exe,
                None
            )
            .is_empty()
        );
        // Delete alone is enough, and so is delete-child on the directory.
        assert!(
            !violations(
                &snapshot_of(false, ADMINISTRATORS, vec![ace(USERS, DELETE, false)]),
                &exe,
                None
            )
            .is_empty()
        );
        assert!(
            !violations(
                &snapshot_of(
                    false,
                    ADMINISTRATORS,
                    vec![ace(USERS, FILE_DELETE_CHILD, false)]
                ),
                &exe,
                None
            )
            .is_empty()
        );
        // Inherit-only (CREATOR OWNER on Program Files) does not apply to the object itself.
        assert!(
            violations(
                &snapshot_of(false, ADMINISTRATORS, vec![ace("S-1-3-0", 0x1f01ff, true)]),
                &exe,
                None
            )
            .is_empty()
        );
        // Parent: creating subfolders (ProgramData) is fine, replacing/deleting the child is not.
        let parent = Rule {
            trusted: &admins,
            forbidden: REPLACE_OR_DELETE,
            require_protected: false,
            skip_inherit_only: true,
        };
        assert!(
            violations(
                &snapshot_of(
                    false,
                    ADMINISTRATORS,
                    vec![ace(USERS, FILE_APPEND_DATA, false)]
                ),
                &parent,
                None
            )
            .is_empty()
        );
        assert!(
            !violations(
                &snapshot_of(
                    false,
                    ADMINISTRATORS,
                    vec![ace(USERS, FILE_DELETE_CHILD, false)]
                ),
                &parent,
                None
            )
            .is_empty()
        );
    }

    #[test]
    fn variable_paths_must_stay_inside_the_data_dir() {
        let root = Path::new(r"C:\ProgramData\Tarantula\server");
        assert!(is_inside(
            Path::new(r"c:\programdata\tarantula\SERVER\pki"),
            root
        ));
        assert!(is_inside(root, root));
        for outside in [
            r"C:\ProgramData\Tarantula\server2",
            r"C:\ProgramData\Tarantula",
            r"D:\x",
            r"C:\ProgramData\Tarantula\server\..\x",
        ] {
            assert!(!is_inside(Path::new(outside), root), "{outside}");
        }
    }

    /// Contra o Windows de verdade (sem elevar): o dono e o "servico" sao o proprio usuario.
    #[test]
    fn create_restrict_snapshot_and_verify_round_trip_on_real_paths() {
        let me = current_sid().unwrap();
        let base =
            std::env::temp_dir().join(format!("tarantula-winsvc-acl-{}", std::process::id()));
        std::fs::create_dir_all(&base).unwrap();
        let dir = base.join("data");
        // Directory created with owner and DACL already set.
        create_dir(&dir, &me.text(), &me).unwrap();
        verify_owner_and_dacl(&dir, &me).unwrap();
        // An existing inherited file is refused until restricted; afterwards it checks.
        let file = base.join("a.env");
        std::fs::write(&file, b"K=V").unwrap();
        assert!(
            verify_owner_and_dacl(&file, &me).is_err(),
            "inherited DACL must be refused"
        );
        restrict(&file, &me).unwrap();
        verify_owner_and_dacl(&file, &me).unwrap();
        // A service SID that is not the owner/grantee is refused (the account is not the service).
        assert!(verify_owner_and_dacl(&dir, &sid(SERVICE)).is_err());
        std::fs::remove_dir_all(&base).unwrap();
    }

    /// `verify` sem a conferencia do pai (o temporario do usuario nao e dos administradores).
    fn verify_owner_and_dacl(path: &Path, service: &Sid) -> Result<(), Error> {
        let trusted = [sid(SYSTEM), sid(ADMINISTRATORS), service.clone()];
        let rule = Rule {
            trusted: &trusted,
            forbidden: ANY_ACCESS,
            require_protected: true,
            skip_inherit_only: false,
        };
        check(path, &rule, Some(&trusted))
    }

    #[test]
    fn an_existing_directory_with_content_is_refused() {
        let base =
            std::env::temp_dir().join(format!("tarantula-winsvc-pre-{}", std::process::id()));
        std::fs::create_dir_all(&base).unwrap();
        std::fs::write(base.join("x"), b"1").unwrap();
        let reason = check_existing(&base, true).unwrap_err().to_string();
        assert!(reason.contains("not empty"), "{reason}");
        assert!(
            check_existing(&base.join("x"), true).is_err(),
            "a file is not a directory"
        );
        std::fs::remove_dir_all(&base).unwrap();
    }
}
