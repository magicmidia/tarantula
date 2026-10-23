<#
.SYNOPSIS
  Sobe o laboratório visual descartável do Tarântula (DEC-099): PostgreSQL 18.6 em contêiner Podman,
  SERVER Rust e WEB Laravel, todos em 127.0.0.1, com dados 100% sintéticos.
.DESCRIPTION
  Idempotente: reaproveita o que já existe e só cria o que falta. Segredos são gerados na primeira
  execução e ficam somente em .local\lab\lab.json (ignorado pelo Git). Nada aqui contém segredo.
  Remova tudo com down.ps1. Detalhes: README.md.
#>
[CmdletBinding()]
param(
    [int]$PgPort = 15433,
    [int]$ServerPort = 18080,
    [int]$WebPort = 18100,
    [switch]$Rebuild,     # recompila SERVER e auxiliar (por padrão reaproveita .local\lab\bin)
    [switch]$BuildWeb,    # roda npm run build em Tarantula-WEB antes de subir a WEB
    [switch]$SkipSeed
)

$ErrorActionPreference = 'Stop'
$Repo = (Resolve-Path (Join-Path $PSScriptRoot '..\..\..')).Path
$Lab = Join-Path $Repo '.local\lab'
$Prefix = 'tarantula-ond01-visual-'
$Container = "${Prefix}postgres"
$Volume = "${Prefix}pgdata"
$Image = 'docker.io/library/postgres:18.6'
$Web = Join-Path $Repo 'Tarantula-WEB'

function Find-Tool([string]$Name, [string[]]$Fallbacks) {
    $cmd = Get-Command $Name -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    foreach ($path in $Fallbacks) { if (Test-Path $path) { return $path } }
    throw "Ferramenta '$Name' não encontrada."
}
function Invoke-Native([string]$File, [string[]]$Arguments, [switch]$AllowFail) {
    & $File @Arguments
    if ($LASTEXITCODE -ne 0 -and -not $AllowFail) { throw "'$File' falhou (código $LASTEXITCODE)." }
}
function Test-PortFree([int]$Port) {
    try {
        $listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, $Port)
        $listener.Start(); $listener.Stop(); return $true
    } catch { return $false }
}
function Test-Http([string]$Url) {
    try {
        $request = [Net.HttpWebRequest]::Create($Url); $request.Proxy = $null; $request.Timeout = 4000
        $response = $request.GetResponse(); $code = [int]$response.StatusCode; $response.Close(); return $code
    } catch [Net.WebException] {
        if ($_.Exception.Response) { return [int]$_.Exception.Response.StatusCode } else { return 0 }
    } catch { return 0 }
}
function Wait-Until([scriptblock]$Condition, [int]$Seconds, [string]$What) {
    for ($i = 0; $i -lt $Seconds; $i++) { if (& $Condition) { return }; Start-Sleep -Seconds 1 }
    throw "Tempo esgotado aguardando: $What."
}
function Use-Env([hashtable]$Vars, [scriptblock]$Block) {
    $previous = @{}
    foreach ($key in $Vars.Keys) { $previous[$key] = [Environment]::GetEnvironmentVariable($key); [Environment]::SetEnvironmentVariable($key, [string]$Vars[$key]) }
    try { & $Block } finally { foreach ($key in $Vars.Keys) { [Environment]::SetEnvironmentVariable($key, $previous[$key]) } }
}
function Get-LiveProcess([string]$PidFile, [string]$ExpectedName) {
    if (-not (Test-Path $PidFile)) { return $null }
    $procId = [int](Get-Content $PidFile -Raw)
    $process = Get-Process -Id $procId -ErrorAction SilentlyContinue
    if ($process -and $process.ProcessName -eq $ExpectedName) { return $process }
    return $null
}

$python = Find-Tool 'python' @('C:\laragon\bin\python\python-3.13\python.exe')
$php = Find-Tool 'php' @('C:\laragon\bin\php\php-8.4-Win32-vs17-x64\php.exe')
$cargo = Find-Tool 'cargo' @("$env:USERPROFILE\.cargo\bin\cargo.exe")
$podman = Find-Tool 'podman' @()
function Py([string[]]$Arguments) { & $python -X utf8 @Arguments; if ($LASTEXITCODE -ne 0) { throw "python falhou (código $LASTEXITCODE)." } }

# --- 0. Pré-requisitos ---------------------------------------------------------------------------
& $podman info *> $null
if ($LASTEXITCODE -ne 0) { throw "Podman indisponível. Inicie a máquina com 'podman machine start' e repita." }
& $podman image exists $Image
if ($LASTEXITCODE -ne 0) { throw "Imagem $Image ausente localmente (o laboratório não baixa nada)." }

New-Item -ItemType Directory -Force -Path (Join-Path $Lab 'bin'), (Join-Path $Lab 'logs'), (Join-Path $Lab 'run'), (Join-Path $Lab 'data'), (Join-Path $Lab 'blocklist') | Out-Null

# --- 1. Estado e segredos (gerados uma vez) ------------------------------------------------------
Push-Location $PSScriptRoot
try { Py @('lablib.py', 'init', '--pg-port', $PgPort, '--server-port', $ServerPort, '--web-port', $WebPort) | Out-Null } finally { Pop-Location }
$State = Get-Content (Join-Path $Lab 'lab.json') -Raw -Encoding UTF8 | ConvertFrom-Json
$PgPort = [int]$State.ports.postgres; $ServerPort = [int]$State.ports.server; $WebPort = [int]$State.ports.web
# Migrações com o dono do schema (sem superusuário/BYPASSRLS, como em produção); lab_owner (superusuário
# do contêiner) só cria papéis e o banco aqui no passo 2.
$OwnerUrl = "postgres://tarantula_owner:$($State.pg.schema_owner_password)@127.0.0.1:${PgPort}/tarantula_lab"
$AppUrl = "postgres://lab_app:$($State.pg.app_password)@127.0.0.1:${PgPort}/tarantula_lab"
# Console de recuperação (DEC-097): login distinto do da API, membro só de tarantula_recovery.
$RecoveryUrl = "postgres://lab_recovery:$($State.pg.recovery_password)@127.0.0.1:${PgPort}/tarantula_lab"

# --- 2. PostgreSQL descartável -------------------------------------------------------------------
$existing = & $podman ps -a --filter "name=^${Container}$" --format '{{.Names}}'
if ($existing) {
    $labelled = & $podman ps -a --filter "name=^${Container}$" --filter 'label=tarantula.lab=ond01-visual' --format '{{.Names}}'
    if (-not $labelled) { throw "O contêiner $Container existe mas não é do laboratório; abortando." }
    $running = & $podman inspect --format '{{.State.Running}}' $Container
    if ($running -ne 'true') { Write-Host "Iniciando $Container ..."; Invoke-Native $podman @('start', $Container) | Out-Null }
} else {
    if (-not (Test-PortFree $PgPort)) { throw "Porta $PgPort já está em uso em 127.0.0.1; use -PgPort (apenas antes da primeira execução)." }
    Write-Host "Criando $Container (127.0.0.1:$PgPort) ..."
    $envFile = Join-Path $Lab 'pg.env'
    Set-Content -Path $envFile -Encoding ascii -Value @(
        'POSTGRES_USER=lab_owner', "POSTGRES_PASSWORD=$($State.pg.owner_password)", 'POSTGRES_DB=tarantula_lab')
    Invoke-Native $podman @('run', '-d', '--pull=never', '--name', $Container, '--label', 'tarantula.lab=ond01-visual',
        '-p', "127.0.0.1:${PgPort}:5432", '-v', "${Volume}:/var/lib/postgresql", '--env-file', $envFile, $Image) | Out-Null
}
Wait-Until { & $podman exec $Container pg_isready -h 127.0.0.1 -p 5432 *> $null; $LASTEXITCODE -eq 0 } 90 'PostgreSQL aceitar conexões'

$roleSql = @"
DO `$`$ BEGIN
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'tarantula_runtime') THEN CREATE ROLE tarantula_runtime NOLOGIN; END IF;
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'tarantula_recovery') THEN CREATE ROLE tarantula_recovery NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS; END IF;
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'tarantula_owner') THEN
    CREATE ROLE tarantula_owner LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
  END IF;
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'lab_app') THEN
    CREATE ROLE lab_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS IN ROLE tarantula_runtime;
  END IF;
END `$`$;
DO `$`$ BEGIN
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'lab_recovery') THEN
    CREATE ROLE lab_recovery LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS IN ROLE tarantula_recovery;
  END IF;
END `$`$;
ALTER ROLE lab_app PASSWORD '$($State.pg.app_password)';
ALTER ROLE lab_recovery PASSWORD '$($State.pg.recovery_password)';
-- O login do console não registra parâmetros de SQL (o candidato D de um material legítimo negado vazaria).
ALTER ROLE lab_recovery SET log_statement = 'none';
ALTER ROLE lab_recovery SET log_parameter_max_length = 0;
ALTER ROLE lab_recovery SET log_parameter_max_length_on_error = 0;
ALTER ROLE tarantula_owner PASSWORD '$($State.pg.schema_owner_password)';
ALTER DATABASE tarantula_lab OWNER TO tarantula_owner;
GRANT CREATE, CONNECT ON DATABASE tarantula_lab TO tarantula_owner;
"@
$roleSql | & $podman exec -i $Container psql -U lab_owner -d tarantula_lab -v ON_ERROR_STOP=1 -q
if ($LASTEXITCODE -ne 0) { throw 'Falha ao preparar os papéis do banco.' }

# --- 3. Binários (SERVER e auxiliar) -------------------------------------------------------------
$Bin = Join-Path $Lab 'bin'
$serverExe = Join-Path $Bin 'tarantula-server.exe'
$helperExe = Join-Path $Bin 'tarantula-lab-helper.exe'
if ($Rebuild -or -not (Test-Path $serverExe) -or -not (Test-Path $helperExe)) {
    if (Get-LiveProcess (Join-Path $Lab 'run\server.pid') 'tarantula-server') { throw 'Pare o SERVER do laboratório (down.ps1) antes de recompilar.' }
    $helperDir = Join-Path $PSScriptRoot 'lab-helper'
    if (-not (Test-Path (Join-Path $helperDir 'Cargo.lock'))) { Copy-Item (Join-Path $Repo 'Cargo.lock') (Join-Path $helperDir 'Cargo.lock') }
    Write-Host 'Compilando SERVER e auxiliar em modo release (primeira vez leva alguns minutos) ...'
    Use-Env @{ CARGO_TARGET_DIR = (Join-Path $Lab 'target') } {
        Push-Location $Repo
        try {
            Invoke-Native $cargo @('build', '--release', '--offline', '-p', 'tarantula-server')
            Invoke-Native $cargo @('build', '--release', '--offline', '--manifest-path', (Join-Path $helperDir 'Cargo.toml'))
        } finally { Pop-Location }
    }
    Copy-Item (Join-Path $Lab 'target\release\tarantula-server.exe') $serverExe -Force
    Copy-Item (Join-Path $Lab 'target\release\tarantula-lab-helper.exe') $helperExe -Force
}

# --- 4. Migrações, lista assinada, primeiro administrador ----------------------------------------
Use-Env @{ TARANTULA_MIGRATION_DATABASE_URL = $OwnerUrl } { Invoke-Native $serverExe @('migrate') }

$blocklist = Join-Path $Lab 'blocklist\blocklist.txt'
if (-not (Test-Path "$blocklist.sig") -or -not $State.blocklist_public_key) {
    $publicKey = (& $helperExe blocklist (Join-Path $Lab 'blocklist')).Trim()
    if ($LASTEXITCODE -ne 0 -or $publicKey -notmatch '^[0-9a-f]{64}$') { throw 'Falha ao gerar a lista assinada.' }
    Push-Location $PSScriptRoot
    try { Py @('lablib.py', 'set-blocklist-key', $publicKey) } finally { Pop-Location }
    $State.blocklist_public_key = $publicKey
}
$admin = $State.users.admin
$serverEnv = @{
    TARANTULA_TOTP_KEY = $State.totp_key
    TARANTULA_PASSWORD_BLOCKLIST_PATH = $blocklist
    TARANTULA_PASSWORD_BLOCKLIST_PUBLIC_KEY = $State.blocklist_public_key
}
$bootstrapEnv = $serverEnv.Clone()
$bootstrapEnv += @{
    LAB_DATABASE_URL = $AppUrl; LAB_ADMIN_USERNAME = $admin.username; LAB_ADMIN_DISPLAY_NAME = $admin.display_name
    LAB_ADMIN_PASSWORD = $admin.password; LAB_ADMIN_TOTP_BASE32 = $admin.totp_base32
    # O material de recuperação sintético do primeiro administrador é gravado aqui (nunca impresso).
    LAB_RECOVERY_MATERIAL_FILE = (Join-Path $Lab 'recovery-material.txt')
}
Use-Env $bootstrapEnv { Invoke-Native $helperExe @('bootstrap-admin') }

# --- 5. SERVER -----------------------------------------------------------------------------------
$serverPidFile = Join-Path $Lab 'run\server.pid'
if (-not (Get-LiveProcess $serverPidFile 'tarantula-server')) {
    if (-not (Test-PortFree $ServerPort)) { throw "Porta $ServerPort já está em uso em 127.0.0.1." }
    Write-Host "Iniciando SERVER em 127.0.0.1:$ServerPort ..."
    $serverEnv += @{ TARANTULA_DATABASE_URL = $AppUrl; TARANTULA_SERVER_BIND = "127.0.0.1:$ServerPort" }
    Use-Env $serverEnv {
        $p = Start-Process -FilePath $serverExe -ArgumentList 'serve' -WorkingDirectory $Lab -WindowStyle Hidden -PassThru `
            -RedirectStandardOutput (Join-Path $Lab 'logs\server.out.log') -RedirectStandardError (Join-Path $Lab 'logs\server.err.log')
        Set-Content -Path $serverPidFile -Value $p.Id -Encoding ascii
    }
}
Wait-Until { (Test-Http "http://127.0.0.1:$ServerPort/healthz/ready") -eq 200 } 60 'SERVER pronto (/healthz/ready)'

# --- 6. Seed sintético ---------------------------------------------------------------------------
if (-not $SkipSeed) {
    Push-Location $PSScriptRoot
    try { Py @('seed.py') } finally { Pop-Location }
}

# --- 7. WEB --------------------------------------------------------------------------------------
if ($BuildWeb -or -not (Test-Path (Join-Path $Web 'public\build\manifest.json'))) {
    Write-Host 'Compilando assets da WEB (npm run build) ...'
    Push-Location $Web
    try { Invoke-Native (Find-Tool 'npm.cmd' @('C:\laragon\bin\nodejs\node-v24.15.0-win-x64\npm.cmd')) @('run', 'build') } finally { Pop-Location }
}
$webSqlite = Join-Path $Lab 'data\web.sqlite'
if (-not (Test-Path $webSqlite)) { New-Item -ItemType File -Path $webSqlite | Out-Null }
# Variáveis de ambiente prevalecem sobre Tarantula-WEB\.env: o .env do produto não é lido nem alterado.
$webEnv = @{
    APP_NAME = 'Tarantula'; APP_ENV = 'local'; APP_DEBUG = 'false'; APP_KEY = $State.app_key
    APP_URL = "http://127.0.0.1:$WebPort"; TARANTULA_SERVER_URL = "http://127.0.0.1:$ServerPort"
    DB_CONNECTION = 'sqlite'; DB_DATABASE = $webSqlite; SESSION_DRIVER = 'database'; CACHE_STORE = 'database'
    QUEUE_CONNECTION = 'sync'; LOG_CHANNEL = 'stderr'; LOG_LEVEL = 'warning'
    # DEC-102: 15 min de inatividade e 8 h absolutas, como em produção (a sessão é cifrada pelo padrão da WEB).
    SESSION_LIFETIME = '15'; SESSION_ABSOLUTE_LIFETIME = '480'
}
Use-Env $webEnv {
    Push-Location $Web
    try { Invoke-Native $php @('artisan', 'migrate', '--force', '--no-interaction') | Out-Null } finally { Pop-Location }
}
$webPidFile = Join-Path $Lab 'run\web.pid'
if (-not (Get-LiveProcess $webPidFile 'php')) {
    if (-not (Test-PortFree $WebPort)) { throw "Porta $WebPort já está em uso em 127.0.0.1." }
    Write-Host "Iniciando WEB em 127.0.0.1:$WebPort ..."
    $public = Join-Path $Web 'public'
    $router = Join-Path $Web 'vendor\laravel\framework\src\Illuminate\Foundation\resources\server.php'
    Use-Env $webEnv {
        $p = Start-Process -FilePath $php -ArgumentList @('-S', "127.0.0.1:$WebPort", '-t', "`"$public`"", "`"$router`"") `
            -WorkingDirectory $public -WindowStyle Hidden -PassThru `
            -RedirectStandardOutput (Join-Path $Lab 'logs\web.out.log') -RedirectStandardError (Join-Path $Lab 'logs\web.err.log')
        Set-Content -Path $webPidFile -Value $p.Id -Encoding ascii
    }
}
Wait-Until { (Test-Http "http://127.0.0.1:$WebPort/login") -eq 200 } 30 'WEB responder em /login'

# --- 8. Atalhos em .local\lab --------------------------------------------------------------------
foreach ($tool in 'totp', 'auth-state') {
    Set-Content -Path (Join-Path $Lab "$tool.cmd") -Encoding OEM -Value @(
        '@echo off', 'cd /d "%~dp0..\..\docs\desenvolvimento\lab-visual"', "`"$python`" -X utf8 $tool.py %*")
}

Write-Host ''
Write-Host 'Laboratório visual pronto (dados sintéticos, somente loopback):'
Write-Host "  WEB     http://127.0.0.1:$WebPort"
Write-Host "  SERVER  http://127.0.0.1:$ServerPort"
Write-Host "  PostgreSQL 127.0.0.1:$PgPort (contêiner $Container)"
Write-Host "  Material de recuperação sintético: $Lab\recovery-material.txt  |  console: TARANTULA_RECOVERY_DATABASE_URL (login lab_recovery, senha em lab.json)"
Write-Host "  Segredos e usuários: $Lab\lab.json  |  TOTP: $Lab\totp.cmd <admin|orgadmin|operador|leitor>"
Write-Host "  storageState Playwright: $Lab\auth-state.cmd  ->  $Lab\auth\<papel>.json"
