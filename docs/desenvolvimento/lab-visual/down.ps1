<#
.SYNOPSIS
  Remove o laboratório visual: para WEB e SERVER, apaga o contêiner e o volume criados por up.ps1
  (nome com prefixo tarantula-ond01-visual- e rótulo tarantula.lab=ond01-visual) e o estado em .local\lab.
.DESCRIPTION
  Não toca em nenhum outro contêiner, volume ou projeto. Por padrão preserva a compilação
  (.local\lab\target e .local\lab\bin) para a próxima subida ser rápida; use -Purge para apagá-la também.
#>
[CmdletBinding()]
param([switch]$Purge)

$ErrorActionPreference = 'Stop'
$Repo = (Resolve-Path (Join-Path $PSScriptRoot '..\..\..')).Path
$Lab = Join-Path $Repo '.local\lab'
$Prefix = 'tarantula-ond01-visual-'

function Stop-LabProcess([string]$PidFile, [string]$ExpectedName) {
    if (-not (Test-Path $PidFile)) { return }
    $procId = [int](Get-Content $PidFile -Raw)
    $process = Get-Process -Id $procId -ErrorAction SilentlyContinue
    if ($process -and $process.ProcessName -eq $ExpectedName) {
        Stop-Process -Id $procId -Force
        Write-Host "Processo $ExpectedName ($procId) encerrado."
    }
}
Stop-LabProcess (Join-Path $Lab 'run\web.pid') 'php'
Stop-LabProcess (Join-Path $Lab 'run\server.pid') 'tarantula-server'

if (Get-Command podman -ErrorAction SilentlyContinue) {
    & podman info *> $null
    if ($LASTEXITCODE -eq 0) {
        foreach ($name in @(& podman ps -a --filter "name=^${Prefix}" --filter 'label=tarantula.lab=ond01-visual' --format '{{.Names}}')) {
            if ($name.StartsWith($Prefix)) { & podman rm -f $name | Out-Null; Write-Host "Contêiner $name removido." }
        }
        foreach ($name in @(& podman volume ls --filter "name=^${Prefix}" --format '{{.Name}}')) {
            # O volume é criado implicitamente por 'podman run -v'; o prefixo exclusivo basta para identificá-lo.
            if ($name.StartsWith($Prefix)) { & podman volume rm -f $name | Out-Null; Write-Host "Volume $name removido." }
        }
    } else { Write-Warning 'Podman indisponível: contêiner/volume NÃO foram removidos; repita quando a máquina estiver ativa.' }
}

if (Test-Path $Lab) {
    $keep = if ($Purge) { @() } else { @('target', 'bin') }
    Get-ChildItem -LiteralPath $Lab -Force | Where-Object { $keep -notcontains $_.Name } | Remove-Item -Recurse -Force
    Write-Host "Estado removido de $Lab$(if (-not $Purge) { ' (compilação preservada; -Purge a remove)' })."
}
