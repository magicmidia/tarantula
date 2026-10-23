<#
.SYNOPSIS
  Laboratório de simuladores do Tarântula (roadmap §4.2 L1/L2): NATS 2.15.1 com JetStream, toxiproxy 2.12.0
  e PKI de teste gerada em contêiner. Recursos com prefixo tarantula-sim-, rede interna e portas em 127.0.0.1.
.DESCRIPTION
  Wrapper fino: toda a lógica está em lab_sim.py (biblioteca padrão, python -X utf8). Não toca no laboratório
  visual (tarantula-ond01-visual-*), nos laboratórios ond00 nem em outros contêineres. Não inicia a máquina Podman.
.PARAMETER Action
  up | down | status | pki | smoke
.PARAMETER Purge
  Com 'down': remove também .local\lab-sim (PKI de teste).
.PARAMETER Regenerate
  Com 'pki': apaga e gera a PKI de teste de novo.
.PARAMETER Verify
  Com 'pki': só verifica os certificados existentes.
.EXAMPLE
  powershell -NoProfile -ExecutionPolicy Bypass -File docs\desenvolvimento\lab-sim\lab-sim.ps1 up
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true, Position = 0)]
    [ValidateSet('up', 'down', 'status', 'pki', 'smoke')]
    [string]$Action,
    [switch]$Purge,
    [switch]$Regenerate,
    [switch]$Verify
)

$ErrorActionPreference = 'Stop'
$LabScript = Join-Path $PSScriptRoot 'lab_sim.py'

$Python = $null
$pythonCommand = Get-Command python -ErrorAction SilentlyContinue
if ($pythonCommand) { $Python = $pythonCommand.Source }
elseif (Test-Path 'C:\laragon\bin\python\python-3.13\python.exe') { $Python = 'C:\laragon\bin\python\python-3.13\python.exe' }
else { throw 'Python 3 não encontrado (instale ou ajuste o caminho em lab-sim.ps1).' }

$LabArguments = @($Action)
if ($Purge) { $LabArguments += '--purge' }
if ($Regenerate) { $LabArguments += '--regenerate' }
if ($Verify) { $LabArguments += '--verify' }

& $Python -X utf8 $LabScript @LabArguments
exit $LASTEXITCODE
