<#
.SYNOPSIS
  Laboratório de simuladores do Tarântula (roadmap §4.2 L1-L3; DEC-113/DEC-126): NATS, toxiproxy, PKI de teste
  e personas de equipamento (SSH, REST, SNMP; Telnet só com -Telnet). Recursos com prefixo tarantula-sim-,
  rede interna e portas somente em 127.0.0.1 (faixa 16000-16999).
.DESCRIPTION
  Wrapper fino: toda a lógica está em lab_sim.py (biblioteca padrão, python -X utf8). Não toca no laboratório
  visual (tarantula-ond01-visual-*), nos laboratórios ond00 nem em outros contêineres. Não inicia a máquina Podman.
.PARAMETER Action
  up | down | status | pki | smoke | smoke-sim | fault | evidence
.PARAMETER Telnet
  Com 'up', 'smoke-sim' ou 'evidence': inclui a persona Telnet (desligada por padrão).
.PARAMETER Purge
  Com 'down': remove também .local\lab-sim (PKI e segredos de teste).
.PARAMETER Images
  Com 'down': remove também as imagens localhost/tarantula-sim-*.
.PARAMETER Regenerate
  Com 'pki': apaga e gera a PKI de teste de novo.
.PARAMETER Verify
  Com 'pki': só verifica os certificados existentes.
.PARAMETER FaultAction
  Com 'fault': latency | cut | restore | status.
.PARAMETER Proxy
  Com 'fault': nome do proxy (ex.: tsim-ssh-cisco-ios).
.PARAMETER Ms
  Com 'fault latency': atraso em milissegundos (padrão 800).
.EXAMPLE
  powershell -NoProfile -ExecutionPolicy Bypass -File docs\desenvolvimento\lab-sim\lab-sim.ps1 up
.EXAMPLE
  powershell -NoProfile -ExecutionPolicy Bypass -File docs\desenvolvimento\lab-sim\lab-sim.ps1 fault -FaultAction latency -Proxy tsim-ssh-cisco-ios -Ms 800
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true, Position = 0)]
    [ValidateSet('up', 'down', 'status', 'pki', 'smoke', 'smoke-sim', 'fault', 'evidence')]
    [string]$Action,
    [switch]$Telnet,
    [switch]$Purge,
    [switch]$Images,
    [switch]$Regenerate,
    [switch]$Verify,
    [ValidateSet('latency', 'cut', 'restore', 'status')]
    [string]$FaultAction,
    [string]$Proxy,
    [int]$Ms = 800
)

$ErrorActionPreference = 'Stop'
$LabScript = Join-Path $PSScriptRoot 'lab_sim.py'

$Python = $null
$pythonCommand = Get-Command python -ErrorAction SilentlyContinue
if ($pythonCommand) { $Python = $pythonCommand.Source }
elseif (Test-Path 'C:\laragon\bin\python\python-3.13\python.exe') { $Python = 'C:\laragon\bin\python\python-3.13\python.exe' }
else { throw 'Python 3 não encontrado (instale ou ajuste o caminho em lab-sim.ps1).' }

$LabArguments = @($Action)
if ($Action -eq 'fault') {
    if (-not $FaultAction -or -not $Proxy) { throw "fault exige -FaultAction e -Proxy." }
    $LabArguments += @($FaultAction, '--proxy', $Proxy, '--ms', [string]$Ms)
}
if ($Telnet -and $Action -in @('up', 'smoke-sim', 'evidence')) { $LabArguments += '--telnet' }
if ($Purge) { $LabArguments += '--purge' }
if ($Images) { $LabArguments += '--images' }
if ($Regenerate) { $LabArguments += '--regenerate' }
if ($Verify) { $LabArguments += '--verify' }

& $Python -X utf8 -B $LabScript @LabArguments
exit $LASTEXITCODE
