# Run one evaluation set against the lab through the mcp-builder harness (evaluation.py).
# Lab only. Needs $env:ANTHROPIC_API_KEY set in this shell by the owner; the script never reads or prints it.
# Writes and probes are forced off for the server it starts, so an eval can never change the firewall.
#
#   $env:ANTHROPIC_API_KEY = '...'   # owner, in their own terminal
#   ./scripts/run_eval.ps1 -Set history
#
param(
    [ValidateSet('basic', 'hard', '3', 'access', 'history')] [string] $Set = 'history',
    [string] $Model = 'claude-sonnet-5-5',
    [string] $EvaluationPy = (Join-Path $env:LOCALAPPDATA 'Claude-Data\claude_pzs8sxrjxfjjc\local-agent-mode-sessions\skills-plugin\cf01a15d-de4a-4df0-8601-f81256312e52\ea5a03cc-59f9-40a8-a4bb-c2d2d5602a85\skills\mcp-builder\scripts\evaluation.py')
)
$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $PSScriptRoot
$file = @{ basic = 'opnsense_mcp_eval.xml'; hard = 'opnsense_mcp_eval_hard.xml'; '3' = 'opnsense_mcp_eval_3.xml';
           access = 'opnsense_mcp_eval_access.xml'; history = 'opnsense_mcp_eval_history.xml' }[$Set]
if (-not $env:ANTHROPIC_API_KEY) { throw 'Set $env:ANTHROPIC_API_KEY in this shell first.' }
if (-not (Test-Path $EvaluationPy)) { throw "evaluation.py not found: $EvaluationPy (pass -EvaluationPy)" }
$server = Join-Path $repo '.venv\Scripts\opnsense-mcp.exe'
$report = Join-Path $repo "evals\report_$Set.md"
$env:PYTHONUTF8 = '1'
Push-Location $repo
try {
    uv run --no-project --with-requirements (Join-Path (Split-Path $EvaluationPy) 'requirements.txt') python $EvaluationPy (Join-Path $repo "evals\$file") `
        -t stdio -c $server -m $Model -e "OPNSENSE_ENV_FILE=$(Join-Path $repo '.env')" OPNSENSE_ALLOW_WRITES=false OPNSENSE_ALLOW_PROBES=false -o $report
} finally { Pop-Location }
Write-Host "Report: $report"
