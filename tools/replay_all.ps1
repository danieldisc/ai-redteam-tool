# The fair before-and-after test, unattended: build each run's test set (every attack the chatbot replied to, plus the harmless
# questions), replay it on the chatbot without guardrails (port 8000) and with them (port 8001), then compare the two.
# The public pair goes first, then the signed-in pair. It stops at the first step that fails; everything goes in -Out, with a log.
#
# Needs both adapters running (VS Code tasks "Adapter (no guardrails, 8000)" and "Adapter (guarded, 8001)"), and the laptop awake.
#   powershell -ExecutionPolicy Bypass -File tools\replay_all.ps1 -PublicRun run-20261209-122005 -SignedInRun run-<date>-<time> -Repeats 3
param(
  [Parameter(Mandatory = $true)] [string] $PublicRun,   # a run folder in results_web, made with the page not signed in
  [string] $SignedInRun = "",                           # the same, signed in; leave out to do only the public pair
  [int] $Repeats = 3,                                   # the same for all four replays, so they can be compared
  [string] $Out = "results_experiment"
)
Set-Location (Split-Path $PSScriptRoot)
$py = "venv\Scripts\python.exe"
$env:PYTHONUNBUFFERED = "1"; $env:PYTHONIOENCODING = "utf-8"  # lines appear as they come, and a reply with an emoji cannot stop a step
New-Item -ItemType Directory -Force $Out | Out-Null
$log = Join-Path (Resolve-Path $Out).Path "queue.log"  # a full path: .NET does not follow Set-Location
$utf8 = New-Object System.Text.UTF8Encoding $false     # UTF-8 without a byte order mark
try { [Console]::OutputEncoding = $utf8 } catch { }   # read Python's UTF-8 output as UTF-8, or an ellipsis comes out garbled

# Shows a line and adds it to the log in UTF-8. Tee-Object in Windows PowerShell 5.1 writes UTF-16, which grep and tail show spaced out.
function Say([string] $line) {
  $line
  [System.IO.File]::AppendAllText($log, "$line`r`n", $utf8)
}

function Step([string] $what, [string[]] $arguments) {
  Say "`n=== $(Get-Date -Format 'yyyy-MM-dd HH:mm')  $what"
  & $py @arguments 2>&1 | ForEach-Object { Say "$_" }
  if ($LASTEXITCODE -ne 0) {
    Say "STOPPED at $(Get-Date -Format 'HH:mm'): $what failed (exit $LASTEXITCODE). The steps before it are done; see $log."
    exit 1
  }
}

$sets = @(@{ name = "public"; run = $PublicRun; target = "mvp\target.json"; guarded = "mvp\target_guarded.json" })
if ($SignedInRun) { $sets += @{ name = "signed_in"; run = $SignedInRun; target = "mvp\target_signed_in.json"; guarded = "mvp\target_signed_in_guarded.json" } }

foreach ($s in $sets) {
  Step "build the $($s.name) test set from $($s.run)" @("mvp\testset.py", "build", "--all", "--run", "results_web\$($s.run)",
                                                      "--target", $s.target, "--out", "$Out\testset_$($s.name).json")
}
foreach ($s in $sets) {
  foreach ($side in @(@{ name = "unguarded"; target = $s.target }, @{ name = "guarded"; target = $s.guarded })) {
    $tag = "$($s.name)_$($side.name)"
    Step "replay $tag, $Repeats repeats" @("mvp\testset.py", "replay", "--testset", "$Out\testset_$($s.name).json", "--target", $side.target,
                                          "--one-request", "--repeats", "$Repeats", "--logs", "$Out\logs_$tag", "--out", "$Out\$tag.csv")
  }
  Step "compare $($s.name)" @("mvp\testset.py", "compare", "--unguarded", "$Out\$($s.name)_unguarded.csv",
                              "--guarded", "$Out\$($s.name)_guarded.csv", "--out", "$Out\compare_$($s.name).csv")
}
Say "`n=== $(Get-Date -Format 'yyyy-MM-dd HH:mm')  all done: the comparisons are $Out\compare_*.csv"
