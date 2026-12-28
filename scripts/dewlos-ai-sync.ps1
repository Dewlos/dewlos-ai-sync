#requires -Version 5.1
<#
.SYNOPSIS
  Unified Dewlos command-line entrypoint.
.DESCRIPTION
  Supports:
    dewlos sync [options]   - Run full Dewlos Universal Sync reconciliation.
    dewlos status [options] - Read-only comparison across V:, GitHub, and Google Drive.
    dewlos auth [options]   - Incrementally authorize two-way Google Drive sync.
    dewlos help             - Display usage help.
#>
[CmdletBinding()]
param(
  [Parameter(Position = 0)]
  [string]$Command = 'help',

  [Parameter(ValueFromRemainingArguments = $true)]
  [object[]]$RemainingArgs = @(),

  [switch]$UpdateLedgers,
  [switch]$Log,
  [switch]$Init
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$syncScript = Join-Path $PSScriptRoot 'dewlos-sync.ps1'

# Mirror dewlos-sync.ps1 parameter defaults so its Drive auth/upload helpers can
# be reused verbatim by the ledger path (they resolve these script-scope names).
$DriveApiBaseUri = 'https://www.googleapis.com/drive/v3'
$DriveUploadBaseUri = 'https://www.googleapis.com/upload/drive/v3'
$TokenEndpoint = 'https://oauth2.googleapis.com/token'
$DriveInboxFolderId = '1Si_8ghnyWgquiuM4o2-1diAffMUhsmTB'
$script:DriveWriteScopes = @(
  'https://www.googleapis.com/auth/drive',
  'https://www.googleapis.com/auth/drive.file'
)

# Reuse the sync script's Drive helpers verbatim: dot-source only their function
# definitions (never its main execution body) into this script's scope.
$script:DewlosDriveHelpersImported = $false
try {
  if (Test-Path -LiteralPath $syncScript -PathType Leaf) {
    $syncAst = [System.Management.Automation.Language.Parser]::ParseFile(
      $syncScript, [ref]$null, [ref]$null)
    $helperTexts = @()
    foreach ($helperName in @(
      'Get-DewlosAppDataRoot',
      'Protect-SyncLogText',
      'Unprotect-DpapiString',
      'Get-HttpStatusCode',
      'Resolve-DriveAuth',
      'Invoke-DriveApiGet',
      'Invoke-DriveApiExport',
      'Invoke-DriveApiUpdateMarkdown'
    )) {
      $helperFn = $syncAst.Find({
        param($node)
        $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
          $node.Name -eq $helperName
      }, $true)
      if (-not $helperFn) { throw "Missing Drive helper: $helperName" }
      $helperTexts += $helperFn.Extent.Text
    }
    . ([scriptblock]::Create(($helperTexts -join "`n")))
    $script:DewlosDriveHelpersImported = $true
  }
} catch {
  $script:DewlosDriveHelpersImported = $false
}

# Ledger reconciliation is deliberately separate from full repository sync.
# No existing sync, status, or auth behavior is changed by these helpers.
function Get-DewlosLedgerHash {
  param([string]$Path)

  if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
    return 'MISSING'
  }

  return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash
}

function Get-DewlosSha256Hex {
  param([byte[]]$Bytes)

  if ($null -eq $Bytes) { return $null }
  $provider = [System.Security.Cryptography.SHA256]::Create()
  try {
    return [System.BitConverter]::ToString(
      $provider.ComputeHash($Bytes)
    ).Replace('-', '').ToLowerInvariant()
  } finally {
    $provider.Dispose()
  }
}

function Get-DewlosLedgerRepository {
  param(
    [string]$WorkspaceRoot,
    [string]$TargetRepo
  )

  if ([string]::IsNullOrWhiteSpace($TargetRepo)) {
    return $null
  }

  $name = ($TargetRepo -replace '\\', '/').Trim('/')
  if ($name -notmatch '^Dewlos/[A-Za-z0-9_.-]+$') {
    return $null
  }

  $leaf = ($name -split '/')[-1]
  $candidates = [System.Collections.Generic.List[string]]::new()
  $exact = Join-Path $WorkspaceRoot $leaf
  if (Test-Path -LiteralPath (Join-Path $exact '.git')) {
    $candidates.Add($exact)
  }

  foreach ($dir in @(Get-ChildItem -LiteralPath $WorkspaceRoot -Directory -ErrorAction SilentlyContinue)) {
    if ($dir.Name -eq $leaf) { continue }
    if ($dir.Name -notlike 'dewlos-*') { continue }
    if (-not (Test-Path -LiteralPath (Join-Path $dir.FullName '.git'))) { continue }
    $candidates.Add($dir.FullName)
  }

  $fallback = $null
  foreach ($path in $candidates) {
    $remote = & git -C $path remote get-url origin 2>$null
    if ($LASTEXITCODE -ne 0) { continue }
    $remoteName = ([string]$remote -replace '\.git$', '').TrimEnd('/')
    if ($remoteName -notmatch 'github\.com[:/]Dewlos/([^/]+)$') { continue }
    if ($matches[1] -cne $leaf) { continue }
    if (-not $fallback) { $fallback = $path }
    $branch = [string](& git -C $path branch --show-current 2>$null)
    if ($branch -ceq 'main') { return $path }
  }

  return $fallback
}

function Test-DewlosLedgerTargetPath {
  param([string]$TargetPath)

  if ([string]::IsNullOrWhiteSpace($TargetPath)) {
    return $false
  }

  $normalized = $TargetPath.Replace('\', '/')
  if ($normalized.StartsWith('/') -or $normalized -match '^[A-Za-z]:' -or
      $normalized -match '(^|/)\.\.?(/|$)' -or
      $normalized -match '//') {
    return $false
  }

  return $true
}

function Get-DewlosLedgerGitProof {
  param(
    [string]$RepositoryPath,
    [string]$TargetPath,
    [byte[]]$DriveBytes,
    [string]$DriveSha256
  )

  $result = [ordered]@{
    target_branch = $null
    repo_head_sha = $null
    remote_tracking_ref = $null
    git_blob_sha = $null
    blob_match = $false
    inclusion_status = 'MISSING_IN_GIT'
    verification_level = 'UNVERIFIED_OR_MISSING'
    disposition = 'PENDING_APPROVAL_OR_DRAFT'
    governing_gate_note = 'Target has not been verified against committed Git content.'
    events = @()
  }

  if (-not $RepositoryPath) {
    $result.inclusion_status = 'NO_REPO'
    $result.disposition = 'REPO_NOT_IN_DEVROOT'
    $result.governing_gate_note = 'No matching authenticated local repository was found.'
    return $result
  }

  if (-not (Test-DewlosLedgerTargetPath $TargetPath)) {
    $result.inclusion_status = 'UNMAPPED'
    $result.disposition = 'NEEDS_TARGET_MAP'
    $result.governing_gate_note = 'Target path is missing or unsafe.'
    return $result
  }

  $result.target_branch = (& git -C $RepositoryPath branch --show-current 2>$null |
    Select-Object -First 1)
  $result.repo_head_sha = (& git -C $RepositoryPath rev-parse HEAD 2>$null |
    Select-Object -First 1)

  $tracking = & git -C $RepositoryPath rev-parse --abbrev-ref '@{upstream}' 2>$null
  if ($LASTEXITCODE -eq 0) {
    $result.remote_tracking_ref = [string]$tracking
  }

  $gitPath = $TargetPath.Replace('\', '/')
  $tree = & git -C $RepositoryPath ls-tree -r HEAD -- $gitPath 2>$null
  if ($LASTEXITCODE -ne 0) {
    throw "Unable to inspect committed Git tree: $RepositoryPath"
  }

  foreach ($entry in @($tree)) {
    if ([string]$entry -match '^100[0-7]{3} blob ([0-9a-f]{40,64})\t(.+)$' -and
        $matches[2] -ceq $gitPath) {
      $result.git_blob_sha = $matches[1]
      break
    }
  }

  if (-not $result.git_blob_sha) {
    $result.governing_gate_note = 'Target is absent from HEAD; staged and uncommitted files do not establish inclusion.'
    return $result
  }

  $objectType = & git -C $RepositoryPath cat-file -t $result.git_blob_sha 2>$null
  if ($LASTEXITCODE -ne 0 -or [string]$objectType -cne 'blob') {
    throw "Git blob verification failed: $gitPath"
  }

  if ($null -eq $DriveBytes) {
    $result.inclusion_status = 'UNMAPPED'
    $result.disposition = 'NEEDS_TARGET_MAP'
    $result.governing_gate_note = 'Drive content unavailable; Git inclusion cannot be classified.'
    return $result
  }

  $driveShaProvider = [System.Security.Cryptography.SHA256]::Create()
  try {
    $actualDriveHash = [System.BitConverter]::ToString(
      $driveShaProvider.ComputeHash($DriveBytes)
    ).Replace('-', '').ToLowerInvariant()
  } finally {
    $driveShaProvider.Dispose()
  }

  if ($DriveSha256 -and $actualDriveHash -cne $DriveSha256.ToLowerInvariant()) {
    throw "Drive SHA-256 mismatch for $gitPath"
  }

  # Byte-for-byte comparison of working-tree bytes against the committed blob is
  # not authoritative under core.autocrlf / eol normalization; Git's own status
  # comparison is, so classify modification the way Git does.
  $statusLines = @(& git -C $RepositoryPath status --porcelain -- $gitPath 2>$null)
  if ($LASTEXITCODE -ne 0) {
    throw "Git status verification failed: $gitPath"
  }

  $result.blob_match = (@($statusLines).Count -eq 0)
  $result.verification_level = 'LOCAL_GIT_BLOB_VERIFIED'
  $result.events = @(Get-DewlosLedgerEvents -RepositoryPath $RepositoryPath -TargetPath $gitPath)
  if ($result.blob_match) {
    $result.inclusion_status = 'IN_GIT_EXACT'
    $result.disposition = 'VERIFIED_PRESENT'
    $result.governing_gate_note = 'Git confirms the committed blob is present without uncommitted modification.'
  } else {
    $result.inclusion_status = 'IN_GIT_MODIFIED'
    $result.disposition = 'DIFF_REQUIRES_REVIEW'
    $result.governing_gate_note = 'Git reports uncommitted modification; review required.'
  }

  return $result
}

function Read-DewlosTargetMap {
  param([string]$Path)

  if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
    return @()
  }

  # ReadAllText honors/strips a UTF-8 BOM on both PowerShell 5.1 and 7;
  # the explicit TrimStart guards against a BOM surviving into the payload.
  $raw = [System.IO.File]::ReadAllText($Path)
  $raw = $raw.TrimStart([char]0xFEFF)
  $trimmed = $raw.Trim()
  if ([string]::IsNullOrEmpty($trimmed)) {
    throw 'drive-target-map.json must contain a JSON array.'
  }
  # '[]' is a valid empty mapping; PowerShell 5.1's ConvertFrom-Json returns
  # nothing for it, so short-circuit before parsing. Single-element arrays are
  # also unwrapped by 5.1, so accept any top-level '[' payload as an array.
  if ($trimmed -eq '[]') {
    return @()
  }
  if (-not $trimmed.StartsWith('[')) {
    throw 'drive-target-map.json must contain a JSON array.'
  }
  $document = @(ConvertFrom-Json -InputObject $raw)

  $seen = [System.Collections.Generic.HashSet[string]]::new(
    [System.StringComparer]::OrdinalIgnoreCase
  )

  foreach ($entry in $document) {
    foreach ($field in @(
      'drive_relative_path',
      'target_repo',
      'target_path',
      'artifact_class'
    )) {
      if ([string]::IsNullOrWhiteSpace([string]$entry.$field)) {
        throw "Invalid target mapping: missing $field."
      }
    }

    if (-not (Test-DewlosLedgerTargetPath $entry.drive_relative_path) -or
        -not (Test-DewlosLedgerTargetPath $entry.target_path)) {
      throw 'Invalid target mapping: unsafe relative path.'
    }

    if ([string]$entry.target_repo -notmatch '^Dewlos/[A-Za-z0-9_.-]+$') {
      throw 'Invalid target mapping: unsupported repository identity.'
    }

    if ([string]$entry.artifact_class -cnotin @(
      'draft', 'reference', 'code', 'test', 'config'
    )) {
      throw 'Invalid target mapping: unsupported artifact class.'
    }

    $key = [string]$entry.drive_relative_path
    if (-not $seen.Add($key)) {
      throw "Duplicate Drive target mapping: $key"
    }
  }

  return @($document)
}

function Get-DewlosLedgerRows {
  param(
    [array]$Mappings,
    [string]$DriveRoot,
    [string]$WorkspaceRoot,
    [object]$DriveApi = $null
  )

  $rows = [System.Collections.Generic.List[object]]::new()
  $utc = [datetime]::UtcNow.ToString('o')

  foreach ($entry in $Mappings) {
    $relative = [string]$entry.drive_relative_path
    $bytes = $null
    $modified = $null
    $hash = $null
    $transport = 'drive_unavailable'
    $statusOverride = $null
    $dispositionOverride = $null
    $verificationOverride = $null
    $noteOverride = $null

    try {
      $path = $null
      if ($DriveRoot) {
        $path = Join-Path $DriveRoot ($relative.Replace('/', '\'))
      }

      if ($path -and (Test-Path -LiteralPath $path -PathType Leaf)) {
        $bytes = [IO.File]::ReadAllBytes($path)
        $modified = (Get-Item -LiteralPath $path).LastWriteTimeUtc.ToString('o')
        $hash = Get-DewlosSha256Hex -Bytes $bytes
        $transport = 'drive_media'
      } elseif ($DriveApi) {
        $driveFile = Resolve-DewlosDriveLedgerPath `
          -Headers $DriveApi.Headers -RelativePath $relative
        if ($driveFile) {
          $modified = [string]$driveFile.modifiedTime
          $content = Get-DewlosDriveLedgerContentBytes `
            -Headers $DriveApi.Headers `
            -FileId ([string]$driveFile.id) `
            -FileMimeType ([string]$driveFile.mimeType)
          $bytes = $content.Bytes
          $transport = [string]$content.Transport
          if ($bytes) { $hash = Get-DewlosSha256Hex -Bytes $bytes }
          if ($transport -eq 'drive_export_text_plain') {
            $statusOverride = 'DRIVE_DOC_EXPORT_FALLBACK'
            $dispositionOverride = 'HASHED_FROM_DRIVE_EXPORT'
            $verificationOverride = 'DRIVE_EXPORT_TEXT_PLAIN'
            $noteOverride = 'Native Google Workspace document; hash derived from the Drive text/plain export.'
          } elseif (-not $bytes) {
            $statusOverride = 'UNHASHED_DRIVE_DOC'
            $dispositionOverride = 'DRIVE_CONTENT_UNAVAILABLE'
            $verificationOverride = 'UNVERIFIED_DRIVE_DOC'
            $noteOverride = ('Drive content unavailable for hashing. ' +
              [string]$content.Note).Trim()
          }
        } else {
          $statusOverride = 'UNMAPPED'
          $dispositionOverride = 'NEEDS_TARGET_MAP'
          $verificationOverride = 'UNVERIFIED_OR_MISSING'
          $noteOverride = 'Drive path not found for this mapping.'
        }
      }
    } catch {
      $bytes = $null
      $hash = $null
      $statusOverride = 'DRIVE_FETCH_FAILED'
      $dispositionOverride = 'DRIVE_CONTENT_UNAVAILABLE'
      $verificationOverride = 'UNVERIFIED_DRIVE_DOC'
      $noteOverride = 'Row capture failed: ' + (Protect-SyncLogText $_.Exception.Message)
    }

    $repository = Get-DewlosLedgerRepository `
      -WorkspaceRoot $WorkspaceRoot `
      -TargetRepo ([string]$entry.target_repo)

    try {
      $proof = Get-DewlosLedgerGitProof `
        -RepositoryPath $repository `
        -TargetPath ([string]$entry.target_path) `
        -DriveBytes $bytes `
        -DriveSha256 $hash
    } catch {
      $proof = [ordered]@{
        inclusion_status = 'GIT_PROOF_FAILED'
        verification_level = 'UNVERIFIED_OR_MISSING'
        disposition = 'GIT_PROOF_ERROR'
        governing_gate_note = 'Git proof failed: ' + (Protect-SyncLogText $_.Exception.Message)
        target_branch = $null
        repo_head_sha = $null
        remote_tracking_ref = $null
        git_blob_sha = $null
        blob_match = $false
        events = @()
      }
    }

    $rows.Add([ordered]@{
      drive_relative_path = $relative
      drive_sha256 = $hash
      drive_modified_utc = $modified
      drive_revision_id = $null
      content_transport = $transport
      target_repo = [string]$entry.target_repo
      target_path = [string]$entry.target_path
      artifact_class = [string]$entry.artifact_class
      inclusion_status = $(if ($statusOverride) { $statusOverride } else { $proof.inclusion_status })
      target_branch = $proof.target_branch
      pr_number = $null
      merged_commit_sha = $null
      repo_head_sha = $proof.repo_head_sha
      remote_tracking_ref = $proof.remote_tracking_ref
      git_blob_sha = $proof.git_blob_sha
      blob_match = $proof.blob_match
      generated_utc = $utc
      authoritative_source = 'github'
      verification_level = $(if ($verificationOverride) { $verificationOverride } else { $proof.verification_level })
      supersedes = $null
      disposition = $(if ($dispositionOverride) { $dispositionOverride } else { $proof.disposition })
      governing_gate_note = $(if ($noteOverride) { $noteOverride } else { $proof.governing_gate_note })
      events = @($proof.events)
    })
  }

  return @($rows.ToArray())
}

function ConvertTo-DewlosLedgerArtifacts {
  param(
    [array]$Rows,
    [string]$GeneratedUtc = [datetime]::UtcNow.ToString('o')
  )

  $ledger = [ordered]@{
    schema_version = 1
    generated_utc = $GeneratedUtc
    authoritative_source = 'github'
    item_count = $Rows.Count
    items = @($Rows)
  }

  $artifacts = [ordered]@{
    'inclusion-ledger.json' = (
      ConvertTo-Json -InputObject $ledger -Depth 30
    ) + "`n"
  }

  foreach ($agent in @(
    'gemini-desktop',
    'vscode-copilot',
    'm365-copilot'
  )) {
    $lines = [System.Collections.Generic.List[string]]::new()
    $lines.Add("# $agent inclusion ledger")
    $lines.Add('')
    $lines.Add("- Generated UTC: $GeneratedUtc")
    $lines.Add("- Authority: github")
    $lines.Add("- Total items: $($Rows.Count)")
    $lines.Add('')

    foreach ($row in $Rows) {
      $lines.Add("## $($row.drive_relative_path)")
      $lines.Add('')
      $lines.Add('```json')
      $lines.Add((ConvertTo-Json -InputObject $row -Depth 30))
      $lines.Add('```')
      $lines.Add('')
    }

    $artifacts["activity\$agent.md"] = (
      $lines -join "`n"
    ) + "`n"
  }

  return $artifacts
}

function Get-DewlosLedgerEvents {
  param(
    [string]$RepositoryPath,
    [string]$TargetPath
  )

  if (-not $RepositoryPath -or
      -not (Test-DewlosLedgerTargetPath $TargetPath)) {
    return @()
  }

  $raw = @(& git -C $RepositoryPath log --follow --summary `
      '--format=COMMIT:%H%x09%an%x09%aI' -- $TargetPath 2>$null)

  if ($LASTEXITCODE -ne 0) {
    throw "Unable to inspect Git history for $TargetPath"
  }

  $events = [System.Collections.Generic.List[object]]::new()
  $commit = ''
  $actor = ''
  $utc = ''

  foreach ($line in $raw) {
    if ($line -match '^COMMIT:([0-9a-f]+)\t([^\t]*)\t(.+)$') {
      $commit = $matches[1]
      $actor = $matches[2]
      $utc = ([datetimeoffset]::Parse($matches[3])).UtcDateTime.ToString('o')
    } elseif ($line -match '^\s*(create|rename) mode \d+ (.+)$') {
      $kind = $matches[1]
      $detail = $matches[2]
      $from = $null
      $to = $detail

      if ($kind -eq 'rename' -and $detail -match '^(.+) => (.+) \(\d+%\)$') {
        $from = $matches[1]
        $to = $matches[2]
      }

      $events.Add([ordered]@{
        event = if ($kind -eq 'rename') { 'MOVED' } else { 'ADDED' }
        from_path = $from
        target_path = $to
        actor = $actor
        utc = $utc
        commit_sha = $commit
      })
    }
  }

  return @($events.ToArray())
}

function Show-DewlosUsage {
  Write-Output 'Usage: dewlos <command> [options]'
  Write-Output ''
  Write-Output 'Commands:'
  Write-Output '  sync [options]    Reconcile V:\Projects\Dev, GitHub, Google Drive, and ledger.'
  Write-Output '  status [options]  Read-only status comparison (-CheckOnly).'
  Write-Output '  auth [options]    Incrementally upgrade Drive OAuth for two-way sync.'
  Write-Output '  --update -ledgers Reconcile inclusion ledger (read-only unless -Apply).'
  Write-Output '  -log              Append AI activity entry and update ledger (requires -Agent, -Repo, -Done, -Verified, -Blocked, -Next).'
  Write-Output '  help              Show this help text.'
  Write-Output ''
  Write-Output 'Common sync options:'
  Write-Output '  -Project <name>   Limit reconciliation to a single project.'
  Write-Output '  -AutoCommit       Stage and commit clean authorized feature-branch edits.'
  Write-Output '  -PreparePRs       Open Draft PRs for eligible pushed feature branches.'
  Write-Output '  -MergeApproved    Squash-merge open ready PRs with passing CI checks.'
  Write-Output '  -SkipPRs          Skip PR creation even for newly pushed branches.'
  Write-Output '  -NoLedgerUpdate   Skip updating .coordination/activity/gemini-desktop.md.'
  Write-Output '  Scoped automation defaults ON (AGENTS.md): automated fetch/pull/commit/push,'
  Write-Output '  ledger Apply, and standard PR merges run without per-action approval for'
  Write-Output '  VS Code Copilot, M365 Copilot Desktop, and Gemini Desktop / Drive workflows.'
  Write-Output '  Force-push, deletion, history rewrite, paid APIs, and releases still need approval.'
  Write-Output '  -CheckOnly        Read-only comparison without mutating repos, docs, or ledger.'
}

function Invoke-SyncScript {
  param(
    [Parameter(Mandatory)]
    [string]$ScriptPath,
    [object[]]$PassArgs = @()
  )
  if (-not (Test-Path -LiteralPath $ScriptPath -PathType Leaf)) {
    throw "Required script not found: $ScriptPath"
  }

  $namedParams = @{}
  $positionalArgs = [System.Collections.Generic.List[object]]::new()
  $i = 0
  while ($i -lt $PassArgs.Count) {
    $item = $PassArgs[$i]
    if ($item -is [string] -and $item.StartsWith('-')) {
      $paramName = $item.TrimStart('-')
      if ($paramName -in @('AutoCommit', 'PreparePRs', 'MergeApproved', 'SkipPRs', 'NoLedgerUpdate', 'CheckOnly', 'SkipDrive', 'SkipGit', 'SkipInbox', 'Verbose', 'Debug')) {
        $namedParams[$paramName] = $true
        $i++
      } elseif (($i + 1) -lt $PassArgs.Count) {
        $namedParams[$paramName] = $PassArgs[$i + 1]
        $i += 2
      } else {
        $namedParams[$paramName] = $true
        $i++
      }
    } else {
      $positionalArgs.Add($item)
      $i++
    }
  }

  if ($positionalArgs.Count -gt 0) {
    & $ScriptPath @namedParams @positionalArgs
  } else {
    & $ScriptPath @namedParams
  }

  if ($null -ne $LASTEXITCODE) {
    exit $LASTEXITCODE
  }
}

$cmdNormalized = if ([string]::IsNullOrWhiteSpace($Command)) { 'help' } else { $Command.Trim().ToLowerInvariant() }

function Get-DewlosDriveLedgerAuth {
  if (-not $script:DewlosDriveHelpersImported) {
    throw "Drive helpers unavailable from sync script: $syncScript"
  }
  $cache = Join-Path (Get-DewlosAppDataRoot) 'GeminiDrivePublisher\oauth-dpapi.json'
  return Resolve-DriveAuth -CachePath $cache
}

function Resolve-DewlosDriveChild {
  param(
    [hashtable]$Headers,
    [string]$ParentFolderId,
    [string]$Name,
    [switch]$FoldersOnly
  )

  $safeName = "'" + ($Name -replace "'", "\'") + "'"
  $mimeTypeClause = if ($FoldersOnly) {
    "mimeType = 'application/vnd.google-apps.folder'"
  } else {
    "mimeType != 'application/vnd.google-apps.folder'"
  }
  $q = "name = $safeName and '$ParentFolderId' in parents and trashed = false and $mimeTypeClause"
  $listUri = "$DriveApiBaseUri/files?q=" + [uri]::EscapeDataString($q) +
    '&fields=' + [uri]::EscapeDataString('files(id,name,mimeType,modifiedTime)') +
    '&pageSize=10&supportsAllDrives=true'
  $resp = Invoke-DriveApiGet -Uri $listUri -Headers $Headers
  if ($null -ne $resp -and $null -ne $resp.PSObject.Properties['files'] -and $resp.files) {
    return @($resp.files)[0]
  }
  return $null
}

function Resolve-DewlosDriveLedgerPath {
  param(
    [hashtable]$Headers,
    [string]$RelativePath
  )

  $segments = @($RelativePath.Replace('\', '/') -split '/' |
    Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
  if ($segments.Count -eq 0) { return $null }

  $parent = Resolve-DewlosDriveParentFolderId `
    -Headers $Headers -CandidateId $DriveInboxFolderId
  for ($i = 0; $i -lt $segments.Count; $i++) {
    $isLast = ($i -eq $segments.Count - 1)
    $child = Resolve-DewlosDriveChild `
      -Headers $Headers `
      -ParentFolderId $parent `
      -Name $segments[$i] `
      -FoldersOnly:(-not $isLast)
    if (-not $child) { return $null }
    if (-not $isLast) { $parent = [string]$child.id }
  }
  return $child
}

function Get-DewlosDriveFileBytes {
  param(
    [hashtable]$Headers,
    [string]$FileId
  )

  $uri = "$DriveApiBaseUri/files/" + [uri]::EscapeDataString($FileId) +
    '?alt=media'
  $resp = Invoke-WebRequest -Uri $uri -Headers $Headers -Method Get -UseBasicParsing
  if ($null -ne $resp.RawContentStream) {
    return $resp.RawContentStream.ToArray()
  }
  return [System.Text.Encoding]::UTF8.GetBytes([string]$resp.Content)
}

function Get-DewlosDriveLedgerContentBytes {
  param(
    [hashtable]$Headers,
    [string]$FileId,
    [string]$FileMimeType
  )

  $result = [ordered]@{
    Bytes     = $null
    Transport = 'drive_unavailable'
    Note      = ''
  }

  $isWorkspaceDoc = ($FileMimeType -like 'application/vnd.google-apps.*' -and
    $FileMimeType -ne 'application/vnd.google-apps.folder')
  if ($isWorkspaceDoc) {
    try {
      $exported = Invoke-DriveApiExport -FileId $FileId -Headers $Headers
      if (-not [string]::IsNullOrEmpty($exported)) {
        $result.Bytes = [System.Text.UTF8Encoding]::new($false).GetBytes($exported)
        $result.Transport = 'drive_export_text_plain'
        return $result
      }
      $result.Note = 'Drive export returned empty content.'
    } catch {
      $result.Note = 'Drive export failed: ' + (Protect-SyncLogText $_.Exception.Message)
    }
  }

  try {
    $result.Bytes = Get-DewlosDriveFileBytes -Headers $Headers -FileId $FileId
    $result.Transport = 'drive_media'
  } catch {
    $result.Note = (($result.Note + ' ') + 'Drive media fetch failed: ' +
      (Protect-SyncLogText $_.Exception.Message)).Trim()
    $result.Bytes = $null
    $result.Transport = 'drive_unavailable'
  }
  return $result
}

function Resolve-DewlosDriveParentFolderId {
  param(
    [hashtable]$Headers,
    [string]$CandidateId
  )

  $metaUri = "$DriveApiBaseUri/files/" + [uri]::EscapeDataString($CandidateId) +
    '?fields=' + [uri]::EscapeDataString('id,name,mimeType,shortcutDetails') +
    '&supportsAllDrives=true'
  $meta = $null
  try {
    $meta = Invoke-DriveApiGet -Uri $metaUri -Headers $Headers
  } catch {
    $status = Get-HttpStatusCode $_
    throw "BLOCKED: Unable to read Drive parent metadata for '$CandidateId' (HTTP $status). A drive.file-only token cannot read folders it did not create; reauthorize with the full drive scope or point the ledger at a parent created by this app."
  }
  $id = ([string]$meta.id).Trim()
  $name = ([string]$meta.name).Trim()
  $mimeType = ([string]$meta.mimeType).Trim()
  if ($mimeType -eq 'application/vnd.google-apps.folder') {
    return $id
  }

  if ($mimeType -ceq 'application/vnd.google-apps.shortcut') {
    $targetId = ''
    if ($null -ne $meta.PSObject.Properties['shortcutDetails'] -and
        $null -ne $meta.shortcutDetails) {
      $prop = $meta.shortcutDetails.PSObject.Properties['targetId']
      if ($prop) { $targetId = [string]$meta.shortcutDetails.targetId }
    }
    $targetId = ([string]$targetId).Trim()
    if ([string]::IsNullOrWhiteSpace($targetId)) {
      throw "BLOCKED: Drive parent '$id' (name '$name') is a shortcut with no targetId; cannot host 'ledgers'."
    }
    $targetUri = "$DriveApiBaseUri/files/" + [uri]::EscapeDataString($targetId) +
      '?fields=' + [uri]::EscapeDataString('id,name,mimeType') +
      '&supportsAllDrives=true'
    $target = Invoke-DriveApiGet -Uri $targetUri -Headers $Headers
    $targetMime = ([string]$target.mimeType).Trim()
    if ($targetMime -eq 'application/vnd.google-apps.folder') {
      return ([string]$target.id).Trim()
    }
    throw "BLOCKED: Drive shortcut '$id' (name '$name') targets '$targetId' (name '$([string]$target.name)') of mimeType '$targetMime'; expected a folder."
  }

  throw "BLOCKED: Drive parent '$id' (name '$name') has mimeType '$mimeType'; a folder or shortcut to a folder is required to host 'ledgers'."
}

function Trash-DewlosDriveLedgerImpostor {
  param(
    [hashtable]$Headers,
    [string]$ParentId
  )

  # An earlier bug created a plain (non-folder) file named 'ledgers' with a
  # non-canonical mimeType. Move it to Drive trash (reversible) so the real
  # folder is unambiguous; never touch anything whose name is not 'ledgers'.
  $impostors = Resolve-DewlosDriveChild `
    -Headers $Headers -ParentFolderId $ParentId -Name 'ledgers'
  foreach ($impostor in @($impostors)) {
    if (-not $impostor) { continue }
    $mime = ([string]$impostor.mimeType).Trim()
    if ($mime -eq 'application/vnd.google-apps.folder') { continue }
    [void](Invoke-RestMethod `
      -Uri ("$DriveApiBaseUri/files/" + [uri]::EscapeDataString([string]$impostor.id) + '?supportsAllDrives=true') `
      -Headers @{ Authorization = $Headers['Authorization'] } `
      -Method Patch -ContentType 'application/json; charset=UTF-8' `
      -Body '{"trashed":true}')
  }
}

function Ensure-DewlosDriveLedgerFolder {
  param([hashtable]$Headers)

  $parentId = Resolve-DewlosDriveParentFolderId `
    -Headers $Headers -CandidateId $DriveInboxFolderId

  $folderId = ''
  $existing = Resolve-DewlosDriveChild `
    -Headers $Headers `
    -ParentFolderId $parentId `
    -Name 'ledgers' -FoldersOnly
  if ($existing) {
    $folderId = ([string]$existing.id).Trim()
  } else {
    Trash-DewlosDriveLedgerImpostor -Headers $Headers -ParentId $parentId
    $body = ConvertTo-Json ([ordered]@{
      name     = 'ledgers'
      mimeType = 'application/vnd.google-apps.folder'
      parents  = @($parentId)
    })
    $created = Invoke-RestMethod `
      -Uri "$DriveApiBaseUri/files?supportsAllDrives=true" `
      -Headers @{ Authorization = $Headers['Authorization'] } `
      -Method Post -ContentType 'application/json; charset=UTF-8' -Body $body
    $folderId = ([string]$created.id).Trim()
  }

  if ([string]::IsNullOrWhiteSpace($folderId)) {
    throw 'BLOCKED: Drive returned no id for the ledgers folder.'
  }
  # Emit exactly one string; everything above is assignment-bound, not streamed.
  return $folderId
}

function Set-DewlosDriveLedgerFile {
  param(
    [hashtable]$Headers,
    [string]$FolderId,
    [string]$Name,
    [string]$Content
  )

  $parent = ([string]$FolderId).Trim()
  if ([string]::IsNullOrWhiteSpace($parent)) {
    throw 'BLOCKED: Ledger Drive upload requires a folder id.'
  }

  $existing = Resolve-DewlosDriveChild `
    -Headers $Headers -ParentFolderId $parent -Name $Name
  $fileId = ''
  if ($existing) {
    $fileId = ([string]$existing.id).Trim()
  } else {
    # Guard against parentNotAFolder: verify the parent id resolves to a real
    # folder (this also resolves shortcut parents) before attaching a file.
    $verifiedParent = Resolve-DewlosDriveParentFolderId `
      -Headers $Headers -CandidateId $parent
    $body = ConvertTo-Json ([ordered]@{
      name     = $Name
      mimeType = 'text/plain'
      parents  = @([string]$verifiedParent.Trim())
    })
    $created = Invoke-RestMethod `
      -Uri "$DriveApiBaseUri/files?supportsAllDrives=true" `
      -Headers @{ Authorization = $Headers['Authorization'] } `
      -Method Post -ContentType 'application/json; charset=UTF-8' -Body $body
    $fileId = ([string]$created.id).Trim()
  }
  if ([string]::IsNullOrWhiteSpace($fileId)) {
    throw "BLOCKED: Drive returned no id for ledger file '$Name'."
  }
  [void](Invoke-DriveApiUpdateMarkdown `
    -FileId $fileId -MarkdownText $Content -Headers $Headers)
  return $fileId
}

function Write-DewlosLedgerArtifacts {
  param(
    [System.Collections.IDictionary]$Artifacts,
    [string]$TargetDirectory
  )

  if (-not $Artifacts -or $Artifacts.Count -eq 0) {
    throw 'No ledger artifacts to apply.'
  }
  if (-not (Test-Path -LiteralPath $TargetDirectory -PathType Container)) {
    New-Item -ItemType Directory -Path $TargetDirectory -Force | Out-Null
  }

  foreach ($key in @($Artifacts.Keys)) {
    $destination = Join-Path $TargetDirectory ($key.Replace('/', '\'))
    $parent = Split-Path -Parent $destination
    if (-not (Test-Path -LiteralPath $parent -PathType Container)) {
      New-Item -ItemType Directory -Path $parent -Force | Out-Null
    }
    [IO.File]::WriteAllText(
      $destination,
      [string]$Artifacts[$key],
      [System.Text.UTF8Encoding]::new($false)
    )
  }
}

function Get-DewlosCoordinationStatus {
  param([string]$Workspace, [array]$Routes)
  $results = @()
  $seen = @{}
  foreach ($route in $Routes) {
    if ($route.PSObject.Properties['classification'] -and [string]$route.classification -eq 'github-profile') { continue }
    $names = @([string]$route.target_repo)
    if ($null -ne $route.PSObject.Properties['release_repo']) { $names += [string]$route.release_repo }
    foreach ($name in $names) {
      $package = if ($null -ne $route.PSObject.Properties['release_repo'] -and $name -eq [string]$route.release_repo -and $route.target_path -ne '.') { ($route.target_path -split '/')[-1] } elseif ($route.target_path -ne '.') { ($route.target_path -split '/')[-1] } else { 'all' }
      $key = "$name|$package"
      if ($seen.ContainsKey($key)) { continue }
      $seen[$key] = $true
      $local = Get-DewlosLedgerRepository -WorkspaceRoot $Workspace -TargetRepo $name
      if ($name -eq [string]$route.target_repo -and $route.target_path -ne '.') {
        $local = Get-DewlosLedgerRepository -WorkspaceRoot $Workspace -TargetRepo $name
      }
      $branch = 'MISSING'; $sha = 'MISSING'; $date = 'MISSING'; $message = 'MISSING'; $dirty = -1
      $workbench = 'MISSING'
      if ($local) {
        $branch = [string](& git -C $local branch --show-current)
        $head = [string](& git -C $local log -1 '--format=%H|%aI|%s')
        if ($LASTEXITCODE -eq 0 -and $head.Contains('|')) {
          $parts = $head.Split('|',3); $sha = $parts[0]; $date = $parts[1]; $message = $parts[2]
        }
        $scope = if ($name -eq [string]$route.target_repo -and $route.target_path -ne '.') { [string]$route.target_path } else { '.' }
        $dirty = @(& git -C $local status --porcelain -- $scope).Count
        $wb = Join-Path $local 'docs\WORKBENCH.md'
        if ($scope -ne '.') {
          $specific = Join-Path (Join-Path $local $scope) 'docs\WORKBENCH.md'
          if (Test-Path -LiteralPath $specific) { $wb = $specific }
        }
        if (Test-Path -LiteralPath $wb) {
          $fields = @(Select-String -LiteralPath $wb -Pattern '(?i)^\s*(stage|status|priority)\s*:|^\s*[-*]?\s*\*{0,2}(stage|status|priority)\*{0,2}\s*:' | Select-Object -First 3 | ForEach-Object { $_.Line.Trim() })
          if ($fields.Count) { $workbench = $fields -join '; ' }
        }
      }
      $prs = @(); $issues = -1
      $prText = & gh pr list --repo $name --state open --json number,title,isDraft --limit 100 2>$null
      if ($LASTEXITCODE -eq 0) { $prs = @($prText | ConvertFrom-Json) }
      $issueText = & gh issue list --repo $name --state open --json number --limit 1000 2>$null
      if ($LASTEXITCODE -eq 0) { $issues = @($issueText | ConvertFrom-Json).Count }
      $results += [ordered]@{
        repo = $name; package = $package; branch = $branch; head_sha = $sha
        head_date = $date; head_message = $message; dirty_count = $dirty
        open_prs = @($prs); open_issue_count = $issues; workbench = $workbench
      }
    }
  }
  return ,$results
}

function ConvertTo-DewlosHandoff {
  param([array]$Status, [array]$Events, [string]$Timestamp)
  $lines = @("# AI handoff latest", '', "Generated UTC: $Timestamp", '', '## Active repo/package status',
    '', '| Repo | Package | Branch | HEAD | Dirty | PRs | Issues | Workbench |',
    '| --- | --- | --- | --- | ---: | ---: | ---: | --- |')
  foreach ($r in $Status) {
    $cell = ([string]$r.workbench).Replace('|','/')
    $lines += "| $($r.repo) | $($r.package) | $($r.branch) | $([string]$r.head_sha).Substring(0,[Math]::Min(8,([string]$r.head_sha).Length)) | $($r.dirty_count) | $(@($r.open_prs).Count) | $($r.open_issue_count) | $cell |"
  }
  $lines += @('', '## Latest 10 AI activities', '')
  foreach ($e in @($Events | Where-Object { $null -ne $_ } | Select-Object -Last 10 | Sort-Object timestamp_utc -Descending)) {
    $ts = if ($null -ne $e -and $e.PSObject.Properties['timestamp_utc']) { [string]$e.timestamp_utc } else { 'N/A' }
    $agent = if ($null -ne $e -and $e.PSObject.Properties['agent']) { [string]$e.agent } else { 'unknown' }
    $repo = if ($null -ne $e -and $e.PSObject.Properties['repo']) { [string]$e.repo } else { '' }
    $pkg = if ($null -ne $e -and $e.PSObject.Properties['package']) { [string]$e.package } else { '' }
    $done = if ($null -ne $e -and $e.PSObject.Properties['done']) { [string]$e.done } else { '' }
    $ver = if ($null -ne $e -and $e.PSObject.Properties['verified']) { [string]$e.verified } else { '' }
    $blk = if ($null -ne $e -and $e.PSObject.Properties['blocked']) { [string]$e.blocked } else { '' }
    $nxt = if ($null -ne $e -and $e.PSObject.Properties['next']) { [string]$e.next } else { '' }
    $lines += "- ${ts} ${agent} ${repo}/${pkg}: DONE ${done}; VERIFIED ${ver}; BLOCKED ${blk}; NEXT ${nxt}"
  }
  $lines += @('', '## Open PRs / blockers / approval gates', '')
  foreach ($r in $Status) {
    foreach ($pr in @($r.open_prs | Where-Object { $null -ne $_ })) {
      $gate = if ($pr.PSObject.Properties['isDraft'] -and $pr.isDraft) { 'DRAFT - approval required' } else { 'READY - review checks' }
      $number = if ($pr.PSObject.Properties['number']) { "#$($pr.number)" } else { '' }
      $title = if ($pr.PSObject.Properties['title']) { [string]$pr.title } else { '' }
      $lines += "- $($r.repo) ${number}: $title ($gate)"
    }
  }
  foreach ($e in @($Events | Where-Object { $null -ne $_ } | Select-Object -Last 10)) {
    $blk = if ($e.PSObject.Properties['blocked']) { [string]$e.blocked } else { '' }
    if ($blk -and $blk -ne 'None') {
      $repo = if ($e.PSObject.Properties['repo']) { [string]$e.repo } else { '' }
      $lines += "- ${repo}: ${blk}"
    }
  }
  return ($lines -join "`n") + "`n"
}

function Add-DewlosActivity {
  param([string]$Path, [hashtable]$Fields)
  if ($Fields.agent -notin @('gemini-desktop','vscode-copilot','m365-copilot')) { throw 'Invalid agent' }
  foreach ($field in @('repo','package','done','verified','blocked','next')) {
    if ([string]::IsNullOrWhiteSpace([string]$Fields[$field])) { throw "Missing log field: $field" }
  }
  $Fields.timestamp_utc = [datetime]::UtcNow.ToString('o')
  $line = ConvertTo-Json -InputObject ([ordered]@{
    timestamp_utc = $Fields.timestamp_utc; agent = $Fields.agent; repo = $Fields.repo
    package = $Fields.package; done = $Fields.done; verified = $Fields.verified
    blocked = $Fields.blocked; risk = $Fields.risk; next = $Fields.next
    files_touched = $Fields.files_touched; commit_or_pr = $Fields.commit_or_pr
  }) -Compress
  $parent = Split-Path -Parent $Path
  if (-not (Test-Path -LiteralPath $parent)) { New-Item -ItemType Directory -Path $parent -Force | Out-Null }
  [IO.File]::AppendAllText($Path, $line + "`n", [Text.UTF8Encoding]::new($false))
}

function Read-DewlosActivities {
  param([string]$Path)
  if (-not (Test-Path -LiteralPath $Path)) { return ,@() }
  $events = @()
  foreach ($line in [IO.File]::ReadAllLines($Path)) {
    if (-not [string]::IsNullOrWhiteSpace($line)) { $events += ($line | ConvertFrom-Json) }
  }
  return ,$events
}
function Invoke-DewlosLedger {
  param([object[]]$LedgerArgs = @())

  $apply = $false
  foreach ($argument in $LedgerArgs) {
    switch -Regex ([string]$argument) {
      '^(?i)-+Apply$' { $apply = $true; continue }
      '^(?i)-+CheckOnly$' { continue }
      '^(?i)-+ledgers$' { continue }
      '^(?i)-+update$' { continue }
      default { throw "Unknown ledger option: $argument" }
    }
  }

  $workspace = 'V:\Projects\Dev'
  $localLedger = Join-Path $workspace '.coordination\inclusion-ledger.json'
  $mapping = Join-Path $workspace '.coordination\drive-target-map.json'
  $suiteLedger = Join-Path $workspace 'dewlos-suite\.coordination\inclusion-ledger.json'

  $driveLedgerDir = $null
  foreach ($drive in (Get-PSDrive -PSProvider FileSystem)) {
    foreach ($relative in @(
      'Dewlos Gemini Publisher Inbox\ledgers',
      'My Drive\Dewlos Gemini Publisher Inbox\ledgers'
    )) {
      $candidate = Join-Path $drive.Root $relative
      if (Test-Path -LiteralPath $candidate -PathType Container) {
        if ($driveLedgerDir) {
          throw 'BLOCKED: Multiple Drive ledger directories found; cannot choose authority.'
        }
        $driveLedgerDir = $candidate
      }
    }
  }

  if ($apply) { Write-Output 'DEWLOS LEDGER: APPLY' } else { Write-Output 'DEWLOS LEDGER: READ-ONLY' }

  $driveApi = $null
  $driveAuth = $null
  if (-not $driveLedgerDir) {
    $driveAuth = Get-DewlosDriveLedgerAuth
    if ($driveAuth.Ok) {
      $driveApi = @{ Headers = @{ Authorization = "Bearer $($driveAuth.Token)" } }
      Write-Output 'Drive transport: Google Drive API (no local ledger mount).'
      Write-Output ("Drive auth: writeScope={0}" -f $driveAuth.CanWrite)
    } else {
      Write-Output "BLOCKED: Drive API auth failed: $($driveAuth.Error)"
    }
  }

  $mapPresent = Test-Path -LiteralPath $mapping -PathType Leaf
  $mapError = $null
  $mappings = @()
  if ($mapPresent) {
    try {
      $mappings = @(Read-DewlosTargetMap -Path $mapping)
    } catch {
      $mapError = $_.Exception.Message
      Write-Output "BLOCKED: Invalid target mapping: $mapError"
    }
  } else {
    Write-Output "BLOCKED: Missing target mapping: $mapping"
  }

  if (($driveLedgerDir -or $driveApi) -and $mapPresent -and -not $mapError) {
    if ($driveLedgerDir) {
      $rows = @(Get-DewlosLedgerRows `
        -Mappings $mappings `
        -DriveRoot (Split-Path -Parent $driveLedgerDir) `
        -WorkspaceRoot $workspace)
    } else {
      $rows = @(Get-DewlosLedgerRows `
        -Mappings $mappings `
        -DriveRoot '' `
        -WorkspaceRoot $workspace `
        -DriveApi $driveApi)
    }
    $artifacts = ConvertTo-DewlosLedgerArtifacts -Rows $rows

    $routesPath = Join-Path $workspace '.coordination\project-routes.json'
    if (-not (Test-Path -LiteralPath $routesPath -PathType Leaf)) {
      throw "Missing project routes: $routesPath"
    }
    $routes = @()
    $parsedRoutes = ConvertFrom-Json -InputObject (Get-Content -LiteralPath $routesPath -Raw)
    foreach ($routeItem in $parsedRoutes) {
      $routes += $routeItem
    }
    if ($routes.Count -eq 0) { throw 'Project routes must not be empty.' }

    $seen = [System.Collections.Generic.HashSet[string]]::new(
      [System.StringComparer]::OrdinalIgnoreCase)
    foreach ($route in $routes) {
      $folder = [string]$route.drive_folder
      $repo = [string]$route.target_repo
      $target = [string]$route.target_path
      $isProfile = $repo -eq 'Dewlos/Dewlos' -and
        [string]$route.classification -eq 'github-profile'
      $routeKey = "$repo|$folder|$target"
      if ((-not $isProfile -and
           -not $folder.StartsWith('Deliverables/', [StringComparison]::Ordinal)) -or
          ($isProfile -and $folder -ne '') -or
          $folder -match '(^|/)\.\.?(/|$)' -or
          $repo -notmatch '^Dewlos/[A-Za-z0-9_.-]+$' -or
          ($target -ne '.' -and -not (Test-DewlosLedgerTargetPath $target)) -or
          -not $seen.Add($routeKey)) {
        throw "Invalid or duplicate project route: $repo ($folder)"
      }
      $repository = Get-DewlosLedgerRepository -WorkspaceRoot $workspace -TargetRepo $repo
      if ($repository -and
          -not (Test-Path -LiteralPath (Join-Path $repository $target))) {
        throw "Invalid local project path: $repo ($target)"
      }
      if (-not $repository -and -not $isProfile -and
          $repo -notin @(
            'Dewlos/dewlos-dashboard',
            'Dewlos/dewlos-doctor',
            'Dewlos/dewlos-print-studio',
            'Dewlos/dewlos-safesync',
            'Dewlos/dewlos-vault-standardizer'
          )) {
        throw "Unresolved project route: $repo"
      }
      if ($route.PSObject.Properties['release_repo']) {
        $releaseRepo = [string]$route.release_repo
        if ($releaseRepo -notmatch '^Dewlos/dewlos-[A-Za-z0-9-]+$' -or
            $releaseRepo -ne ('Dewlos/' + ($target -split '/')[-1])) {
          throw "Invalid standalone release repository: $releaseRepo"
        }
      }
    }

    $routeJson = (ConvertTo-Json -InputObject $routes -Depth 10) + "`n"
    $artifacts['project-routes.json'] = $routeJson
    $source = Join-Path $workspace 'dewlos-distributed-agent-coordination'
    $sourceRef = 'HEAD'
    $LASTEXITCODE = 0
    $sourceSha = (& git -C $source rev-parse HEAD 2>$null | Select-Object -First 1).Trim().ToLowerInvariant()
    if ($LASTEXITCODE -ne 0 -or $sourceSha -notmatch '^[0-9a-f]{40}$') {
      throw 'BLOCKED: Cannot resolve coordination source commit.'
    }
    $LASTEXITCODE = 0
    $upstreamSha = (& git -C $source rev-parse '@{upstream}' 2>$null | Select-Object -First 1).Trim().ToLowerInvariant()
    if ($LASTEXITCODE -ne 0 -or $sourceSha -cne $upstreamSha) {
      throw 'BLOCKED: Coordination source differs from its tracked upstream.'
    }
    $dirty = @(& git -C $source status --porcelain -- .coordination 2>$null)
    if ($LASTEXITCODE -ne 0 -or $dirty.Count -gt 0) {
      throw 'BLOCKED: Coordination source has unpublished local changes.'
    }
    $activityNames = @{
      'gemini-desktop' = 'gemini-desktop'
      'vscode-copilot' = 'vscode'
      'm365-copilot' = 'm365-copilot'
    }
    foreach ($agent in @('gemini-desktop','vscode-copilot','m365-copilot')) {
      $key = "activity\$agent.md"
      $sourceFile = ".coordination/activity/$($activityNames[$agent]).md"
      $activityText = @(& git -C $source show "${sourceRef}:$sourceFile" 2>$null)
      if ($LASTEXITCODE -ne 0) {
        throw "BLOCKED: Missing published activity: $sourceFile"
      }
      $artifacts[$key] = "# $agent coordination discovery (read-only)`n`n" +
        "- Source: Dewlos/dewlos-suite, $sourceRef ($sourceSha)`n" +
        "- Source path: $sourceFile`n" +
        "- GitHub publication must be verified separately; this is a local tracked-upstream snapshot.`n`n" +
        ($activityText -join "`n") + "`n`n" +
        "## Project coordination status and assignments`n`n" +
        "Read the source repository's .coordination/status.md and .coordination/assignments/ at $sourceSha.`n`n" +
        "## Document inclusion`n`n" +
        [string]$artifacts[$key] + "`n## Project routing`n`n" +
        '```json' + "`n" + $routeJson + '```' + "`n"
    }

    $status = @(Get-DewlosCoordinationStatus -Workspace $workspace -Routes $routes)
    $activityPath = Join-Path $workspace '.coordination\ai-activity-log.jsonl'
    $events = @(Read-DewlosActivities -Path $activityPath)
    $timestamp = [datetime]::UtcNow.ToString('o')
    $artifacts['repo-status.json'] = (ConvertTo-Json -InputObject ([ordered]@{
      generated_utc = $timestamp
      repositories = @($status)
    }) -Depth 20) + "`n"
    $artifacts['ai-activity-log.jsonl'] = if (Test-Path -LiteralPath $activityPath) {
      [IO.File]::ReadAllText($activityPath)
    } else { '' }
    $artifacts['ai-handoff-latest.md'] = ConvertTo-DewlosHandoff -Status $status -Events $events -Timestamp $timestamp
    $artifacts['active-decisions.md'] = "# Active decisions`n`n- v6.0 YAML governance remains authoritative.`n- PowerShell 5.1 compatibility required.`n- Draft PRs require approval before merge.`n- Preserve uncommitted work and existing project routes.`n- GitHub is authoritative; Google Drive is transport.`n"
    $json = $artifacts['inclusion-ledger.json'] | ConvertFrom-Json
    if ($json.item_count -ne $rows.Count) {
      throw 'Ledger item count mismatch.'
    }

    Write-Output "Mapped items: $($mappings.Count)"
    Write-Output "Reconciled items: $($rows.Count)"
    Write-Output "Generated artifacts: $($artifacts.Count)"
    $statusCounts = @{}
    foreach ($row in $rows) {
      $key = [string]$row['inclusion_status']
      if (-not $statusCounts.ContainsKey($key)) { $statusCounts[$key] = 0 }
      $statusCounts[$key]++
    }
    foreach ($key in @($statusCounts.Keys)) {
      Write-Output "${key}: $($statusCounts[$key])"
    }

    if ($apply) {
      foreach ($target in @(
        (Join-Path $workspace '.coordination'),
        (Join-Path $workspace 'dewlos-suite\.coordination')
      )) {
        Write-DewlosLedgerArtifacts -Artifacts $artifacts -TargetDirectory $target
        Write-Output "Applied artifacts: $target"
      }
      if ($driveLedgerDir) {
        Write-DewlosLedgerArtifacts -Artifacts $artifacts -TargetDirectory $driveLedgerDir
        Write-Output "Applied artifacts: $driveLedgerDir"
      } elseif ($driveApi) {
        if (-not $driveAuth.CanWrite) {
          throw 'BLOCKED: Ledger -Apply requires a Drive write scope (drive or drive.file).'
        }
        $folderId = Ensure-DewlosDriveLedgerFolder -Headers $driveApi.Headers
        foreach ($key in @($artifacts.Keys)) {
          $name = ($key.Replace('\', '/') -split '/')[-1]
          $fileId = Set-DewlosDriveLedgerFile `
            -Headers $driveApi.Headers `
            -FolderId $folderId `
            -Name $name `
            -Content ([string]$artifacts[$key])
          Write-Output "Applied Drive artifact: $name ($fileId)"
        }
        Write-Output "Applied Drive ledger folder: ledgers ($folderId)"
      }
    }
  } else {
    Write-Output 'BLOCKED: Full ledger reconciliation requires Drive transport and target mapping.'
    if ($apply) {
      throw 'BLOCKED: Ledger -Apply requires Drive transport and target mapping.'
    }
  }

  Write-Output "V: SHA256: $(Get-DewlosLedgerHash $localLedger)"
  Write-Output "GitHub checkout SHA256: $(Get-DewlosLedgerHash $suiteLedger)"
  if ($driveLedgerDir) {
    Write-Output "Drive SHA256: $(Get-DewlosLedgerHash (Join-Path $driveLedgerDir 'inclusion-ledger.json'))"
  } elseif ($driveApi) {
    $ledgerParentId = $null
    $ledgerParentError = $null
    try {
      $ledgerParentId = Resolve-DewlosDriveParentFolderId `
        -Headers $driveApi.Headers -CandidateId $DriveInboxFolderId
    } catch {
      $ledgerParentError = $_.Exception.Message
    }
    if ($ledgerParentError) {
      Write-Output $ledgerParentError
      Write-Output 'Drive ledgers folder (API): UNKNOWN (parent lookup failed)'
      Write-Output 'Drive ledger file (API): UNKNOWN (parent lookup failed)'
    } else {
      $folderRemote = Resolve-DewlosDriveChild `
        -Headers $driveApi.Headers `
        -ParentFolderId $ledgerParentId `
        -Name 'ledgers' -FoldersOnly
      Write-Output ("Drive ledgers folder (API): {0}" -f $(if ($folderRemote) { [string]$folderRemote.id } else { 'MISSING (created by -Apply)' }))
      $ledgerRemote = Resolve-DewlosDriveLedgerPath `
        -Headers $driveApi.Headers -RelativePath 'ledgers/inclusion-ledger.json'
      Write-Output ("Drive ledger file (API): {0}" -f $(if ($ledgerRemote) { [string]$ledgerRemote.id } else { 'MISSING (created by -Apply)' }))
    }
    Write-Output 'Drive SHA256: API_ONLY (content download skipped in read-only mode)'
  } else {
    Write-Output 'Drive SHA256: MISSING'
    Write-Output 'BLOCKED: Google Drive ledger transport unavailable (no mount and Drive API auth failed).'
  }
  if (-not $apply) { Write-Output 'No files modified.' }
}

function Initialize-DewlosAiSync {
  $root = Split-Path -Parent $PSScriptRoot
  $configPath = Join-Path $root 'config\dewlos-ai-sync.config.json'
  $templatePath = Join-Path $root 'config\dewlos-ai-sync.example.json'
  $promptsPath = Join-Path $root 'prompts'

  & gh auth status 2>&1 | Out-Null
  if ($LASTEXITCODE -eq 0) {
    Write-Output 'GitHub CLI: authenticated'
  } else {
    Write-Warning 'GitHub CLI: authentication unavailable. Run gh auth login separately.'
  }

  if (Test-Path -LiteralPath $configPath -PathType Leaf) {
    $answer = Read-Host 'Local configuration exists. Overwrite? [y/N]'
    if ($answer -ne 'y' -and $answer -ne 'Y') {
      Write-Output 'Existing configuration preserved.'
      return
    }
  }

  $defaults = Get-Content -LiteralPath $templatePath -Raw | ConvertFrom-Json
  $devRoot = Read-Host 'dev_root [V:\Projects\Dev]'
  if (-not $devRoot) { $devRoot = 'V:\Projects\Dev' }
  $driveInbox = Read-Host "drive_inbox_name [$($defaults.drive_inbox_name)]"
  if (-not $driveInbox) { $driveInbox = $defaults.drive_inbox_name }
  $ledgerFolder = Read-Host "ledger_folder_name [$($defaults.ledger_folder_name)]"
  if (-not $ledgerFolder) { $ledgerFolder = $defaults.ledger_folder_name }
  $repos = Read-Host 'tracked_repos (comma-separated; optional)'
  $tracked = @($repos -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })

  $config = [ordered]@{
    schema_version = '1.0'
    dev_root = $devRoot
    drive_inbox_name = $driveInbox
    ledger_folder_name = $ledgerFolder
    tracked_repos = $tracked
  }
  $config | ConvertTo-Json -Depth 5 |
    Set-Content -LiteralPath $configPath -Encoding UTF8

  if (-not (Test-Path -LiteralPath $promptsPath)) {
    New-Item -ItemType Directory -Path $promptsPath | Out-Null
  }
  foreach ($agent in @('gemini-desktop', 'vscode-copilot', 'm365-copilot')) {
    $promptPath = Join-Path $promptsPath ($agent + '.md')
    if (-not (Test-Path -LiteralPath $promptPath)) {
      @(
        "# $agent coordination prompt"
        ''
        'Read the latest coordination ledgers before starting work.'
        'Check repo-status.json, ai-handoff-latest.md, and active-decisions.md.'
        'Record completed work, verification, blockers, and next steps with dewlos -Log.'
      ) | Set-Content -LiteralPath $promptPath -Encoding ASCII
    }
  }
  Write-Output "Initialized local configuration: $configPath"
}

if ($Init -or $Command -eq 'init') {
  Initialize-DewlosAiSync
  return
}

if ($UpdateLedgers) {
  Invoke-DewlosLedger -LedgerArgs $RemainingArgs
  return
}

if ($Log) {
  if ($RemainingArgs.Count -lt 10 -or -not $RemainingArgs.Contains('-Agent') -or -not $RemainingArgs.Contains('-Repo') -or -not $RemainingArgs.Contains('-Done')) {
    throw 'Usage: dewlos -Log -Agent <gemini-desktop|vscode-copilot|m365-copilot> -Repo <repo> -Package <all|pkg> -Done <desc> -Verified <desc> -Blocked <desc> -Next <desc> [-Risk <desc>] [-Files <paths>] [-PR <url>]'
  }
  $fields = @{
    agent = ''; repo = ''; package = ''; done = ''; verified = ''
    blocked = ''; risk = ''; next = ''; files_touched = @(); commit_or_pr = ''
  }
  $names = @{
    agent = 'agent'; repo = 'repo'; package = 'package'
    done = 'done'; verified = 'verified'; blocked = 'blocked'
    risk = 'risk'; next = 'next'; filestouched = 'files_touched'
    commitorpr = 'commit_or_pr'
  }
  for ($i = 0; $i -lt $RemainingArgs.Count; $i += 2) {
    $name = ([string]$RemainingArgs[$i]).TrimStart('-').Replace('-', '').Replace('_', '').ToLowerInvariant()
    if (-not $names.ContainsKey($name) -or $i + 1 -ge $RemainingArgs.Count) {
      throw "Invalid -Log argument: $($RemainingArgs[$i])"
    }
    $value = [string]$RemainingArgs[$i + 1]
    if ($name -eq 'filestouched') {
      $fields.files_touched = @($value -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
    } else {
      $fields[$names[$name]] = $value
    }
  }
  $activityPath = 'V:\Projects\Dev\.coordination\ai-activity-log.jsonl'
  Add-DewlosActivity -Path $activityPath -Fields $fields
  Invoke-DewlosLedger -LedgerArgs @('-Apply')
  return
}

switch ($cmdNormalized) {
  '-log' {
    $fields = @{
      agent = ''; repo = ''; package = ''; done = ''; verified = ''
      blocked = ''; risk = ''; next = ''; files_touched = @(); commit_or_pr = ''
    }
    $names = @{
      agent = 'agent'; repo = 'repo'; package = 'package'
      done = 'done'; verified = 'verified'; blocked = 'blocked'
      risk = 'risk'; next = 'next'; filestouched = 'files_touched'
      commitorpr = 'commit_or_pr'
    }
    for ($i = 0; $i -lt $RemainingArgs.Count; $i += 2) {
      $name = ([string]$RemainingArgs[$i]).TrimStart('-').Replace('-', '').Replace('_', '').ToLowerInvariant()
      if (-not $names.ContainsKey($name) -or $i + 1 -ge $RemainingArgs.Count) {
        throw "Invalid -Log argument: $($RemainingArgs[$i])"
      }
      $value = [string]$RemainingArgs[$i + 1]
      if ($name -eq 'filestouched') {
        $fields.files_touched = @($value -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
      } else {
        $fields[$names[$name]] = $value
      }
    }
    $activityPath = 'V:\Projects\Dev\.coordination\ai-activity-log.jsonl'
    Add-DewlosActivity -Path $activityPath -Fields $fields
    Invoke-DewlosLedger -LedgerArgs @('-Apply')
  }
  '-updateledgers' {
    Invoke-DewlosLedger -LedgerArgs $RemainingArgs
  }
  '--update' {
    if ($RemainingArgs.Count -eq 0 -or
        [string]$RemainingArgs[0] -inotmatch '^--?ledgers$') {
      throw 'Expected: dewlos --update -ledgers [-Apply]'
    }
    Invoke-DewlosLedger -LedgerArgs @($RemainingArgs | Select-Object -Skip 1)
  }
  'sync' {
    Invoke-SyncScript -ScriptPath $syncScript -PassArgs $RemainingArgs
  }
  'status' {
    $statusArgs = @('-CheckOnly') + @($RemainingArgs)
    Invoke-SyncScript -ScriptPath $syncScript -PassArgs $statusArgs
  }
  'auth' {
    $authScript = Join-Path $PSScriptRoot 'authorize-dewlos-drive.ps1'
    Invoke-SyncScript -ScriptPath $authScript -PassArgs $RemainingArgs
  }
  'help' {
    Show-DewlosUsage
    exit 0
  }
  '-h' {
    Show-DewlosUsage
    exit 0
  }
  '--help' {
    Show-DewlosUsage
    exit 0
  }
  default {
    Write-Error "Unknown dewlos command '$Command'. Run 'dewlos help' for usage."
    exit 1
  }
}
