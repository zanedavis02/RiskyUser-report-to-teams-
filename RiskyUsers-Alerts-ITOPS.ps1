param(
    [Parameter(Mandatory=$true)]
    [string]$WorkflowUrl,                          # Teams Workflow HTTP POST URL

    [ValidateSet('none','low','medium','high')]
    [string]$MinRiskLevel = 'low',

    [switch]$IncludeResolved,                      # include non-atRisk in table + diff set
    [switch]$IncludeEscalations,                   # alert if risk level rose or state became atRisk
    [switch]$QuietIfNoChanges,                     # suppress Teams post if nothing new/escalated

    [int]$MaxRows = 60,                            # cap rows per section
    [int]$LookbackHours = 0,                       # 0 = no time filter; else only include items updated within N hours
    [switch]$SeedStateIfEmpty,                     # first run: store snapshot and exit quietly
    [string]$Title = "Entra ID Risky Users – New Since Last Run",
    [string]$StatePath = "C:\ProgramData\RiskyUsers\state.json",


	[switch]$DailyReseed,            # reseed once per day (first run after midnight or chosen hour)
	[int]$ReseedAtHour = 0,           # optional: hour of day (0–23) to start a new “day” snapshot
	

    # Optional shared-secret header for the Workflow trigger
    [string]$SharedSecretHeaderName,
    [string]$SharedSecretHeaderValue
)

# ===== Graph app-only auth (cert) =====
$TenantId  = "ee4816c7-e2a0-487f-85bd-5fd51b3c8fb9"
$ClientId  = "43a324ef-6eb7-4c67-8682-ecfad4ff59cb"
$CertThumb = "084DC11FD41466E1E7969AD18DC0513EE1EA10C8"

Import-Module Microsoft.Graph -ErrorAction SilentlyContinue
Connect-MgGraph -TenantId $TenantId -ClientId $ClientId -CertificateThumbprint $CertThumb

# Ensure required Graph submodule is loaded
Import-Module Microsoft.Graph.Identity.SignIns -Force


# ===== Helpers / State =====
$rank = @{ none=0; low=1; medium=2; high=3 }
$min  = $rank[$MinRiskLevel]

$stateDir = Split-Path -Parent $StatePath
if (-not (Test-Path $stateDir)) { New-Item -ItemType Directory -Force -Path $stateDir | Out-Null }

function Get-State {
    if (Test-Path $StatePath) {
        try { return (Get-Content $StatePath -Raw | ConvertFrom-Json -AsHashtable) }
        catch { return @{} }
    } else { return @{} }
}
function Set-State($obj) {
    ($obj | ConvertTo-Json -Depth 6 -Compress) | Set-Content -Path $StatePath -Encoding UTF8
}

# ==== Adaptive Card builder (Teams) ==========================================
function New-RiskyUsersAdaptiveCard {
    param(
        [Parameter(Mandatory)] [string]$Title,
        [Parameter(Mandatory)] [int]$NewCount,
        [Parameter(Mandatory)] [int]$EscalationCount,
        [Parameter(Mandatory)] [string]$MinRiskLevel,
        [Parameter()] [int]$LookbackHours = 0,
        [Parameter(Mandatory)]
		[AllowEmptyCollection()]
		[array]$Rows,     # PSCustomObjects: name, upn, level, state, detail, updated
        [int]$MaxRows = 30
    )

    $subtitle = "Min level: **$MinRiskLevel**"
    if ($LookbackHours -gt 0) { $subtitle += "  |  Lookback: **${LookbackHours}h**" }
    $subtitle += "  |  New: **$NewCount**  |  Escalations: **$EscalationCount**"

    $rows = $Rows | Select-Object -First $MaxRows
    $items = @(
        @{ type="TextBlock"; size="Large"; weight="Bolder"; text=$Title },
        @{ type="TextBlock"; wrap=$true; spacing="Small"; text=$subtitle }
    )

    if ($rows.Count -gt 0) {
        $items += @{
            type="ColumnSet"; columns=@(
                @{ type="Column"; width=2; items=@(@{type="TextBlock"; weight="Bolder"; text="Display Name"}) },
                @{ type="Column"; width=3; items=@(@{type="TextBlock"; weight="Bolder"; text="UPN"}) },
                @{ type="Column"; width=1; items=@(@{type="TextBlock"; weight="Bolder"; text="Level"}) },
                @{ type="Column"; width=1; items=@(@{type="TextBlock"; weight="Bolder"; text="State"}) },
                @{ type="Column"; width=2; items=@(@{type="TextBlock"; weight="Bolder"; text="Updated (UTC)"}) }
            )
        }
        foreach ($r in $rows) {
            $items += @{
                type="ColumnSet"; columns=@(
                    @{ type="Column"; width=2; items=@(@{ type="TextBlock"; wrap=$true; text="$($r.name)" }) },
                    @{ type="Column"; width=3; items=@(@{ type="TextBlock"; wrap=$true; text="$($r.upn)" }) },
                    @{ type="Column"; width=1; items=@(@{ type="TextBlock"; text="$($r.level)" }) },
                    @{ type="Column"; width=1; items=@(@{ type="TextBlock"; text="$($r.state)" }) },
                    @{ type="Column"; width=2; items=@(@{ type="TextBlock"; text="$(($r.updated).ToUniversalTime().ToString('yyyy-MM-dd HH:mm'))" }) }
                )
            }
        }
    } else {
        $items += @{ type="TextBlock"; text="✅ No rows to show."; spacing="Medium" }
    }

    return @{
        type      = "AdaptiveCard"
        version   = "1.5"
        '$schema' = "http://adaptivecards.io/schemas/adaptive-card.json"
        body      = $items
    }
}
# ============================================================================

# ----------------------------
# P1-compatible: query recent risky sign-ins and aggregate to per-user
# Permissions: AuditLog.Read.All (Application)
# ----------------------------

# Decide lookback window for sign-ins (use LookbackHours; default to 24h if 0)
$__hours  = ($LookbackHours -gt 0) ? $LookbackHours : 24
$__cutoff = (Get-Date).ToUniversalTime().AddHours(-$__hours).ToString("o")

# Only pull sign-ins with risk (exclude 'none')
$__filter = [uri]::EscapeDataString("createdDateTime ge $__cutoff and riskLevelDuringSignIn ne 'none'")
$__select = [uri]::EscapeDataString("userId,userDisplayName,userPrincipalName,createdDateTime,riskLevelDuringSignIn,riskDetail,ipAddress,location,conditionalAccessStatus")

$__items = @()
$__uri = "https://graph.microsoft.com/v1.0/auditLogs/signIns`?$filter=$__filter&`$top=999&`$select=$__select"

do {
    $__resp = Invoke-MgGraphRequest -Method GET -Uri $__uri
    if ($__resp.value) { $__items += $__resp.value }
    $__uri = $__resp.'@odata.nextLink'
} while ($__uri)

# map risk ranks shared with the rest of the script
# (already defined above as $rank / $min, kept for compatibility)
# $rank = @{ none=0; low=1; medium=2; high=3 }

# Shape to concise event objects
$__events = $__items | ForEach-Object {
    [pscustomobject]@{
        id      = $_.userId               # we'll key state by userId
        name    = $_.userDisplayName
        upn     = $_.userPrincipalName
        level   = $_.riskLevelDuringSignIn
        detail  = $_.riskDetail
        whenUtc = [datetime]$_.createdDateTime
        city    = $_.location.city
        ctry    = $_.location.countryOrRegion
        ip      = $_.ipAddress
        ca      = $_.conditionalAccessStatus
    }
}

# If nothing came back, keep the pipeline happy
if (-not $__events) { $__events = @() }

# Aggregate to ONE row per user: pick the worst risk level; keep the latest time
$__byUser = $__events | Group-Object id | ForEach-Object {
    $userId = $_.Name
    $group  = $_.Group
    if (-not $group) { return $null }

    # worst level first, using same $rank mapping used elsewhere
    $worst = $group | Sort-Object { $rank[$_.level] } -Descending | Select-Object -First 1
    $latest = $group | Sort-Object whenUtc -Descending | Select-Object -First 1

    [pscustomobject]@{
        id        = $userId
        userPrincipalName = $latest.upn
        userDisplayName   = $latest.name
        riskLevel         = $worst.level
        riskState         = "atRisk"           # sign-in logs don't have state; keep compatibility
        riskDetail        = $worst.detail
        riskLastUpdatedDateTime = $latest.whenUtc
    }
} | Where-Object { $_ -ne $null }

# Apply your MinRiskLevel threshold (IncludeResolved is ignored in this mode)
$filtered = $__byUser | Where-Object { $rank[$_.riskLevel] -ge $min }

# ----------------------------
# Build current state map (used for diffing & seeding)
# ----------------------------
$currentMap = @{}
foreach ($u in $filtered) {
    $currentMap[$u.id] = @{
        id        = $u.id
        upn       = $u.userPrincipalName
        name      = $u.userDisplayName
        level     = $u.riskLevel
        levelRank = $rank[$u.riskLevel]
        state     = $u.riskState        # always 'atRisk' here (placeholder)
        detail    = $u.riskDetail
        updated   = if ($u.riskLastUpdatedDateTime) { [DateTime]::SpecifyKind($u.riskLastUpdatedDateTime, 'Utc') } else { $null }
    }
}

# ===== Daily reseed (ALWAYS post a full snapshot) =====
if ($DailyReseed) {
    # The day boundary (e.g., midnight or 06:00 if you set -ReseedAtHour 6)
    $dayBoundary = (Get-Date).Date.AddHours($ReseedAtHour)

    $needReseed =
        -not (Test-Path $StatePath) -or
        ((Get-Item -LiteralPath $StatePath).LastWriteTime -lt $dayBoundary)

    if ($needReseed) {
        # Build rows for the card from the current snapshot
        $rowsForCard = $currentMap.Values |
          Sort-Object levelRank -Descending |
          Select-Object -First $MaxRows |
          ForEach-Object {
            [pscustomobject]@{
              name    = $_.name
              upn     = $_.upn
              level   = $_.level
              state   = $_.state
              detail  = $_.detail
              updated = $_.updated
            }
          }

        # Build a "Daily snapshot" card
        $card = New-RiskyUsersAdaptiveCard `
            -Title "$Title (Daily Snapshot)" `
            -NewCount $currentMap.Count `
            -EscalationCount 0 `
            -MinRiskLevel $MinRiskLevel `
            -LookbackHours $LookbackHours `
            -Rows $rowsForCard `
            -MaxRows $MaxRows

        $payload = @{
            attachments = @(
                @{
                    contentType = "application/vnd.microsoft.card.adaptive"
                    content     = $card
                    contentUrl  = $null
                }
            )
        } | ConvertTo-Json -Depth 12

        $headers = @{ "Content-Type" = "application/json" }
        if ($SharedSecretHeaderName -and $SharedSecretHeaderValue) {
            $headers[$SharedSecretHeaderName] = $SharedSecretHeaderValue
        }

        try {
            Invoke-RestMethod -Method Post -Uri $WorkflowUrl -Headers $headers -Body $payload `
                -StatusCodeVariable sc -ResponseHeadersVariable rh | Out-Null
            Write-Host "Posted DAILY SNAPSHOT to Teams. Status $sc, run-id $($rh['x-ms-workflow-run-id'])."
        } catch {
            Write-Host "ERROR posting daily snapshot: $($_.Exception.Message)" -ForegroundColor Red
        }

        # Persist the day's baseline and stop (later runs today will compare against this)
        Set-State $currentMap
        Write-Host ("Daily reseed baseline written: {0} users -> {1} (ReseedAtHour={2})." -f $currentMap.Count, $StatePath, $ReseedAtHour)
        exit 0
    }
}


# ===== First-run seeding (ALWAYS post a full snapshot) =====
$prev = Get-State
if (($prev.Keys.Count -eq 0) -and $SeedStateIfEmpty) {
    $rowsForCard = $currentMap.Values |
      Sort-Object levelRank -Descending |
      Select-Object -First $MaxRows |
      ForEach-Object {
        [pscustomobject]@{
          name    = $_.name
          upn     = $_.upn
          level   = $_.level
          state   = $_.state
          detail  = $_.detail
          updated = $_.updated
        }
      }

    $card = New-RiskyUsersAdaptiveCard `
        -Title "$Title (Initial Snapshot)" `
        -NewCount $currentMap.Count `
        -EscalationCount 0 `
        -MinRiskLevel $MinRiskLevel `
        -LookbackHours $LookbackHours `
        -Rows $rowsForCard `
        -MaxRows $MaxRows

    $payload = @{
        attachments = @(
            @{
                contentType = "application/vnd.microsoft.card.adaptive"
                content     = $card
                contentUrl  = $null
            }
        )
    } | ConvertTo-Json -Depth 12

    $headers = @{ "Content-Type" = "application/json" }
    if ($SharedSecretHeaderName -and $SharedSecretHeaderValue) {
        $headers[$SharedSecretHeaderName] = $SharedSecretHeaderValue
    }

    try {
        Invoke-RestMethod -Method Post -Uri $WorkflowUrl -Headers $headers -Body $payload `
            -StatusCodeVariable sc -ResponseHeadersVariable rh | Out-Null
        Write-Host "Posted INITIAL SNAPSHOT to Teams. Status $sc, run-id $($rh['x-ms-workflow-run-id'])."
    } catch {
        Write-Host "ERROR posting initial snapshot: $($_.Exception.Message)" -ForegroundColor Red
    }

    Set-State $currentMap
    Write-Host ("Seeded state with {0} users -> {1} (SeedStateIfEmpty set)." -f $currentMap.Count, $StatePath)
    exit 0
}

# ----------------------------
# Load previous state (for delta comparison)
# ----------------------------
$prev = Get-State

# ----------------------------
# Compute deltas (new users / escalations)
# ----------------------------
$newUsers    = @()
$escalations = @()

foreach ($kv in $currentMap.GetEnumerator()) {
    $id  = $kv.Key
    $cur = $kv.Value

    if (-not $prev.ContainsKey($id)) {
        $newUsers += $cur
        continue
    }

    if ($IncludeEscalations) {
        $old          = $prev[$id]
        $oldLevelRank = if ($old.ContainsKey('levelRank')) { [int]$old['levelRank'] } else { $rank[$old['level']] }
        $oldState     = $old['state']
        $levelUp      = ($cur.levelRank -gt $oldLevelRank)
        $stateUp      = ($oldState -ne 'atRisk' -and $cur.state -eq 'atRisk')
        if ($levelUp -or $stateUp) { $escalations += $cur }
    }
}

# ----------------------------
# If nothing to report, optionally skip posting
# ----------------------------
if (($newUsers.Count -eq 0) -and (-not $IncludeEscalations -or $escalations.Count -eq 0)) {
    $msg = "✅ No new$($(if($IncludeEscalations){' or escalated'}) ) risky users since last run " +
           "(min: $MinRiskLevel$($(if(-not $IncludeResolved){', atRisk only'}) )" +
           "$($(if($LookbackHours -gt 0){"; lookback ${LookbackHours}h"}) ))."

    if (-not $QuietIfNoChanges) {
        # Send a very small adaptive card even when empty (optional).
        $emptyCard = New-RiskyUsersAdaptiveCard -Title $Title -NewCount 0 -EscalationCount 0 `
                       -MinRiskLevel $MinRiskLevel -LookbackHours $LookbackHours -Rows @() -MaxRows 1

        $payload = @{
            attachments = @(
                @{
                    contentType = "application/vnd.microsoft.card.adaptive"
                    content     = $emptyCard
                    contentUrl  = $null
                }
            )
        } | ConvertTo-Json -Depth 12

        $headers = @{ "Content-Type" = "application/json" }
        if ($SharedSecretHeaderName -and $SharedSecretHeaderValue) { $headers[$SharedSecretHeaderName] = $SharedSecretHeaderValue }

        try {
            Invoke-RestMethod -Method Post -Uri $WorkflowUrl -Headers $headers -Body $payload `
                -StatusCodeVariable sc -ResponseHeadersVariable rh | Out-Null
            Write-Host "Posted empty Adaptive Card to Teams. Status $sc, run-id $($rh['x-ms-workflow-run-id'])."
        } catch {
            Write-Host "ERROR posting to Teams: $($_.Exception.Message)" -ForegroundColor Red

            # PS7: Response is HttpResponseMessage
            $resp = $_.Exception.Response
            if ($resp -is [System.Net.Http.HttpResponseMessage]) {
                try {
                    $detail = $resp.Content.ReadAsStringAsync().Result
                    if ($detail) { Write-Host "Flow response: $detail" -ForegroundColor Yellow }
                } catch {}
            } elseif ($_.ErrorDetails -and $_.ErrorDetails.Message) {
                Write-Host "Details: $($_.ErrorDetails.Message)" -ForegroundColor Yellow
            }
            throw
        }
    }

    Set-State $currentMap
    Write-Host $msg
    exit 0
}

# ----------------------------
# (B) Build rows for the Adaptive Card
# ----------------------------
$rowsForCard = @()
if ($newUsers.Count -gt 0) { $rowsForCard += $newUsers }
if ($IncludeEscalations -and $escalations.Count -gt 0) { $rowsForCard += $escalations }

$rowsForCard = $rowsForCard |
  Sort-Object levelRank -Descending |
  ForEach-Object {
    [pscustomobject]@{
      name   = $_.name
      upn    = $_.upn
      level  = $_.level
      state  = $_.state
      detail = $_.detail
      updated= $_.updated
    }
  }

# ----------------------------
# (C) Post to Teams Workflow (Adaptive Card)
# ----------------------------
$card = New-RiskyUsersAdaptiveCard `
    -Title $Title `
    -NewCount $newUsers.Count `
    -EscalationCount ($(if($IncludeEscalations){$escalations.Count}else{0})) `
    -MinRiskLevel $MinRiskLevel `
    -LookbackHours $LookbackHours `
    -Rows $rowsForCard `
    -MaxRows $MaxRows

$payload = @{
    attachments = @(
        @{
            contentType = "application/vnd.microsoft.card.adaptive"
            content     = $card
            contentUrl  = $null
        }
    )
} | ConvertTo-Json -Depth 12

$headers = @{ "Content-Type" = "application/json" }
if ($SharedSecretHeaderName -and $SharedSecretHeaderValue) {
    $headers[$SharedSecretHeaderName] = $SharedSecretHeaderValue
}

try {
    Invoke-RestMethod -Method Post -Uri $WorkflowUrl -Headers $headers -Body $payload `
        -StatusCodeVariable sc -ResponseHeadersVariable rh | Out-Null
    Write-Host "Posted Adaptive Card to Teams. Status $sc, run-id $($rh['x-ms-workflow-run-id'])."
} catch {
    Write-Host "ERROR posting to Teams: $($_.Exception.Message)" -ForegroundColor Red

    # PS7: Response is HttpResponseMessage
    $resp = $_.Exception.Response
    if ($resp -is [System.Net.Http.HttpResponseMessage]) {
        try {
            $detail = $resp.Content.ReadAsStringAsync().Result
            if ($detail) { Write-Host "Flow response: $detail" -ForegroundColor Yellow }
        } catch {}
    } elseif ($_.ErrorDetails -and $_.ErrorDetails.Message) {
        Write-Host "Details: $($_.ErrorDetails.Message)" -ForegroundColor Yellow
    }
    throw
}

# ----------------------------
# Persist state
# ----------------------------
Set-State $currentMap
