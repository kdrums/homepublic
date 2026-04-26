#Requires -Modules ActiveDirectory
<#
.SYNOPSIS
Builds a forest-wide Active Directory cleanup assessment for users, computers, and groups.

.DESCRIPTION
This script is designed for single-forest, multi-domain environments where the goal is
cleanup, rationalization, and risk discovery without changing anything in Active Directory.

Best-practice scanning model:
- Enumerate domains from the forest and query each domain directly instead of relying on the
  Global Catalog, because cleanup work needs full object attributes.
- Use a single consistent writable DC per domain during the run to keep results internally
  consistent and easier to troubleshoot.
- Stay read-only and export both raw data and findings so operators can validate before taking action.
- Use paged searches and a curated property set for scale, then do correlation after collection
  for forest-wide checks such as duplicate SPNs.
- Treat the HTML report as the decision dashboard and the CSV exports as the working dataset for
  remediation waves, exception review, and owner assignment.

.PARAMETER OutputDirectory
Directory where the HTML, CSV, and log files will be written.

.PARAMETER Domains
Optional subset of forest domains to scan. By default, every domain in the forest is scanned.

.PARAMETER BootstrapServer
Optional server used only to discover the forest. Each target domain is then queried through a
domain-local writable DC selected during the run.

.PARAMETER Credential
Optional credential used for all AD queries.

.PARAMETER StaleUserDays
Days since last logon before an enabled user is considered stale.

.PARAMETER StaleComputerDays
Days since last logon before an enabled computer is considered stale.

.PARAMETER StaleGroupDays
Days since last change before a group is considered stale.

.PARAMETER ResultPageSize
Paged search size for AD cmdlets.

.PARAMETER IncludeGroupMembershipCsv
Exports a direct-membership edge list for groups. This can become very large in big environments.

.PARAMETER SkipDuplicateSpnAnalysis
Skips the forest-wide duplicate SPN correlation step.

.PARAMETER MaxHtmlRowsPerSection
Limits large finding tables in the HTML report so the report stays readable.

.PARAMETER SuppressionsCsvPath
Optional path to a CSV file containing finding suppressions. Supported columns:
Enabled,ObjectType,MatchProperty,MatchValue,Rule,Reason

.EXAMPLE
.\Get-ADCleanupForestReport.ps1 -OutputDirectory C:\Reports\ADCleanup

.EXAMPLE
.\Get-ADCleanupForestReport.ps1 -BootstrapServer dc01.corp.contoso.com -Credential (Get-Credential) -IncludeGroupMembershipCsv
#>
[CmdletBinding()]
param(
    [Parameter()]
    [string]$OutputDirectory = (Join-Path -Path (Get-Location) -ChildPath ("ADCleanupReport-{0}" -f (Get-Date -Format "yyyyMMdd-HHmmss"))),

    [Parameter()]
    [string[]]$Domains,

    [Parameter()]
    [string]$BootstrapServer,

    [Parameter()]
    [System.Management.Automation.PSCredential]$Credential,

    [Parameter()]
    [ValidateRange(30, 3650)]
    [int]$StaleUserDays = 90,

    [Parameter()]
    [ValidateRange(30, 3650)]
    [int]$StaleComputerDays = 60,

    [Parameter()]
    [ValidateRange(30, 3650)]
    [int]$StaleGroupDays = 180,

    [Parameter()]
    [ValidateRange(100, 5000)]
    [int]$ResultPageSize = 1000,

    [Parameter()]
    [switch]$IncludeGroupMembershipCsv,

    [Parameter()]
    [switch]$SkipDuplicateSpnAnalysis,

    [Parameter()]
    [ValidateRange(10, 500)]
    [int]$MaxHtmlRowsPerSection = 75,

    [Parameter()]
    [string]$SuppressionsCsvPath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$null = New-Item -Path $OutputDirectory -ItemType Directory -Force
$script:LogPath = Join-Path -Path $OutputDirectory -ChildPath "ADCleanup-Scan.log"
$script:RunStarted = Get-Date
$script:Now = Get-Date

function Write-ScanLog {
    param(
        [Parameter(Mandatory)]
        [string]$Message,

        [Parameter()]
        [ValidateSet("INFO", "WARN", "ERROR")]
        [string]$Level = "INFO"
    )

    $line = "[{0}] [{1}] {2}" -f (Get-Date -Format "yyyy-MM-dd HH:mm:ss"), $Level, $Message
    Write-Host $line
    Add-Content -Path $script:LogPath -Value $line
}

function New-CommonAdParameters {
    param(
        [Parameter()]
        [string]$ServerName
    )

    $parameters = @{
        ErrorAction = "Stop"
    }

    if ($ServerName) {
        $parameters.Server = $ServerName
    }

    if ($Credential) {
        $parameters.Credential = $Credential
    }

    return $parameters
}

function Resolve-ForestQueryServers {
    param(
        [Parameter()]
        [string]$PreferredServer
    )

    $candidates = [System.Collections.Generic.List[string]]::new()

    if (-not [string]::IsNullOrWhiteSpace($PreferredServer)) {
        $candidates.Add($PreferredServer.Trim())
    }

    $userDnsDomain = $env:USERDNSDOMAIN
    if (-not [string]::IsNullOrWhiteSpace($userDnsDomain)) {
        $candidates.Add($userDnsDomain.Trim())
    }

    $logonServer = $env:LOGONSERVER
    if (-not [string]::IsNullOrWhiteSpace($logonServer)) {
        $candidates.Add($logonServer.Trim().TrimStart('\'))
    }

    $distinct = [System.Collections.Generic.List[string]]::new()
    foreach ($candidate in $candidates) {
        if (-not [string]::IsNullOrWhiteSpace($candidate) -and -not $distinct.Contains($candidate)) {
            $distinct.Add($candidate)
        }
    }

    return @($distinct)
}

function Get-ForestContext {
    param(
        [Parameter()]
        [string]$PreferredServer
    )

    $lastError = $null
    $candidates = Resolve-ForestQueryServers -PreferredServer $PreferredServer

    foreach ($candidate in $candidates) {
        try {
            $forestParameters = New-CommonAdParameters -ServerName $candidate
            $forest = Get-ADForest @forestParameters
            return [pscustomobject]@{
                Forest     = $forest
                QueryServer = $candidate
            }
        } catch {
            $lastError = $_
            Write-ScanLog -Message "Forest discovery failed using server '$candidate'. $_" -Level "WARN"
        }
    }

    try {
        $forestParameters = New-CommonAdParameters
        $forest = Get-ADForest @forestParameters
        return [pscustomobject]@{
            Forest     = $forest
            QueryServer = $null
        }
    } catch {
        $lastError = $_
    }

    $candidateList = if ($candidates.Count -gt 0) { $candidates -join ", " } else { "(none)" }
    throw "Unable to discover forest information. Tried servers: $candidateList, then default context. If you passed -BootstrapServer with a short/NetBIOS name, retry with a DNS FQDN of a domain controller. Last error: $lastError"
}

function ConvertTo-JoinedString {
    param(
        [Parameter()]
        $Value,

        [Parameter()]
        [string]$Delimiter = "; "
    )

    if ($null -eq $Value) {
        return $null
    }

    if ($Value -is [string]) {
        return $Value
    }

    $items = @($Value | Where-Object { $null -ne $_ -and -not [string]::IsNullOrWhiteSpace([string]$_) } | ForEach-Object { [string]$_ })
    if ($items.Count -eq 0) {
        return $null
    }

    return ($items -join $Delimiter)
}

function ConvertTo-FileTimeDate {
    param(
        [Parameter()]
        $Value
    )

    if ($null -eq $Value) {
        return $null
    }

    try {
        $intValue = [Int64]$Value
        if ($intValue -le 0) {
            return $null
        }

        return [DateTime]::FromFileTime($intValue)
    } catch {
        return $null
    }
}

function Get-DaysOld {
    param(
        [Parameter()]
        $Date
    )

    if ($null -eq $Date) {
        return $null
    }

    try {
        $dateValue = [DateTime]$Date
        return [int][Math]::Floor(($script:Now - $dateValue).TotalDays)
    } catch {
        return $null
    }
}

function Get-ContainerPathFromDistinguishedName {
    param(
        [Parameter()]
        [string]$DistinguishedName
    )

    if ([string]::IsNullOrWhiteSpace($DistinguishedName)) {
        return $null
    }

    $path = $DistinguishedName -replace "^CN=[^,]+,", ""
    $path = $path -replace "(,DC=[^,]+)+$", ""
    if ($path -eq $DistinguishedName -or [string]::IsNullOrWhiteSpace($path)) {
        return "<domain-root>"
    }

    return $path
}

function Get-SidRid {
    param(
        [Parameter()]
        $SidValue
    )

    if ($null -eq $SidValue) {
        return $null
    }

    try {
        $text = [string]$SidValue
        return [int]($text.Split("-")[-1])
    } catch {
        return $null
    }
}

function Get-RiskTier {
    param(
        [Parameter(Mandatory)]
        [int]$RiskScore
    )

    if ($RiskScore -ge 70) {
        return "High"
    }

    if ($RiskScore -ge 30) {
        return "Medium"
    }

    if ($RiskScore -gt 0) {
        return "Low"
    }

    return "None"
}

function Test-LegacyOperatingSystem {
    param(
        [Parameter()]
        [string]$OperatingSystem
    )

    if ([string]::IsNullOrWhiteSpace($OperatingSystem)) {
        return $false
    }

    return [bool]($OperatingSystem -match "Windows XP|Windows Vista|Windows 7|Windows 8(\.1)?|Windows Server 2003|Windows Server 2008|Windows Server 2012")
}

function Test-PrivilegedGroup {
    param(
        [Parameter(Mandatory)]
        $Group
    )

    $wellKnownRids = @(512, 516, 518, 519, 520, 521, 522, 525, 526, 527, 544, 548, 549, 550, 551, 552)
    $wellKnownNames = @(
        "Administrators",
        "Account Operators",
        "Server Operators",
        "Backup Operators",
        "Print Operators",
        "Replicator",
        "Domain Admins",
        "Domain Controllers",
        "Read-only Domain Controllers",
        "Schema Admins",
        "Enterprise Admins",
        "Group Policy Creator Owners",
        "DnsAdmins",
        "Protected Users",
        "Key Admins",
        "Enterprise Key Admins",
        "Incoming Forest Trust Builders"
    )

    $rid = Get-SidRid -SidValue $Group.SID
    if ($rid -in $wellKnownRids) {
        return $true
    }

    if ($Group.AdminCount -eq 1) {
        return $true
    }

    if ($Group.SamAccountName -in $wellKnownNames -or $Group.Name -in $wellKnownNames) {
        return $true
    }

    return $false
}

function Test-BuiltInAccount {
    param(
        [Parameter(Mandatory)]
        $User
    )

    $rid = Get-SidRid -SidValue $User.SID
    return ($rid -in @(500, 501, 502))
}

function Test-BuiltInGroup {
    param(
        [Parameter(Mandatory)]
        $Group
    )

    $dn = [string]$Group.DistinguishedName
    if ($dn -match "^CN=Builtin,") {
        return $true
    }

    $sidText = [string]$Group.SID
    if ($sidText -like "S-1-5-32-*") {
        return $true
    }

    $rid = Get-SidRid -SidValue $Group.SID
    $wellKnownDefaultGroupRids = @(
        498, # Enterprise Read-only Domain Controllers
        512, # Domain Admins
        513, # Domain Users
        514, # Domain Guests
        515, # Domain Computers
        516, # Domain Controllers
        517, # Cert Publishers
        518, # Schema Admins
        519, # Enterprise Admins
        520, # Group Policy Creator Owners
        521, # Read-only Domain Controllers
        522, # Cloneable Domain Controllers
        553, # RAS and IAS Servers
        571, # Allowed RODC Password Replication Group
        572, # Denied RODC Password Replication Group
        525, # Protected Users
        526, # Key Admins
        527  # Enterprise Key Admins
    )
    if ($rid -in $wellKnownDefaultGroupRids) {
        return $true
    }

    $wellKnownDefaultGroupNames = @(
        "RAS and IAS Servers",
        "Allowed RODC Password Replication Group",
        "Denied RODC Password Replication Group",
        "Forest Trust Accounts",
        "External Trust Accounts"
    )
    if ($Group.SamAccountName -in $wellKnownDefaultGroupNames -or $Group.Name -in $wellKnownDefaultGroupNames) {
        return $true
    }

    return $false
}

function Test-DomainControllerComputer {
    param(
        [Parameter(Mandatory)]
        $Computer
    )

    # DC computer accounts are typically primary group 516 (Domain Controllers).
    if ($null -ne $Computer.PrimaryGroupID -and [int]$Computer.PrimaryGroupID -eq 516) {
        return $true
    }

    return $false
}

function Add-RecordFlags {
    param(
        [Parameter(Mandatory)]
        [pscustomobject]$Record,

        [Parameter(Mandatory)]
        [string[]]$Flags,

        [Parameter()]
        [int]$AdditionalRisk = 0
    )

    $existing = @()
    if (-not [string]::IsNullOrWhiteSpace($Record.CleanupFlags)) {
        $existing = @($Record.CleanupFlags -split "; " | Where-Object { $_ })
    }

    $combined = @($existing + $Flags | Where-Object { $_ } | Sort-Object -Unique)
    $Record.CleanupFlags = ConvertTo-JoinedString -Value $combined
    $Record.FindingCount = $combined.Count
    $Record.RiskScore = [int]$Record.RiskScore + $AdditionalRisk
    $Record.RiskTier = Get-RiskTier -RiskScore $Record.RiskScore
}

function Get-RuleRiskWeight {
    param(
        [Parameter()]
        [string]$Flag
    )

    switch -Regex ($Flag) {
        "^Disabled(User|Computer)$" { return 5 }
        "^StaleEnabledUser>" { return 35 }
        "^StaleEnabledComputer>" { return 35 }
        "^NeverLoggedOn$" { return 20 }
        "^PasswordNeverExpires$" { return 15 }
        "^PasswordNotRequired$" { return 25 }
        "^AdminCountSet$" { return 20 }
        "^ExpiredAccount$" { return 15 }
        "^LockedOut$" { return 5 }
        "^SIDHistoryPresent$" { return 15 }
        "^PasswordAge>365d$" { return 10 }
        "^MachinePasswordAge>90d$" { return 10 }
        "^PrivilegedObjectNotProtected$" { return 10 }
        "^LegacyOperatingSystem$" { return 25 }
        "^EmptyGroup$" { return 15 }
        "^GroupNoChange>" { return 10 }
        "^LargePrivilegedGroup$" { return 25 }
        "^PrivilegedGroupNotProtected$" { return 10 }
        "^PrivilegedGroupNoOwner$" { return 10 }
        "^DuplicateSPN$" { return 30 }
        default { return 0 }
    }
}

function Get-FindingConfidence {
    param(
        [Parameter(Mandatory)]
        [pscustomobject]$Record
    )

    if ($Record.FindingCount -le 0) {
        return "None"
    }

    $confidenceScore = 0
    if ($Record.RiskScore -ge 70) {
        $confidenceScore += 3
    } elseif ($Record.RiskScore -ge 30) {
        $confidenceScore += 2
    } else {
        $confidenceScore += 1
    }

    if ($Record.FindingCount -ge 4) {
        $confidenceScore += 2
    } elseif ($Record.FindingCount -ge 2) {
        $confidenceScore += 1
    }

    $flags = @()
    if (-not [string]::IsNullOrWhiteSpace($Record.CleanupFlags)) {
        $flags = @($Record.CleanupFlags -split "; " | Where-Object { $_ })
    }

    if ($flags -contains "DuplicateSPN") {
        $confidenceScore += 2
    }

    if ($Record.IsPrivileged) {
        $confidenceScore += 1
    }

    if ($Record.LikelyServiceAccount -and $Record.ObjectType -eq "User" -and $flags.Count -eq 1 -and $flags[0] -eq "PasswordNeverExpires") {
        $confidenceScore -= 1
    }

    if ($confidenceScore -ge 7) {
        return "High"
    }

    if ($confidenceScore -ge 4) {
        return "Medium"
    }

    return "Low"
}

function Get-RecommendedAction {
    param(
        [Parameter(Mandatory)]
        [pscustomobject]$Record
    )

    if ($Record.FindingCount -le 0) {
        return "No immediate action."
    }

    $flags = @()
    if (-not [string]::IsNullOrWhiteSpace($Record.CleanupFlags)) {
        $flags = @($Record.CleanupFlags -split "; " | Where-Object { $_ })
    }

    if ($flags -contains "DuplicateSPN") {
        return "Investigate SPN ownership and remediate duplicates before making account cleanup changes."
    }

    if ($Record.ObjectType -eq "User" -and $Record.Enabled -and $Record.IsStale -and -not $Record.LikelyServiceAccount) {
        return "Validate with manager or owner, then disable and remove after retention policy review."
    }

    if ($Record.ObjectType -eq "Computer" -and $Record.Enabled -and $Record.IsStale) {
        return "Validate asset status, then disable and retire the account after quarantine."
    }

    if ($Record.ObjectType -eq "Group" -and $Record.MemberCount -eq 0) {
        return "Confirm no business dependency and remove or archive the empty group."
    }

    if ($Record.IsPrivileged) {
        return "Require owner attestation and privileged access review before any change."
    }

    return "Review flags with the object owner and either remediate or document an exception."
}

function Resolve-SuppressionsPath {
    param(
        [Parameter()]
        [string]$PathHint
    )

    if (-not [string]::IsNullOrWhiteSpace($PathHint)) {
        return $PathHint
    }

    $scriptDirectory = if (-not [string]::IsNullOrWhiteSpace($PSScriptRoot)) { $PSScriptRoot } else { (Get-Location).Path }
    $defaultPath = Join-Path -Path $scriptDirectory -ChildPath "ADCleanup-Suppressions.csv"
    if (Test-Path -LiteralPath $defaultPath) {
        return $defaultPath
    }

    return $null
}

function Get-FindingSuppressions {
    param(
        [Parameter()]
        [string]$PathHint
    )

    $resolvedPath = Resolve-SuppressionsPath -PathHint $PathHint
    if ([string]::IsNullOrWhiteSpace($resolvedPath)) {
        return @()
    }

    if (-not (Test-Path -LiteralPath $resolvedPath)) {
        if (-not [string]::IsNullOrWhiteSpace($PathHint)) {
            Write-ScanLog -Message "Suppressions file '$resolvedPath' was not found. Continuing without suppressions." -Level "WARN"
        }
        return @()
    }

    try {
        $rows = @(Import-Csv -Path $resolvedPath -ErrorAction Stop)
    } catch {
        Write-ScanLog -Message "Failed to read suppressions file '$resolvedPath'. $_" -Level "WARN"
        return @()
    }

    $suppressions = [System.Collections.Generic.List[object]]::new()
    foreach ($row in $rows) {
        $enabled = $true
        if ($null -ne $row.Enabled -and -not [string]::IsNullOrWhiteSpace([string]$row.Enabled)) {
            try {
                $enabled = [bool]::Parse([string]$row.Enabled)
            } catch {
                $enabled = -not ([string]$row.Enabled -match "^(0|no|false)$")
            }
        }

        if (-not $enabled) {
            continue
        }

        $suppressions.Add([pscustomobject]@{
            ObjectType    = if ([string]::IsNullOrWhiteSpace([string]$row.ObjectType)) { "*" } else { [string]$row.ObjectType }
            MatchProperty = if ([string]::IsNullOrWhiteSpace([string]$row.MatchProperty)) { "SamAccountName" } else { [string]$row.MatchProperty }
            MatchValue    = [string]$row.MatchValue
            Rule          = if ([string]::IsNullOrWhiteSpace([string]$row.Rule)) { "*" } else { [string]$row.Rule }
            Reason        = [string]$row.Reason
        }) | Out-Null
    }

    Write-ScanLog -Message "Loaded $($suppressions.Count) active suppression rule(s) from $resolvedPath"
    return [object[]]($suppressions.ToArray())
}

function Test-SuppressionValueMatch {
    param(
        [Parameter()]
        [string]$Actual,

        [Parameter()]
        [string]$ExpectedPattern
    )

    if ([string]::IsNullOrWhiteSpace($ExpectedPattern)) {
        return $false
    }

    if ($ExpectedPattern.Contains("*") -or $ExpectedPattern.Contains("?")) {
        return ($Actual -like $ExpectedPattern)
    }

    return ($Actual -ieq $ExpectedPattern)
}

function Apply-RecordSuppressions {
    param(
        [Parameter(Mandatory)]
        [pscustomobject]$Record,

        [Parameter(Mandatory)]
        [object[]]$Suppressions
    )

    if ($Suppressions.Count -eq 0 -or [string]::IsNullOrWhiteSpace($Record.CleanupFlags)) {
        return
    }

    $activeFlags = @($Record.CleanupFlags -split "; " | Where-Object { $_ })
    if ($activeFlags.Count -eq 0) {
        return
    }

    $suppressedFlags = [System.Collections.Generic.List[string]]::new()
    $suppressionReasons = [System.Collections.Generic.List[string]]::new()

    foreach ($suppression in $Suppressions) {
        if ($suppression.ObjectType -ne "*" -and $suppression.ObjectType -ine $Record.ObjectType) {
            continue
        }

        $propertyName = [string]$suppression.MatchProperty
        $actualValue = ""
        if ($null -ne $Record.PSObject.Properties[$propertyName]) {
            $actualValue = [string]$Record.$propertyName
        }

        if (-not (Test-SuppressionValueMatch -Actual $actualValue -ExpectedPattern ([string]$suppression.MatchValue))) {
            continue
        }

        $rulePattern = [string]$suppression.Rule
        $matchingFlags = if ($rulePattern -eq "*") {
            @($activeFlags)
        } else {
            @($activeFlags | Where-Object { Test-SuppressionValueMatch -Actual $_ -ExpectedPattern $rulePattern })
        }

        foreach ($flag in $matchingFlags) {
            if (-not $suppressedFlags.Contains($flag)) {
                $suppressedFlags.Add($flag) | Out-Null
            }
        }

        if (-not [string]::IsNullOrWhiteSpace([string]$suppression.Reason) -and -not $suppressionReasons.Contains([string]$suppression.Reason)) {
            $suppressionReasons.Add([string]$suppression.Reason) | Out-Null
        }
    }

    if ($suppressedFlags.Count -eq 0) {
        return
    }

    foreach ($flag in $suppressedFlags) {
        $activeFlags = @($activeFlags | Where-Object { $_ -ne $flag })
        $Record.RiskScore = [Math]::Max(0, ([int]$Record.RiskScore - (Get-RuleRiskWeight -Flag $flag)))
    }

    $Record.SuppressedFlags = ConvertTo-JoinedString -Value @($suppressedFlags)
    $Record.SuppressionReason = ConvertTo-JoinedString -Value @($suppressionReasons)
    $Record.CleanupFlags = ConvertTo-JoinedString -Value $activeFlags
    $Record.FindingCount = $activeFlags.Count
    if ($Record.FindingCount -eq 0) {
        $Record.RiskScore = 0
    }
    $Record.RiskTier = Get-RiskTier -RiskScore ([int]$Record.RiskScore)
}

function Resolve-DomainController {
    param(
        [Parameter(Mandatory)]
        [string]$DomainName
    )

    try {
        $discoveryParameters = @{
            ErrorAction = "Stop"
        }

        if ($Credential) {
            $discoveryParameters.Credential = $Credential
        }

        $dc = Get-ADDomainController -Discover -DomainName $DomainName -Writable -NextClosestSite @discoveryParameters
        if ($dc.HostName) {
            return $dc.HostName
        }
    } catch {
        Write-ScanLog -Message "Writable DC discovery failed for $DomainName. $_" -Level "WARN"
    }

    try {
        $domainParameters = New-CommonAdParameters -ServerName $DomainName
        $domain = Get-ADDomain -Identity $DomainName @domainParameters
        if ($domain.PDCEmulator) {
            return $domain.PDCEmulator
        }
    } catch {
        Write-ScanLog -Message "PDC lookup failed for $DomainName. $_" -Level "WARN"
    }

    return $DomainName
}

function New-UserInventoryRecord {
    param(
        [Parameter(Mandatory)]
        $User,

        [Parameter(Mandatory)]
        [string]$ForestName,

        [Parameter(Mandatory)]
        [string]$DomainName,

        [Parameter(Mandatory)]
        [string]$DomainController
    )

    $servicePrincipalNames = @($User.ServicePrincipalName | Where-Object { $_ })
    $sidHistory = @($User.SIDHistory | ForEach-Object { [string]$_ })
    $lastLogonDate = if ($User.LastLogonDate) { [DateTime]$User.LastLogonDate } else { $null }
    $passwordLastSet = if ($User.PasswordLastSet) { [DateTime]$User.PasswordLastSet } else { $null }
    $passwordExpiryDate = ConvertTo-FileTimeDate -Value $User."msDS-UserPasswordExpiryTimeComputed"
    $accountExpirationDate = if ($User.AccountExpirationDate) { [DateTime]$User.AccountExpirationDate } else { $null }
    $createdDate = if ($User.WhenCreated) { [DateTime]$User.WhenCreated } else { $null }
    $changedDate = if ($User.WhenChanged) { [DateTime]$User.WhenChanged } else { $null }
    $adminCount = if ($null -ne $User.AdminCount) { [int]$User.AdminCount } else { 0 }
    $passwordAgeDays = Get-DaysOld -Date $passwordLastSet
    $neverLoggedOn = $null -eq $lastLogonDate
    $staleDays = if ($lastLogonDate) { Get-DaysOld -Date $lastLogonDate } else { Get-DaysOld -Date $createdDate }
    $isStale = [bool]($User.Enabled -and $null -ne $staleDays -and $staleDays -ge $StaleUserDays)
    $likelyServiceAccount = [bool]($servicePrincipalNames.Count -gt 0 -or $User.SamAccountName -match "^(svc|sa|sql|app|adm|system)[-_\.]")

    $flags = [System.Collections.Generic.List[string]]::new()
    $riskScore = 0

    if (-not $User.Enabled) {
        $flags.Add("DisabledUser")
        $riskScore += 5
    }

    if ($isStale) {
        $flags.Add("StaleEnabledUser>{0}d" -f $StaleUserDays)
        $riskScore += 35
    }

    if ($User.Enabled -and $neverLoggedOn -and $null -ne $createdDate -and (Get-DaysOld -Date $createdDate) -ge $StaleUserDays) {
        $flags.Add("NeverLoggedOn")
        $riskScore += 20
    }

    if ($User.PasswordNeverExpires) {
        $flags.Add("PasswordNeverExpires")
        $riskScore += 15
    }

    if ($User.PasswordNotRequired) {
        $flags.Add("PasswordNotRequired")
        $riskScore += 25
    }

    if ($adminCount -eq 1) {
        $flags.Add("AdminCountSet")
        $riskScore += 20
    }

    if ($accountExpirationDate -and $accountExpirationDate -lt $script:Now) {
        $flags.Add("ExpiredAccount")
        $riskScore += 15
    }

    if ($User.LockedOut) {
        $flags.Add("LockedOut")
        $riskScore += 5
    }

    if ($sidHistory.Count -gt 0) {
        $flags.Add("SIDHistoryPresent")
        $riskScore += 15
    }

    if ($null -ne $passwordAgeDays -and $passwordAgeDays -ge 365 -and $User.Enabled) {
        $flags.Add("PasswordAge>365d")
        $riskScore += 10
    }

    if ($adminCount -eq 1 -and -not $User.ProtectedFromAccidentalDeletion) {
        $flags.Add("PrivilegedObjectNotProtected")
        $riskScore += 10
    }

    return [pscustomobject][ordered]@{
        Forest                          = $ForestName
        Domain                          = $DomainName
        DomainController                = $DomainController
        ObjectType                      = "User"
        Name                            = $User.Name
        SamAccountName                  = $User.SamAccountName
        UserPrincipalName               = $User.UserPrincipalName
        DisplayName                     = $User.DisplayName
        DistinguishedName               = $User.DistinguishedName
        CanonicalName                   = $User.CanonicalName
        OUPath                          = Get-ContainerPathFromDistinguishedName -DistinguishedName $User.DistinguishedName
        ObjectGuid                      = [string]$User.ObjectGuid
        ObjectSid                       = [string]$User.SID
        Rid                             = Get-SidRid -SidValue $User.SID
        Enabled                         = [bool]$User.Enabled
        IsPrivileged                    = [bool]($adminCount -eq 1)
        IsDomainController              = $false
        LikelyServiceAccount            = $likelyServiceAccount
        WhenCreated                     = $createdDate
        WhenChanged                     = $changedDate
        LastLogonDate                   = $lastLogonDate
        PasswordLastSet                 = $passwordLastSet
        PasswordAgeDays                 = $passwordAgeDays
        PasswordExpiryDate              = $passwordExpiryDate
        AccountExpirationDate           = $accountExpirationDate
        NeverLoggedOn                   = $neverLoggedOn
        StaleDays                       = $staleDays
        IsStale                         = $isStale
        Description                     = $User.Description
        Department                      = $User.Department
        Title                           = $User.Title
        Company                         = $User.Company
        Mail                            = $User.Mail
        Manager                         = $User.Manager
        ManagedBy                       = $null
        DnsHostName                     = $null
        OperatingSystem                 = $null
        OperatingSystemVersion          = $null
        OperatingSystemServicePack      = $null
        GroupCategory                   = $null
        GroupScope                      = $null
        MemberCount                     = $null
        LockedOut                       = [bool]$User.LockedOut
        PasswordNeverExpires            = [bool]$User.PasswordNeverExpires
        PasswordNotRequired             = [bool]$User.PasswordNotRequired
        SmartcardLogonRequired          = [bool]$User.SmartcardLogonRequired
        DoesNotRequirePreAuth           = [bool]$User.DoesNotRequirePreAuth
        TrustedForDelegation            = [bool]$User.TrustedForDelegation
        TrustedToAuthForDelegation      = [bool]$User.TrustedToAuthForDelegation
        ProtectedFromAccidentalDeletion = [bool]$User.ProtectedFromAccidentalDeletion
        AdminCount                      = $adminCount
        PrimaryGroupId                  = if ($null -ne $User.PrimaryGroupID) { [int]$User.PrimaryGroupID } else { $null }
        SIDHistoryCount                 = $sidHistory.Count
        SIDHistory                      = ConvertTo-JoinedString -Value $sidHistory
        ServicePrincipalNameCount       = $servicePrincipalNames.Count
        ServicePrincipalNames           = ConvertTo-JoinedString -Value $servicePrincipalNames
        IsLegacyOperatingSystem         = $false
        DuplicateSpnCount               = 0
        DuplicateSpns                   = $null
        CleanupFlags                    = ConvertTo-JoinedString -Value @($flags | Sort-Object -Unique)
        SuppressedFlags                 = $null
        SuppressionReason               = $null
        FindingCount                    = $flags.Count
        RiskScore                       = $riskScore
        RiskTier                        = Get-RiskTier -RiskScore $riskScore
        FindingConfidence               = "None"
        RecommendedAction               = "No immediate action."
    }
}

function New-ComputerInventoryRecord {
    param(
        [Parameter(Mandatory)]
        $Computer,

        [Parameter(Mandatory)]
        [string]$ForestName,

        [Parameter(Mandatory)]
        [string]$DomainName,

        [Parameter(Mandatory)]
        [string]$DomainController
    )

    $servicePrincipalNames = @($Computer.ServicePrincipalName | Where-Object { $_ })
    $sidHistory = @($Computer.SIDHistory | ForEach-Object { [string]$_ })
    $lastLogonDate = if ($Computer.LastLogonDate) { [DateTime]$Computer.LastLogonDate } else { $null }
    $passwordLastSet = if ($Computer.PasswordLastSet) { [DateTime]$Computer.PasswordLastSet } else { $null }
    $createdDate = if ($Computer.WhenCreated) { [DateTime]$Computer.WhenCreated } else { $null }
    $changedDate = if ($Computer.WhenChanged) { [DateTime]$Computer.WhenChanged } else { $null }
    $adminCount = if ($null -ne $Computer.AdminCount) { [int]$Computer.AdminCount } else { 0 }
    $passwordAgeDays = Get-DaysOld -Date $passwordLastSet
    $neverLoggedOn = $null -eq $lastLogonDate
    $staleDays = if ($lastLogonDate) { Get-DaysOld -Date $lastLogonDate } else { Get-DaysOld -Date $createdDate }
    $isStale = [bool]($Computer.Enabled -and $null -ne $staleDays -and $staleDays -ge $StaleComputerDays)
    $isLegacyOperatingSystem = Test-LegacyOperatingSystem -OperatingSystem $Computer.OperatingSystem
    $primaryGroupId = if ($null -ne $Computer.PrimaryGroupID) { [int]$Computer.PrimaryGroupID } else { $null }
    $isDomainController = [bool]($primaryGroupId -eq 516)
    $isPrivileged = [bool]($adminCount -eq 1 -or $isDomainController)

    $flags = [System.Collections.Generic.List[string]]::new()
    $riskScore = 0

    if (-not $Computer.Enabled) {
        $flags.Add("DisabledComputer")
        $riskScore += 5
    }

    if ($isStale) {
        $flags.Add("StaleEnabledComputer>{0}d" -f $StaleComputerDays)
        $riskScore += 35
    }

    if ($Computer.Enabled -and $neverLoggedOn -and $null -ne $createdDate -and (Get-DaysOld -Date $createdDate) -ge $StaleComputerDays) {
        $flags.Add("NeverLoggedOn")
        $riskScore += 20
    }

    if ($isLegacyOperatingSystem) {
        $flags.Add("LegacyOperatingSystem")
        $riskScore += 25
    }

    if ($sidHistory.Count -gt 0) {
        $flags.Add("SIDHistoryPresent")
        $riskScore += 15
    }

    if ($null -ne $passwordAgeDays -and $passwordAgeDays -ge 90 -and $Computer.Enabled) {
        $flags.Add("MachinePasswordAge>90d")
        $riskScore += 10
    }

    if ($isPrivileged -and -not $Computer.ProtectedFromAccidentalDeletion) {
        $flags.Add("PrivilegedObjectNotProtected")
        $riskScore += 10
    }

    return [pscustomobject][ordered]@{
        Forest                          = $ForestName
        Domain                          = $DomainName
        DomainController                = $DomainController
        ObjectType                      = "Computer"
        Name                            = $Computer.Name
        SamAccountName                  = $Computer.SamAccountName
        UserPrincipalName               = $null
        DisplayName                     = $null
        DistinguishedName               = $Computer.DistinguishedName
        CanonicalName                   = $Computer.CanonicalName
        OUPath                          = Get-ContainerPathFromDistinguishedName -DistinguishedName $Computer.DistinguishedName
        ObjectGuid                      = [string]$Computer.ObjectGuid
        ObjectSid                       = [string]$Computer.SID
        Rid                             = Get-SidRid -SidValue $Computer.SID
        Enabled                         = [bool]$Computer.Enabled
        IsPrivileged                    = $isPrivileged
        IsDomainController              = $isDomainController
        LikelyServiceAccount            = $false
        WhenCreated                     = $createdDate
        WhenChanged                     = $changedDate
        LastLogonDate                   = $lastLogonDate
        PasswordLastSet                 = $passwordLastSet
        PasswordAgeDays                 = $passwordAgeDays
        PasswordExpiryDate              = $null
        AccountExpirationDate           = $null
        NeverLoggedOn                   = $neverLoggedOn
        StaleDays                       = $staleDays
        IsStale                         = $isStale
        Description                     = $Computer.Description
        Department                      = $null
        Title                           = $null
        Company                         = $null
        Mail                            = $null
        Manager                         = $null
        ManagedBy                       = $Computer.ManagedBy
        DnsHostName                     = $Computer.DnsHostName
        OperatingSystem                 = $Computer.OperatingSystem
        OperatingSystemVersion          = $Computer.OperatingSystemVersion
        OperatingSystemServicePack      = $Computer.OperatingSystemServicePack
        GroupCategory                   = $null
        GroupScope                      = $null
        MemberCount                     = $null
        LockedOut                       = $false
        PasswordNeverExpires            = $false
        PasswordNotRequired             = $false
        SmartcardLogonRequired          = $false
        DoesNotRequirePreAuth           = $false
        TrustedForDelegation            = [bool]$Computer.TrustedForDelegation
        TrustedToAuthForDelegation      = [bool]$Computer.TrustedToAuthForDelegation
        ProtectedFromAccidentalDeletion = [bool]$Computer.ProtectedFromAccidentalDeletion
        AdminCount                      = $adminCount
        PrimaryGroupId                  = $primaryGroupId
        SIDHistoryCount                 = $sidHistory.Count
        SIDHistory                      = ConvertTo-JoinedString -Value $sidHistory
        ServicePrincipalNameCount       = $servicePrincipalNames.Count
        ServicePrincipalNames           = ConvertTo-JoinedString -Value $servicePrincipalNames
        IsLegacyOperatingSystem         = $isLegacyOperatingSystem
        DuplicateSpnCount               = 0
        DuplicateSpns                   = $null
        CleanupFlags                    = ConvertTo-JoinedString -Value @($flags | Sort-Object -Unique)
        SuppressedFlags                 = $null
        SuppressionReason               = $null
        FindingCount                    = $flags.Count
        RiskScore                       = $riskScore
        RiskTier                        = Get-RiskTier -RiskScore $riskScore
        FindingConfidence               = "None"
        RecommendedAction               = "No immediate action."
    }
}

function New-GroupInventoryRecord {
    param(
        [Parameter(Mandatory)]
        $Group,

        [Parameter(Mandatory)]
        [string]$ForestName,

        [Parameter(Mandatory)]
        [string]$DomainName,

        [Parameter(Mandatory)]
        [string]$DomainController,

        [Parameter()]
        [AllowNull()]
        [AllowEmptyCollection()]
        [System.Collections.Generic.List[object]]$GroupMembershipEdgeList
    )

    $members = @($Group.member | Where-Object { $_ })
    $sidHistory = @($Group.SIDHistory | ForEach-Object { [string]$_ })
    $createdDate = if ($Group.WhenCreated) { [DateTime]$Group.WhenCreated } else { $null }
    $changedDate = if ($Group.WhenChanged) { [DateTime]$Group.WhenChanged } else { $null }
    $adminCount = if ($null -ne $Group.AdminCount) { [int]$Group.AdminCount } else { 0 }
    $memberCount = $members.Count
    $staleDays = if ($changedDate) { Get-DaysOld -Date $changedDate } else { Get-DaysOld -Date $createdDate }
    $isPrivileged = Test-PrivilegedGroup -Group $Group
    $rid = Get-SidRid -SidValue $Group.SID

    if ($IncludeGroupMembershipCsv -and $memberCount -gt 0 -and $null -ne $GroupMembershipEdgeList) {
        foreach ($member in $members) {
            $GroupMembershipEdgeList.Add([pscustomobject][ordered]@{
                Domain               = $DomainName
                GroupName            = $Group.Name
                GroupSamAccountName  = $Group.SamAccountName
                GroupDistinguishedName = $Group.DistinguishedName
                MemberDistinguishedName = [string]$member
            }) | Out-Null
        }
    }

    $flags = [System.Collections.Generic.List[string]]::new()
    $riskScore = 0

    if ($memberCount -eq 0) {
        $flags.Add("EmptyGroup")
        $riskScore += 15
    }

    if ($null -ne $staleDays -and $staleDays -ge $StaleGroupDays) {
        $flags.Add("GroupNoChange>{0}d" -f $StaleGroupDays)
        $riskScore += 10
    }

    if ($isPrivileged -and $memberCount -gt 25) {
        $flags.Add("LargePrivilegedGroup")
        $riskScore += 25
    }

    if ($isPrivileged -and -not $Group.ProtectedFromAccidentalDeletion) {
        $flags.Add("PrivilegedGroupNotProtected")
        $riskScore += 10
    }

    if ($sidHistory.Count -gt 0) {
        $flags.Add("SIDHistoryPresent")
        $riskScore += 15
    }

    if ($isPrivileged -and [string]::IsNullOrWhiteSpace($Group.ManagedBy)) {
        $flags.Add("PrivilegedGroupNoOwner")
        $riskScore += 10
    }

    return [pscustomobject][ordered]@{
        Forest                          = $ForestName
        Domain                          = $DomainName
        DomainController                = $DomainController
        ObjectType                      = "Group"
        Name                            = $Group.Name
        SamAccountName                  = $Group.SamAccountName
        UserPrincipalName               = $null
        DisplayName                     = $null
        DistinguishedName               = $Group.DistinguishedName
        CanonicalName                   = $Group.CanonicalName
        OUPath                          = Get-ContainerPathFromDistinguishedName -DistinguishedName $Group.DistinguishedName
        ObjectGuid                      = [string]$Group.ObjectGuid
        ObjectSid                       = [string]$Group.SID
        Rid                             = $rid
        Enabled                         = $null
        IsPrivileged                    = $isPrivileged
        IsDomainController              = $false
        LikelyServiceAccount            = $false
        WhenCreated                     = $createdDate
        WhenChanged                     = $changedDate
        LastLogonDate                   = $null
        PasswordLastSet                 = $null
        PasswordAgeDays                 = $null
        PasswordExpiryDate              = $null
        AccountExpirationDate           = $null
        NeverLoggedOn                   = $null
        StaleDays                       = $staleDays
        IsStale                         = [bool]($null -ne $staleDays -and $staleDays -ge $StaleGroupDays)
        Description                     = $Group.Description
        Department                      = $null
        Title                           = $null
        Company                         = $null
        Mail                            = $Group.Mail
        Manager                         = $null
        ManagedBy                       = $Group.ManagedBy
        DnsHostName                     = $null
        OperatingSystem                 = $null
        OperatingSystemVersion          = $null
        OperatingSystemServicePack      = $null
        GroupCategory                   = $Group.GroupCategory
        GroupScope                      = $Group.GroupScope
        MemberCount                     = $memberCount
        LockedOut                       = $false
        PasswordNeverExpires            = $false
        PasswordNotRequired             = $false
        SmartcardLogonRequired          = $false
        DoesNotRequirePreAuth           = $false
        TrustedForDelegation            = $false
        TrustedToAuthForDelegation      = $false
        ProtectedFromAccidentalDeletion = [bool]$Group.ProtectedFromAccidentalDeletion
        AdminCount                      = $adminCount
        PrimaryGroupId                  = $null
        SIDHistoryCount                 = $sidHistory.Count
        SIDHistory                      = ConvertTo-JoinedString -Value $sidHistory
        ServicePrincipalNameCount       = 0
        ServicePrincipalNames           = $null
        IsLegacyOperatingSystem         = $false
        DuplicateSpnCount               = 0
        DuplicateSpns                   = $null
        CleanupFlags                    = ConvertTo-JoinedString -Value @($flags | Sort-Object -Unique)
        SuppressedFlags                 = $null
        SuppressionReason               = $null
        FindingCount                    = $flags.Count
        RiskScore                       = $riskScore
        RiskTier                        = Get-RiskTier -RiskScore $riskScore
        FindingConfidence               = "None"
        RecommendedAction               = "No immediate action."
    }
}

function ConvertTo-HtmlValue {
    param(
        [Parameter()]
        $Value
    )

    if ($null -eq $Value) {
        return ""
    }

    if ($Value -is [DateTime]) {
        return [System.Net.WebUtility]::HtmlEncode($Value.ToString("yyyy-MM-dd HH:mm"))
    }

    if ($Value -is [bool]) {
        return [System.Net.WebUtility]::HtmlEncode(($Value.ToString()).ToUpperInvariant())
    }

    return [System.Net.WebUtility]::HtmlEncode([string]$Value)
}

function New-HtmlTableFragment {
    param(
        [Parameter(Mandatory)]
        [string]$Title,

        [Parameter()]
        [string]$Description,

        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [AllowNull()]
        [object[]]$Rows,

        [Parameter(Mandatory)]
        [string[]]$Columns,

        [Parameter()]
        [string]$EmptyMessage = "No rows returned."
    )

    $headerHtml = ($Columns | ForEach-Object { "<th>{0}</th>" -f ([System.Net.WebUtility]::HtmlEncode($_)) }) -join ""
    $rowHtml = [System.Collections.Generic.List[string]]::new()
    if ($null -eq $Rows) {
        $Rows = @()
    }

    if ($Rows.Count -eq 0) {
        $rowHtml.Add("<tr><td colspan=""$($Columns.Count)"" class=""empty"">$([System.Net.WebUtility]::HtmlEncode($EmptyMessage))</td></tr>") | Out-Null
    } else {
        foreach ($row in $Rows) {
            $cells = foreach ($column in $Columns) {
                "<td>{0}</td>" -f (ConvertTo-HtmlValue -Value $row.$column)
            }
            $rowHtml.Add("<tr>{0}</tr>" -f ($cells -join "")) | Out-Null
        }
    }

    @"
<section class="panel">
  <div class="panel-head">
    <div>
      <h2>$([System.Net.WebUtility]::HtmlEncode($Title))</h2>
      <p>$([System.Net.WebUtility]::HtmlEncode($Description))</p>
    </div>
  </div>
  <div class="table-wrap">
    <table>
      <thead>
        <tr>$headerHtml</tr>
      </thead>
      <tbody>
        $($rowHtml -join "`n")
      </tbody>
    </table>
  </div>
</section>
"@
}

function New-MetricCardFragment {
    param(
        [Parameter(Mandatory)]
        [string]$Label,

        [Parameter(Mandatory)]
        $Value,

        [Parameter()]
        $Subtext
    )

    $valueText = if ($null -eq $Value) { "" } else { [string]$Value }
    $subtextText = if ($null -eq $Subtext) { "" } else { [string]$Subtext }

    @"
<div class="metric-card">
  <div class="metric-label">$([System.Net.WebUtility]::HtmlEncode($Label))</div>
  <div class="metric-value">$([System.Net.WebUtility]::HtmlEncode($valueText))</div>
  <div class="metric-subtext">$([System.Net.WebUtility]::HtmlEncode($subtextText))</div>
</div>
"@
}

Import-Module ActiveDirectory -ErrorAction Stop
Write-ScanLog -Message "Starting Active Directory cleanup assessment."

$forestContext = Get-ForestContext -PreferredServer $BootstrapServer
$forest = $forestContext.Forest
$forestDomains = @($forest.Domains | Sort-Object)

if ($Domains) {
    $invalidDomains = @($Domains | Where-Object { $_ -notin $forestDomains })
    if ($invalidDomains.Count -gt 0) {
        throw "The following domains are not part of forest '$($forest.Name)': $($invalidDomains -join ', ')"
    }

    $targetDomains = @($Domains | Sort-Object -Unique)
} else {
    $targetDomains = $forestDomains
}

$forestDiscoveryPath = if ($forestContext.QueryServer) { $forestContext.QueryServer } else { "default AD context" }
Write-ScanLog -Message ("Forest '{0}' discovered via '{1}'. Domains selected: {2}" -f $forest.Name, $forestDiscoveryPath, ($targetDomains -join ", "))

$userProperties = @(
    "CanonicalName",
    "Company",
    "Department",
    "Description",
    "DisplayName",
    "DoesNotRequirePreAuth",
    "LastLogonDate",
    "LockedOut",
    "Mail",
    "Manager",
    "PasswordLastSet",
    "PasswordNeverExpires",
    "PasswordNotRequired",
    "ProtectedFromAccidentalDeletion",
    "PrimaryGroupID",
    "SamAccountName",
    "ServicePrincipalName",
    "SIDHistory",
    "SmartcardLogonRequired",
    "Title",
    "TrustedForDelegation",
    "TrustedToAuthForDelegation",
    "UserPrincipalName",
    "adminCount",
    "msDS-UserPasswordExpiryTimeComputed",
    "whenChanged",
    "whenCreated",
    "AccountExpirationDate"
)

$computerProperties = @(
    "CanonicalName",
    "Description",
    "DnsHostName",
    "LastLogonDate",
    "ManagedBy",
    "OperatingSystem",
    "OperatingSystemServicePack",
    "OperatingSystemVersion",
    "PasswordLastSet",
    "PrimaryGroupID",
    "ProtectedFromAccidentalDeletion",
    "SamAccountName",
    "ServicePrincipalName",
    "SIDHistory",
    "TrustedForDelegation",
    "TrustedToAuthForDelegation",
    "adminCount",
    "whenChanged",
    "whenCreated"
)

$groupProperties = @(
    "CanonicalName",
    "Description",
    "GroupCategory",
    "GroupScope",
    "Mail",
    "ManagedBy",
    "ProtectedFromAccidentalDeletion",
    "SamAccountName",
    "SIDHistory",
    "adminCount",
    "member",
    "whenChanged",
    "whenCreated"
)

$inventory = [System.Collections.Generic.List[object]]::new()
$groupMembershipEdges = [System.Collections.Generic.List[object]]::new()
$scanErrors = [System.Collections.Generic.List[object]]::new()

foreach ($domainName in $targetDomains) {
    Write-ScanLog -Message "Scanning domain $domainName"
    $excludedBuiltInAccounts = 0
    $excludedBuiltInGroups = 0
    $excludedDomainControllers = 0

    try {
        $queryServer = Resolve-DomainController -DomainName $domainName
        Write-ScanLog -Message "Using domain controller $queryServer for $domainName"

        $domainParameters = New-CommonAdParameters -ServerName $queryServer
        $domainInfo = Get-ADDomain -Identity $domainName @domainParameters
        $searchBase = $domainInfo.DistinguishedName
    } catch {
        $domainErrorMessage = $_.Exception.Message
        $scanErrors.Add([pscustomobject][ordered]@{
            Domain      = $domainName
            ObjectType  = "DomainBootstrap"
            QueryServer = $null
            Error       = $domainErrorMessage
        }) | Out-Null

        Write-ScanLog -Message "Domain bootstrap failed for $domainName. $domainErrorMessage" -Level "ERROR"
        continue
    }

    try {
        Get-ADUser -Filter * -SearchBase $searchBase -Properties $userProperties -ResultPageSize $ResultPageSize -ResultSetSize $null @domainParameters |
            ForEach-Object {
                if (Test-BuiltInAccount -User $_) {
                    $excludedBuiltInAccounts++
                    return
                }
                $inventory.Add((New-UserInventoryRecord -User $_ -ForestName $forest.Name -DomainName $domainName -DomainController $queryServer)) | Out-Null
            }
        Write-ScanLog -Message "Finished users in $domainName (excluded built-in accounts: $excludedBuiltInAccounts)"
    } catch {
        $scanErrors.Add([pscustomobject][ordered]@{
            Domain      = $domainName
            ObjectType  = "User"
            QueryServer = $queryServer
            Error       = $_.Exception.Message
        }) | Out-Null
        Write-ScanLog -Message "User scan failed in $domainName. $_" -Level "ERROR"
    }

    try {
        Get-ADComputer -Filter * -SearchBase $searchBase -Properties $computerProperties -ResultPageSize $ResultPageSize -ResultSetSize $null @domainParameters |
            ForEach-Object {
                if (Test-DomainControllerComputer -Computer $_) {
                    $excludedDomainControllers++
                    return
                }
                $inventory.Add((New-ComputerInventoryRecord -Computer $_ -ForestName $forest.Name -DomainName $domainName -DomainController $queryServer)) | Out-Null
            }
        Write-ScanLog -Message "Finished computers in $domainName (excluded domain controllers: $excludedDomainControllers)"
    } catch {
        $scanErrors.Add([pscustomobject][ordered]@{
            Domain      = $domainName
            ObjectType  = "Computer"
            QueryServer = $queryServer
            Error       = $_.Exception.Message
        }) | Out-Null
        Write-ScanLog -Message "Computer scan failed in $domainName. $_" -Level "ERROR"
    }

    try {
        Get-ADGroup -Filter * -SearchBase $searchBase -Properties $groupProperties -ResultPageSize $ResultPageSize -ResultSetSize $null @domainParameters |
            ForEach-Object {
                if (Test-BuiltInGroup -Group $_) {
                    $excludedBuiltInGroups++
                    return
                }
                $inventory.Add((New-GroupInventoryRecord -Group $_ -ForestName $forest.Name -DomainName $domainName -DomainController $queryServer -GroupMembershipEdgeList $groupMembershipEdges)) | Out-Null
            }
        Write-ScanLog -Message "Finished groups in $domainName (excluded built-in groups: $excludedBuiltInGroups)"
    } catch {
        $scanErrors.Add([pscustomobject][ordered]@{
            Domain      = $domainName
            ObjectType  = "Group"
            QueryServer = $queryServer
            Error       = $_.Exception.Message
        }) | Out-Null
        Write-ScanLog -Message "Group scan failed in $domainName. $_" -Level "ERROR"
    }
}

if ($inventory.Count -eq 0) {
    throw "No Active Directory objects were collected. Check connectivity, rights, and the ActiveDirectory module."
}

$duplicateSpnSummary = [System.Collections.Generic.List[object]]::new()
if (-not $SkipDuplicateSpnAnalysis) {
    Write-ScanLog -Message "Starting duplicate SPN analysis."

    $spnMap = @{}
    foreach ($record in $inventory | Where-Object { $_.ServicePrincipalNameCount -gt 0 }) {
        $spns = @($record.ServicePrincipalNames -split "; " | Where-Object { $_ })
        foreach ($spn in $spns) {
            if (-not $spnMap.ContainsKey($spn)) {
                $spnMap[$spn] = [System.Collections.Generic.List[object]]::new()
            }

            $spnMap[$spn].Add([pscustomobject]@{
                DistinguishedName = $record.DistinguishedName
                Domain            = $record.Domain
                ObjectType        = $record.ObjectType
                Name              = $record.Name
                SamAccountName    = $record.SamAccountName
            }) | Out-Null
        }
    }

    $duplicateSpnsByObject = @{}
    foreach ($spn in $spnMap.Keys | Sort-Object) {
        $owners = @($spnMap[$spn] | Sort-Object Domain, ObjectType, SamAccountName -Unique)
        if ($owners.Count -gt 1) {
            $ownerStrings = @($owners | ForEach-Object {
                    "{0}/{1}/{2}" -f $_.Domain, $_.ObjectType, $(if ($_.SamAccountName) { $_.SamAccountName } else { $_.Name })
                })

            $duplicateSpnSummary.Add([pscustomobject][ordered]@{
                SPN        = $spn
                OwnerCount = $owners.Count
                Owners     = $ownerStrings -join "; "
            }) | Out-Null

            foreach ($owner in $owners) {
                if (-not $duplicateSpnsByObject.ContainsKey($owner.DistinguishedName)) {
                    $duplicateSpnsByObject[$owner.DistinguishedName] = [System.Collections.Generic.List[string]]::new()
                }

                $duplicateSpnsByObject[$owner.DistinguishedName].Add($spn) | Out-Null
            }
        }
    }

    foreach ($record in $inventory) {
        if ($duplicateSpnsByObject.ContainsKey($record.DistinguishedName)) {
            $duplicateSet = @($duplicateSpnsByObject[$record.DistinguishedName] | Sort-Object -Unique)
            $record.DuplicateSpnCount = $duplicateSet.Count
            $record.DuplicateSpns = ConvertTo-JoinedString -Value $duplicateSet
            Add-RecordFlags -Record $record -Flags @("DuplicateSPN") -AdditionalRisk 30
        }
    }
}

$suppressions = @(Get-FindingSuppressions -PathHint $SuppressionsCsvPath)
if ($suppressions.Count -gt 0) {
    $suppressedObjects = 0
    foreach ($record in $inventory) {
        $preFindingCount = [int]$record.FindingCount
        Apply-RecordSuppressions -Record $record -Suppressions $suppressions
        if ($preFindingCount -gt 0 -and $record.FindingCount -eq 0) {
            $suppressedObjects++
        }
    }

    Write-ScanLog -Message "Applied suppression rules. Findings fully suppressed for $suppressedObjects object(s)."
}

$findings = [System.Collections.Generic.List[object]]::new()
foreach ($record in $inventory) {
    $record.RiskTier = Get-RiskTier -RiskScore ([int]$record.RiskScore)
    $record.FindingConfidence = Get-FindingConfidence -Record $record
    $record.RecommendedAction = Get-RecommendedAction -Record $record
    if ($record.FindingCount -gt 0) {
        $findings.Add($record) | Out-Null
    }
}

$domainSummary = foreach ($domainName in $targetDomains) {
    $domainRecords = @($inventory | Where-Object { $_.Domain -eq $domainName })
    $domainErrors = @($scanErrors | Where-Object { $_.Domain -eq $domainName })
    $queryServer = if ($domainRecords.Count -gt 0) { $domainRecords[0].DomainController } else { $null }

    [pscustomobject][ordered]@{
        Domain                = $domainName
        QueryServer           = $queryServer
        Users                 = @($domainRecords | Where-Object { $_.ObjectType -eq "User" }).Count
        Computers             = @($domainRecords | Where-Object { $_.ObjectType -eq "Computer" }).Count
        Groups                = @($domainRecords | Where-Object { $_.ObjectType -eq "Group" }).Count
        EnabledStaleUsers     = @($domainRecords | Where-Object { $_.ObjectType -eq "User" -and $_.IsStale }).Count
        EnabledStaleComputers = @($domainRecords | Where-Object { $_.ObjectType -eq "Computer" -and $_.IsStale }).Count
        EmptyGroups           = @($domainRecords | Where-Object { $_.ObjectType -eq "Group" -and $_.MemberCount -eq 0 }).Count
        HighRiskObjects       = @($domainRecords | Where-Object { $_.RiskTier -eq "High" }).Count
        Errors                = $domainErrors.Count
    }
}

$objectTypeSummary = foreach ($objectType in @("User", "Computer", "Group")) {
    $rows = @($inventory | Where-Object { $_.ObjectType -eq $objectType })
    [pscustomobject][ordered]@{
        ObjectType       = $objectType
        Count            = $rows.Count
        Findings         = @($rows | Where-Object { $_.FindingCount -gt 0 }).Count
        HighRisk         = @($rows | Where-Object { $_.RiskTier -eq "High" }).Count
        MediumRisk       = @($rows | Where-Object { $_.RiskTier -eq "Medium" }).Count
        Disabled         = @($rows | Where-Object { $_.Enabled -eq $false }).Count
        Stale            = @($rows | Where-Object { $_.IsStale }).Count
        SIDHistory       = @($rows | Where-Object { $_.SIDHistoryCount -gt 0 }).Count
        DuplicateSpnObjs = @($rows | Where-Object { $_.DuplicateSpnCount -gt 0 }).Count
    }
}

$topHighRisk = @($findings | Sort-Object -Property @{ Expression = "RiskScore"; Descending = $true }, @{ Expression = "ObjectType"; Descending = $false }, @{ Expression = "Domain"; Descending = $false } | Select-Object -First $MaxHtmlRowsPerSection Domain, ObjectType, Name, SamAccountName, Enabled, LastLogonDate, RiskScore, RiskTier, FindingConfidence, CleanupFlags, RecommendedAction)
$staleUsers = @($inventory | Where-Object { $_.ObjectType -eq "User" -and $_.IsStale } | Sort-Object -Property @{ Expression = "StaleDays"; Descending = $true }, @{ Expression = "Domain"; Descending = $false }, @{ Expression = "SamAccountName"; Descending = $false } | Select-Object -First $MaxHtmlRowsPerSection Domain, SamAccountName, DisplayName, Enabled, LastLogonDate, PasswordLastSet, StaleDays, CleanupFlags, RecommendedAction)
$staleComputers = @($inventory | Where-Object { $_.ObjectType -eq "Computer" -and $_.IsStale } | Sort-Object -Property @{ Expression = "StaleDays"; Descending = $true }, @{ Expression = "Domain"; Descending = $false }, @{ Expression = "SamAccountName"; Descending = $false } | Select-Object -First $MaxHtmlRowsPerSection Domain, SamAccountName, DnsHostName, OperatingSystem, Enabled, LastLogonDate, StaleDays, CleanupFlags, RecommendedAction)
$groupCleanup = @($inventory | Where-Object { $_.ObjectType -eq "Group" -and $_.FindingCount -gt 0 } | Sort-Object -Property @{ Expression = "RiskScore"; Descending = $true }, @{ Expression = "MemberCount"; Descending = $false }, @{ Expression = "SamAccountName"; Descending = $false } | Select-Object -First $MaxHtmlRowsPerSection Domain, SamAccountName, GroupScope, GroupCategory, MemberCount, WhenChanged, StaleDays, CleanupFlags, RecommendedAction)
$legacyComputers = @($inventory | Where-Object { $_.ObjectType -eq "Computer" -and $_.IsLegacyOperatingSystem } | Sort-Object OperatingSystem, LastLogonDate | Select-Object -First $MaxHtmlRowsPerSection Domain, SamAccountName, DnsHostName, OperatingSystem, OperatingSystemVersion, Enabled, LastLogonDate)
$passwordNeverExpiresUsers = @($inventory | Where-Object { $_.ObjectType -eq "User" -and $_.PasswordNeverExpires } | Sort-Object -Property @{ Expression = "IsPrivileged"; Descending = $true }, @{ Expression = "LastLogonDate"; Descending = $false }, @{ Expression = "SamAccountName"; Descending = $false } | Select-Object -First $MaxHtmlRowsPerSection Domain, SamAccountName, DisplayName, Enabled, IsPrivileged, LikelyServiceAccount, LastLogonDate, CleanupFlags)
$duplicateSpnRows = @($duplicateSpnSummary | Select-Object -First $MaxHtmlRowsPerSection SPN, OwnerCount, Owners)
$scanErrorsRows = @($scanErrors | Select-Object Domain, ObjectType, QueryServer, Error)
$suppressedRows = @($inventory | Where-Object { -not [string]::IsNullOrWhiteSpace($_.SuppressedFlags) } | Select-Object -First $MaxHtmlRowsPerSection Domain, ObjectType, Name, SamAccountName, SuppressedFlags, SuppressionReason)

$objectsCsvPath = Join-Path -Path $OutputDirectory -ChildPath "ADCleanup-Objects.csv"
$findingsCsvPath = Join-Path -Path $OutputDirectory -ChildPath "ADCleanup-Findings.csv"
$domainSummaryCsvPath = Join-Path -Path $OutputDirectory -ChildPath "ADCleanup-DomainSummary.csv"
$htmlPath = Join-Path -Path $OutputDirectory -ChildPath "ADCleanup-Report.html"
$groupMembershipCsvPath = Join-Path -Path $OutputDirectory -ChildPath "ADCleanup-GroupMemberships.csv"

$inventory | Sort-Object Domain, ObjectType, SamAccountName, Name | Export-Csv -Path $objectsCsvPath -NoTypeInformation -Encoding UTF8
$findings | Sort-Object -Property @{ Expression = "RiskScore"; Descending = $true }, @{ Expression = "Domain"; Descending = $false }, @{ Expression = "ObjectType"; Descending = $false }, @{ Expression = "SamAccountName"; Descending = $false }, @{ Expression = "Name"; Descending = $false } | Export-Csv -Path $findingsCsvPath -NoTypeInformation -Encoding UTF8
$domainSummary | Export-Csv -Path $domainSummaryCsvPath -NoTypeInformation -Encoding UTF8

if ($IncludeGroupMembershipCsv) {
    $groupMembershipEdges | Export-Csv -Path $groupMembershipCsvPath -NoTypeInformation -Encoding UTF8
}

$metricCards = @(
    $(New-MetricCardFragment -Label "Forest" -Value $forest.Name -Subtext ("{0} domains | {1}" -f $targetDomains.Count, $forest.ForestMode))
    $(New-MetricCardFragment -Label "Objects" -Value ([string]$inventory.Count) -Subtext "Users, computers, and groups")
    $(New-MetricCardFragment -Label "Findings" -Value ([string]$findings.Count) -Subtext "Objects with at least one cleanup signal")
    $(New-MetricCardFragment -Label "High Risk" -Value ([string](@($inventory | Where-Object { $_.RiskTier -eq 'High' }).Count)) -Subtext "Prioritize owner review first")
    $(New-MetricCardFragment -Label "Suppressed" -Value ([string](@($inventory | Where-Object { -not [string]::IsNullOrWhiteSpace($_.SuppressedFlags) }).Count)) -Subtext "Findings suppressed by policy rules")
    $(New-MetricCardFragment -Label "Stale Users" -Value ([string](@($inventory | Where-Object { $_.ObjectType -eq 'User' -and $_.IsStale }).Count)) -Subtext (">{0} days since last logon" -f $StaleUserDays))
    $(New-MetricCardFragment -Label "Stale Computers" -Value ([string](@($inventory | Where-Object { $_.ObjectType -eq 'Computer' -and $_.IsStale }).Count)) -Subtext (">{0} days since last logon" -f $StaleComputerDays))
    $(New-MetricCardFragment -Label "Empty Groups" -Value ([string](@($inventory | Where-Object { $_.ObjectType -eq 'Group' -and $_.MemberCount -eq 0 }).Count)) -Subtext "Direct membership count is zero")
    $(New-MetricCardFragment -Label "Duplicate SPNs" -Value ([string]$duplicateSpnSummary.Count) -Subtext "Forest-wide correlation")
) -join "`n"

$methodologyItems = @(
    "Every selected domain is queried directly through one writable DC for that domain so the run stays internally consistent.",
    "The script is read-only and exports raw objects separately from findings so you can validate before cleanup actions.",
    "Optional suppression rules can hide approved exceptions (by object and rule) so review teams can focus on net-new risk.",
    "Staleness uses replicated logon data and age thresholds, not per-DC lastLogon values, which keeps the scan practical at forest scale.",
    "Duplicate SPNs are detected only after collection so cross-domain collisions are visible in one place.",
    "Use the object CSV for working sessions, exception handling, and owner assignment; use the findings CSV to define remediation waves."
) | ForEach-Object { "<li>{0}</li>" -f ([System.Net.WebUtility]::HtmlEncode($_)) }

$styles = @"
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Active Directory Cleanup Assessment</title>
  <style>
    :root {
      --bg: #eef4fb;
      --panel: #ffffff;
      --panel-border: #d6e2f1;
      --text: #10233d;
      --muted: #55708f;
      --accent: #0f6cbd;
      --accent-strong: #0d4d8c;
      --shadow: 0 14px 42px rgba(16, 35, 61, 0.08);
      --danger: #b42318;
      --warn: #b54708;
      --ok: #027a48;
    }

    * { box-sizing: border-box; }

    body {
      margin: 0;
      font-family: "Segoe UI", Tahoma, Geneva, Verdana, sans-serif;
      background:
        radial-gradient(circle at top right, rgba(15, 108, 189, 0.18), transparent 30%),
        linear-gradient(180deg, #f7fbff 0%, var(--bg) 100%);
      color: var(--text);
    }

    .hero {
      padding: 42px 48px 86px;
      color: white;
      background:
        linear-gradient(135deg, #0e1729 0%, #123e78 52%, #0f6cbd 100%);
    }

    .hero h1 {
      margin: 0 0 12px;
      font-size: 2.2rem;
      line-height: 1.1;
      letter-spacing: -0.03em;
    }

    .hero p {
      margin: 0;
      max-width: 980px;
      color: rgba(255, 255, 255, 0.9);
      font-size: 1rem;
      line-height: 1.6;
    }

    .hero-meta {
      margin-top: 18px;
      display: flex;
      flex-wrap: wrap;
      gap: 14px;
      color: rgba(255, 255, 255, 0.88);
      font-size: 0.95rem;
    }

    .container {
      width: min(1440px, calc(100% - 32px));
      margin: -48px auto 48px;
    }

    .metric-grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
      gap: 18px;
      margin-bottom: 20px;
    }

    .metric-card {
      background: var(--panel);
      border: 1px solid var(--panel-border);
      border-radius: 18px;
      box-shadow: var(--shadow);
      padding: 20px 22px;
      min-height: 138px;
      min-width: 0;
    }

    .metric-label {
      color: var(--muted);
      text-transform: uppercase;
      letter-spacing: 0.08em;
      font-size: 0.75rem;
      font-weight: 700;
    }

    .metric-value {
      margin-top: 10px;
      font-size: clamp(1.35rem, 2.7vw, 2rem);
      font-weight: 700;
      line-height: 1.05;
      overflow-wrap: anywhere;
      word-break: break-word;
    }

    .metric-subtext {
      margin-top: 10px;
      color: var(--muted);
      line-height: 1.45;
      font-size: 0.92rem;
      overflow-wrap: anywhere;
    }

    .panel {
      background: var(--panel);
      border: 1px solid var(--panel-border);
      border-radius: 18px;
      box-shadow: var(--shadow);
      margin-top: 20px;
      overflow: hidden;
    }

    .panel-head {
      padding: 20px 22px 16px;
      border-bottom: 1px solid #e6eef7;
      background: linear-gradient(180deg, rgba(15, 108, 189, 0.05), rgba(255, 255, 255, 0));
    }

    .panel-head h2 {
      margin: 0;
      font-size: 1.16rem;
      letter-spacing: -0.02em;
    }

    .panel-head p {
      margin: 8px 0 0;
      color: var(--muted);
      line-height: 1.5;
      font-size: 0.94rem;
    }

    .panel-body {
      padding: 20px 22px 24px;
      line-height: 1.65;
    }

    .panel-body ul {
      margin: 0;
      padding-left: 20px;
    }

    .table-wrap {
      overflow-x: auto;
    }

    table {
      width: 100%;
      border-collapse: collapse;
      font-size: 0.92rem;
    }

    th, td {
      padding: 12px 14px;
      border-bottom: 1px solid #edf2f8;
      text-align: left;
      vertical-align: top;
    }

    th {
      position: sticky;
      top: 0;
      background: #f7fbff;
      color: #24466f;
      font-weight: 700;
      white-space: nowrap;
    }

    tbody tr:nth-child(even) {
      background: #fbfdff;
    }

    .empty {
      color: var(--muted);
      text-align: center;
      padding: 22px;
    }

    .footer {
      margin: 24px 0 8px;
      color: var(--muted);
      font-size: 0.92rem;
      line-height: 1.6;
      text-align: center;
    }

    code {
      font-family: Consolas, "Courier New", monospace;
      background: rgba(15, 108, 189, 0.08);
      border-radius: 6px;
      padding: 1px 6px;
      color: #17497d;
    }
  </style>
</head>
<body>
  <section class="hero">
    <h1>Active Directory Cleanup Assessment</h1>
    <p>Forest-wide, read-only inventory for cleanup planning in a single-forest multi-domain environment. The report combines broad object inventory data with actionable cleanup signals so review teams can separate stale, risky, and ownerless objects before remediation.</p>
    <div class="hero-meta">
      <div>Forest: <strong>$([System.Net.WebUtility]::HtmlEncode($forest.Name))</strong></div>
      <div>Domains scanned: <strong>$($targetDomains.Count)</strong></div>
      <div>Run started: <strong>$($script:RunStarted.ToString("yyyy-MM-dd HH:mm:ss"))</strong></div>
      <div>Thresholds: <strong>Users $StaleUserDays d</strong> | <strong>Computers $StaleComputerDays d</strong> | <strong>Groups $StaleGroupDays d</strong></div>
    </div>
  </section>
  <main class="container">
    <section class="metric-grid">
      $metricCards
    </section>

    <section class="panel">
      <div class="panel-head">
        <h2>Methodology</h2>
        <p>The scanning approach below is tuned for forest-wide cleanup work, where consistency, scale, and explainability matter more than squeezing every niche attribute into the first pass.</p>
      </div>
      <div class="panel-body">
        <ul>
          $($methodologyItems -join "`n")
        </ul>
      </div>
    </section>

    $(New-HtmlTableFragment -Title "Domain Summary" -Description "Per-domain totals and cleanup pressure indicators." -Rows @($domainSummary) -Columns @("Domain", "QueryServer", "Users", "Computers", "Groups", "EnabledStaleUsers", "EnabledStaleComputers", "EmptyGroups", "HighRiskObjects", "Errors"))
    $(New-HtmlTableFragment -Title "Object Type Summary" -Description "Rollup by object class across the selected forest scope." -Rows @($objectTypeSummary) -Columns @("ObjectType", "Count", "Findings", "HighRisk", "MediumRisk", "Disabled", "Stale", "SIDHistory", "DuplicateSpnObjs"))
    $(New-HtmlTableFragment -Title "Top High-Risk Findings" -Description "Highest-scoring objects based on combined cleanup and security signals." -Rows $topHighRisk -Columns @("Domain", "ObjectType", "Name", "SamAccountName", "Enabled", "LastLogonDate", "RiskScore", "RiskTier", "FindingConfidence", "CleanupFlags", "RecommendedAction"))
    $(New-HtmlTableFragment -Title "Stale Enabled Users" -Description "Enabled users with no recent activity based on replicated logon data." -Rows $staleUsers -Columns @("Domain", "SamAccountName", "DisplayName", "Enabled", "LastLogonDate", "PasswordLastSet", "StaleDays", "CleanupFlags", "RecommendedAction"))
    $(New-HtmlTableFragment -Title "Stale Enabled Computers" -Description "Enabled computer accounts that have not logged on recently." -Rows $staleComputers -Columns @("Domain", "SamAccountName", "DnsHostName", "OperatingSystem", "Enabled", "LastLogonDate", "StaleDays", "CleanupFlags", "RecommendedAction"))
    $(New-HtmlTableFragment -Title "Group Cleanup Candidates" -Description "Empty, old, and privileged groups with governance concerns." -Rows $groupCleanup -Columns @("Domain", "SamAccountName", "GroupScope", "GroupCategory", "MemberCount", "WhenChanged", "StaleDays", "CleanupFlags", "RecommendedAction"))
    $(New-HtmlTableFragment -Title "Legacy Operating Systems" -Description "Computer accounts reporting older Windows releases worth validating during cleanup." -Rows $legacyComputers -Columns @("Domain", "SamAccountName", "DnsHostName", "OperatingSystem", "OperatingSystemVersion", "Enabled", "LastLogonDate"))
    $(New-HtmlTableFragment -Title "Users With Non-Expiring Passwords" -Description "Useful for separating exception-based service accounts from regular user accounts." -Rows $passwordNeverExpiresUsers -Columns @("Domain", "SamAccountName", "DisplayName", "Enabled", "IsPrivileged", "LikelyServiceAccount", "LastLogonDate", "CleanupFlags"))
    $(New-HtmlTableFragment -Title "Duplicate SPNs" -Description "Cross-domain collisions discovered after the full forest inventory was collected." -Rows $duplicateSpnRows -Columns @("SPN", "OwnerCount", "Owners") -EmptyMessage "No duplicate SPNs were detected, or duplicate SPN analysis was skipped.")
    $(New-HtmlTableFragment -Title "Suppressed Findings" -Description "Rules from the suppressions CSV that were applied to matching objects." -Rows $suppressedRows -Columns @("Domain", "ObjectType", "Name", "SamAccountName", "SuppressedFlags", "SuppressionReason") -EmptyMessage "No suppressions were applied in this run.")
    $(New-HtmlTableFragment -Title "Scan Errors" -Description "Any object class that could not be queried cleanly should be reviewed before acting on the report." -Rows $scanErrorsRows -Columns @("Domain", "ObjectType", "QueryServer", "Error") -EmptyMessage "No scan errors were recorded.")

    <div class="footer">
      Primary CSV: <code>$([System.Net.WebUtility]::HtmlEncode($objectsCsvPath))</code><br />
      Findings CSV: <code>$([System.Net.WebUtility]::HtmlEncode($findingsCsvPath))</code><br />
      Domain Summary CSV: <code>$([System.Net.WebUtility]::HtmlEncode($domainSummaryCsvPath))</code><br />
      HTML Report: <code>$([System.Net.WebUtility]::HtmlEncode($htmlPath))</code><br />
      Log File: <code>$([System.Net.WebUtility]::HtmlEncode($script:LogPath))</code>
    </div>
  </main>
</body>
</html>
"@

Set-Content -Path $htmlPath -Value $styles -Encoding UTF8

Write-ScanLog -Message "Report generation complete."
Write-ScanLog -Message "Objects CSV: $objectsCsvPath"
Write-ScanLog -Message "Findings CSV: $findingsCsvPath"
Write-ScanLog -Message "HTML report: $htmlPath"

if ($IncludeGroupMembershipCsv) {
    Write-ScanLog -Message "Group membership CSV: $groupMembershipCsvPath"
}

[pscustomobject][ordered]@{
    Forest                 = $forest.Name
    DomainsScanned         = $targetDomains.Count
    ObjectsCollected       = $inventory.Count
    Findings               = $findings.Count
    DuplicateSpnCount      = $duplicateSpnSummary.Count
    SuppressionsApplied    = @($inventory | Where-Object { -not [string]::IsNullOrWhiteSpace($_.SuppressedFlags) }).Count
    OutputDirectory        = $OutputDirectory
    ObjectsCsv             = $objectsCsvPath
    FindingsCsv            = $findingsCsvPath
    DomainSummaryCsv       = $domainSummaryCsvPath
    GroupMembershipCsv     = if ($IncludeGroupMembershipCsv) { $groupMembershipCsvPath } else { $null }
    SuppressionsCsv        = Resolve-SuppressionsPath -PathHint $SuppressionsCsvPath
    HtmlReport             = $htmlPath
    LogFile                = $script:LogPath
}
