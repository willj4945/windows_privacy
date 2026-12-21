function Log($msg) {
    try {
        "$((Get-Date).ToString('HH:mm:ss')) - $msg" | Out-File $LogFile -Append
    } catch {
        Write-Warning "Log write failed: $_"
    }
}

# =============================================================================
# Change tracking (powers Restore Defaults)
# Before the toolkit changes a registry value, service, scheduled task, Defender
# preference or Windows feature, it records what was there first. Restore-Default
# replays that record to put back exactly the original state, and touches
# nothing the toolkit didn't change.
#
# Only the FIRST original value of each item is kept, so applying a setting
# twice (or across several runs) still restores the pre-toolkit state.
#
# The record lives in HKLM:\SOFTWARE\Win11PrivacyToolkit, which only
# administrators can write. A file in ProgramData would let a standard user
# plant entries that an elevated Restore would then apply.
# =============================================================================

$script:ChangeBackupKey       = 'HKLM:\SOFTWARE\Win11PrivacyToolkit'
$script:ChangeBackupValueName = 'ChangeBackup'

function Read-ChangeBackupStore {
    (Get-ItemProperty -Path $script:ChangeBackupKey -Name $script:ChangeBackupValueName -ErrorAction SilentlyContinue).$($script:ChangeBackupValueName)
}

function Write-ChangeBackupStore {
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Json)
    if (-not (Test-Path $script:ChangeBackupKey)) { New-Item -Path $script:ChangeBackupKey -Force | Out-Null }
    Set-ItemProperty -Path $script:ChangeBackupKey -Name $script:ChangeBackupValueName -Value $Json -Type String -ErrorAction Stop
}

function Get-ChangeBackup {
    $json = Read-ChangeBackupStore
    if ([string]::IsNullOrWhiteSpace($json)) { return @() }
    try {
        $parsed = $json | ConvertFrom-Json -ErrorAction Stop
        return @($parsed | ForEach-Object { $_ })
    } catch {
        Log "Could not read the change backup: $_"
        return @()
    }
}

function Save-ChangeBackup {
    param([object[]]$Entries = @())
    Write-ChangeBackupStore -Json (ConvertTo-Json -InputObject @($Entries) -Depth 5 -Compress)
}

function Get-ChangeBackupKey {
    param([Parameter(Mandatory)]$Entry)
    "$($Entry.Kind)|$($Entry.Path)|$($Entry.Name)".ToLowerInvariant()
}

function Add-ChangeBackupEntry {
    param([Parameter(Mandatory)][hashtable]$Entry)
    $entries = @(Get-ChangeBackup)
    $key     = Get-ChangeBackupKey $Entry
    if ($entries | Where-Object { (Get-ChangeBackupKey $_) -eq $key }) { return }

    $Entry.RecordedAt = (Get-Date).ToString('s')
    try {
        Save-ChangeBackup -Entries ($entries + [PSCustomObject]$Entry)
    } catch {
        Log "Could not record original value of $($Entry.Kind) '$($Entry.Path)\$($Entry.Name)': $_"
    }
}

# Reads a registry value's current state without changing anything. Split out so
# tests can mock it, since the .NET registry methods can't be mocked directly.
function Get-RegistryValueState {
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][string]$Name)
    $state = @{ KeyExisted = $false; ValueExisted = $false; Value = $null; ValueKind = $null }
    if (-not (Test-Path $Path)) { return $state }
    $state.KeyExisted = $true

    $item = Get-Item -Path $Path -ErrorAction SilentlyContinue
    if ($item -and ($item.GetValueNames() -contains $Name)) {
        $state.ValueExisted = $true
        $state.Value        = $item.GetValue($Name, $null, 'DoNotExpandEnvironmentNames')
        $state.ValueKind    = $item.GetValueKind($Name).ToString()
    }
    return $state
}

function Set-TrackedRegistryValue {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][string]$Name,
        [Parameter(Mandatory)]$Value,
        [string]$Type = 'DWord'
    )
    $state = Get-RegistryValueState -Path $Path -Name $Name
    Add-ChangeBackupEntry @{
        Kind         = 'Registry'
        Path         = $Path
        Name         = $Name
        KeyExisted   = $state.KeyExisted
        ValueExisted = $state.ValueExisted
        Value        = $state.Value
        ValueKind    = $state.ValueKind
    }
    if ($PSCmdlet.ShouldProcess("$Path\$Name", "Set to $Value")) {
        if (-not $state.KeyExisted) { New-Item -Path $Path -Force | Out-Null }
        Set-ItemProperty -Path $Path -Name $Name -Value $Value -Type $Type
    }
}

function Set-TrackedServiceStartup {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)][string]$Name,
        [Parameter(Mandatory)][string]$StartupType,
        [switch]$Stop
    )
    $svc = Get-Service -Name $Name -ErrorAction SilentlyContinue
    if ($svc) {
        Add-ChangeBackupEntry @{
            Kind       = 'Service'
            Path       = ''
            Name       = $Name
            StartType  = "$($svc.StartType)"
            WasRunning = ("$($svc.Status)" -eq 'Running')
        }
    }
    if ($PSCmdlet.ShouldProcess($Name, "Set startup type to $StartupType")) {
        if ($Stop) { Stop-Service $Name -ErrorAction SilentlyContinue }
        Set-Service $Name -StartupType $StartupType -ErrorAction SilentlyContinue
    }
}

function Disable-TrackedScheduledTask {
    param([Parameter(Mandatory)][string]$TaskPath, [Parameter(Mandatory)][string]$TaskName)
    $task = Get-ScheduledTask -TaskPath $TaskPath -TaskName $TaskName -ErrorAction SilentlyContinue
    if ($task) {
        Add-ChangeBackupEntry @{
            Kind       = 'ScheduledTask'
            Path       = $TaskPath
            Name       = $TaskName
            WasEnabled = ("$($task.State)" -ne 'Disabled')
        }
    }
    Disable-ScheduledTask -TaskPath $TaskPath -TaskName $TaskName -ErrorAction SilentlyContinue | Out-Null
}

function Set-TrackedMpPreference {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)][ValidateSet('EnableNetworkProtection', 'EnableControlledFolderAccess')][string]$Setting,
        [Parameter(Mandatory)][string]$Value
    )
    try {
        $current = (Get-MpPreference -ErrorAction Stop).$Setting
    } catch {
        $current = $null
    }
    if ($null -ne $current) {
        Add-ChangeBackupEntry @{ Kind = 'MpPreference'; Path = ''; Name = $Setting; Value = [int]$current }
    }
    if ($PSCmdlet.ShouldProcess($Setting, "Set to $Value")) {
        $params = @{ $Setting = $Value; ErrorAction = 'SilentlyContinue' }
        Set-MpPreference @params
    }
}

function Restore-ChangeBackupEntry {
    param([Parameter(Mandatory)]$Entry)
    switch ($Entry.Kind) {
        'Registry' {
            if ($Entry.ValueExisted) {
                $value = switch ($Entry.ValueKind) {
                    'Binary'      { [byte[]]@($Entry.Value) }
                    'MultiString' { [string[]]@($Entry.Value) }
                    default       { $Entry.Value }
                }
                if (-not (Test-Path $Entry.Path)) { New-Item -Path $Entry.Path -Force | Out-Null }
                Set-ItemProperty -Path $Entry.Path -Name $Entry.Name -Value $value -Type $Entry.ValueKind -ErrorAction Stop
            } elseif (Test-Path $Entry.Path) {
                Remove-ItemProperty -Path $Entry.Path -Name $Entry.Name -ErrorAction SilentlyContinue
                if (-not $Entry.KeyExisted) {
                    # Only remove a key the toolkit created, and only once nothing else lives in it.
                    $key = Get-Item -Path $Entry.Path -ErrorAction SilentlyContinue
                    if ($key -and $key.ValueCount -eq 0 -and $key.SubKeyCount -eq 0) {
                        Remove-Item -Path $Entry.Path -ErrorAction SilentlyContinue
                    }
                }
            }
        }
        'Service' {
            if ($Entry.StartType) {
                Set-Service $Entry.Name -StartupType $Entry.StartType -ErrorAction Stop
                if ($Entry.WasRunning) { Start-Service $Entry.Name -ErrorAction SilentlyContinue }
            }
        }
        'ScheduledTask' {
            if ($Entry.WasEnabled) {
                Enable-ScheduledTask -TaskPath $Entry.Path -TaskName $Entry.Name -ErrorAction Stop | Out-Null
            }
        }
        'MpPreference' {
            $params = @{ $Entry.Name = [int]$Entry.Value; ErrorAction = 'Stop' }
            Set-MpPreference @params
        }
        'OptionalFeature' {
            if ($Entry.WasEnabled) {
                Enable-WindowsOptionalFeature -Online -FeatureName $Entry.Name -NoRestart -ErrorAction Stop | Out-Null
            }
        }
        default { throw "Unknown change type '$($Entry.Kind)'" }
    }
}

function Get-LatestRestorePointSequence {
    try {
        $points = @(Get-ComputerRestorePoint -ErrorAction Stop)
    } catch {
        return $null
    }
    if ($points.Count -eq 0) { return $null }
    return ($points | Measure-Object -Property SequenceNumber -Maximum).Maximum
}

function New-RestorePoint {
    [CmdletBinding(SupportsShouldProcess)]
    param()
    if (-not $PSCmdlet.ShouldProcess("System", "Create restore point")) { return $false }

    # Windows silently skips a new restore point (with only a warning, not an error)
    # when one was made in the last 24 hours. Lift that limit just for this call,
    # then put the setting back the way it was.
    $freqKey  = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SystemRestore'
    $freqName = 'SystemRestorePointCreationFrequency'
    $origFreq = (Get-ItemProperty -Path $freqKey -Name $freqName -ErrorAction SilentlyContinue).$freqName
    $before   = Get-LatestRestorePointSequence

    try {
        Set-ItemProperty -Path $freqKey -Name $freqName -Value 0 -Type DWord -ErrorAction SilentlyContinue
        Checkpoint-Computer -Description "Pre-PrivacyToolkit" -RestorePointType "MODIFY_SETTINGS" -ErrorAction Stop
    } catch {
        Log "Failed to create restore point: $_"
        return $false
    } finally {
        if ($null -eq $origFreq) {
            Remove-ItemProperty -Path $freqKey -Name $freqName -ErrorAction SilentlyContinue
        } else {
            Set-ItemProperty -Path $freqKey -Name $freqName -Value $origFreq -Type DWord -ErrorAction SilentlyContinue
        }
    }

    # Don't take Checkpoint-Computer's word for it: confirm a new point exists.
    $after = Get-LatestRestorePointSequence
    if ($null -eq $after -or ($null -ne $before -and $after -le $before)) {
        Log "Failed to create restore point: Windows did not record a new one (System Protection may be turned off for the system drive)."
        return $false
    }

    Log "Restore point created."
    return $true
}

# --- Privacy: Tracking & Data Collection ---
function Disable-Telemetry {
    $keys = @(
        'HKLM:\SOFTWARE\Policies\Microsoft\Windows\DataCollection',
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\DataCollection',
        'HKLM:\SOFTWARE\Wow6432Node\Microsoft\Windows\CurrentVersion\Policies\DataCollection'
    )
    foreach ($key in $keys) {
        Set-TrackedRegistryValue -Path $key -Name "AllowTelemetry" -Value 0
    }

    foreach ($svc in @("DiagTrack", "dmwappushservice")) {
        Set-TrackedServiceStartup -Name $svc -StartupType Disabled -Stop
    }

    $tasks = @(
        @{ Path = "\Microsoft\Windows\Application Experience\";                    Name = "Microsoft Compatibility Appraiser" },
        @{ Path = "\Microsoft\Windows\Application Experience\";                    Name = "ProgramDataUpdater" },
        @{ Path = "\Microsoft\Windows\Autochk\";                                   Name = "Proxy" },
        @{ Path = "\Microsoft\Windows\Customer Experience Improvement Program\";   Name = "Consolidator" },
        @{ Path = "\Microsoft\Windows\Customer Experience Improvement Program\";   Name = "UsbCeip" },
        @{ Path = "\Microsoft\Windows\DiskDiagnostic\";                            Name = "Microsoft-Windows-DiskDiagnosticDataCollector" }
    )
    foreach ($t in $tasks) {
        Disable-TrackedScheduledTask -TaskPath $t.Path -TaskName $t.Name
    }

    Log "Telemetry disabled (registry, services, scheduled tasks)."
}

function Disable-Advertising {
    Set-TrackedRegistryValue -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\AdvertisingInfo' -Name 'Enabled' -Value 0
    Log "Advertising ID disabled."
}

function Disable-Location {
    Set-TrackedRegistryValue -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\lfsvc\Service\Configuration' -Name 'Status' -Value 0
    Log "Location Services disabled."
}

function Disable-ActivityHistory {
    $key = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System'
    Set-TrackedRegistryValue -Path $key -Name 'PublishUserActivities' -Value 0
    Set-TrackedRegistryValue -Path $key -Name 'UploadUserActivities'  -Value 0
    Log "Activity History disabled."
}

function Disable-Recall {
    foreach ($hive in @('HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsAI',
                         'HKCU:\SOFTWARE\Policies\Microsoft\Windows\WindowsAI')) {
        Set-TrackedRegistryValue -Path $hive -Name 'DisableAIDataAnalysis' -Value 1
    }
    Log "Windows Recall disabled."
}

function Disable-WindowsCopilot {
    Set-TrackedRegistryValue -Path 'HKCU:\SOFTWARE\Policies\Microsoft\Windows\WindowsCopilot' -Name 'TurnOffWindowsCopilot' -Value 1
    Log "Windows Copilot disabled."
}

function Disable-CortanaAndBingSearch {
    $searchPolicy = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Windows Search'
    Set-TrackedRegistryValue -Path $searchPolicy -Name 'AllowCortana'          -Value 0
    Set-TrackedRegistryValue -Path $searchPolicy -Name 'AllowCortanaAboveLock' -Value 0
    Set-TrackedRegistryValue -Path $searchPolicy -Name 'DisableWebSearch'      -Value 1

    $userSearch = 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Search'
    Set-TrackedRegistryValue -Path $userSearch -Name 'BingSearchEnabled' -Value 0
    Set-TrackedRegistryValue -Path $userSearch -Name 'CortanaConsent'    -Value 0
    Log "Cortana and Bing Search disabled."
}

# --- Privacy: Suggested Content & Ads ---
function Disable-SuggestedContent {
    $cdm = 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\ContentDeliveryManager'
    Set-TrackedRegistryValue -Path $cdm -Name 'SilentInstalledAppsEnabled'      -Value 0
    Set-TrackedRegistryValue -Path $cdm -Name 'SubscribedContent-338388Enabled' -Value 0
    Set-TrackedRegistryValue -Path $cdm -Name 'SystemPaneSuggestionsEnabled'    -Value 0
    Log "Suggested apps and Start Menu promotions disabled."
}

function Disable-LockScreenAd {
    $cdm = 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\ContentDeliveryManager'
    Set-TrackedRegistryValue -Path $cdm -Name 'RotatingLockScreenEnabled'        -Value 0
    Set-TrackedRegistryValue -Path $cdm -Name 'RotatingLockScreenOverlayEnabled' -Value 0
    Set-TrackedRegistryValue -Path $cdm -Name 'SubscribedContent-338387Enabled'  -Value 0
    Log "Lock screen Spotlight and ads disabled."
}

function Disable-TailoredExperience {
    Set-TrackedRegistryValue -Path 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Privacy' -Name 'TailoredExperiencesWithDiagnosticDataEnabled' -Value 0
    Set-TrackedRegistryValue -Path 'HKCU:\SOFTWARE\Microsoft\Siuf\Rules' -Name 'NumberOfSIUFInPeriod' -Value 0

    $cdm = 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\ContentDeliveryManager'
    if (Test-Path $cdm) {
        Set-TrackedRegistryValue -Path $cdm -Name 'SubscribedContent-338389Enabled' -Value 0 -ErrorAction SilentlyContinue
    }
    Log "Tailored experiences and feedback prompts disabled."
}

# --- Microsoft Services ---
function Disable-OneDrive {
    Set-TrackedRegistryValue -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\OneDrive' -Name 'DisableFileSync' -Value 1
    Stop-Process -Name "OneDrive" -ErrorAction SilentlyContinue
    Log "OneDrive disabled."
}

function Disable-BackgroundApp {
    Set-TrackedRegistryValue -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\BackgroundAccessApplications' -Name 'GlobalUserDisabled' -Value 1
    Log "Background apps disabled."
}

function Disable-EdgeSync {
    $edgePath = 'HKLM:\SOFTWARE\Policies\Microsoft\Edge'
    Set-TrackedRegistryValue -Path $edgePath -Name "SyncDisabled"            -Value 1
    Set-TrackedRegistryValue -Path $edgePath -Name "MetricsReportingEnabled" -Value 0
    Log "Edge sync and telemetry disabled."
}

function Disable-DeliveryOptimizationP2P {
    Set-TrackedRegistryValue -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\DeliveryOptimization' -Name 'DODownloadMode' -Value 0
    Log "Delivery Optimization peer-to-peer sharing disabled (HTTP only)."
}

# --- Security Hardening ---
function Disable-Smb1Protocol {
    $feature = Get-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -ErrorAction SilentlyContinue
    if ($feature) {
        Add-ChangeBackupEntry @{
            Kind       = 'OptionalFeature'
            Path       = ''
            Name       = 'SMB1Protocol'
            WasEnabled = ("$($feature.State)" -eq 'Enabled')
        }
    }
    Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -NoRestart -ErrorAction SilentlyContinue | Out-Null
    Set-TrackedRegistryValue -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' `
        -Name 'SMB1' -Value 0 -ErrorAction SilentlyContinue
    Log "SMBv1 disabled."
}

function Enable-NetworkProtection {
    Set-TrackedMpPreference -Setting EnableNetworkProtection -Value Enabled
    Log "Network Protection enabled."
}

function Enable-ControlledFolderAccess {
    Set-TrackedMpPreference -Setting EnableControlledFolderAccess -Value Enabled
    Log "Controlled Folder Access (ransomware protection) enabled."
}

function Set-UacMax {
    [CmdletBinding(SupportsShouldProcess)]
    param()
    $uacKey = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
    if ($PSCmdlet.ShouldProcess($uacKey, "Set UAC to maximum level")) {
        Set-TrackedRegistryValue -Path $uacKey -Name 'ConsentPromptBehaviorAdmin' -Value 2
        Set-TrackedRegistryValue -Path $uacKey -Name 'PromptOnSecureDesktop'      -Value 1
    }
    Log "UAC set to maximum (credential prompt on secure desktop)."
}

function Disable-AutoRun {
    $explorerKey = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer'
    Set-TrackedRegistryValue -Path $explorerKey -Name 'NoDriveTypeAutoRun' -Value 255
    Set-TrackedRegistryValue -Path $explorerKey -Name 'NoAutorun'          -Value 1
    Log "AutoRun disabled for all drive types."
}

# --- Bloatware ---
function Get-CommonBloatwareList {
    @(
        "Microsoft.XboxApp", "Microsoft.GetHelp", "Microsoft.Getstarted",
        "Microsoft.Microsoft3DViewer", "Microsoft.MicrosoftSolitaireCollection",
        "Microsoft.ZuneMusic", "Microsoft.ZuneVideo", "Microsoft.BingNews",
        "Microsoft.MicrosoftStickyNotes", "Microsoft.People",
        "Microsoft.Clipchamp", "MicrosoftTeams", "Microsoft.YourPhone",
        "Microsoft.WindowsFeedbackHub", "Microsoft.BingWeather",
        "Microsoft.Xbox.TCUI", "Microsoft.XboxGameOverlay",
        "Microsoft.XboxGamingOverlay", "Microsoft.GamingApp"
    )
}

function Get-ProtectedAppxPackage {
    @(
        # Shell / sign-in critical
        'Microsoft.Windows.StartMenuExperienceHost', 'Microsoft.Windows.ShellExperienceHost',
        'Microsoft.LockApp', 'Microsoft.CredDialogHost', 'Microsoft.AccountsControl',
        'Microsoft.AAD.BrokerPlugin', 'Microsoft.Windows.CloudExperienceHost',
        'Microsoft.Windows.PinningConfirmationDialog', 'Microsoft.Windows.SecureAssessmentBrowser',
        'Microsoft.Windows.CapturePicker', 'Microsoft.Windows.NarratorQuickStart',
        'Microsoft.Windows.ParentalControls', 'Microsoft.Windows.PeopleExperienceHost',
        'Microsoft.Win32WebViewHost', 'MicrosoftWindows.Client.CBS',
        'MicrosoftWindows.Client.WebExperience', 'Microsoft.Windows.CBSPreview', 'NcsiUwpApp',
        # Security
        'Microsoft.Windows.SecHealthUI', 'Microsoft.SecHealthUI',
        # Runtime frameworks (version is baked into the Name, so these need wildcards)
        'Microsoft.VCLibs*', 'Microsoft.NET.Native.Runtime*', 'Microsoft.NET.Native.Framework*',
        'Microsoft.UI.Xaml*', 'Microsoft.WindowsAppRuntime*', 'Microsoft.Services.Store.Engagement',
        'Microsoft.Advertising.Xaml',
        # Kept by default / dev tools worth protecting even though Microsoft-published
        'Microsoft.WindowsStore', 'Microsoft.DesktopAppInstaller', 'Microsoft.WindowsCalculator',
        'Microsoft.WindowsNotepad', 'Microsoft.WindowsTerminal*', 'Microsoft.PowerShell*',
        'Microsoft.Windows.DevHome*', 'MicrosoftCorporationII.WindowsSubsystemForLinux',
        'Microsoft.VisualStudioCode*'
    )
}

function Test-ProtectedAppxPackage {
    param([string]$Name)
    foreach ($pattern in Get-ProtectedAppxPackage) {
        if ($Name -like $pattern) { return $true }
    }
    return $false
}

function Get-AppsToRemove {
    param([int]$Mode)
    if ($Mode -eq 1) {
        return Get-CommonBloatwareList
    } elseif ($Mode -eq 2) {
        return (Get-AppxPackage -AllUsers | Where-Object {
            $_.Publisher -like '*Microsoft Corporation*' -and -not (Test-ProtectedAppxPackage $_.Name)
        }).Name
    }
    return @()
}

# Removes each app for every user account AND its provisioned copy (the one Windows
# installs for new accounts and can bring back after feature updates), then checks
# that it is really gone. Returns one result per app so the GUI can show what
# happened instead of assuming success.
function Remove-BloatApp {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [int]$Mode,
        [string[]]$AppNames
    )
    $apps = if ($PSBoundParameters.ContainsKey('AppNames')) { $AppNames } else { Get-AppsToRemove -Mode $Mode }
    if (-not $apps) { return }

    $provisioned = @()
    try {
        $provisioned = @(Get-AppxProvisionedPackage -Online -ErrorAction Stop)
    } catch {
        Log "Could not list provisioned apps (they may return for new user accounts): $_"
    }

    foreach ($app in $apps) {
        $installed   = @(Get-AppxPackage -Name $app -AllUsers -ErrorAction SilentlyContinue)
        $provMatches = @($provisioned | Where-Object { $_.DisplayName -eq $app })

        if ($installed.Count -eq 0 -and $provMatches.Count -eq 0) {
            Log "App not installed, skipped: $app"
            [PSCustomObject]@{ Name = $app; Status = 'NotInstalled'; Detail = 'Was not installed.' }
            continue
        }
        if (-not $PSCmdlet.ShouldProcess($app, 'Remove app for all users')) { continue }

        $errors = [System.Collections.Generic.List[string]]::new()
        foreach ($pkg in $installed) {
            try {
                $pkg | Remove-AppxPackage -AllUsers -ErrorAction Stop
            } catch {
                $errors.Add("$_")
            }
        }
        foreach ($p in $provMatches) {
            try {
                Remove-AppxProvisionedPackage -Online -PackageName $p.PackageName -ErrorAction Stop | Out-Null
            } catch {
                $errors.Add("provisioned copy: $_")
            }
        }

        $stillThere = @(Get-AppxPackage -Name $app -AllUsers -ErrorAction SilentlyContinue)
        if ($stillThere.Count -eq 0) {
            $detail = if ($errors.Count) { "Removed, with warnings: $($errors -join '; ')" } else { 'Removed for all users.' }
            Log "Removed app: $app"
            [PSCustomObject]@{ Name = $app; Status = 'Applied'; Detail = $detail }
        } else {
            $detail = if ($errors.Count) { $errors -join '; ' } else { 'Still installed after removal.' }
            Log "FAILED to remove app: $app - $detail"
            [PSCustomObject]@{ Name = $app; Status = 'Failed'; Detail = $detail }
        }
    }

    # Removing the Xbox Game Bar packages leaves Windows still trying to hand off to the
    # 'ms-gamingoverlay:' protocol (e.g. when a game checks in with Game Bar on launch),
    # which now has no app to open it. Disable the hooks that trigger that handoff.
    $gameBarPackages = @('Microsoft.Xbox.TCUI', 'Microsoft.XboxGameOverlay', 'Microsoft.XboxGamingOverlay')
    if ($apps | Where-Object { $_ -in $gameBarPackages }) {
        Disable-GameBarOverlay
    }
}

# =============================================================================
# Apply with verification
# Runs one hardening action, then re-checks the system with the matching
# Test-*Hardened function so the result reflects what actually happened.
# Errors inside the action are treated as failures instead of being ignored;
# calls that are expected to fail harmlessly already pass -ErrorAction
# SilentlyContinue explicitly, which still wins.
# =============================================================================
function Invoke-HardeningTask {
    param(
        [Parameter(Mandatory)][string]$Name,
        [Parameter(Mandatory)][scriptblock]$Action,
        [string]$Test
    )
    $ErrorActionPreference = 'Stop'
    try {
        $output = @(& $Action)
    } catch {
        Log "FAILED: $Name - $_"
        return [PSCustomObject]@{ Name = $Name; Status = 'Failed'; Detail = "$_" }
    }

    # Actions that report their own per-item results (app removal) pass them through.
    $itemResults = @($output | Where-Object { $_ -and $_.PSObject.Properties['Status'] -and $_.PSObject.Properties['Name'] })
    if ($itemResults.Count -gt 0) { return $itemResults }

    if (-not $Test) {
        Log "Done: $Name"
        return [PSCustomObject]@{ Name = $Name; Status = 'Applied'; Detail = '' }
    }

    $verified = try { [bool](& $Test) } catch { $false }
    if ($verified) {
        Log "Verified: $Name"
        return [PSCustomObject]@{ Name = $Name; Status = 'Applied'; Detail = '' }
    }
    Log "NOT VERIFIED: $Name - the change ran, but a follow-up check shows it is not in effect."
    return [PSCustomObject]@{ Name = $Name; Status = 'NotVerified'; Detail = 'The change ran, but a follow-up check shows it is not in effect.' }
}

function Disable-GameBarOverlay {
    Set-TrackedRegistryValue -Path 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\GameDVR' -Name 'AppCaptureEnabled' -Value 0
    Set-TrackedRegistryValue -Path 'HKCU:\System\GameConfigStore' -Name 'GameDVR_Enabled' -Value 0
    Set-TrackedRegistryValue -Path 'HKCU:\SOFTWARE\Microsoft\GameBar' -Name 'UseNexusForGameBarEnabled' -Value 0
    Set-TrackedRegistryValue -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\GameDVR' -Name 'AllowGameDVR' -Value 0

    Log "Game Bar / Game DVR overlay hooks disabled (prevents 'ms-gamingoverlay' link errors after Xbox Game Bar removal)."
}

# Puts back every recorded original value, newest change first. Items that fail
# stay in the record so the user can try again; everything restored is cleared.
# Removed apps are not covered: they can be reinstalled from the Microsoft Store.
function Restore-Default {
    $entries  = @(Get-ChangeBackup)
    $failed   = [System.Collections.Generic.List[object]]::new()
    $restored = 0

    for ($i = $entries.Count - 1; $i -ge 0; $i--) {
        $entry = $entries[$i]
        try {
            Restore-ChangeBackupEntry -Entry $entry
            $restored++
            Log "Restored $($entry.Kind): $($entry.Path)$(if ($entry.Path) { '\' })$($entry.Name)"
        } catch {
            $failed.Insert(0, $entry)
            Log "Could not restore $($entry.Kind) $($entry.Path)$(if ($entry.Path) { '\' })$($entry.Name): $_"
        }
    }

    if ($entries.Count -gt 0) {
        try {
            Save-ChangeBackup -Entries $failed.ToArray()
        } catch {
            Log "Could not update the change backup after restoring: $_"
        }
    }

    Log "Restore Defaults: $restored of $($entries.Count) recorded changes restored, $($failed.Count) failed."
    [PSCustomObject]@{
        Total    = $entries.Count
        Restored = $restored
        Failed   = $failed.Count
    }
}

# =============================================================================
# Privacy Scan: Status Checks
# Each Test-*Hardened function is read-only and mirrors the registry paths /
# services used by its corresponding Disable-*/Enable-* setter above.
# =============================================================================

function Get-WindowsEditionId {
    (Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -Name 'EditionID' -ErrorAction SilentlyContinue).EditionID
}

# Microsoft only honors AllowTelemetry=0 ("Security") on Enterprise, Education
# and Server editions. Home and Pro treat 0 as 1, so Required data is still sent.
function Test-TelemetryFullyHonored {
    $edition = Get-WindowsEditionId
    return [bool]($edition -match 'Enterprise|Education|Server')
}

function Get-TelemetryScanNote {
    if (Test-TelemetryFullyHonored) { return $null }
    'Windows Home and Pro still send Required diagnostic data. Turning it off fully needs Enterprise or Education.'
}

# Defender settings only matter when Defender is the active antivirus. With another
# antivirus installed, Defender runs in passive mode and ignores them.
function Test-DefenderActive {
    try {
        $status = Get-MpComputerStatus -ErrorAction Stop
    } catch {
        return $false
    }
    if ($status.PSObject.Properties['AMRunningMode'] -and $status.AMRunningMode) {
        return [bool]($status.AMRunningMode -eq 'Normal')
    }
    return [bool]$status.AntivirusEnabled
}

function Get-DefenderScanNote {
    if (Test-DefenderActive) { return $null }
    'Microsoft Defender is not your active antivirus, so this setting has no effect.'
}

function Test-CopilotAppInstalled {
    return [bool](Get-AppxPackage -Name 'Microsoft.Copilot' -AllUsers -ErrorAction SilentlyContinue)
}

function Get-CopilotScanNote {
    if (-not (Test-CopilotAppInstalled)) { return $null }
    'The newer Copilot app is installed and is not covered by this policy. Uninstall it in Settings > Apps.'
}

function Get-Smb1FeatureState {
    try {
        return "$((Get-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -ErrorAction Stop).State)"
    } catch {
        return $null
    }
}

function Test-TelemetryHardened {
    $telemetryOff = (Get-ItemProperty -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\DataCollection' -Name 'AllowTelemetry' -ErrorAction SilentlyContinue).AllowTelemetry -eq 0
    $serviceOff   = (Get-Service -Name 'DiagTrack' -ErrorAction SilentlyContinue).StartType -eq 'Disabled'
    return [bool]($telemetryOff -and $serviceOff)
}

function Test-AdvertisingHardened {
    $val = (Get-ItemProperty -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\AdvertisingInfo' -Name 'Enabled' -ErrorAction SilentlyContinue).Enabled
    return [bool]($val -eq 0)
}

function Test-LocationHardened {
    $val = (Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\lfsvc\Service\Configuration' -Name 'Status' -ErrorAction SilentlyContinue).Status
    return [bool]($val -eq 0)
}

function Test-ActivityHistoryHardened {
    $props = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System' -ErrorAction SilentlyContinue
    return [bool](($props.PublishUserActivities -eq 0) -and ($props.UploadUserActivities -eq 0))
}

function Test-RecallHardened {
    $val = (Get-ItemProperty -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsAI' -Name 'DisableAIDataAnalysis' -ErrorAction SilentlyContinue).DisableAIDataAnalysis
    return [bool]($val -eq 1)
}

function Test-WindowsCopilotHardened {
    $val = (Get-ItemProperty -Path 'HKCU:\SOFTWARE\Policies\Microsoft\Windows\WindowsCopilot' -Name 'TurnOffWindowsCopilot' -ErrorAction SilentlyContinue).TurnOffWindowsCopilot
    # The policy only covers the old built-in Copilot. If the newer Copilot app is
    # installed, Copilot is still there, so don't report it as off.
    return [bool](($val -eq 1) -and -not (Test-CopilotAppInstalled))
}

function Test-CortanaAndBingSearchHardened {
    $policy = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Windows Search' -ErrorAction SilentlyContinue
    $user   = Get-ItemProperty -Path 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Search' -ErrorAction SilentlyContinue
    return [bool](($policy.AllowCortana -eq 0) -and ($policy.DisableWebSearch -eq 1) -and ($user.BingSearchEnabled -eq 0))
}

function Test-SuggestedContentHardened {
    $cdm = Get-ItemProperty -Path 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\ContentDeliveryManager' -ErrorAction SilentlyContinue
    return [bool](($cdm.SilentInstalledAppsEnabled -eq 0) -and ($cdm.'SubscribedContent-338388Enabled' -eq 0) -and ($cdm.SystemPaneSuggestionsEnabled -eq 0))
}

function Test-LockScreenAdHardened {
    $cdm = Get-ItemProperty -Path 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\ContentDeliveryManager' -ErrorAction SilentlyContinue
    return [bool](($cdm.RotatingLockScreenEnabled -eq 0) -and ($cdm.RotatingLockScreenOverlayEnabled -eq 0))
}

function Test-TailoredExperienceHardened {
    $val = (Get-ItemProperty -Path 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Privacy' -Name 'TailoredExperiencesWithDiagnosticDataEnabled' -ErrorAction SilentlyContinue).TailoredExperiencesWithDiagnosticDataEnabled
    return [bool]($val -eq 0)
}

function Test-OneDriveHardened {
    $val = (Get-ItemProperty -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\OneDrive' -Name 'DisableFileSync' -ErrorAction SilentlyContinue).DisableFileSync
    return [bool]($val -eq 1)
}

function Test-BackgroundAppHardened {
    $val = (Get-ItemProperty -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\BackgroundAccessApplications' -Name 'GlobalUserDisabled' -ErrorAction SilentlyContinue).GlobalUserDisabled
    return [bool]($val -eq 1)
}

function Test-EdgeSyncHardened {
    $edge = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Edge' -ErrorAction SilentlyContinue
    return [bool](($edge.SyncDisabled -eq 1) -and ($edge.MetricsReportingEnabled -eq 0))
}

function Test-DeliveryOptimizationHardened {
    $val = (Get-ItemProperty -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\DeliveryOptimization' -Name 'DODownloadMode' -ErrorAction SilentlyContinue).DODownloadMode
    return [bool]($val -eq 0)
}

function Test-Smb1ProtocolHardened {
    # The Windows feature is what actually provides SMB1, so trust its state when it
    # can be read (it is off by default on Windows 11). Fall back to the registry
    # switch only when the feature state is unavailable.
    $state = Get-Smb1FeatureState
    # DisablePending means it is off once Windows restarts.
    if ($state) { return [bool]($state -in 'Disabled', 'DisablePending', 'DisabledWithPayloadRemoved') }
    $val = (Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' -Name 'SMB1' -ErrorAction SilentlyContinue).SMB1
    return [bool]($val -eq 0)
}

function Test-NetworkProtectionHardened {
    try {
        return [bool]((Test-DefenderActive) -and (Get-MpPreference -ErrorAction Stop).EnableNetworkProtection -eq 1)
    } catch {
        return $false
    }
}

function Test-ControlledFolderAccessHardened {
    try {
        return [bool]((Test-DefenderActive) -and (Get-MpPreference -ErrorAction Stop).EnableControlledFolderAccess -eq 1)
    } catch {
        return $false
    }
}

function Test-UacMaxHardened {
    $uac = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -ErrorAction SilentlyContinue
    return [bool](($uac.ConsentPromptBehaviorAdmin -eq 2) -and ($uac.PromptOnSecureDesktop -eq 1))
}

function Test-AutoRunHardened {
    $explorer = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' -ErrorAction SilentlyContinue
    return [bool](($explorer.NoDriveTypeAutoRun -eq 255) -and ($explorer.NoAutorun -eq 1))
}

function Test-BloatwareHardened {
    $installed = Get-AppxPackage -AllUsers -ErrorAction SilentlyContinue | Where-Object { $_.Name -in (Get-CommonBloatwareList) }
    return [bool](-not $installed)
}

function Test-GameBarOverlayHardened {
    $appCapture = (Get-ItemProperty -Path 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\GameDVR' -Name 'AppCaptureEnabled' -ErrorAction SilentlyContinue).AppCaptureEnabled
    $gameDvr    = (Get-ItemProperty -Path 'HKCU:\System\GameConfigStore' -Name 'GameDVR_Enabled' -ErrorAction SilentlyContinue).GameDVR_Enabled
    return [bool](($appCapture -eq 0) -and ($gameDvr -eq 0))
}

function Get-PrivacyChecklist {
    @(
        @{ Category = 'Tracking & Data Collection'; Name = 'Telemetry & Data Collection';      Test = 'Test-TelemetryHardened'; Note = 'Get-TelemetryScanNote' }
        @{ Category = 'Tracking & Data Collection'; Name = 'Advertising ID';                    Test = 'Test-AdvertisingHardened' }
        @{ Category = 'Tracking & Data Collection'; Name = 'Location Services';                 Test = 'Test-LocationHardened' }
        @{ Category = 'Tracking & Data Collection'; Name = 'Activity History';                  Test = 'Test-ActivityHistoryHardened' }
        @{ Category = 'Tracking & Data Collection'; Name = 'Windows Recall';                    Test = 'Test-RecallHardened' }
        @{ Category = 'Tracking & Data Collection'; Name = 'Windows Copilot';                   Test = 'Test-WindowsCopilotHardened'; Note = 'Get-CopilotScanNote' }
        @{ Category = 'Tracking & Data Collection'; Name = 'Cortana & Bing Search';              Test = 'Test-CortanaAndBingSearchHardened' }
        @{ Category = 'Suggested Content & Ads';    Name = 'Suggested Apps & Promotions';        Test = 'Test-SuggestedContentHardened' }
        @{ Category = 'Suggested Content & Ads';    Name = 'Lock Screen Spotlight & Ads';        Test = 'Test-LockScreenAdHardened' }
        @{ Category = 'Suggested Content & Ads';    Name = 'Tailored Experiences';               Test = 'Test-TailoredExperienceHardened' }
        @{ Category = 'Microsoft Services';         Name = 'OneDrive Integration';               Test = 'Test-OneDriveHardened' }
        @{ Category = 'Microsoft Services';         Name = 'Background Apps';                    Test = 'Test-BackgroundAppHardened' }
        @{ Category = 'Microsoft Services';         Name = 'Edge Sync & Telemetry';               Test = 'Test-EdgeSyncHardened' }
        @{ Category = 'Microsoft Services';         Name = 'Delivery Optimization P2P';            Test = 'Test-DeliveryOptimizationHardened' }
        @{ Category = 'Security Hardening';         Name = 'SMBv1 Disabled';                     Test = 'Test-Smb1ProtocolHardened' }
        @{ Category = 'Security Hardening';         Name = 'Network Protection';                  Test = 'Test-NetworkProtectionHardened'; Note = 'Get-DefenderScanNote' }
        @{ Category = 'Security Hardening';         Name = 'Controlled Folder Access';            Test = 'Test-ControlledFolderAccessHardened'; Note = 'Get-DefenderScanNote' }
        @{ Category = 'Security Hardening';         Name = 'UAC Maximum Level';                   Test = 'Test-UacMaxHardened' }
        @{ Category = 'Security Hardening';         Name = 'AutoRun Disabled';                    Test = 'Test-AutoRunHardened' }
        @{ Category = 'Bloatware Removal';          Name = 'Common Bloatware Removed';            Test = 'Test-BloatwareHardened' }
        @{ Category = 'Bloatware Removal';          Name = 'Game Bar Overlay Hooks Disabled';     Test = 'Test-GameBarOverlayHardened' }
    )
}

function Invoke-PrivacyScan {
    $results = foreach ($c in Get-PrivacyChecklist) {
        $note = $null
        if ($c.Note) {
            $note = try { & $c.Note } catch { $null }
        }
        [PSCustomObject]@{
            Category = $c.Category
            Name     = $c.Name
            Passed   = [bool](& $c.Test)
            Note     = $note
        }
    }

    $total   = $results.Count
    $passed  = ($results | Where-Object Passed).Count
    $percent = if ($total -gt 0) { [math]::Round(100 * $passed / $total) } else { 0 }
    $rating  = if ($percent -ge 90) { 'Excellent' }
               elseif ($percent -ge 70) { 'Good' }
               elseif ($percent -ge 50) { 'Fair' }
               else { 'Needs Attention' }

    Log "Privacy Scan: $passed/$total checks passed ($percent% - $rating)"

    [PSCustomObject]@{
        Results      = $results
        TotalChecks  = $total
        PassedChecks = $passed
        ScorePercent = $percent
        Rating       = $rating
    }
}
