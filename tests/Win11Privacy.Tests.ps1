#Requires -Module Pester

BeforeAll {
    $script:LogFile = [System.IO.Path]::GetTempFileName()
    . (Join-Path $PSScriptRoot '..\Win11PrivacyFunctions.ps1')
}

AfterAll {
    if (Test-Path $script:LogFile) { Remove-Item $script:LogFile -Force }
}

# ---------------------------------------------------------------------------
# Shared mocks applied before every test to suppress real system calls.
# Wrapped in one Describe because BeforeEach/AfterEach must live inside a
# block container in Pester 5+ -- they cannot appear at file root.
# ---------------------------------------------------------------------------
Describe 'Win11PrivacyToolkit' {
BeforeEach {
    Mock Log                          {}
    Mock Out-File                     {}
    Mock Test-Path                    { $false }
    Mock New-Item                     {}
    Mock Set-ItemProperty             {}
    Mock Stop-Service                 {}
    Mock Set-Service                  {}
    Mock Disable-ScheduledTask        {}
    Mock Stop-Process                 {}
    Mock Remove-Item                  {}
    Mock Disable-WindowsOptionalFeature {}
    Mock Set-MpPreference             {}
    Mock Checkpoint-Computer          {}
    Mock Get-AppxPackage              { @() }
    Mock Remove-AppxPackage           {}
    Mock Remove-ItemProperty          {}
    Mock Get-Item                     {}
    Mock Get-ScheduledTask            {}
    Mock Get-WindowsOptionalFeature   {}
    Mock Get-ComputerRestorePoint     {}
    Mock Get-MpComputerStatus         { [PSCustomObject]@{ AMRunningMode = 'Normal' } }
    Mock Get-AppxProvisionedPackage   {}
    Mock Remove-AppxProvisionedPackage {}

    # Keep the change backup in memory instead of the real HKLM key.
    $script:BackupStore = $null
    Mock Read-ChangeBackupStore       { $script:BackupStore }
    Mock Write-ChangeBackupStore      { $script:BackupStore = $Json }
    Mock Get-ItemProperty             {}
    Mock Get-Service                  {}
    Mock Get-MpPreference             {}
}

# ---------------------------------------------------------------------------
Describe 'New-RestorePoint' {
    BeforeEach {
        # Each call to Get-ComputerRestorePoint returns the next list in the queue,
        # so a test can describe "before" and "after" creating the restore point.
        $script:RestorePointQueue = [System.Collections.Generic.Queue[object]]::new()
        $script:RestorePointQueue.Enqueue(@([PSCustomObject]@{ SequenceNumber = 5 }))
        $script:RestorePointQueue.Enqueue(@([PSCustomObject]@{ SequenceNumber = 5 }, [PSCustomObject]@{ SequenceNumber = 6 }))
        Mock Get-ComputerRestorePoint {
            if ($script:RestorePointQueue.Count -gt 0) { $script:RestorePointQueue.Dequeue() }
        }
    }

    Context 'when Windows records a new restore point' {
        It 'returns $true' {
            New-RestorePoint | Should -Be $true
        }
        It 'calls Checkpoint-Computer once' {
            New-RestorePoint
            Should -Invoke Checkpoint-Computer -Times 1
        }
        It 'returns $true for the first restore point on the machine' {
            $script:RestorePointQueue.Clear()
            $script:RestorePointQueue.Enqueue(@())
            $script:RestorePointQueue.Enqueue(@([PSCustomObject]@{ SequenceNumber = 1 }))
            New-RestorePoint | Should -Be $true
        }
    }

    Context 'when Checkpoint-Computer throws' {
        BeforeEach { Mock Checkpoint-Computer { throw 'Access denied' } }

        It 'returns $false' {
            New-RestorePoint | Should -Be $false
        }
        It 'logs the failure' {
            New-RestorePoint
            Should -Invoke Log -ParameterFilter { $msg -like 'Failed to create restore point*' }
        }
    }

    Context 'when Checkpoint-Computer returns but no new restore point appears' {
        BeforeEach {
            $script:RestorePointQueue.Clear()
            $script:RestorePointQueue.Enqueue(@([PSCustomObject]@{ SequenceNumber = 5 }))
            $script:RestorePointQueue.Enqueue(@([PSCustomObject]@{ SequenceNumber = 5 }))
        }

        It 'returns $false instead of reporting success' {
            New-RestorePoint | Should -Be $false
        }
        It 'logs that Windows did not record one' {
            New-RestorePoint
            Should -Invoke Log -ParameterFilter { $msg -like 'Failed to create restore point: Windows did not record*' }
        }
    }

    Context '24-hour restore point limit' {
        It 'lifts the limit while creating the restore point' {
            New-RestorePoint
            Should -Invoke Set-ItemProperty -ParameterFilter {
                $Name -eq 'SystemRestorePointCreationFrequency' -and $Value -eq 0
            }
        }
        It 'removes the override afterwards when there was no setting before' {
            New-RestorePoint
            Should -Invoke Remove-ItemProperty -ParameterFilter { $Name -eq 'SystemRestorePointCreationFrequency' }
        }
        It 'puts the original value back afterwards when one was set' {
            Mock Get-ItemProperty { [PSCustomObject]@{ SystemRestorePointCreationFrequency = 1440 } } -ParameterFilter {
                $Name -eq 'SystemRestorePointCreationFrequency'
            }
            New-RestorePoint
            Should -Invoke Set-ItemProperty -ParameterFilter {
                $Name -eq 'SystemRestorePointCreationFrequency' -and $Value -eq 1440
            }
            Should -Invoke Remove-ItemProperty -Times 0 -ParameterFilter { $Name -eq 'SystemRestorePointCreationFrequency' }
        }
    }
}

# ---------------------------------------------------------------------------
Describe 'Disable-Telemetry' {
    It 'sets AllowTelemetry=0 on all three registry paths' {
        Disable-Telemetry
        Should -Invoke Set-ItemProperty -Times 3 -ParameterFilter {
            $Name -eq 'AllowTelemetry' -and $Value -eq 0
        }
    }
    It 'stops the DiagTrack service' {
        Disable-Telemetry
        Should -Invoke Stop-Service -ParameterFilter { $Name -eq 'DiagTrack' }
    }
    It 'stops the dmwappushservice' {
        Disable-Telemetry
        Should -Invoke Stop-Service -ParameterFilter { $Name -eq 'dmwappushservice' }
    }
    It 'disables all six scheduled tasks' {
        Disable-Telemetry
        Should -Invoke Disable-ScheduledTask -Times 6
    }
    It 'creates missing registry keys' {
        Disable-Telemetry
        Should -Invoke New-Item -Times 3
    }
}

# ---------------------------------------------------------------------------
Describe 'Disable-Recall' {
    It 'sets DisableAIDataAnalysis=1 on the HKLM hive' {
        Disable-Recall
        Should -Invoke Set-ItemProperty -ParameterFilter {
            $Path -eq 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsAI' -and
            $Name -eq 'DisableAIDataAnalysis' -and $Value -eq 1
        }
    }
    It 'sets DisableAIDataAnalysis=1 on the HKCU hive' {
        Disable-Recall
        Should -Invoke Set-ItemProperty -ParameterFilter {
            $Path -eq 'HKCU:\SOFTWARE\Policies\Microsoft\Windows\WindowsAI' -and
            $Name -eq 'DisableAIDataAnalysis' -and $Value -eq 1
        }
    }
    It 'creates both registry keys when they are missing' {
        Disable-Recall
        Should -Invoke New-Item -Times 2
    }
}

# ---------------------------------------------------------------------------
Describe 'Disable-WindowsCopilot' {
    It 'sets TurnOffWindowsCopilot=1 on the HKCU hive' {
        Disable-WindowsCopilot
        Should -Invoke Set-ItemProperty -ParameterFilter {
            $Path -eq 'HKCU:\SOFTWARE\Policies\Microsoft\Windows\WindowsCopilot' -and
            $Name -eq 'TurnOffWindowsCopilot' -and $Value -eq 1
        }
    }
    It 'creates the registry key when it is missing' {
        Disable-WindowsCopilot
        Should -Invoke New-Item -Times 1
    }
}

# ---------------------------------------------------------------------------
Describe 'Disable-CortanaAndBingSearch' {
    It 'disables Cortana via AllowCortana=0' {
        Disable-CortanaAndBingSearch
        Should -Invoke Set-ItemProperty -ParameterFilter {
            $Name -eq 'AllowCortana' -and $Value -eq 0
        }
    }
    It 'disables web search via DisableWebSearch=1' {
        Disable-CortanaAndBingSearch
        Should -Invoke Set-ItemProperty -ParameterFilter {
            $Name -eq 'DisableWebSearch' -and $Value -eq 1
        }
    }
    It 'disables Bing in user search via BingSearchEnabled=0' {
        Disable-CortanaAndBingSearch
        Should -Invoke Set-ItemProperty -ParameterFilter {
            $Name -eq 'BingSearchEnabled' -and $Value -eq 0
        }
    }
}

# ---------------------------------------------------------------------------
Describe 'Disable-SuggestedContent' {
    It 'disables silent app installs' {
        Disable-SuggestedContent
        Should -Invoke Set-ItemProperty -ParameterFilter {
            $Name -eq 'SilentInstalledAppsEnabled' -and $Value -eq 0
        }
    }
    It 'disables Start Menu subscribed content (338388)' {
        Disable-SuggestedContent
        Should -Invoke Set-ItemProperty -ParameterFilter {
            $Name -eq 'SubscribedContent-338388Enabled' -and $Value -eq 0
        }
    }
    It 'disables system pane suggestions' {
        Disable-SuggestedContent
        Should -Invoke Set-ItemProperty -ParameterFilter {
            $Name -eq 'SystemPaneSuggestionsEnabled' -and $Value -eq 0
        }
    }
}

# ---------------------------------------------------------------------------
Describe 'Disable-LockScreenAd' {
    It 'disables rotating lock screen' {
        Disable-LockScreenAd
        Should -Invoke Set-ItemProperty -ParameterFilter {
            $Name -eq 'RotatingLockScreenEnabled' -and $Value -eq 0
        }
    }
    It 'disables lock screen overlay' {
        Disable-LockScreenAd
        Should -Invoke Set-ItemProperty -ParameterFilter {
            $Name -eq 'RotatingLockScreenOverlayEnabled' -and $Value -eq 0
        }
    }
}

# ---------------------------------------------------------------------------
Describe 'Disable-TailoredExperience' {
    It 'sets TailoredExperiencesWithDiagnosticDataEnabled=0' {
        Disable-TailoredExperience
        Should -Invoke Set-ItemProperty -ParameterFilter {
            $Name -eq 'TailoredExperiencesWithDiagnosticDataEnabled' -and $Value -eq 0
        }
    }
    It 'sets NumberOfSIUFInPeriod=0 to silence feedback prompts' {
        Disable-TailoredExperience
        Should -Invoke Set-ItemProperty -ParameterFilter {
            $Name -eq 'NumberOfSIUFInPeriod' -and $Value -eq 0
        }
    }

    Context 'when the ContentDeliveryManager key exists' {
        BeforeEach {
            Mock Test-Path { $true } -ParameterFilter {
                $Path -like '*ContentDeliveryManager'
            }
        }
        It 'also disables subscribed content 338389' {
            Disable-TailoredExperience
            Should -Invoke Set-ItemProperty -ParameterFilter {
                $Name -eq 'SubscribedContent-338389Enabled' -and $Value -eq 0
            }
        }
    }

    Context 'when the ContentDeliveryManager key is missing' {
        It 'does not attempt to write SubscribedContent-338389Enabled' {
            Disable-TailoredExperience
            Should -Invoke Set-ItemProperty -Times 0 -ParameterFilter {
                $Name -eq 'SubscribedContent-338389Enabled'
            }
        }
    }
}

# ---------------------------------------------------------------------------
Describe 'Disable-EdgeSync' {
    It 'sets SyncDisabled=1' {
        Disable-EdgeSync
        Should -Invoke Set-ItemProperty -ParameterFilter {
            $Name -eq 'SyncDisabled' -and $Value -eq 1
        }
    }
    It 'sets MetricsReportingEnabled=0' {
        Disable-EdgeSync
        Should -Invoke Set-ItemProperty -ParameterFilter {
            $Name -eq 'MetricsReportingEnabled' -and $Value -eq 0
        }
    }
}

# ---------------------------------------------------------------------------
Describe 'Disable-DeliveryOptimizationP2P' {
    It 'sets DODownloadMode=0 on the HKLM policy key' {
        Disable-DeliveryOptimizationP2P
        Should -Invoke Set-ItemProperty -ParameterFilter {
            $Path -eq 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\DeliveryOptimization' -and
            $Name -eq 'DODownloadMode' -and $Value -eq 0
        }
    }
    It 'creates the registry key when it is missing' {
        Disable-DeliveryOptimizationP2P
        Should -Invoke New-Item -Times 1
    }
}

# ---------------------------------------------------------------------------
Describe 'Disable-Smb1Protocol' {
    It 'calls Disable-WindowsOptionalFeature for SMB1Protocol' {
        Disable-Smb1Protocol
        Should -Invoke Disable-WindowsOptionalFeature -ParameterFilter {
            $FeatureName -eq 'SMB1Protocol'
        }
    }
    It 'sets SMB1=0 in the LanmanServer registry key' {
        Disable-Smb1Protocol
        Should -Invoke Set-ItemProperty -ParameterFilter {
            $Name -eq 'SMB1' -and $Value -eq 0
        }
    }
}

# ---------------------------------------------------------------------------
Describe 'Enable-NetworkProtection' {
    It 'calls Set-MpPreference with EnableNetworkProtection Enabled' {
        Enable-NetworkProtection
        Should -Invoke Set-MpPreference -ParameterFilter {
            $EnableNetworkProtection -eq 'Enabled'
        }
    }
}

# ---------------------------------------------------------------------------
Describe 'Enable-ControlledFolderAccess' {
    It 'calls Set-MpPreference with EnableControlledFolderAccess Enabled' {
        Enable-ControlledFolderAccess
        Should -Invoke Set-MpPreference -ParameterFilter {
            $EnableControlledFolderAccess -eq 'Enabled'
        }
    }
}

# ---------------------------------------------------------------------------
Describe 'Set-UacMax' {
    It 'sets ConsentPromptBehaviorAdmin=2' {
        Set-UacMax
        Should -Invoke Set-ItemProperty -ParameterFilter {
            $Name -eq 'ConsentPromptBehaviorAdmin' -and $Value -eq 2
        }
    }
    It 'sets PromptOnSecureDesktop=1' {
        Set-UacMax
        Should -Invoke Set-ItemProperty -ParameterFilter {
            $Name -eq 'PromptOnSecureDesktop' -and $Value -eq 1
        }
    }
}

# ---------------------------------------------------------------------------
Describe 'Disable-AutoRun' {
    It 'sets NoDriveTypeAutoRun=255' {
        Disable-AutoRun
        Should -Invoke Set-ItemProperty -ParameterFilter {
            $Name -eq 'NoDriveTypeAutoRun' -and $Value -eq 255
        }
    }
    It 'sets NoAutorun=1' {
        Disable-AutoRun
        Should -Invoke Set-ItemProperty -ParameterFilter {
            $Name -eq 'NoAutorun' -and $Value -eq 1
        }
    }
}

# ---------------------------------------------------------------------------
Describe 'Remove-BloatApp' {
    Context 'Mode 1 (common bloatware)' {
        It 'attempts removal of 19 known bloatware packages' {
            Remove-BloatApp -Mode 1
            Should -Invoke Get-AppxPackage -Times 19
        }
        It 'includes Microsoft.Clipchamp in the removal list' {
            Remove-BloatApp -Mode 1
            Should -Invoke Get-AppxPackage -ParameterFilter { $Name -eq 'Microsoft.Clipchamp' }
        }
        It 'includes MicrosoftTeams in the removal list' {
            Remove-BloatApp -Mode 1
            Should -Invoke Get-AppxPackage -ParameterFilter { $Name -eq 'MicrosoftTeams' }
        }
        It 'includes Microsoft.GamingApp in the removal list' {
            Remove-BloatApp -Mode 1
            Should -Invoke Get-AppxPackage -ParameterFilter { $Name -eq 'Microsoft.GamingApp' }
        }
    }

    Context 'Mode 2 (all non-essential apps)' {
        BeforeEach {
            $msPublisher = 'CN=Microsoft Corporation, O=Microsoft Corporation, L=Redmond, S=Washington, C=US'
            $fakePackages = @(
                [PSCustomObject]@{ Name = 'Microsoft.WindowsStore'; Publisher = $msPublisher }
                [PSCustomObject]@{ Name = 'Microsoft.DesktopAppInstaller'; Publisher = $msPublisher }
                [PSCustomObject]@{ Name = 'Microsoft.WindowsCalculator'; Publisher = $msPublisher }
                [PSCustomObject]@{ Name = 'Microsoft.BingNews'; Publisher = $msPublisher }
                [PSCustomObject]@{ Name = 'Microsoft.XboxApp'; Publisher = $msPublisher }
                [PSCustomObject]@{ Name = 'Microsoft.Windows.StartMenuExperienceHost'; Publisher = $msPublisher }
                [PSCustomObject]@{ Name = 'Valve.Steam'; Publisher = 'CN=Valve Corporation, O=Valve Corporation, L=Bellevue, S=Washington, C=US' }
            )
            Mock Get-AppxPackage { $fakePackages } -ParameterFilter { $AllUsers -eq $true }
        }
        It 'excludes Windows Store from removal' {
            Remove-BloatApp -Mode 2
            Should -Invoke Get-AppxPackage -Times 0 -ParameterFilter {
                $Name -eq 'Microsoft.WindowsStore'
            }
        }
        It 'excludes Desktop App Installer from removal' {
            Remove-BloatApp -Mode 2
            Should -Invoke Get-AppxPackage -Times 0 -ParameterFilter {
                $Name -eq 'Microsoft.DesktopAppInstaller'
            }
        }
        It 'removes non-essential apps like BingNews' {
            Remove-BloatApp -Mode 2
            Should -Invoke Get-AppxPackage -ParameterFilter { $Name -eq 'Microsoft.BingNews' }
        }
        It 'excludes shell components like StartMenuExperienceHost even though Microsoft-published' {
            Remove-BloatApp -Mode 2
            Should -Invoke Get-AppxPackage -Times 0 -ParameterFilter {
                $Name -eq 'Microsoft.Windows.StartMenuExperienceHost'
            }
        }
        It 'excludes third-party packages such as a Steam-published game' {
            Remove-BloatApp -Mode 2
            Should -Invoke Get-AppxPackage -Times 0 -ParameterFilter {
                $Name -eq 'Valve.Steam'
            }
        }
    }

    Context 'Mode 0 (invalid / skip)' {
        It 'does not call Get-AppxPackage' {
            Remove-BloatApp -Mode 0
            Should -Invoke Get-AppxPackage -Times 0
        }
    }

    Context 'AppNames (explicit list, used by the confirmation dialog opt-out)' {
        It 'removes only the apps passed in, ignoring Mode-based scanning' {
            Remove-BloatApp -AppNames @('Microsoft.BingNews', 'MicrosoftTeams')
            Should -Invoke Get-AppxPackage -Times 2
            Should -Invoke Get-AppxPackage -ParameterFilter { $Name -eq 'Microsoft.BingNews' }
            Should -Invoke Get-AppxPackage -ParameterFilter { $Name -eq 'MicrosoftTeams' }
        }
        It 'removes nothing when given an empty list' {
            Remove-BloatApp -AppNames @()
            Should -Invoke Get-AppxPackage -Times 0
        }
    }

    Context 'Game Bar overlay cleanup' {
        It 'disables Game Bar/DVR hooks when Microsoft.XboxGamingOverlay is removed (Mode 1)' {
            Remove-BloatApp -Mode 1
            Should -Invoke Set-ItemProperty -ParameterFilter {
                $Name -eq 'AppCaptureEnabled' -and $Value -eq 0
            }
        }
        It 'disables Game Bar/DVR hooks when an Xbox overlay package is passed via AppNames' {
            Remove-BloatApp -AppNames @('Microsoft.Xbox.TCUI')
            Should -Invoke Set-ItemProperty -ParameterFilter {
                $Name -eq 'GameDVR_Enabled' -and $Value -eq 0
            }
        }
        It 'does not touch Game Bar/DVR hooks when no Xbox overlay package is removed' {
            Remove-BloatApp -AppNames @('Microsoft.BingNews')
            Should -Invoke Set-ItemProperty -Times 0 -ParameterFilter {
                $Name -eq 'AppCaptureEnabled'
            }
        }
    }
}

# ---------------------------------------------------------------------------
Describe 'Test-ProtectedAppxPackage' {
    It 'returns $true for an exact protected name' {
        Test-ProtectedAppxPackage -Name 'Microsoft.LockApp' | Should -Be $true
    }
    It 'returns $true for a versioned framework name matching a wildcard pattern' {
        Test-ProtectedAppxPackage -Name 'Microsoft.VCLibs.140.00.UWPDesktop' | Should -Be $true
    }
    It 'returns $true for VS Code (Store build)' {
        Test-ProtectedAppxPackage -Name 'Microsoft.VisualStudioCode' | Should -Be $true
    }
    It 'returns $true for VS Code Insiders' {
        Test-ProtectedAppxPackage -Name 'Microsoft.VisualStudioCode.Insiders' | Should -Be $true
    }
    It 'returns $false for an unrelated package name' {
        Test-ProtectedAppxPackage -Name 'Microsoft.BingNews' | Should -Be $false
    }
}

# ---------------------------------------------------------------------------
Describe 'Get-AppsToRemove' {
    It 'Mode 1 returns the common bloatware list' {
        (Get-AppsToRemove -Mode 1) | Should -Be (Get-CommonBloatwareList)
    }
    It 'Mode 2 excludes protected and non-Microsoft-published packages' {
        $msPublisher = 'CN=Microsoft Corporation, O=Microsoft Corporation, L=Redmond, S=Washington, C=US'
        Mock Get-AppxPackage {
            @(
                [PSCustomObject]@{ Name = 'Microsoft.BingNews'; Publisher = $msPublisher }
                [PSCustomObject]@{ Name = 'Microsoft.LockApp'; Publisher = $msPublisher }
                [PSCustomObject]@{ Name = 'Valve.Steam'; Publisher = 'CN=Valve Corporation' }
            )
        } -ParameterFilter { $AllUsers -eq $true }

        $result = Get-AppsToRemove -Mode 2
        $result | Should -Contain 'Microsoft.BingNews'
        $result | Should -Not -Contain 'Microsoft.LockApp'
        $result | Should -Not -Contain 'Valve.Steam'
    }
    It 'Mode 0 returns an empty list' {
        (Get-AppsToRemove -Mode 0).Count | Should -Be 0
    }
}

# ---------------------------------------------------------------------------
Describe 'Change tracking' {
    Context 'Set-TrackedRegistryValue' {
        It 'records the original value before changing it' {
            Mock Get-RegistryValueState { @{ KeyExisted = $true; ValueExisted = $true; Value = 1; ValueKind = 'DWord' } }
            Set-TrackedRegistryValue -Path 'HKCU:\Test' -Name 'Enabled' -Value 0
            $backup = @(Get-ChangeBackup)
            $backup.Count           | Should -Be 1
            $backup[0].Kind         | Should -Be 'Registry'
            $backup[0].ValueExisted | Should -Be $true
            $backup[0].Value        | Should -Be 1
            $backup[0].ValueKind    | Should -Be 'DWord'
        }
        It 'sets the new value' {
            Set-TrackedRegistryValue -Path 'HKCU:\Test' -Name 'Enabled' -Value 0
            Should -Invoke Set-ItemProperty -ParameterFilter { $Path -eq 'HKCU:\Test' -and $Name -eq 'Enabled' -and $Value -eq 0 }
        }
        It 'keeps only the first original value when the same setting is applied again' {
            Mock Get-RegistryValueState { @{ KeyExisted = $true; ValueExisted = $true; Value = 1; ValueKind = 'DWord' } }
            Set-TrackedRegistryValue -Path 'HKCU:\Test' -Name 'Enabled' -Value 0
            Mock Get-RegistryValueState { @{ KeyExisted = $true; ValueExisted = $true; Value = 0; ValueKind = 'DWord' } }
            Set-TrackedRegistryValue -Path 'HKCU:\Test' -Name 'Enabled' -Value 0
            $backup = @(Get-ChangeBackup)
            $backup.Count    | Should -Be 1
            $backup[0].Value | Should -Be 1
        }
        It 'records that the key did not exist and creates it' {
            Set-TrackedRegistryValue -Path 'HKCU:\Test' -Name 'Enabled' -Value 0
            (Get-ChangeBackup)[0].KeyExisted | Should -Be $false
            Should -Invoke New-Item -ParameterFilter { $Path -eq 'HKCU:\Test' }
        }
    }

    Context 'Set-TrackedServiceStartup' {
        It 'records the start type and whether the service was running' {
            Mock Get-Service { [PSCustomObject]@{ Name = 'DiagTrack'; StartType = 'Automatic'; Status = 'Running' } }
            Set-TrackedServiceStartup -Name 'DiagTrack' -StartupType Disabled -Stop
            $entry = (Get-ChangeBackup)[0]
            $entry.Kind       | Should -Be 'Service'
            $entry.StartType  | Should -Be 'Automatic'
            $entry.WasRunning | Should -Be $true
        }
    }

    Context 'Disable-TrackedScheduledTask' {
        It 'records whether the task was enabled' {
            Mock Get-ScheduledTask { [PSCustomObject]@{ State = 'Ready' } }
            Disable-TrackedScheduledTask -TaskPath '\Microsoft\Windows\Autochk\' -TaskName 'Proxy'
            $entry = (Get-ChangeBackup)[0]
            $entry.Kind       | Should -Be 'ScheduledTask'
            $entry.WasEnabled | Should -Be $true
        }
    }

    Context 'Set-TrackedMpPreference' {
        It 'records the current Defender value' {
            Mock Get-MpPreference { [PSCustomObject]@{ EnableControlledFolderAccess = 0 } }
            Set-TrackedMpPreference -Setting EnableControlledFolderAccess -Value Enabled
            $entry = (Get-ChangeBackup)[0]
            $entry.Kind  | Should -Be 'MpPreference'
            $entry.Value | Should -Be 0
        }
    }

    Context 'Disable-Smb1Protocol' {
        It 'records whether the SMB1 feature was enabled' {
            Mock Get-WindowsOptionalFeature { [PSCustomObject]@{ State = 'Disabled' } }
            Disable-Smb1Protocol
            $entry = @(Get-ChangeBackup) | Where-Object Kind -eq 'OptionalFeature'
            $entry.Name       | Should -Be 'SMB1Protocol'
            $entry.WasEnabled | Should -Be $false
        }
    }

    Context 'Disable-Telemetry' {
        It 'records registry values, services and scheduled tasks' {
            Mock Get-Service { [PSCustomObject]@{ StartType = 'Automatic'; Status = 'Running' } }
            Mock Get-ScheduledTask { [PSCustomObject]@{ State = 'Ready' } }
            Disable-Telemetry
            $backup = @(Get-ChangeBackup)
            @($backup | Where-Object Kind -eq 'Registry').Count      | Should -Be 3
            @($backup | Where-Object Kind -eq 'Service').Count       | Should -Be 2
            @($backup | Where-Object Kind -eq 'ScheduledTask').Count | Should -Be 6
        }
    }

    Context 'when the backup store is unreadable' {
        It 'treats it as empty instead of failing' {
            $script:BackupStore = '{not json'
            @(Get-ChangeBackup).Count | Should -Be 0
        }
    }
}

# ---------------------------------------------------------------------------
Describe 'Restore-Default' {
    Context 'with nothing recorded' {
        It 'reports zero changes and touches nothing' {
            $result = Restore-Default
            $result.Total | Should -Be 0
            Should -Invoke Set-ItemProperty    -Times 0
            Should -Invoke Remove-ItemProperty -Times 0
            Should -Invoke Remove-Item         -Times 0
        }
    }

    Context 'registry values' {
        It 'puts back a value that existed before, with its original type' {
            Save-ChangeBackup -Entries @([PSCustomObject]@{
                Kind = 'Registry'; Path = 'HKCU:\Test'; Name = 'Enabled'
                KeyExisted = $true; ValueExisted = $true; Value = 1; ValueKind = 'DWord'
            })
            Mock Test-Path { $true }
            Restore-Default
            Should -Invoke Set-ItemProperty -ParameterFilter {
                $Path -eq 'HKCU:\Test' -and $Name -eq 'Enabled' -and $Value -eq 1 -and $Type -eq 'DWord'
            }
        }
        It 'deletes a value the toolkit added, but keeps a key that has other values' {
            Save-ChangeBackup -Entries @([PSCustomObject]@{
                Kind = 'Registry'; Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System'; Name = 'PublishUserActivities'
                KeyExisted = $false; ValueExisted = $false; Value = $null; ValueKind = $null
            })
            Mock Test-Path { $true }
            Mock Get-Item { [PSCustomObject]@{ ValueCount = 2; SubKeyCount = 0 } }
            Restore-Default
            Should -Invoke Remove-ItemProperty -ParameterFilter { $Name -eq 'PublishUserActivities' }
            Should -Invoke Remove-Item -Times 0
        }
        It 'removes a key the toolkit created once it is empty' {
            Save-ChangeBackup -Entries @([PSCustomObject]@{
                Kind = 'Registry'; Path = 'HKCU:\Test'; Name = 'Enabled'
                KeyExisted = $false; ValueExisted = $false; Value = $null; ValueKind = $null
            })
            Mock Test-Path { $true }
            Mock Get-Item { [PSCustomObject]@{ ValueCount = 0; SubKeyCount = 0 } }
            Restore-Default
            Should -Invoke Remove-Item -ParameterFilter { $Path -eq 'HKCU:\Test' }
        }
        It 'never removes a key that existed before the toolkit ran' {
            Save-ChangeBackup -Entries @([PSCustomObject]@{
                Kind = 'Registry'; Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\DataCollection'; Name = 'AllowTelemetry'
                KeyExisted = $true; ValueExisted = $false; Value = $null; ValueKind = $null
            })
            Mock Test-Path { $true }
            Mock Get-Item { [PSCustomObject]@{ ValueCount = 0; SubKeyCount = 0 } }
            Restore-Default
            Should -Invoke Remove-ItemProperty -ParameterFilter { $Name -eq 'AllowTelemetry' }
            Should -Invoke Remove-Item -Times 0
        }
    }

    Context 'services, tasks, Defender and features' {
        It 'restores the service start type and restarts it if it was running' {
            Save-ChangeBackup -Entries @([PSCustomObject]@{ Kind = 'Service'; Path = ''; Name = 'DiagTrack'; StartType = 'Automatic'; WasRunning = $true })
            Mock Start-Service {}
            Restore-Default
            Should -Invoke Set-Service   -ParameterFilter { $Name -eq 'DiagTrack' -and $StartupType -eq 'Automatic' }
            Should -Invoke Start-Service -ParameterFilter { $Name -eq 'DiagTrack' }
        }
        It 're-enables a scheduled task only if it was enabled before' {
            Save-ChangeBackup -Entries @(
                [PSCustomObject]@{ Kind = 'ScheduledTask'; Path = '\A\'; Name = 'WasOn';  WasEnabled = $true },
                [PSCustomObject]@{ Kind = 'ScheduledTask'; Path = '\A\'; Name = 'WasOff'; WasEnabled = $false }
            )
            Mock Enable-ScheduledTask {}
            Restore-Default
            Should -Invoke Enable-ScheduledTask -Times 1 -Exactly
            Should -Invoke Enable-ScheduledTask -ParameterFilter { $TaskName -eq 'WasOn' }
        }
        It 'restores the original Defender setting' {
            Save-ChangeBackup -Entries @([PSCustomObject]@{ Kind = 'MpPreference'; Path = ''; Name = 'EnableControlledFolderAccess'; Value = 0 })
            Restore-Default
            Should -Invoke Set-MpPreference -ParameterFilter { $EnableControlledFolderAccess -eq 0 }
        }
        It 'does not re-enable SMB1 if it was already off before' {
            Save-ChangeBackup -Entries @([PSCustomObject]@{ Kind = 'OptionalFeature'; Path = ''; Name = 'SMB1Protocol'; WasEnabled = $false })
            Mock Enable-WindowsOptionalFeature {}
            Restore-Default
            Should -Invoke Enable-WindowsOptionalFeature -Times 0
        }
    }

    Context 'bookkeeping' {
        It 'clears restored items and keeps failed ones for another try' {
            Save-ChangeBackup -Entries @(
                [PSCustomObject]@{ Kind = 'Service'; Path = ''; Name = 'Fails'; StartType = 'Automatic'; WasRunning = $false },
                [PSCustomObject]@{ Kind = 'Service'; Path = ''; Name = 'Works'; StartType = 'Manual';    WasRunning = $false }
            )
            Mock Set-Service { throw 'Access denied' } -ParameterFilter { $Name -eq 'Fails' }
            $result = Restore-Default
            $result.Total    | Should -Be 2
            $result.Restored | Should -Be 1
            $result.Failed   | Should -Be 1
            $left = @(Get-ChangeBackup)
            $left.Count   | Should -Be 1
            $left[0].Name | Should -Be 'Fails'
        }
        It 'restores the newest change first' {
            Save-ChangeBackup -Entries @(
                [PSCustomObject]@{ Kind = 'Service'; Path = ''; Name = 'First';  StartType = 'Manual'; WasRunning = $false },
                [PSCustomObject]@{ Kind = 'Service'; Path = ''; Name = 'Second'; StartType = 'Manual'; WasRunning = $false }
            )
            $script:RestoreOrder = @()
            Mock Set-Service { $script:RestoreOrder += $Name }
            Restore-Default
            $script:RestoreOrder | Should -Be @('Second', 'First')
        }
    }

    Context 'round trip' {
        It 'undoes Disable-Advertising by putting the original value back' {
            Mock Get-RegistryValueState { @{ KeyExisted = $true; ValueExisted = $true; Value = 1; ValueKind = 'DWord' } }
            Disable-Advertising
            Mock Test-Path { $true }
            Restore-Default
            Should -Invoke Set-ItemProperty -ParameterFilter {
                $Path -like '*AdvertisingInfo' -and $Name -eq 'Enabled' -and $Value -eq 1
            }
            @(Get-ChangeBackup).Count | Should -Be 0
        }
    }
}

# ===========================================================================
# Privacy Scan: Status Checks
# ===========================================================================

# ---------------------------------------------------------------------------
Describe 'Test-TelemetryHardened' {
    It 'returns $true when telemetry and DiagTrack are disabled' {
        Mock Get-ItemProperty { [PSCustomObject]@{ AllowTelemetry = 0 } } -ParameterFilter {
            $Path -eq 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\DataCollection'
        }
        Mock Get-Service { [PSCustomObject]@{ StartType = 'Disabled' } } -ParameterFilter {
            $Name -eq 'DiagTrack'
        }
        Test-TelemetryHardened | Should -Be $true
    }
    It 'returns $false when telemetry is still enabled' {
        Test-TelemetryHardened | Should -Be $false
    }
}

# ---------------------------------------------------------------------------
Describe 'Test-AdvertisingHardened' {
    It 'returns $true when Enabled=0' {
        Mock Get-ItemProperty { [PSCustomObject]@{ Enabled = 0 } } -ParameterFilter {
            $Path -eq 'HKCU:\Software\Microsoft\Windows\CurrentVersion\AdvertisingInfo'
        }
        Test-AdvertisingHardened | Should -Be $true
    }
    It 'returns $false when the key is missing' {
        Test-AdvertisingHardened | Should -Be $false
    }
}

# ---------------------------------------------------------------------------
Describe 'Test-LocationHardened' {
    It 'returns $true when Status=0' {
        Mock Get-ItemProperty { [PSCustomObject]@{ Status = 0 } } -ParameterFilter {
            $Path -eq 'HKLM:\SYSTEM\CurrentControlSet\Services\lfsvc\Service\Configuration'
        }
        Test-LocationHardened | Should -Be $true
    }
    It 'returns $false by default' {
        Test-LocationHardened | Should -Be $false
    }
}

# ---------------------------------------------------------------------------
Describe 'Test-ActivityHistoryHardened' {
    It 'returns $true when both values are 0' {
        Mock Get-ItemProperty {
            [PSCustomObject]@{ PublishUserActivities = 0; UploadUserActivities = 0 }
        } -ParameterFilter { $Path -eq 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System' }
        Test-ActivityHistoryHardened | Should -Be $true
    }
    It 'returns $false when only one value is hardened' {
        Mock Get-ItemProperty {
            [PSCustomObject]@{ PublishUserActivities = 0; UploadUserActivities = 1 }
        } -ParameterFilter { $Path -eq 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System' }
        Test-ActivityHistoryHardened | Should -Be $false
    }
}

# ---------------------------------------------------------------------------
Describe 'Test-RecallHardened' {
    It 'returns $true when DisableAIDataAnalysis=1' {
        Mock Get-ItemProperty { [PSCustomObject]@{ DisableAIDataAnalysis = 1 } } -ParameterFilter {
            $Path -eq 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsAI'
        }
        Test-RecallHardened | Should -Be $true
    }
    It 'returns $false when the policy key is missing' {
        Test-RecallHardened | Should -Be $false
    }
}

# ---------------------------------------------------------------------------
Describe 'Test-WindowsCopilotHardened' {
    It 'returns $true when TurnOffWindowsCopilot=1' {
        Mock Get-ItemProperty { [PSCustomObject]@{ TurnOffWindowsCopilot = 1 } } -ParameterFilter {
            $Path -eq 'HKCU:\SOFTWARE\Policies\Microsoft\Windows\WindowsCopilot'
        }
        Test-WindowsCopilotHardened | Should -Be $true
    }
    It 'returns $false when the policy key is missing' {
        Test-WindowsCopilotHardened | Should -Be $false
    }
}

# ---------------------------------------------------------------------------
Describe 'Test-CortanaAndBingSearchHardened' {
    It 'returns $true when all three values are hardened' {
        Mock Get-ItemProperty {
            [PSCustomObject]@{ AllowCortana = 0; DisableWebSearch = 1 }
        } -ParameterFilter { $Path -eq 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Windows Search' }
        Mock Get-ItemProperty {
            [PSCustomObject]@{ BingSearchEnabled = 0 }
        } -ParameterFilter { $Path -eq 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Search' }
        Test-CortanaAndBingSearchHardened | Should -Be $true
    }
    It 'returns $false when Bing search is still enabled' {
        Mock Get-ItemProperty {
            [PSCustomObject]@{ AllowCortana = 0; DisableWebSearch = 1 }
        } -ParameterFilter { $Path -eq 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Windows Search' }
        Mock Get-ItemProperty {
            [PSCustomObject]@{ BingSearchEnabled = 1 }
        } -ParameterFilter { $Path -eq 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Search' }
        Test-CortanaAndBingSearchHardened | Should -Be $false
    }
}

# ---------------------------------------------------------------------------
Describe 'Test-SuggestedContentHardened' {
    It 'returns $true when all three CDM values are 0' {
        Mock Get-ItemProperty {
            [PSCustomObject]@{
                SilentInstalledAppsEnabled        = 0
                'SubscribedContent-338388Enabled' = 0
                SystemPaneSuggestionsEnabled      = 0
            }
        } -ParameterFilter { $Path -eq 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\ContentDeliveryManager' }
        Test-SuggestedContentHardened | Should -Be $true
    }
    It 'returns $false when the CDM key is missing' {
        Test-SuggestedContentHardened | Should -Be $false
    }
}

# ---------------------------------------------------------------------------
Describe 'Test-LockScreenAdHardened' {
    It 'returns $true when both lock screen values are 0' {
        Mock Get-ItemProperty {
            [PSCustomObject]@{ RotatingLockScreenEnabled = 0; RotatingLockScreenOverlayEnabled = 0 }
        } -ParameterFilter { $Path -eq 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\ContentDeliveryManager' }
        Test-LockScreenAdHardened | Should -Be $true
    }
    It 'returns $false by default' {
        Test-LockScreenAdHardened | Should -Be $false
    }
}

# ---------------------------------------------------------------------------
Describe 'Test-TailoredExperienceHardened' {
    It 'returns $true when TailoredExperiencesWithDiagnosticDataEnabled=0' {
        Mock Get-ItemProperty {
            [PSCustomObject]@{ TailoredExperiencesWithDiagnosticDataEnabled = 0 }
        } -ParameterFilter { $Path -eq 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Privacy' }
        Test-TailoredExperienceHardened | Should -Be $true
    }
    It 'returns $false by default' {
        Test-TailoredExperienceHardened | Should -Be $false
    }
}

# ---------------------------------------------------------------------------
Describe 'Test-OneDriveHardened' {
    It 'returns $true when DisableFileSync=1' {
        Mock Get-ItemProperty { [PSCustomObject]@{ DisableFileSync = 1 } } -ParameterFilter {
            $Path -eq 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\OneDrive'
        }
        Test-OneDriveHardened | Should -Be $true
    }
    It 'returns $false by default' {
        Test-OneDriveHardened | Should -Be $false
    }
}

# ---------------------------------------------------------------------------
Describe 'Test-BackgroundAppHardened' {
    It 'returns $true when GlobalUserDisabled=1' {
        Mock Get-ItemProperty { [PSCustomObject]@{ GlobalUserDisabled = 1 } } -ParameterFilter {
            $Path -eq 'HKCU:\Software\Microsoft\Windows\CurrentVersion\BackgroundAccessApplications'
        }
        Test-BackgroundAppHardened | Should -Be $true
    }
    It 'returns $false by default' {
        Test-BackgroundAppHardened | Should -Be $false
    }
}

# ---------------------------------------------------------------------------
Describe 'Test-EdgeSyncHardened' {
    It 'returns $true when sync and metrics are disabled' {
        Mock Get-ItemProperty {
            [PSCustomObject]@{ SyncDisabled = 1; MetricsReportingEnabled = 0 }
        } -ParameterFilter { $Path -eq 'HKLM:\SOFTWARE\Policies\Microsoft\Edge' }
        Test-EdgeSyncHardened | Should -Be $true
    }
    It 'returns $false by default' {
        Test-EdgeSyncHardened | Should -Be $false
    }
}

# ---------------------------------------------------------------------------
Describe 'Test-DeliveryOptimizationHardened' {
    It 'returns $true when DODownloadMode=0' {
        Mock Get-ItemProperty { [PSCustomObject]@{ DODownloadMode = 0 } } -ParameterFilter {
            $Path -eq 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\DeliveryOptimization'
        }
        Test-DeliveryOptimizationHardened | Should -Be $true
    }
    It 'returns $false when the policy key is missing' {
        Test-DeliveryOptimizationHardened | Should -Be $false
    }
}

# ---------------------------------------------------------------------------
Describe 'Test-Smb1ProtocolHardened' {
    It 'returns $true when SMB1=0' {
        Mock Get-ItemProperty { [PSCustomObject]@{ SMB1 = 0 } } -ParameterFilter {
            $Path -eq 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'
        }
        Test-Smb1ProtocolHardened | Should -Be $true
    }
    It 'returns $false by default' {
        Test-Smb1ProtocolHardened | Should -Be $false
    }
}

# ---------------------------------------------------------------------------
Describe 'Test-NetworkProtectionHardened' {
    It 'returns $true when EnableNetworkProtection=1' {
        Mock Get-MpPreference { [PSCustomObject]@{ EnableNetworkProtection = 1 } }
        Test-NetworkProtectionHardened | Should -Be $true
    }
    It 'returns $false when Get-MpPreference throws' {
        Mock Get-MpPreference { throw 'Defender unavailable' }
        Test-NetworkProtectionHardened | Should -Be $false
    }
}

# ---------------------------------------------------------------------------
Describe 'Test-ControlledFolderAccessHardened' {
    It 'returns $true when EnableControlledFolderAccess=1' {
        Mock Get-MpPreference { [PSCustomObject]@{ EnableControlledFolderAccess = 1 } }
        Test-ControlledFolderAccessHardened | Should -Be $true
    }
    It 'returns $false when Get-MpPreference throws' {
        Mock Get-MpPreference { throw 'Defender unavailable' }
        Test-ControlledFolderAccessHardened | Should -Be $false
    }
}

# ---------------------------------------------------------------------------
Describe 'Test-UacMaxHardened' {
    It 'returns $true when both UAC values are set' {
        Mock Get-ItemProperty {
            [PSCustomObject]@{ ConsentPromptBehaviorAdmin = 2; PromptOnSecureDesktop = 1 }
        } -ParameterFilter { $Path -eq 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' }
        Test-UacMaxHardened | Should -Be $true
    }
    It 'returns $false by default' {
        Test-UacMaxHardened | Should -Be $false
    }
}

# ---------------------------------------------------------------------------
Describe 'Test-AutoRunHardened' {
    It 'returns $true when both AutoRun values are set' {
        Mock Get-ItemProperty {
            [PSCustomObject]@{ NoDriveTypeAutoRun = 255; NoAutorun = 1 }
        } -ParameterFilter { $Path -eq 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' }
        Test-AutoRunHardened | Should -Be $true
    }
    It 'returns $false by default' {
        Test-AutoRunHardened | Should -Be $false
    }
}

# ---------------------------------------------------------------------------
Describe 'Test-BloatwareHardened' {
    It 'returns $true when none of the common bloatware list is installed' {
        Test-BloatwareHardened | Should -Be $true
    }
    It 'returns $false when a common bloatware app is still installed' {
        Mock Get-AppxPackage { @([PSCustomObject]@{ Name = 'Microsoft.BingNews' }) } -ParameterFilter {
            $AllUsers -eq $true
        }
        Test-BloatwareHardened | Should -Be $false
    }
}

# ---------------------------------------------------------------------------
Describe 'Get-PrivacyChecklist' {
    It 'returns 21 checks' {
        (Get-PrivacyChecklist).Count | Should -Be 21
    }
    It 'every entry names a Test function that actually exists' {
        foreach ($c in Get-PrivacyChecklist) {
            Get-Command $c.Test -ErrorAction SilentlyContinue | Should -Not -BeNullOrEmpty
        }
    }
}

# ---------------------------------------------------------------------------
Describe 'Invoke-PrivacyScan' {
    BeforeEach {
        function Test-StubPass { $true }
        function Test-StubFail { $false }
        Mock Get-PrivacyChecklist {
            @(
                @{ Category = 'A'; Name = 'One';   Test = 'Test-StubPass' }
                @{ Category = 'A'; Name = 'Two';   Test = 'Test-StubPass' }
                @{ Category = 'B'; Name = 'Three'; Test = 'Test-StubFail' }
                @{ Category = 'B'; Name = 'Four';  Test = 'Test-StubFail' }
            )
        }
    }

    It 'computes the pass count and percentage correctly' {
        $scan = Invoke-PrivacyScan
        $scan.TotalChecks  | Should -Be 4
        $scan.PassedChecks | Should -Be 2
        $scan.ScorePercent | Should -Be 50
        $scan.Rating       | Should -Be 'Fair'
    }
    It 'logs a summary line' {
        Invoke-PrivacyScan
        Should -Invoke Log -ParameterFilter { $msg -like 'Privacy Scan: 2/4*' }
    }
}

# ---------------------------------------------------------------------------
Describe 'Invoke-HardeningTask' {
    It 'reports Applied when the follow-up check passes' {
        function Test-StubPass { $true }
        $r = Invoke-HardeningTask -Name 'Thing' -Action { } -Test 'Test-StubPass'
        $r.Status | Should -Be 'Applied'
        Should -Invoke Log -ParameterFilter { $msg -eq 'Verified: Thing' }
    }
    It 'reports NotVerified when the change ran but the check still fails' {
        function Test-StubFail { $false }
        $r = Invoke-HardeningTask -Name 'Thing' -Action { } -Test 'Test-StubFail'
        $r.Status | Should -Be 'NotVerified'
        Should -Invoke Log -ParameterFilter { $msg -like 'NOT VERIFIED: Thing*' }
    }
    It 'reports Failed when the action throws' {
        $r = Invoke-HardeningTask -Name 'Thing' -Action { throw 'Access denied' } -Test 'Test-StubPass'
        $r.Status | Should -Be 'Failed'
        $r.Detail | Should -BeLike '*Access denied*'
        Should -Invoke Log -ParameterFilter { $msg -like 'FAILED: Thing*' }
    }
    It 'reports Failed when the action hits an ordinary (non-terminating) error' {
        $r = Invoke-HardeningTask -Name 'Thing' -Action { Write-Error 'Registry write refused' } -Test 'Test-StubPass'
        $r.Status | Should -Be 'Failed'
    }
    It 'still allows errors the action explicitly ignores' {
        function Test-StubPass { $true }
        $r = Invoke-HardeningTask -Name 'Thing' -Action { Write-Error 'expected' -ErrorAction SilentlyContinue } -Test 'Test-StubPass'
        $r.Status | Should -Be 'Applied'
    }
    It 'reports a registry write failure inside a real setter as Failed' {
        Mock Set-ItemProperty { Write-Error 'Requested registry access is not allowed.' }
        $r = Invoke-HardeningTask -Name 'Advertising ID' -Action { Disable-Advertising } -Test 'Test-AdvertisingHardened'
        $r.Status | Should -Be 'Failed'
    }
    It 'passes through per-item results from actions that report their own' {
        $r = @(Invoke-HardeningTask -Name 'Apps' -Action {
            [PSCustomObject]@{ Name = 'A'; Status = 'Applied'; Detail = '' }
            [PSCustomObject]@{ Name = 'B'; Status = 'Failed';  Detail = 'x' }
        })
        $r.Count     | Should -Be 2
        $r[1].Status | Should -Be 'Failed'
    }
}

# ---------------------------------------------------------------------------
Describe 'Remove-BloatApp results' {
    BeforeEach {
        $script:AppxCalls = 0
        $pkg = [PSCustomObject]@{ Name = 'Microsoft.BingNews'; PackageFullName = 'Microsoft.BingNews_1.0_x64' }
    }
    It 'removes the app for all users and confirms it is gone' {
        Mock Get-AppxPackage { $script:AppxCalls++; if ($script:AppxCalls -eq 1) { $pkg } }
        $r = @(Remove-BloatApp -AppNames @('Microsoft.BingNews'))
        Should -Invoke Remove-AppxPackage -ParameterFilter { $AllUsers -eq $true }
        $r[0].Status | Should -Be 'Applied'
    }
    It 'also removes the provisioned copy so it does not come back' {
        Mock Get-AppxPackage { $script:AppxCalls++; if ($script:AppxCalls -eq 1) { $pkg } }
        Mock Get-AppxProvisionedPackage { [PSCustomObject]@{ DisplayName = 'Microsoft.BingNews'; PackageName = 'Microsoft.BingNews_1.0_neutral' } }
        Remove-BloatApp -AppNames @('Microsoft.BingNews') | Out-Null
        Should -Invoke Remove-AppxProvisionedPackage -ParameterFilter { $PackageName -eq 'Microsoft.BingNews_1.0_neutral' }
    }
    It 'removes a provisioned-only app even when no user has it installed' {
        Mock Get-AppxProvisionedPackage { [PSCustomObject]@{ DisplayName = 'Microsoft.BingNews'; PackageName = 'Microsoft.BingNews_1.0_neutral' } }
        $r = @(Remove-BloatApp -AppNames @('Microsoft.BingNews'))
        Should -Invoke Remove-AppxProvisionedPackage -Times 1
        $r[0].Status | Should -Be 'Applied'
    }
    It 'reports Failed, and does not log success, when the app is still installed' {
        Mock Get-AppxPackage { $pkg }
        Mock Remove-AppxPackage { throw 'Package is in use' }
        $r = @(Remove-BloatApp -AppNames @('Microsoft.BingNews'))
        $r[0].Status | Should -Be 'Failed'
        $r[0].Detail | Should -BeLike '*in use*'
        Should -Invoke Log -Times 0 -ParameterFilter { $msg -eq 'Removed app: Microsoft.BingNews' }
    }
    It 'reports NotInstalled for apps that are not there' {
        $r = @(Remove-BloatApp -AppNames @('Microsoft.BingNews'))
        $r[0].Status | Should -Be 'NotInstalled'
        Should -Invoke Remove-AppxPackage -Times 0
    }
}

# ---------------------------------------------------------------------------
Describe 'Honest scan checks' {
    Context 'telemetry on Home and Pro' {
        It 'adds a note on Pro, where AllowTelemetry=0 still sends Required data' {
            Mock Get-ItemProperty { [PSCustomObject]@{ EditionID = 'Professional' } } -ParameterFilter { $Name -eq 'EditionID' }
            Get-TelemetryScanNote | Should -BeLike '*Required diagnostic data*'
        }
        It 'adds no note on Enterprise' {
            Mock Get-ItemProperty { [PSCustomObject]@{ EditionID = 'Enterprise' } } -ParameterFilter { $Name -eq 'EditionID' }
            Get-TelemetryScanNote | Should -BeNullOrEmpty
        }
    }

    Context 'Defender settings with another antivirus' {
        BeforeEach {
            Mock Get-MpComputerStatus { [PSCustomObject]@{ AMRunningMode = 'Passive Mode' } }
            Mock Get-MpPreference { [PSCustomObject]@{ EnableNetworkProtection = 1; EnableControlledFolderAccess = 1 } }
        }
        It 'does not count Network Protection when Defender is passive' {
            Test-NetworkProtectionHardened | Should -Be $false
        }
        It 'does not count Controlled Folder Access when Defender is passive' {
            Test-ControlledFolderAccessHardened | Should -Be $false
        }
        It 'explains why in a note' {
            Get-DefenderScanNote | Should -BeLike '*not your active antivirus*'
        }
    }

    Context 'Copilot' {
        It 'does not report Copilot as off when the newer Copilot app is installed' {
            Mock Get-ItemProperty { [PSCustomObject]@{ TurnOffWindowsCopilot = 1 } } -ParameterFilter {
                $Path -eq 'HKCU:\SOFTWARE\Policies\Microsoft\Windows\WindowsCopilot'
            }
            Mock Get-AppxPackage { [PSCustomObject]@{ Name = 'Microsoft.Copilot' } } -ParameterFilter { $Name -eq 'Microsoft.Copilot' }
            Test-WindowsCopilotHardened | Should -Be $false
            Get-CopilotScanNote | Should -Not -BeNullOrEmpty
        }
    }

    Context 'SMBv1 uses the Windows feature state' {
        It 'passes when the feature is off, even without the registry switch' {
            Mock Get-WindowsOptionalFeature { [PSCustomObject]@{ State = 'Disabled' } }
            Test-Smb1ProtocolHardened | Should -Be $true
        }
        It 'passes when the feature is off pending a restart' {
            Mock Get-WindowsOptionalFeature { [PSCustomObject]@{ State = 'DisablePending' } }
            Test-Smb1ProtocolHardened | Should -Be $true
        }
        It 'fails when the feature is still on, even with the registry switch set' {
            Mock Get-WindowsOptionalFeature { [PSCustomObject]@{ State = 'Enabled' } }
            Mock Get-ItemProperty { [PSCustomObject]@{ SMB1 = 0 } } -ParameterFilter {
                $Path -eq 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'
            }
            Test-Smb1ProtocolHardened | Should -Be $false
        }
    }

    Context 'Invoke-PrivacyScan' {
        It 'carries each check''s note into the results' {
            function Test-StubPass { $true }
            function Get-StubNote { 'heads up' }
            Mock Get-PrivacyChecklist { @(@{ Category = 'A'; Name = 'One'; Test = 'Test-StubPass'; Note = 'Get-StubNote' }) }
            (Invoke-PrivacyScan).Results[0].Note | Should -Be 'heads up'
        }
    }
}

} # Describe 'Win11PrivacyToolkit'
