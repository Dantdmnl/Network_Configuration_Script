#Requires -Version 5.1
param([string]$TestLibraryPath)
# Load only function bodies, preserving their source locations for Pester coverage.
$sourcePath = Join-Path $PSScriptRoot '..\Network_Configuration.ps1'
$parseErrors = $null
$sourceAst = [System.Management.Automation.Language.Parser]::ParseFile($sourcePath, [ref]$null, [ref]$parseErrors)
if ($parseErrors) { throw 'Application source does not parse.' }
$functionNames = @('Read-YesNo', 'Get-ValidatedInput', 'Read-IPConfigurationSettings', 'Test-ValidIPAddress',
    'Test-ValidSubnetMask', 'Test-ValidDNSServer', 'Get-PrefixLength', 'ConvertTo-IPv4UInt32', 'ConvertFrom-IPv4UInt32',
    'Get-IPv4NetworkDetails', 'Get-SuggestedGateway', 'Remove-OldFiles', 'Remove-LocalItemSafe', 'New-ManagedBackupPath',
    'Write-IPProfileFile', 'Get-IPProfiles', 'Get-SavedIPConfig', 'Save-SelectedInterface', 'Get-SavedInterface',
    'Get-NetworkLogEntries', 'Hide-IPAddress', 'Get-GDPRConsent', 'Get-MACVendor', 'Invoke-DNSLookup',
    'Invoke-Traceroute', 'Invoke-PortCheck', 'Test-TcpPort', 'ConvertTo-NetworkScriptReleaseInfo', 'Get-NetworkScriptRelease', 'Get-NetworkScriptDefaultRepository', 'ConvertTo-NetworkScriptRepository',
    'Test-NetworkScriptRepository', 'Test-NetworkScriptOfficialRepository', 'Get-NetworkScriptUpdateRepository', 'Set-NetworkScriptUpdateRepository', 'Install-NetworkScriptUpdate', 'Install-NetworkScriptRelease', 'Get-SafeProfileFileName',
    'Write-MenuOption', 'Write-MenuSection', 'Show-MainMenu', 'Get-InterfaceStatus', 'Start-LiveInterfaceMonitor', 'Remove-AllLogs', 'Update-NetworkScript',
    'Confirm-NetworkChange', 'Test-WirelessAdapter', 'ConvertFrom-NetshWlanInterfaces', 'Invoke-DontFragmentPing', 'Test-MTUSize',
    'Save-IPProfile', 'Get-GuiLineKind', 'ConvertTo-GuiOutputLines', 'ConvertTo-SubnetMaskText', 'Format-GuiByteCount', 'ConvertTo-GuiAdapterRow',
    'Compare-GuiAdapterRows', 'Test-GuiStaticInput', 'Get-GuiAdapterSummary', 'Get-GuiIPDialogDefaults', 'Get-FluentRequirement', 'Get-GuiHostPlan', 'Get-WingetExitDescription', 'Get-RelaunchFailure',
    'Get-NetworkPreferenceDefaults', 'Test-NetworkPreferenceValue', 'Get-NetworkPreferences', 'Set-NetworkPreference', 'Get-NetworkScriptLaunchArguments',
    'Import-GDPRConsent', 'Set-LoggingConsent', 'Clear-NetworkLogFiles', 'Clear-NetworkLocalData', 'Add-GuiActivity')
if ($TestLibraryPath) { . $TestLibraryPath }
else { foreach ($name in $functionNames) {
    $definition = $sourceAst.FindAll({ param($node) $node -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true) |
        Where-Object Name -eq $name | Select-Object -First 1
    if (-not $definition) { throw "Missing function $name" }
    Set-Item -Path ('Function:script:' + $name) -Value $definition.Body.GetScriptBlock()
} }
function Write-LogMessage { param($Message, $Level) }
function Resolve-DnsName { [CmdletBinding()]param($Name, $Type, $Server, [switch]$DnsOnly, [switch]$QuickTimeout) throw 'Unmocked DNS boundary' }
function tracert.exe { param([Parameter(ValueFromRemainingArguments)]$Arguments) }
function netsh.exe { param([Parameter(ValueFromRemainingArguments)]$Arguments) throw 'Unmocked netsh boundary' }
function Get-TestReply {
    if ($script:replyIndex -ge $script:replies.Count) { throw 'Unexpected prompt: fixture exhausted' }
    $reply = $script:replies[$script:replyIndex]; $script:replyIndex++; return $reply
}
$script:fixtureParent = Join-Path $PSScriptRoot 'test-results'
New-Item -ItemType Directory -Path $script:fixtureParent -Force | Out-Null

Describe 'Core helpers and user flows' {
    BeforeEach {
        $script:caseRoot = Join-Path $script:fixtureParent ('core_' + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $script:caseRoot | Out-Null
        Mock Write-Host { }
        Mock Clear-Host { }
        Mock Start-Sleep { }
        Mock Read-Host { Get-TestReply }
        $script:replies = @(); $script:replyIndex = 0
        $script:LoggingConsent = $false; $script:MACVendorCache = @{}
    }
    AfterEach {
        $resolved = [IO.Path]::GetFullPath($script:caseRoot)
        $allowed = [IO.Path]::GetFullPath($script:fixtureParent).TrimEnd('\') + '\'
        if (-not $resolved.StartsWith($allowed, [StringComparison]::OrdinalIgnoreCase)) { throw 'Fixture cleanup outside test results' }
        Remove-Item -LiteralPath $resolved -Recurse -Force
    }
    Context 'Confirmation and input cancellation' {
        $confirmationCases = @(
            @{ Text = 'y'; Expected = $true }, @{ Text = ' YES '; Expected = $true },
            @{ Text = 'n'; Expected = $false }, @{ Text = ' No '; Expected = $false }
        )
        It 'interprets confirmation <Text>' -TestCases $confirmationCases {
            param($Text, $Expected)
            $script:replies = @($Text)
            (Read-YesNo -Prompt 'Apply?') | Should Be $Expected
            $script:replyIndex | Should Be 1
        }
        It 'uses both defaults only after blank input' {
            $script:replies = @('', '')
            (Read-YesNo -Prompt 'Apply?' -Default $true) | Should Be $true
            (Read-YesNo -Prompt 'Delete?' -Default $false) | Should Be $false
        }
        It 'reprompts invalid confirmation without treating it as approval' {
            $script:replies = @('perhaps', 'n')
            (Read-YesNo -Prompt 'Apply?') | Should Be $false
            $script:replyIndex | Should Be 2
        }
        It 'bounds invalid input retries' {
            $script:replies = @('bad', 'bad', 'bad')
            { Get-ValidatedInput -Prompt 'IP' -ValidationFunction { param($Value) Test-ValidIPAddress $Value } -MaxAttempts 3 } | Should Throw
            $script:replyIndex | Should Be 3
        }
        It 'returns a validated default and trims user input' {
            $script:replies = @('', ' 192.168.1.25 ')
            (Get-ValidatedInput -Prompt 'IP' -DefaultValue '192.168.1.25' -ValidationFunction { param($Value) Test-ValidIPAddress $Value }) | Should Be '192.168.1.25'
            (Get-ValidatedInput -Prompt 'IP' -ValidationFunction { param($Value) Test-ValidIPAddress $Value }) | Should Be '192.168.1.25'
        }
        It 'does not prompt without an adapter' {
            (Read-IPConfigurationSettings -InterfaceName '') | Should BeNullOrEmpty
            $script:replyIndex | Should Be 0
        }
        It 'captures default gateway and DNS settings' {
            $script:replies = @('192.168.1.25', '24', '', '', '', 'y')
            $settings = Read-IPConfigurationSettings -InterfaceName Ethernet
            $settings.Gateway | Should Be '192.168.1.1'
            $settings.PrimaryDNS | Should Be '1.1.1.1'
            $settings.SecondaryDNS | Should Be '1.0.0.1'
        }
        It 'captures gateway-free and secondary-DNS-free settings' {
            $script:replies = @('192.168.1.25', '24', 'none', '9.9.9.9', 'none', 'y')
            $settings = Read-IPConfigurationSettings -InterfaceName Ethernet
            $settings.Gateway | Should BeNullOrEmpty
            $settings.SecondaryDNS | Should BeNullOrEmpty
            $settings.PrimaryDNS | Should Be '9.9.9.9'
        }
        It 'uses the alternate gateway inside a narrow subnet' {
            $script:replies = @('192.168.1.200', '25', 'last', '', '', 'y')
            (Read-IPConfigurationSettings -InterfaceName Ethernet).Gateway | Should Be '192.168.1.254'
        }
        It 'returns no settings when review is declined' {
            $script:replies = @('192.168.1.25', '24', '', '', '', 'n')
            (Read-IPConfigurationSettings -InterfaceName Ethernet) | Should BeNullOrEmpty
        }
        It 'stops after invalid address retries without prompting for later fields' {
            $script:replies = @('bad', 'bad', 'bad')
            (Read-IPConfigurationSettings -InterfaceName Ethernet) | Should BeNullOrEmpty
            $script:replyIndex | Should Be 3
        }
    }
    Context 'Independent address arithmetic and boundaries' {
        $badAddresses = @('192.168.1', '192.168.001.1', '256.1.1.1', '0.1.2.3', '127.0.0.1', '224.0.0.1', '255.255.255.255', '2001:db8::1', '1e2.1.1.1', '192.168.1.1;exit')
        It 'rejects malformed or reserved address <Address>' -TestCases @($badAddresses | ForEach-Object { @{ Address = $_ } }) {
            param($Address) (Test-ValidIPAddress $Address) | Should Be $false
        }
        It 'round-trips 64 seeded IPv4 values and bounds each subnet independently' {
            $random = New-Object System.Random(300)
            for ($i = 0; $i -lt 64; $i++) {
                $octets = @(10, $random.Next(256), $random.Next(256), $random.Next(256))
                $ip = $octets -join '.'
                $number = [uint64]$octets[0] * 16777216 + [uint64]$octets[1] * 65536 + [uint64]$octets[2] * 256 + [uint64]$octets[3]
                (ConvertTo-IPv4UInt32 $ip) | Should Be $number
                (ConvertFrom-IPv4UInt32 $number) | Should Be $ip
                $prefix = $random.Next(8, 33)
                $block = [uint64][math]::Pow(2, (32 - $prefix))
                $network = [uint64]([math]::Floor($number / $block) * $block)
                $details = Get-IPv4NetworkDetails -IPAddress $ip -PrefixLength $prefix
                $details.NetworkValue | Should Be $network
                $details.BroadcastValue | Should Be ($network + $block - 1)
                foreach ($gateway in @(Get-SuggestedGateway -IPAddress $ip -PrefixLength $prefix)) {
                    $gw = ConvertTo-IPv4UInt32 $gateway
                    ($gw -ge $network -and $gw -le ($network + $block - 1) -and $gateway -ne $ip) | Should Be $true
                }
            }
        }
        It 'accepts every supported dotted mask and rejects holes in its bits' {
            for ($prefix = 8; $prefix -le 32; $prefix++) {
                $bits = ('1' * $prefix).PadRight(32, '0')
                $mask = @(0..3 | ForEach-Object { [Convert]::ToInt32($bits.Substring($_ * 8, 8), 2) }) -join '.'
                (Get-PrefixLength $mask) | Should Be $prefix
                (Get-PrefixLength ("/$prefix")) | Should Be $prefix
            }
            foreach ($mask in @('255.0.255.0', '255.255.255.1', '7', '33', '-1')) { { Get-PrefixLength $mask } | Should Throw }
        }
        It 'handles zero and maximum unsigned IPv4 boundaries' {
            (ConvertFrom-IPv4UInt32 0) | Should Be '0.0.0.0'
            (ConvertFrom-IPv4UInt32 4294967295) | Should Be '255.255.255.255'
        }
    }
    Context 'Profiles and saved adapter state' {
        BeforeEach {
            $profilesPath = Join-Path $script:caseRoot 'profiles'; New-Item -ItemType Directory -Path $profilesPath -Force | Out-Null
            $configPath = Join-Path $script:caseRoot 'legacy.xml'
            $interfacePath = Join-Path $script:caseRoot 'adapter.txt'
        }
        It 'ignores corrupt profiles and sorts valid profiles by group and name' {
            @{ Name = 'Z'; Environment = 'work'; IPAddress = '10.0.0.2' } | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $profilesPath 'z.json')
            @{ Name = 'A'; Environment = 'home'; IPAddress = '10.0.0.3' } | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $profilesPath 'a.json')
            '{broken' | Set-Content -LiteralPath (Join-Path $profilesPath 'bad.json')
            $profiles = @(Get-IPProfiles)
            $profiles.Count | Should Be 2
            $profiles[0].Name | Should Be 'A'
        }
        It 'keeps the existing profile on malformed replacement and removes temporary files' {
            $path = Join-Path $profilesPath 'profile.json'
            Write-IPProfileFile -Path $path -Json '{"Name":"original"}'
            { Write-IPProfileFile -Path $path -Json '{invalid' } | Should Throw
            (Get-Content -LiteralPath $path -Raw | ConvertFrom-Json).Name | Should Be 'original'
            @(Get-ChildItem -LiteralPath $profilesPath -Force | Where-Object Name -like '.*').Count | Should Be 0
        }
        It 'loads legacy XML only when no modern profiles exist' {
            @{ IPAddress = '192.168.1.25'; SubnetMask = '24'; PrimaryDNS = '1.1.1.1' } | Export-Clixml -LiteralPath $configPath
            (Get-SavedIPConfig).IPAddress | Should Be '192.168.1.25'
            @{ Name = 'modern'; IPAddress = '10.0.0.2'; Environment = 'lab' } | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $profilesPath 'modern.json')
            $script:replies = @('1')
            (Get-SavedIPConfig).Name | Should Be 'modern'
        }
        It 'preserves a profile when deletion is declined' {
            $path = Join-Path $profilesPath 'site.json'; '{"Name":"site"}' | Set-Content -LiteralPath $path
            $script:replies = @('d', '1', 'n', 'b')
            $null = Get-SavedIPConfig
            (Test-Path -LiteralPath $path) | Should Be $true
        }
        It 'deletes only the selected profile after confirmation' {
            $path = Join-Path $profilesPath 'site.json'; '{"Name":"site"}' | Set-Content -LiteralPath $path
            $script:replies = @('d', '1', 'y')
            $null = Get-SavedIPConfig
            (Test-Path -LiteralPath $path) | Should Be $false
        }
        It 'rejects overflow and out-of-range profile selections without deleting anything' {
            '{"Name":"site"}' | Set-Content -LiteralPath (Join-Path $profilesPath 'site.json')
            foreach ($choice in @('0', '-1', '2147483648', '999999999999999999999')) {
                $script:replies = @($choice); $script:replyIndex = 0
                (Get-SavedIPConfig) | Should BeNullOrEmpty
            }
            @(Get-ChildItem -LiteralPath $profilesPath).Count | Should Be 1
        }
        It 'persists and reloads an adapter name containing spaces' {
            Save-SelectedInterface -InterfaceName 'Lab Ethernet'
            (Get-SavedInterface) | Should Be 'Lab Ethernet'
        }
        It 'overwrites an edited profile in place and keeps its note, adapter and creation time' {
            $original = Save-IPProfile -Name 'Lab' -Environment 'Work' -Description 'Bench' -InterfaceName 'Ethernet' -IPAddress '10.0.0.5' `
                -SubnetMask '24' -Gateway '10.0.0.1' -PrimaryDNS '10.0.0.53'
            $before = Get-Content -LiteralPath $original.Path -Raw | ConvertFrom-Json
            $edited = @(Get-IPProfiles)[0]
            $saved = Save-IPProfileEdit -Original $edited -Settings @{ Name = 'lab'; Environment = 'Work'; Description = ''; InterfaceName = ''
                IPAddress = '10.0.0.9'; SubnetMask = '24'; Gateway = ''; PrimaryDNS = '10.0.0.53'; SecondaryDNS = '' }
            $saved.Status | Should Be 'Saved'
            $saved.Path | Should Be $original.Path
            @(Get-ChildItem -LiteralPath $profilesPath -Filter '*.json').Count | Should Be 1
            $after = Get-Content -LiteralPath $original.Path -Raw | ConvertFrom-Json
            $after.Name | Should BeExactly 'lab'
            $after.IPAddress | Should Be '10.0.0.9'
            $after.Description | Should Be 'Bench'
            $after.InterfaceName | Should Be 'Ethernet'
            $after.CreatedAt | Should Be $before.CreatedAt
        }
        It 'moves a renamed profile to its new file and asks before replacing another one' {
            $lab = Save-IPProfile -Name 'Lab' -Environment 'Work' -IPAddress '10.0.0.5' -SubnetMask '24' -PrimaryDNS '10.0.0.53'
            $office = Save-IPProfile -Name 'Office' -Environment 'Work' -IPAddress '10.0.1.5' -SubnetMask '24' -PrimaryDNS '10.0.1.53'
            $labProfile = @(Get-IPProfiles | Where-Object Name -eq 'Lab')[0]
            $settings = @{ Name = 'Office'; Environment = 'Work'; IPAddress = '10.0.0.7'; SubnetMask = '24'; PrimaryDNS = '10.0.0.53' }
            (Save-IPProfileEdit -Original $labProfile -Settings $settings).Status | Should Be 'Exists'
            (Test-Path -LiteralPath $lab.Path) | Should Be $true
            (Save-IPProfileEdit -Original $labProfile -Settings $settings -Replace).Status | Should Be 'Saved'
            (Test-Path -LiteralPath $lab.Path) | Should Be $false
            (Get-Content -LiteralPath $office.Path -Raw | ConvertFrom-Json).IPAddress | Should Be '10.0.0.7'
            $officeProfile = @(Get-IPProfiles)[0]
            $moved = Save-IPProfileEdit -Original $officeProfile -Settings @{ Name = 'Office'; Environment = 'Home'; IPAddress = '10.0.0.7'; SubnetMask = '24'; PrimaryDNS = '10.0.0.53' }
            $moved.Path | Should Be (Get-IPProfilePath -Name 'Office' -Environment 'Home')
            @(Get-IPProfiles).Count | Should Be 1
        }
        It 'edits a profile from the console list, keeping values on Enter and clearing optional ones with -' {
            $null = Save-IPProfile -Name 'Lab' -Environment 'Work' -IPAddress '10.0.0.5' -SubnetMask '24' -Gateway '10.0.0.1' -PrimaryDNS '10.0.0.53' -SecondaryDNS '10.0.0.54'
            $script:replies = @('e', '1', 'Lab 2', '', '10.0.0.9', '', '-', '', '-', '', 'b')
            (Get-SavedIPConfig) | Should BeNullOrEmpty
            $edited = @(Get-IPProfiles)
            $edited.Count | Should Be 1
            $edited[0].Name | Should Be 'Lab 2'
            $edited[0].Environment | Should Be 'Work'
            $edited[0].IPAddress | Should Be '10.0.0.9'
            $edited[0].Gateway | Should BeNullOrEmpty
            $edited[0].SecondaryDNS | Should BeNullOrEmpty
            $edited[0].Path | Should Be (Get-IPProfilePath -Name 'Lab 2' -Environment 'Work')
        }
        It 'leaves a profile unchanged when console edits are invalid and not retried' {
            $saved = Save-IPProfile -Name 'Lab' -Environment 'Work' -IPAddress '10.0.0.5' -SubnetMask '24' -Gateway '10.0.0.1' -PrimaryDNS '10.0.0.53'
            $script:replies = @('e', '1', '', '', '10.0.0.300', '', '', '', '', '', 'n', 'b')
            (Get-SavedIPConfig) | Should BeNullOrEmpty
            (Get-Content -LiteralPath $saved.Path -Raw | ConvertFrom-Json).IPAddress | Should Be '10.0.0.5'
        }
        It 'returns the profile file with a console selection' {
            $saved = Save-IPProfile -Name 'Lab' -Environment 'Work' -IPAddress '10.0.0.5' -SubnetMask '24' -PrimaryDNS '10.0.0.53'
            $script:replies = @('1')
            (Get-SavedIPConfig).Path | Should Be $saved.Path
        }
        It 'keeps optional IPv6 settings in a profile and edits them in the console' {
            $null = Save-IPProfile -Name 'Lab' -Environment 'Work' -IPAddress '10.0.0.5' -SubnetMask '24' -PrimaryDNS '10.0.0.53' -IPv6Address 'fd00::5' -IPv6Gateway 'fe80::1'
            $plain = Save-IPProfile -Name 'Plain' -IPAddress '10.0.0.6' -SubnetMask '24' -PrimaryDNS '10.0.0.53'
            (Get-Content -LiteralPath $plain.Path -Raw | ConvertFrom-Json).PSObject.Properties['IPv6Address'] | Should BeNullOrEmpty
            $lab = @(Get-IPProfiles | Where-Object Name -eq 'Lab')[0]
            $lab.IPv6Address | Should Be 'fd00::5'
            $lab.IPv6PrefixLength | Should Be '64'
            $script:replies = @('e', '2', '', '', '', '', '', '', '', '', '48', '-', 'FD00::53', '', 'b')
            (Get-SavedIPConfig) | Should BeNullOrEmpty
            $lab = @(Get-IPProfiles | Where-Object Name -eq 'Lab')[0]
            $lab.IPv6PrefixLength | Should Be '48'
            $lab.IPv6Gateway | Should Be ''
            $lab.IPv6PrimaryDNS | Should Be 'fd00::53'
            $script:replies = @('2'); $script:replyIndex = 0
            (Get-SavedIPConfig).IPv6Address | Should Be 'fd00::5'
            $script:replies = @('e', '2', '', '', '', '', '', '', '', '-', 'b'); $script:replyIndex = 0
            (Get-SavedIPConfig) | Should BeNullOrEmpty
            (Get-Content -LiteralPath (@(Get-IPProfiles | Where-Object Name -eq 'Lab')[0].Path) -Raw | ConvertFrom-Json).PSObject.Properties['IPv6Address'] | Should BeNullOrEmpty
        }
        It 'asks which adapter a profile goes to' {
            Mock Get-NetAdapter { @([pscustomobject]@{ Name = 'Wi-Fi'; Status = 'Up' }, [pscustomobject]@{ Name = 'Ethernet'; Status = 'Disconnected' }) }
            $script:replies = @('', '1', 'n', '7')
            (Read-ProfileTargetAdapter -CurrentName 'Wi-Fi' -ProfileAdapter 'Ethernet') | Should Be 'Wi-Fi'
            (Read-ProfileTargetAdapter -CurrentName 'Wi-Fi') | Should Be 'Ethernet'
            (Read-ProfileTargetAdapter -CurrentName 'Wi-Fi') | Should BeNullOrEmpty
            (Read-ProfileTargetAdapter -CurrentName 'Wi-Fi') | Should BeNullOrEmpty
        }
        It 'checks a profile in the editor and builds its save request' {
            $missing = Test-GuiProfileInput -Name ' ' -IPAddress '10.0.0.5' -SubnetMask '24' -PrimaryDNS '10.0.0.53'
            $missing.IsValid | Should Be $false
            @($missing.Errors.Keys) | Should Be @('ProfileName')
            $missing.Request | Should BeNullOrEmpty
            $bad = Test-GuiProfileInput -Name 'Lab' -IPAddress '10.0.0.5' -SubnetMask '24' -Gateway '10.0.1.1' -PrimaryDNS '10.0.0.53'
            $bad.Errors.Contains('Gateway') | Should Be $true
            $ok = Test-GuiProfileInput -Name ' Lab ' -Environment ' Work ' -IPAddress ' 10.0.0.5' -SubnetMask '24' -PrimaryDNS '10.0.0.53'
            $ok.IsValid | Should Be $true
            $ok.Request.Name | Should Be 'Lab'
            $ok.Request.Environment | Should Be 'Work'
            $ok.Request.IPAddress | Should Be '10.0.0.5'
        }
        It 'starts the profile editor from the profile or from the adapter' {
            $fromProfile = Get-GuiProfileEditorDefaults -IPProfile ([pscustomobject]@{ Name = 'Lab'; Environment = 'General'; IPAddress = '10.0.0.5'; SubnetMask = '24'
                Gateway = $null; PrimaryDNS = '10.0.0.53'; SecondaryDNS = '' })
            $fromProfile.Name | Should Be 'Lab'
            $fromProfile.Environment | Should Be ''
            $fromProfile.Gateway | Should Be ''
            $row = [pscustomobject]@{ Name = 'Ethernet'; Addresses = @('192.168.1.20/24'); Gateway = '192.168.1.1'; DnsServers = @('192.168.1.1') }
            $fromRow = Get-GuiProfileEditorDefaults -Row $row
            $fromRow.Name | Should Be 'Ethernet 192.168.1.20'
            $fromRow.SubnetMask | Should Be '255.255.255.0'
            (Get-GuiProfileEditorDefaults).SubnetMask | Should Be '255.255.255.0'
        }
        It 'labels adapters in the Apply to list' {
            (Get-GuiAdapterChoiceLabel -Row ([pscustomobject]@{ Name = 'Ethernet'; State = 'Up'; Mode = 'DHCP'; Summary = '192.168.1.20/24' })) | Should Be 'Ethernet  -  DHCP, 192.168.1.20/24'
            (Get-GuiAdapterChoiceLabel -Row ([pscustomobject]@{ Name = 'Wi-Fi'; State = 'Down'; Mode = 'DHCP'; Summary = 'Disconnected' })) | Should Be 'Wi-Fi  -  Disconnected'
        }
        It 'applies a chosen profile to the chosen adapter, not the selected one' {
            $script:GuiFlavor = 'Fluent'
            $rows = @([pscustomobject]@{ Name = 'Ethernet' }, [pscustomobject]@{ Name = 'Wi-Fi' })
            $script:chosenProfile = [pscustomobject]@{ Name = 'Lab'; IPAddress = '10.0.0.5' }
            Mock Show-FluentProfilesDialog { [pscustomobject]@{ Profile = $script:chosenProfile; AdapterName = 'Wi-Fi' } }
            Mock Invoke-GuiConfigureAdapter { $script:configured = "$($Row.Name)|$($Prefill.Name)"; $true }
            Mock Show-GuiMessage { }
            $script:configured = $null
            (Invoke-GuiProfiles -Rows $rows -Selected $rows[0]) | Should Be $true
            $script:configured | Should Be 'Wi-Fi|Lab'
            Mock Show-FluentProfilesDialog { [pscustomobject]@{ Profile = $script:chosenProfile; AdapterName = 'Gone' } }
            (Invoke-GuiProfiles -Rows $rows -Selected $rows[0]) | Should Be $false
            Assert-MockCalled Show-GuiMessage -Times 1 -Exactly
            Mock Show-FluentProfilesDialog { $null }
            (Invoke-GuiProfiles -Rows $rows -Selected $rows[0]) | Should BeNullOrEmpty
        }
        It 'reopens the profile editor with the typed values when saving is declined' {
            $script:editorValues = @()
            Mock Show-GuiProfileEditor {
                $script:editorValues += , $Values
                if ($script:editorValues.Count -gt 2) { return $null }
                @{ Name = 'Lab'; Environment = 'Work'; IPAddress = '10.0.0.5'; SubnetMask = '24'; Gateway = ''; PrimaryDNS = '10.0.0.53'; SecondaryDNS = '' }
            }
            Mock Save-GuiProfile { $null }
            (Invoke-GuiEditProfile -IPProfile ([pscustomobject]@{ Name = 'Old'; Path = 'x.json' })) | Should BeNullOrEmpty
            $script:editorValues.Count | Should Be 3
            $script:editorValues[0] | Should BeNullOrEmpty
            $script:editorValues[1].Name | Should Be 'Lab'
            $script:editorValues[1].Environment | Should Be 'Work'
            Mock Save-GuiProfile { 'C:\profiles\work-lab.json' }
            $script:editorValues = @()
            (Invoke-GuiEditProfile) | Should Be 'C:\profiles\work-lab.json'
        }
    }
    Context 'Retention, backup naming, and log queries' {
        It 'retains newest files, removes expired files, and leaves unrelated files intact' {
            $root = Join-Path $script:caseRoot 'retention'; New-Item -ItemType Directory -Path $root | Out-Null
            foreach ($i in 1..5) {
                $path = Join-Path $root ("backup_$i.json"); '{}' | Set-Content -LiteralPath $path
                (Get-Item -LiteralPath $path).LastWriteTime = (Get-Date).AddDays(-$i)
            }
            $expired = Join-Path $root 'backup_old.json'; '{}' | Set-Content -LiteralPath $expired
            (Get-Item -LiteralPath $expired).LastWriteTime = (Get-Date).AddDays(-60)
            'keep' | Set-Content -LiteralPath (Join-Path $root 'unrelated.txt')
            (Remove-OldFiles -Path $root -Filter 'backup_*.json' -KeepNewest 2 -MaxAgeDays 30) | Should Be 4
            @(Get-ChildItem -LiteralPath $root -Filter 'backup_*.json').Count | Should Be 2
            (Test-Path -LiteralPath (Join-Path $root 'unrelated.txt')) | Should Be $true
        }
        It 'uses unique managed backup names even for rapid consecutive requests' {
            $script:BackupsPath = Join-Path $script:caseRoot 'backups'
            $names = @(1..100 | ForEach-Object { New-ManagedBackupPath -BaseName network -Extension json })
            @($names | Select-Object -Unique).Count | Should Be 100
        }
        It 'rejects reversed or identical log date ranges' {
            { Get-NetworkLogEntries -LogPath 'missing' -From ([datetime]'2026-01-02') -Until ([datetime]'2026-01-01') } | Should Throw
            { Get-NetworkLogEntries -LogPath 'missing' -From ([datetime]'2026-01-01') -Until ([datetime]'2026-01-01') } | Should Throw
        }
    }
    Context 'Privacy consent and vendor lookup' {
        It 'does not interpret a string false as logging consent' {
            $script:ConsentPath = Join-Path $script:caseRoot 'consent.json'
            '{"LoggingConsent":"false","PseudonymizeData":false}' | Set-Content -LiteralPath $script:ConsentPath
            $script:replies = @('n')
            Get-GDPRConsent
            ($script:LoggingConsent -is [bool] -and -not $script:LoggingConsent) | Should Be $true
        }
        It 'asks for consent again after corrupt consent data' {
            $script:ConsentPath = Join-Path $script:caseRoot 'consent.json'
            '{broken' | Set-Content -LiteralPath $script:ConsentPath
            $script:replies = @('n')
            Get-GDPRConsent
            $script:LoggingConsent | Should Be $false
            $script:replyIndex | Should Be 1
        }
        It 'rejects malformed MAC addresses without calling an external service' {
            foreach ($mac in @(' ', 'not-a-mac', '00112233445566', 'GG1122334455')) { (Get-MACVendor $mac) | Should Be 'Invalid MAC' }
        }
        It 'normalizes MAC formats and uses a vendor-prefix cache' {
            $script:MACVendorCache = @{ '001122' = 'Synthetic Vendor' }
            foreach ($mac in @('00:11:22:33:44:55', '00-11-22-33-44-66', '0011.2233.4477', '001122334488')) { (Get-MACVendor $mac) | Should Be 'Synthetic Vendor' }
        }
        It 'deletes only logs and consent after approval, preserving profiles and backups' {
            $script:AppDataDir = Join-Path $script:caseRoot 'privacy'; New-Item -ItemType Directory -Path $script:AppDataDir | Out-Null
            $script:LogFileName = 'network_config.log'; $script:LogFile = Join-Path $script:AppDataDir $script:LogFileName
            $script:ConsentPath = Join-Path $script:AppDataDir 'consent.json'
            $profile = Join-Path $script:AppDataDir 'profile.json'; $backup = Join-Path $script:AppDataDir 'backup.json'
            foreach ($path in @($script:LogFile, ($script:LogFile + '.1.log'), $script:ConsentPath, $profile, $backup)) { '{}' | Set-Content -LiteralPath $path }
            $script:replies = @('y'); $script:LoggingConsent = $true
            Remove-AllLogs
            (Test-Path -LiteralPath $script:LogFile) | Should Be $false
            (Test-Path -LiteralPath $script:ConsentPath) | Should Be $false
            (Test-Path -LiteralPath $profile) | Should Be $true
            (Test-Path -LiteralPath $backup) | Should Be $true
            $script:LoggingConsent | Should Be $false
        }
    }
    Context 'Diagnostic boundaries without real traffic' {
        It 'cancels blank DNS lookup without performing a query' {
            Mock Resolve-DnsName { throw 'Unexpected DNS query' }
            $script:replies = @('')
            $null = Invoke-DNSLookup
            Assert-MockCalled Resolve-DnsName -Times 0 -Exactly -Scope It
        }
        It 'validates DNS server input before querying' {
            Mock Resolve-DnsName { throw 'Unexpected DNS query' }
            $script:replies = @('example.test', 'A', 'not-an-ip')
            $null = Invoke-DNSLookup
            Assert-MockCalled Resolve-DnsName -Times 0 -Exactly -Scope It
        }
        It 'uses the requested DNS server and record type' {
            Mock Resolve-DnsName { return $null }
            $script:replies = @('example.test', 'AAAA', '9.9.9.9')
            $null = Invoke-DNSLookup
            Assert-MockCalled Resolve-DnsName -Times 1 -Exactly -Scope It -ParameterFilter { $Name -eq 'example.test' -and $Type -eq 'AAAA' -and $Server -eq '9.9.9.9' }
        }
        It 'falls back to A for unsupported DNS record types and reports query failure' {
            Mock Resolve-DnsName { throw 'Synthetic DNS failure' }
            $script:replies = @('example.test', 'INVALID', '')
            $null = Invoke-DNSLookup
            Assert-MockCalled Resolve-DnsName -Times 1 -Exactly -Scope It -ParameterFilter { $Type -eq 'A' }
            Assert-MockCalled Write-Host -Times 1 -Exactly -Scope It -ParameterFilter { $Object -like 'DNS lookup failed:*' }
        }
        It 'deduplicates valid TCP ports and skips invalid tokens' {
            Mock Test-TcpPort { return $false }
            $script:replies = @('example.test', '443,443,0,65536,bad,22')
            $null = Invoke-PortCheck
            Assert-MockCalled Test-TcpPort -Times 2 -Exactly -Scope It
            Assert-MockCalled Test-TcpPort -Times 0 -Exactly -Scope It -ParameterFilter { $Port -notin @(22, 443) }
        }
        It 'does not execute traceroute after blank target input' {
            Mock tracert.exe { throw 'Unexpected native traceroute' }
            $script:replies = @('')
            $null = Invoke-Traceroute
            Assert-MockCalled tracert.exe -Times 0 -Exactly -Scope It
        }
        It 'passes a target as a separate native argument with bounded hop input' {
            Mock tracert.exe { }
            $script:replies = @('example.test', '999', '6', 'n')
            $null = Invoke-Traceroute
            Assert-MockCalled tracert.exe -Times 1 -Exactly -Scope It
        }
        It 'traces an IPv6 address over IPv6 without asking for the version' {
            Mock tracert.exe { $script:traceArgs = @($Arguments) }
            $script:replies = @('2606:4700:4700::1111', '', 'n')
            $null = Invoke-Traceroute
            $script:traceArgs[0] | Should Be '-6'
            $script:traceArgs[-1] | Should Be '2606:4700:4700::1111'
        }
    }
    Context 'TCP client resource cleanup' {
        $socketCases = @(
            @{ Mode = 'Connected'; Expected = $true }, @{ Mode = 'Refused'; Expected = $false },
            @{ Mode = 'Timeout'; Expected = $false }, @{ Mode = 'Fault'; Expected = $false }
        )
        It 'disposes its TCP client after <Mode>' -TestCases $socketCases {
            param($Mode, $Expected)
            $socket = [pscustomobject]@{ Connected = ($Mode -eq 'Connected'); Mode = $Mode; Closed = $false; Disposed = $false }
            $socket | Add-Member ScriptMethod ConnectAsync {
                param($Computer, $Port)
                if ($this.Mode -eq 'Fault') { throw 'Synthetic connect failure' }
                $task = [pscustomobject]@{ Mode = $this.Mode }
                $task | Add-Member ScriptMethod Wait { param($Timeout) return ($this.Mode -ne 'Timeout') }
                return $task
            }
            $socket | Add-Member ScriptMethod Close { $this.Closed = $true }
            $socket | Add-Member ScriptMethod Dispose { $this.Disposed = $true }
            $global:NetworkTestSocket = $socket
            Mock Get-HostIPAddresses { [System.Net.IPAddress]::Parse('192.0.2.1') }
            Mock New-Object { return $global:NetworkTestSocket } -ParameterFilter { $TypeName -eq 'System.Net.Sockets.TcpClient' }
            (Test-TcpPort -ComputerName example.test -Port 443) | Should Be $Expected
            $socket.Closed | Should Be $true
            $socket.Disposed | Should Be $true
            Remove-Variable NetworkTestSocket -Scope Global
        }
    }
    Context 'Updates and console rendering' {
        $releaseVersions = @(
            @{ Remote = '2.0'; Reply = 'n'; Scenario = 'a declined upgrade' },
            @{ Remote = '1.0'; Reply = $null; Scenario = 'the same version' },
            @{ Remote = '0.5'; Reply = $null; Scenario = 'an older release' }
        )
        It 'does not install for <Scenario>' -TestCases $releaseVersions {
            param($Remote, $Reply, $Scenario)
            $path = Join-Path $script:caseRoot 'Network.ps1'; $old = "# Version: 1.0`nWrite-Output 'old'"
            [IO.File]::WriteAllText($path, $old)
            $script:VersionPath = Join-Path $script:caseRoot 'version.txt'; '1.0' | Set-Content -LiteralPath $script:VersionPath
            $script:ScriptVersion = '1.0'; $script:remote = $Remote
            Mock Get-NetworkScriptRelease { [pscustomobject]@{ Version = [version]$script:remote; Tag = "v$script:remote"; ReleaseUrl = 'https://example.invalid' } }
            Mock Install-NetworkScriptUpdate { throw 'Unexpected replacement' }
            $script:replies = @($Reply | Where-Object { $_ })
            Update-NetworkScript -CurrentScriptPath $path
            ([IO.File]::ReadAllText($path)) | Should Be $old
            $script:replyIndex | Should Be $script:replies.Count
            Assert-MockCalled Install-NetworkScriptUpdate -Times 0 -Exactly -Scope It
        }
        It 'does not install when the release check fails' {
            $path = Join-Path $script:caseRoot 'Network.ps1'; [IO.File]::WriteAllText($path, "# Version: 1.0`n")
            $script:VersionPath = Join-Path $script:caseRoot 'version.txt'; '1.0' | Set-Content -LiteralPath $script:VersionPath
            $script:ScriptVersion = '1.0'
            Mock Invoke-RestMethod { throw 'offline' }
            Mock Install-NetworkScriptUpdate { throw 'Unexpected replacement' }
            Update-NetworkScript -CurrentScriptPath $path
            Assert-MockCalled Install-NetworkScriptUpdate -Times 0 -Exactly -Scope It
        }
        $badReleases = @(
            @{ Scenario = 'draft'; Change = { param($r) $r.draft = $true } },
            @{ Scenario = 'prerelease'; Change = { param($r) $r.prerelease = $true } },
            @{ Scenario = 'tag without v'; Change = { param($r) $r.tag_name = '2.0' } },
            @{ Scenario = 'suffixed tag'; Change = { param($r) $r.tag_name = 'v2.0-rc1' } },
            @{ Scenario = 'no asset'; Change = { param($r) $r.assets = @() } },
            @{ Scenario = 'two assets'; Change = { param($r) $r.assets = @($r.assets[0], $r.assets[0]) } },
            @{ Scenario = 'renamed asset'; Change = { param($r) $r.assets[0].name = 'network_configuration.ps1' } },
            @{ Scenario = 'pending upload'; Change = { param($r) $r.assets[0].state = 'starter' } },
            @{ Scenario = 'missing digest'; Change = { param($r) $r.assets[0].digest = $null } },
            @{ Scenario = 'non-SHA-256 digest'; Change = { param($r) $r.assets[0].digest = 'md5:0123456789abcdef0123456789abcdef' } },
            @{ Scenario = 'empty asset'; Change = { param($r) $r.assets[0].size = 0 } },
            @{ Scenario = 'oversized asset'; Change = { param($r) $r.assets[0].size = 6MB } },
            @{ Scenario = 'other download URL'; Change = { param($r) $r.assets[0].browser_download_url = 'https://example.invalid/Network_Configuration.ps1' } }
        )
        It 'rejects release metadata with <Scenario>' -TestCases $badReleases {
            param($Scenario, $Change)
            $release = [pscustomobject]@{ tag_name = 'v2.0'; draft = $false; prerelease = $false; assets = @([pscustomobject]@{
                name = 'Network_Configuration.ps1'; state = 'uploaded'; size = 1000; digest = 'sha256:' + ('a' * 64)
                browser_download_url = 'https://github.com/Dantdmnl/Network_Configuration_Script/releases/download/v2.0/Network_Configuration.ps1' }) }
            (ConvertTo-NetworkScriptReleaseInfo -Release $release).Version | Should Be ([version]'2.0')
            & $Change $release
            { ConvertTo-NetworkScriptReleaseInfo -Release $release } | Should Throw
        }
        It 'renders all menu sections and a no-adapter hint without network reads' {
            Mock Get-InterfaceStatus { return 'No adapter' }
            $script:ScriptVersion = '3.0'
            Show-MainMenu -InterfaceName ''
            Assert-MockCalled Write-Host -Times 1 -Exactly -Scope It -ParameterFilter { ([string]$Object).Contains('Select an adapter with [6]') }
            Assert-MockCalled Write-Host -Times 1 -Exactly -Scope It -ParameterFilter { $Object -eq 'Logging off' }
        }
        It 'returns from monitoring when no adapter is selected' {
            $script:replies = @('')
            Start-LiveInterfaceMonitor -InterfaceName ''
            $script:replyIndex | Should Be 1
        }
    }
    Context 'Empty adapter list' {
        It 'says why the list is empty: reading, a read error, no adapters or the filter' {
            (Get-GuiEmptyListText -Rows $null).List | Should Be 'Reading the network adapters'
            $failed = Get-GuiEmptyListText -Rows $null -LoadError 'Invalid class'
            $failed.List | Should Match 'could not be read'
            $failed.Details | Should Match 'Invalid class'
            $failed.Details | Should Match 'F5'
            (Get-GuiEmptyListText -Rows @()).List | Should Be 'No network adapters found.'
            (Get-GuiEmptyListText -Rows @($null)).Details | Should Match 'Device Manager'
            $row = [pscustomobject]@{ Name = 'Ethernet'; State = 'Down' }
            (Get-GuiEmptyListText -Rows @($row) -VisibleCount 0).List | Should Match 'Connected only'
            (Get-GuiEmptyListText -Rows @($row) -VisibleCount 1) | Should BeNullOrEmpty
            # A list that was read once keeps its rows when a later read fails.
            (Get-GuiEmptyListText -Rows @($row) -VisibleCount 1 -LoadError 'Invalid class') | Should BeNullOrEmpty
        }
    }
    Context 'Adapter still present before an action' {
        It 'goes ahead when the adapter is there' {
            $script:GuiRunner = $null; $script:GuiAdapterGone = $false
            Mock Get-NetAdapter { [pscustomobject]@{ Name = 'Ethernet' } }
            Mock Add-GuiActivity { }
            Mock Set-GuiStatus { }
            (Test-GuiAdapterPresent -Row ([pscustomobject]@{ Name = 'Ethernet' })) | Should Be $true
            $script:GuiAdapterGone | Should Be $false
            Assert-MockCalled Add-GuiActivity -Times 0 -Exactly
        }
    }
    Context 'Adapter gone before an action' {
        It 'stops, says so and asks for a refresh' {
            $script:GuiRunner = $null; $script:GuiAdapterGone = $false
            Mock Get-NetAdapter { }
            Mock Add-GuiActivity { }
            Mock Set-GuiStatus { }
            (Test-GuiAdapterPresent -Row ([pscustomobject]@{ Name = 'USB [2]' })) | Should Be $false
            $script:GuiAdapterGone | Should Be $true
            Assert-MockCalled Add-GuiActivity -Times 1 -Exactly -ParameterFilter { $Text -match "'USB \[2\]' is no longer there" -and $Kind -eq 'Warning' }
            Assert-MockCalled Get-NetAdapter -Times 1 -Exactly -ParameterFilter { $Name -eq 'USB `[2`]' }
            (Test-GuiAdapterPresent -Row $null) | Should Be $false
            $script:GuiAdapterGone = $false
        }
    }
    Context 'Startup steps' {
        It 'times each step and reads the lines another process wrote' {
            $script:StartupSplash = $null; $script:StartupSignalName = $null
            $script:StartupDoneSteps = $null; $script:StartupCurrentStep = $null; $script:StartupFirstTicks = $null
            Write-StartupStep -Text 'Reading preferences'
            $script:StartupCurrentStep.Started = $script:StartupCurrentStep.Started - 5000000
            Write-StartupStep -Text 'Loading Windows Forms'
            $lines = @(Get-StartupStepLines)
            $lines.Count | Should Be 2
            $parsed = ConvertFrom-StartupStepLines -Lines $lines
            $parsed.Done.Count | Should Be 1
            [long]($parsed.Done[0].Split("`t")[2]) | Should Not BeLessThan 500
            $parsed.Current.Text | Should Be 'Loading Windows Forms'
            (ConvertFrom-StartupStepLines -Lines @('', 'no tab', "Text`tnot a number")) | Should BeNullOrEmpty
            Complete-StartupStep
            $script:StartupCurrentStep | Should BeNullOrEmpty
            @(Get-StartupStepLines).Count | Should Be 2
        }
        It 'names the status file after the startup signal' {
            (Get-StartupStatusPath -SignalName '') | Should BeNullOrEmpty
            $path = Get-StartupStatusPath -SignalName 'Local\NetworkConfiguration-0123456789abcdef0123456789abcdef'
            [System.IO.Path]::GetFileName($path) | Should Be 'NetworkConfiguration-0123456789abcdef0123456789abcdef.status'
        }
        It 'shows the steps of the process it started after its own' {
            $script:StartupSignalName = $null
            $script:StartupDoneSteps = $null; $script:StartupFirstTicks = $null
            $script:StartupCurrentStep = @{ Text = 'Starting PowerShell 7.5.0 for the Windows 11 style'; Started = [long]1000000 }
            $sync = @{ Status = ''; StatusStarted = [long]0; Steps = [string[]]@() }
            $script:StartupSplash = @{ Sync = $sync }
            $path = Join-Path $script:caseRoot 'child.status'
            [System.IO.File]::WriteAllLines($path, [string[]]@("Reading preferences`t31000000`t200", "Loading WPF and the Windows 11 theme`t33000000"))
            try {
                (Show-StartupChildSteps -Path $path) | Should Be $true
            } finally { $script:StartupSplash = $null }
            @($sync.Steps).Count | Should Be 2
            @($sync.Steps)[0] | Should Be "Starting PowerShell 7.5.0 for the Windows 11 style`t1000000`t3000"
            @($sync.Steps)[1] | Should Match '^Reading preferences'
            $sync.Status | Should Be 'Loading WPF and the Windows 11 theme'
            $sync.StatusStarted | Should Be 33000000
            (Show-StartupChildSteps -Path (Join-Path $script:caseRoot 'missing.status')) | Should Be $false
        }
    }
    Context 'Wi-Fi connection details' {
        $guid = '11111111-2222-3333-4444-555555555555'
        $windows11 = @"
There is 1 interface on the system:

    Name                   : Wi-Fi
    Description            : Example Wireless AX
    GUID                   : $guid
    Physical address       : 02:11:22:33:44:55
    State                  : connected
    SSID                   : ExampleNet
    AP BSSID               : 66:77:88:99:aa:bb
    Band                   : 6 GHz
    Channel                : 37
    Network type           : Infrastructure
    Radio type             : 802.11ax
    Authentication         : WPA3-Personal
    Cipher                 : GCMP-256
    Connection mode        : Auto Connect
    Receive rate (Mbps)    : 1201
    Transmit rate (Mbps)   : 960
    Signal                 : 92%
    Rssi                   : -48
    Profile                : ExampleNet 2
    QoS MSCS Configured    : 0

    Hosted network status  : Not available
"@
        $dutch = @"
Er is 1 interface op het systeem:

    Naam                   : Wi-Fi
    Beschrijving           : Example Wireless AC
    GUID                   : $guid
    Fysiek adres           : 00:11:22:33:44:55
    Status                 : verbonden
    SSID                   : Thuis
    Toegangspunt           : 66:77:88:99:aa:cc
    Band                   : 2,4 GHz
    Kanaal                 : 6
    Netwerktype            : Infrastructuur
    Radiotype              : 802.11n
    Verificatie            : WPA2-Personal
    Codering               : CCMP
    Ontvangstsnelheid (Mbps) : 144,4
    Verzendsnelheid (Mbps) : 130
    Signaal                : 70%
    Profiel                : Thuis boven
"@
        It 'reads the access point, channel, security, rates and profile' {
            $info = ConvertFrom-NetshWlanInterfaces -Text $windows11 -InterfaceGuid $guid
            $info.Bssid | Should Be '66:77:88:99:aa:bb'
            $info.Channel | Should Be 37
            $info.Rssi | Should Be -48
            $info.Authentication | Should Be 'WPA3-Personal'
            $info.Cipher | Should Be 'GCMP-256'
            $info.ReceiveRate | Should Be '1201'
            $info.TransmitRate | Should Be '960'
            $info.Profile | Should Be 'ExampleNet 2'
            $info.Standard | Should Be 'Wi-Fi 6E (802.11ax)'
        }
        It 'reads the same details from translated labels' {
            $info = ConvertFrom-NetshWlanInterfaces -Text $dutch -InterfaceGuid $guid
            $info.Bssid | Should Be '66:77:88:99:aa:cc'
            $info.Channel | Should Be 6
            $info.Rssi | Should BeNullOrEmpty
            $info.Authentication | Should Be 'WPA2-Personal'
            $info.Cipher | Should Be 'CCMP'
            $info.ReceiveRate | Should Be '144,4'
            $info.TransmitRate | Should Be '130'
            $info.Profile | Should Be 'Thuis boven'
            $info.Standard | Should Be 'Wi-Fi 4 (802.11n)'
        }
        It 'names Wi-Fi generations and estimates the signal level' {
            (Get-WifiStandardName -RadioType '802.11be' -Band '6 GHz') | Should Be 'Wi-Fi 7 (802.11be)'
            (Get-WifiStandardName -RadioType '802.11ax' -Band '5 GHz') | Should Be 'Wi-Fi 6 (802.11ax)'
            (Get-WifiStandardName -RadioType '802.11ac') | Should Be 'Wi-Fi 5 (802.11ac)'
            (Get-WifiStandardName -RadioType '802.11g') | Should Be '802.11g'
            (Get-WifiStandardName -RadioType '') | Should Be ''
            (ConvertTo-WifiSignalDbm -Quality 100) | Should Be -50
            (ConvertTo-WifiSignalDbm -Quality 0) | Should Be -100
            (ConvertTo-WifiSignalDbm -Quality 92) | Should Be -54
        }
        It 'shows the connection, a random address and what the adapter supports' {
            $info = ConvertFrom-NetshWlanInterfaces -Text $windows11 -InterfaceGuid $guid
            $driver = [pscustomobject]@{ Standards = @('Wi-Fi 6E', 'Wi-Fi 5', 'Wi-Fi 4'); Bands = @('2.4 GHz', '5 GHz', '6 GHz'); Wpa3 = $true; RadioTypes = @() }
            $rows = @(Get-WifiDetailRows -Wlan $info -Driver $driver -MacAddress '02-11-22-33-44-55')
            $value = { param($Label) @($rows | Where-Object { $_.Label -eq $Label })[0].Value }
            (& $value 'Signal') | Should Be '92% (-48 dBm)'
            (& $value 'Band') | Should Be '6 GHz, channel 37'
            (& $value 'Access point') | Should Be '66:77:88:99:aa:bb'
            (& $value 'Security') | Should Be 'WPA3-Personal, GCMP-256'
            (& $value 'Link rate') | Should Be '1201 Mbps receive, 960 Mbps send'
            (& $value 'Profile') | Should Be 'ExampleNet 2'
            (& $value 'Hardware address') | Should Match 'Random'
            (& $value 'Adapter supports') | Should Be 'Wi-Fi 6E, 5, 4; 2.4, 5 and 6 GHz; WPA3'
            $old = [pscustomobject]@{ Connected = $true; SSID = 'Cafe'; Signal = 30; Authentication = 'Open'; Cipher = 'None' }
            $oldRows = @(Get-WifiDetailRows -Wlan $old -MacAddress '00-11-22-33-44-55')
            @($oldRows | Where-Object { $_.Label -eq 'Signal' })[0].Value | Should Be '30% (about -85 dBm)'
            @($oldRows | Where-Object { $_.Label -eq 'Signal' })[0].Kind | Should Be 'Warning'
            @($oldRows | Where-Object { $_.Label -eq 'Security' })[0].Kind | Should Be 'Warning'
            @($oldRows | Where-Object { $_.Label -eq 'Hardware address' }).Count | Should Be 0
        }
        It 'warns that a static address on Wi-Fi applies on every network' {
            Mock Get-GuiRemoteSessionWarning { '' }
            (Get-GuiIPDialogNote -Row ([pscustomobject]@{ Kind = 'Wi-Fi' })) | Should Match 'every other network'
            (Get-GuiIPDialogNote -Row ([pscustomobject]@{ Kind = 'Ethernet' })) | Should Not Match 'every other network'
        }
    }
    Context 'Wi-Fi menu without a Wi-Fi adapter' {
        It 'says so and waits for Enter, so the main menu does not wipe the message at once' {
            Mock Get-WifiAdapterForTool { $null }
            Mock Read-Host { '' }
            Mock Write-Host { }
            Invoke-WifiMenu -InterfaceName 'Ethernet'
            Assert-MockCalled Write-Host -Scope It -ParameterFilter { [string]$Object -like '*no Wi-Fi adapter*' }
            Assert-MockCalled Read-Host -Times 1 -Exactly -Scope It -ParameterFilter { [string]$Prompt -like '*Press Enter*' }
        }
    }
    Context 'Nearby Wi-Fi networks' {
        $english = @"
Interface name : Wi-Fi
There are 3 networks currently visible.

SSID 1 : ExampleNet
    Network type            : Infrastructure
    Authentication          : WPA2-Personal
    Encryption              : CCMP
    BSSID 1                 : 66:77:88:99:AA:BB
         Signal             : 92%
         Radio type         : 802.11ax
         Band               : 5 GHz
         Channel            : 36
         Bss Load:
             Connected Stations:        3
             Channel Utilization:       20 (7 %)
         Basic rates (Mbps) : 6 12 24
    BSSID 2                 : 66:77:88:99:aa:bc
         Signal             : 40%
         Radio type         : 802.11ax
         Band               : 2.4 GHz
         Channel            : 6
         Basic rates (Mbps) : 1 2 5.5 11

SSID 2 : 
    Network type            : Infrastructure
    Authentication          : WPA2-Personal
    Encryption              : CCMP
    BSSID 1                 : 0a:00:00:00:00:01
         Signal             : 20%
         Radio type         : 802.11n
         Channel            : 6

SSID 3 : Cafe
    Network type            : Infrastructure
    Authentication          : Open
    Encryption              : None
    BSSID 1                 : 0a:00:00:00:00:02
         Signal             : 60%
         Radio type         : 802.11ac
         Band               : 5 GHz
         Channel            : 44

Interface name : Wi-Fi 2
There is 1 network currently visible.

SSID 1 : Lab
    Network type            : Infrastructure
    Authentication          : WPA3-Personal
    Encryption              : GCMP
    BSSID 1                 : 0a:00:00:00:00:03
         Signal             : 80%
         Radio type         : 802.11be
         Band               : 6 GHz
         Channel            : 5
"@
        $dutch = @"
Interfacenaam : Wi-Fi
Er zijn momenteel 1 netwerken zichtbaar.

SSID 1 : Thuis
    Netwerktype             : Infrastructuur
    Verificatie             : WPA2-Personal
    Versleuteling           : CCMP
    BSSID 1                 : 66:77:88:99:AA:CC
         Signaal            : 70%
         Radiotype          : 802.11ac
         Band               : 5 GHz
         Kanaal             : 52
"@
        It 'lists each access point of one adapter, strongest first' {
            $networks = @(ConvertFrom-NetshWlanNetworks -Text $english -InterfaceName 'Wi-Fi')
            $networks.Count | Should Be 4
            @($networks | ForEach-Object { $_.Signal }) -join ',' | Should Be '92,60,40,20'
            $networks[0].Bssid | Should Be '66:77:88:99:aa:bb'
            $networks[0].Channel | Should Be 36
            $networks[0].Standard | Should Be 'Wi-Fi 6 (802.11ax)'
            $networks[1].SSID | Should Be 'Cafe'
            $networks[1].Authentication | Should Be 'Open'
            $networks[1].Cipher | Should Be 'None'
            $networks[3].Hidden | Should Be $true
            $networks[3].Band | Should Be '2.4 GHz'
            $lab = @(ConvertFrom-NetshWlanNetworks -Text $english -InterfaceName 'Wi-Fi 2')
            $lab.Count | Should Be 1
            $lab[0].Standard | Should Be 'Wi-Fi 7 (802.11be)'
        }
        It 'reads translated network lists' {
            $network = @(ConvertFrom-NetshWlanNetworks -Text $dutch -InterfaceName 'Wi-Fi')[0]
            $network.SSID | Should Be 'Thuis'
            $network.Authentication | Should Be 'WPA2-Personal'
            $network.Cipher | Should Be 'CCMP'
            $network.Channel | Should Be 52
            $network.Signal | Should Be 70
        }
        It 'counts the access points per channel' {
            $summary = @(Get-WifiChannelSummary -Networks @(ConvertFrom-NetshWlanNetworks -Text $english -InterfaceName 'Wi-Fi'))
            $summary.Count | Should Be 3
            $summary[0].Band | Should Be '2.4 GHz'
            $summary[0].Channel | Should Be 6
            $summary[0].Count | Should Be 2
            $summary[0].Strongest | Should Be 40
        }
    }
    Context 'Nearby networks when Windows answers' {
        It 'scans first and reads the list' {
            $script:netshText = "Interface name : Wi-Fi`r`n`r`nSSID 1 : ExampleNet`r`n    Network type : Infrastructure`r`n    Authentication : WPA2-Personal`r`n    Encryption : CCMP`r`n    BSSID 1 : 0a:00:00:00:00:01`r`n         Signal : 50%`r`n         Channel : 11"
            Mock Invoke-WlanScan { $true }
            Mock netsh.exe { $script:netshText -split "`r`n" }
            $result = Get-WlanNetworks -InterfaceName 'Wi-Fi' -InterfaceGuid '11111111-2222-3333-4444-555555555555'
            $result.Unavailable | Should Be $false
            $result.Scanned | Should Be $true
            @($result.Networks).Count | Should Be 1
            @($result.Networks)[0].Band | Should Be '2.4 GHz'
            Assert-MockCalled Invoke-WlanScan -Times 1 -Exactly
        }
    }
    Context 'Nearby networks when Windows refuses' {
        It 'says why instead of reporting no networks' {
            Mock Invoke-WlanScan { $false }
            Mock netsh.exe { 'Access is denied.' }
            Mock Get-WlanUnavailableHint { 'Turn on location.' }
            $result = Get-WlanNetworks -InterfaceName 'Wi-Fi' -InterfaceGuid '11111111-2222-3333-4444-555555555555'
            $result.Unavailable | Should Be $true
            $result.Message | Should Be 'Access is denied.'
            $result.Hint | Should Be 'Turn on location.'
        }
    }
    Context 'Wi-Fi adapter capabilities and report' {
        $drivers = @"
Interface name: Wi-Fi

    Driver                    : Example Wireless AX
    Vendor                    : Example Corp
    Date                      : 02.01.2026
    Version                   : 23.10.0.8
    Type                      : Native Wi-Fi Driver
    Radio types supported     : 802.11b 802.11g 802.11n 802.11a 802.11ac 802.11ax
    Hosted network supported  : No
    Authentication and cipher supported in infrastructure mode:
                                Open            None
                                WPA2-Personal   CCMP
                                WPA3-Personal   GCMP-256
    Number of supported bands : 3
                                2.4 GHz  [ 0 MHz - 0 MHz]
                                5 GHz    [ 0 MHz - 0 MHz]
                                6 GHz    [ 0 MHz - 0 MHz]

Interface name: Wi-Fi 2

    Driver                    : Example USB N
    Versie                    : 1.2.3.4
    Radio types supported     : 802.11b 802.11g 802.11n
    Number of supported bands : 1
                                2.4 GHz  [ 0 MHz - 0 MHz]
"@
        It 'reads what each adapter supports' {
            $driver = ConvertFrom-NetshWlanDrivers -Text $drivers -InterfaceName 'Wi-Fi'
            $driver.Driver | Should Be 'Example Wireless AX'
            $driver.Version | Should Be '23.10.0.8'
            @($driver.Standards) -join ',' | Should Be 'Wi-Fi 6E,Wi-Fi 5,Wi-Fi 4'
            @($driver.Bands) -join ',' | Should Be '2.4 GHz,5 GHz,6 GHz'
            $driver.Wpa3 | Should Be $true
            $usb = ConvertFrom-NetshWlanDrivers -Text $drivers -InterfaceName 'Wi-Fi 2'
            $usb.Version | Should Be '1.2.3.4'
            $usb.Wpa3 | Should Be $false
            (Get-WifiCapabilityText -Driver $usb) | Should Be 'Wi-Fi 4; 2.4 GHz; no WPA3'
            (ConvertFrom-NetshWlanDrivers -Text 'There is no wireless interface on the system.') | Should BeNullOrEmpty
        }
        It 'returns the path of the Wi-Fi report Windows wrote' {
            $script:reportPath = Join-Path $script:caseRoot 'wlan-report-latest.html'
            Set-Content -LiteralPath $script:reportPath -Value '<html></html>'
            Mock netsh.exe { 'Generating report ...', "Report written to: $script:reportPath" }
            (Invoke-WlanReport) | Should Be $script:reportPath
        }
    }
    Context 'Wi-Fi report failure' {
        It 'says when Windows wrote no report' {
            $programData = $env:ProgramData
            try {
                $env:ProgramData = Join-Path $script:caseRoot 'ProgramData'
                Mock netsh.exe { 'The requested operation requires elevation.' }
                { Invoke-WlanReport } | Should Throw 'requires elevation'
            } finally { $env:ProgramData = $programData }
        }
    }
    Context 'Network change confirmation, Wi-Fi parsing and MTU search' {
        It 'asks before replacing settings and defaults to No' {
            $script:replies = @('', 'y')
            (Confirm-NetworkChange -InterfaceName 'Ethernet' -Action 'Enabling DHCP') | Should Be $false
            (Confirm-NetworkChange -InterfaceName 'Ethernet' -Action 'Enabling DHCP') | Should Be $true
            $script:replyIndex | Should Be 2
        }
        It 'recognizes wireless adapters by medium or description' {
            (Test-WirelessAdapter -Adapter ([pscustomobject]@{ NdisPhysicalMedium = 9; InterfaceDescription = 'Adapter' })) | Should Be $true
            (Test-WirelessAdapter -Adapter ([pscustomobject]@{ NdisPhysicalMedium = 14; InterfaceDescription = 'Intel(R) Wi-Fi 6 AX201' })) | Should Be $true
            (Test-WirelessAdapter -Adapter ([pscustomobject]@{ NdisPhysicalMedium = 14; InterfaceDescription = 'Realtek PCIe GbE' })) | Should Be $false
            # Windows adds these next to a Wi-Fi card; they report 802.11 but join no network.
            (Test-WirelessAdapter -Adapter ([pscustomobject]@{ NdisPhysicalMedium = 9; InterfaceDescription = 'Microsoft Wi-Fi Direct Virtual Adapter #2' })) | Should Be $false
            (Test-WirelessAdapter -Adapter ([pscustomobject]@{ NdisPhysicalMedium = 9; InterfaceDescription = 'Microsoft Hosted Network Virtual Adapter' })) | Should Be $false
            $direct = ConvertTo-GuiAdapterRow -Adapter ([pscustomobject]@{ Name = 'Local Area Connection* 2'; InterfaceDescription = 'Microsoft Wi-Fi Direct Virtual Adapter #2'
                NdisPhysicalMedium = 9; Virtual = $true; Status = 'Disconnected'; MacAddress = '02-11-22-33-44-56'; ifIndex = 15; InterfaceGuid = '{11111111-2222-3333-4444-555555555556}' })
            $direct.Kind | Should Be 'Virtual'
        }
        $guidA = '11111111-2222-3333-4444-555555555555'
        $guidB = 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee'
        $english = @"
There are 2 interfaces on the system:

    Name                   : Wi-Fi
    Description            : Intel(R) Wi-Fi 6 AX201 160MHz
    GUID                   : $guidA
    Physical address       : 00:11:22:33:44:55
    State                  : connected
    SSID                   : HomeNet
    BSSID                  : 66:77:88:99:aa:bb
    Network type           : Infrastructure
    Radio type             : 802.11ax
    Authentication         : WPA2-Personal
    Band                   : 5 GHz
    Channel                : 36
    Signal                 : 87%

    Name                   : Wi-Fi 2
    Description            : USB Wireless
    GUID                   : $guidB
    State                  : disconnected
"@
        $dutch = @"
Er is 1 interface op het systeem:

    Naam                   : Wi-Fi
    Beschrijving           : Intel(R) Wi-Fi 6 AX201 160MHz
    GUID                   : $guidA
    Status                 : verbonden
    SSID                   : Thuis : Boven
    BSSID                  : 66:77:88:99:aa:bb
    Radiotype              : 802.11ac
    Band                   : 2,4 GHz
    Kanaal                 : 6
    Signaal                : 54%
"@
        It 'reads the selected adapter from English netsh output' {
            $info = ConvertFrom-NetshWlanInterfaces -Text $english -InterfaceGuid "{$($guidA.ToUpperInvariant())}"
            $info.Connected | Should Be $true
            $info.SSID | Should Be 'HomeNet'
            $info.Signal | Should Be 87
            $info.RadioType | Should Be '802.11ax'
            $info.Band | Should Be '5 GHz'
        }
        It 'reads localized netsh output by the shape of its values' {
            $info = ConvertFrom-NetshWlanInterfaces -Text $dutch -InterfaceGuid $guidA
            $info.Connected | Should Be $true
            $info.SSID | Should Be 'Thuis : Boven'
            $info.Signal | Should Be 54
            $info.RadioType | Should Be '802.11ac'
            $info.Band | Should Be '2,4 GHz'
        }
        It 'reports a listed but disconnected adapter and ignores unknown adapters' {
            $info = ConvertFrom-NetshWlanInterfaces -Text $english -InterfaceGuid $guidB
            $info.Connected | Should Be $false
            $info.SSID | Should BeNullOrEmpty
            (ConvertFrom-NetshWlanInterfaces -Text $english -InterfaceGuid ([guid]::NewGuid().ToString())) | Should BeNullOrEmpty
        }
        $mtuCases = @(@{ Mtu = 1500 }, @{ Mtu = 1492 }, @{ Mtu = 1400 }, @{ Mtu = 577 }, @{ Mtu = 576 })
        It 'finds path MTU <Mtu> with a bounded number of probes' -TestCases $mtuCases {
            param($Mtu)
            $script:pathMtu = $Mtu; $script:probes = 0
            Mock Invoke-DontFragmentPing { $script:probes++; ($PayloadSize + 28) -le $script:pathMtu }
            (Test-MTUSize -Target '192.0.2.1') | Should Be $Mtu
            $script:probes | Should BeLessThan 14
            Assert-MockCalled Invoke-DontFragmentPing -Scope It -Times 0 -Exactly -ParameterFilter { $PayloadSize -gt 1472 -or $PayloadSize -lt 548 }
        }
        It 'returns nothing when even the smallest packet gets no reply' {
            Mock Invoke-DontFragmentPing { $false }
            (Test-MTUSize -Target '192.0.2.1') | Should BeNullOrEmpty
            Assert-MockCalled Invoke-DontFragmentPing -Scope It -Times 2 -Exactly
        }
    }
    Context 'Window view model, host choice and preferences' {
        $adapter = { param($Status = 'Up', $Description = 'Realtek PCIe GbE')
            [pscustomobject]@{ Name = 'Ethernet'; InterfaceDescription = $Description; ifIndex = 7; Status = $Status; NdisPhysicalMedium = 14
                MacAddress = '00-11-22-33-44-55'; LinkSpeed = '1 Gbps'; Virtual = $false; InterfaceGuid = '{1}' } }
        It 'classifies console lines by marker before color' {
            (Get-GuiLineKind -Text '[OK] 1.1.1.1 - 4 ms' -Colors @('Red')) | Should Be 'Success'
            (Get-GuiLineKind -Text '[ERROR] Enter a host name') | Should Be 'Error'
            (Get-GuiLineKind -Text '[WARN] slow') | Should Be 'Warning'
            (Get-GuiLineKind -Text 'Plain text' -Colors @('Red')) | Should Be 'Error'
            (Get-GuiLineKind -Text 'Plain text') | Should Be 'Normal'
        }
        It 'joins NoNewline pieces and collapses repeated blank lines' {
            $records = @(
                (New-Object System.Management.Automation.HostInformationMessage -Property @{ Message = 'MTU Detection: '; NoNewLine = $true }),
                (New-Object System.Management.Automation.HostInformationMessage -Property @{ Message = '1500 bytes'; ForegroundColor = 'Green' }),
                '', '', 'Done')
            $lines = @(ConvertTo-GuiOutputLines -Records $records)
            $lines[0].Text | Should Be 'MTU Detection: 1500 bytes'
            $lines[0].Kind | Should Be 'Success'
            $lines.Count | Should Be 3
            $lines[2].Text | Should Be 'Done'
        }
        It 'passes a single activity line to the window' {
            $script:received = @()
            $script:GuiActivitySink = { param($Entries) $script:received += @($Entries) }
            try {
                Add-GuiActivity -Text 'One line' -Kind 'Success'
                Add-GuiActivity -Lines @([pscustomobject]@{ Text = 'A'; Kind = 'Normal' }, [pscustomobject]@{ Text = 'B'; Kind = 'Error' })
            } finally { $script:GuiActivitySink = $null }
            @($script:received).Count | Should Be 3
            $script:received[0].Text | Should Be 'One line'
            $script:received[2].Kind | Should Be 'Error'
        }
        It 'formats masks and byte counts without the current culture' {
            (ConvertTo-SubnetMaskText -PrefixLength 24) | Should Be '255.255.255.0'
            (ConvertTo-SubnetMaskText -PrefixLength 0) | Should Be '0.0.0.0'
            (ConvertTo-SubnetMaskText -PrefixLength 32) | Should Be '255.255.255.255'
            (Format-GuiByteCount -Bytes 512) | Should Be '512 bytes'
            (Format-GuiByteCount -Bytes 1536) | Should Be '1.5 KB'
            (Format-GuiByteCount -Bytes $null) | Should Be '-'
        }
        It 'builds adapter rows with mode, APIPA and gateway order' {
            $row = ConvertTo-GuiAdapterRow -Adapter (& $adapter) -IPInterface ([pscustomobject]@{ Dhcp = 'Enabled' }) `
                -Addresses @([pscustomobject]@{ IPAddress = '169.254.10.20'; PrefixLength = 16 }) `
                -Gateways @([pscustomobject]@{ NextHop = '10.0.0.254'; RouteMetric = 50 }, [pscustomobject]@{ NextHop = '10.0.0.1'; RouteMetric = 10 }) `
                -DnsServers @('10.0.0.1', '10.0.0.1', '9.9.9.9')
            $row.Mode | Should Be 'DHCP'
            $row.IsApipa | Should Be $true
            $row.Summary | Should Match 'no DHCP answer'
            $row.Gateway | Should Be '10.0.0.1'
            $row.DnsText | Should Be '10.0.0.1, 9.9.9.9'
            $row.Kind | Should Be 'Ethernet'
            $down = ConvertTo-GuiAdapterRow -Adapter (& $adapter 'Disconnected' 'VMware Virtual Ethernet Adapter')
            $down.StatusText | Should Be 'Not connected'
            $down.Mode | Should Be 'IPv4 off'
            $down.ModeText | Should Be ''
            $down.Kind | Should Be 'Virtual'
        }
        It 'reports adapter changes, additions and removals' {
            $old = ConvertTo-GuiAdapterRow -Adapter (& $adapter) -IPInterface ([pscustomobject]@{ Dhcp = 'Enabled' }) `
                -Addresses @([pscustomobject]@{ IPAddress = '10.0.0.5'; PrefixLength = 24 })
            $new = ConvertTo-GuiAdapterRow -Adapter (& $adapter) -IPInterface ([pscustomobject]@{ Dhcp = 'Disabled' }) `
                -Addresses @([pscustomobject]@{ IPAddress = '10.0.0.6'; PrefixLength = 24 })
            $events = @(Compare-GuiAdapterRows -Previous @($old) -Current @($new))
            ($events | ForEach-Object Text) -join '|' | Should Be 'Ethernet: DHCP -> Static|Ethernet: IPv4 10.0.0.5/24 -> 10.0.0.6/24'
            @(Compare-GuiAdapterRows -Previous @($old) -Current @($old)).Count | Should Be 0
            (@(Compare-GuiAdapterRows -Previous @() -Current @($old))[0].Text) | Should Match '^New adapter'
            (@(Compare-GuiAdapterRows -Previous @($old) -Current @())[0].Kind) | Should Be 'Warning'
        }
        It 'checks static settings like Set-StaticIP does' {
            $ok = Test-GuiStaticInput -IPAddress ' 192.168.1.20 ' -SubnetMask '24' -Gateway '192.168.1.1' -PrimaryDNS '1.1.1.1'
            $ok.IsValid | Should Be $true
            $ok.Values.IPAddress | Should Be '192.168.1.20'
            $ok.Values.PrefixLength | Should Be 24
            $bad = Test-GuiStaticInput -IPAddress '192.168.1.0' -SubnetMask '255.255.255.0' -Gateway '192.168.2.1' -PrimaryDNS ''
            $bad.IsValid | Should Be $false
            $bad.Errors.IPAddress | Should Match 'network address'
            $bad.Errors.Gateway | Should Match 'must be in 192.168.1.0/24'
            $bad.Errors.PrimaryDNS | Should Not BeNullOrEmpty
            $self = Test-GuiStaticInput -IPAddress '10.0.0.1' -SubnetMask '8' -Gateway '10.0.0.1' -PrimaryDNS '10.0.0.53'
            $self.Errors.Gateway | Should Match 'own address'
            $warn = Test-GuiStaticInput -IPAddress '10.1.1.1' -SubnetMask '16' -Gateway '10.1.0.254' -PrimaryDNS '10.1.0.53'
            $warn.IsValid | Should Be $true
            @($warn.Warnings).Count | Should Be 1
        }
        It 'starts the IP dialog from a profile or from the adapter' {
            $row = [pscustomobject]@{ Addresses = @('10.0.0.5/24'); Gateway = '10.0.0.1'; DnsServers = @('10.0.0.53', '9.9.9.9') }
            $current = Get-GuiIPDialogDefaults -Row $row
            $current.IPAddress | Should Be '10.0.0.5'
            $current.SubnetMask | Should Be '255.255.255.0'
            $current.SecondaryDNS | Should Be '9.9.9.9'
            $fromProfile = Get-GuiIPDialogDefaults -Row $row -Prefill ([pscustomobject]@{ IPAddress = '172.16.0.9'; SubnetMask = '16' })
            $fromProfile.IPAddress | Should Be '172.16.0.9'
            $fromProfile.Gateway | Should Be ''
            (Get-GuiAdapterSummary -Rows @($row)) | Should Be '1 adapter, 0 connected'
        }
        It 'chooses where the window runs' {
            $pwsh = [pscustomobject]@{ Path = 'C:\pwsh.exe'; Version = [version]'7.5.1' }
            $plan = { param($Theme = 'Modern', $Fluent = $true, $Edition = 'Desktop', $Version = '5.1', $Build = 22631, $Pwsh = $pwsh, $Prompt = 'Ask', [switch]$NoSwitch)
                Get-GuiHostPlan -Theme $Theme -FluentStyle $Fluent -Edition $Edition -HostVersion $Version -WindowsBuild $Build -PowerShell7 $Pwsh -PromptState $Prompt -NoHostSwitch:$NoSwitch }
            $old = [pscustomobject]@{ Path = 'x'; Version = [version]'7.4.0' }
            (& $plan) | Should Be 'RelaunchFluent'
            (& $plan -NoSwitch) | Should Be 'Standard'
            (& $plan -Edition 'Core' -Version '7.5.0') | Should Be 'Fluent'
            (& $plan -Edition 'Core' -Version '7.4.6' -Pwsh $null) | Should Be 'OfferUpgrade'
            (& $plan -Edition 'Core' -Version '7.4.6' -Pwsh $null -Prompt 'Declined') | Should Be 'RelaunchStandard'
            (& $plan -Theme 'Classic' -Edition 'Core' -Version '7.5.0') | Should Be 'RelaunchStandard'
            (& $plan -Build 17134) | Should Be 'Standard'
            (& $plan -Fluent $false) | Should Be 'Standard'
            # The Windows 11 style is saved, but PowerShell 7.5+ is missing: offer it once, never a dead end.
            (& $plan -Pwsh $null) | Should Be 'OfferInstall'
            (& $plan -Pwsh $old) | Should Be 'OfferUpgrade'
            (& $plan -Pwsh $null -Prompt 'Declined') | Should Be 'Standard'
            (& $plan -Pwsh $old -Prompt 'Declined') | Should Be 'Standard'
            (& $plan -Pwsh $null -NoSwitch) | Should Be 'Standard'
            (& $plan -Pwsh $null -Theme 'Classic') | Should Be 'Standard'
            (& $plan -Pwsh $null -Fluent $false) | Should Be 'Standard'
            (& $plan -Pwsh $null -Build 17134) | Should Be 'Standard'
        }
        It 'explains winget results and failed window processes' {
            (Get-WingetExitDescription -ExitCode 0) | Should Match 'success'
            (Get-WingetExitDescription -ExitCode $null) | Should Match 'did not report'
            (Get-WingetExitDescription -ExitCode -1978335135) | Should Match 'already installed'
            (Get-WingetExitDescription -ExitCode -1) | Should Match '0xFFFFFFFF'
            (Get-RelaunchFailure -Process $null -Shown $false) | Should BeNullOrEmpty
            (Get-RelaunchFailure -Process ([pscustomobject]@{ HasExited = $false; ExitCode = $null }) -Shown $false) | Should BeNullOrEmpty
            (Get-RelaunchFailure -Process ([pscustomobject]@{ HasExited = $true; ExitCode = 0 }) -Shown $false) | Should BeNullOrEmpty
            (Get-RelaunchFailure -Process ([pscustomobject]@{ HasExited = $true; ExitCode = 1 }) -Shown $true) | Should BeNullOrEmpty
            (Get-RelaunchFailure -Process ([pscustomobject]@{ HasExited = $true; ExitCode = 1 }) -Shown $false) | Should Match 'exit code 1'
        }
        It 'builds the relaunch command line' {
            (Get-NetworkScriptLaunchArguments -Mode GUI -ScriptPath 'C:\a b\s.ps1' -NoHostSwitch) |
                Should Be '-NoProfile -ExecutionPolicy Bypass -STA -File "C:\a b\s.ps1" -StartupMode GUI -NoHostSwitch'
            (Get-NetworkScriptLaunchArguments -Mode CLI -ScriptPath 'C:\s.ps1') | Should Be '-NoProfile -ExecutionPolicy Bypass -File "C:\s.ps1" -StartupMode CLI'
        }
        It 'keeps valid preferences and falls back for damaged ones' {
            $path = Join-Path $script:caseRoot 'preferences.json'
            (Get-NetworkPreferences -Path $path).PreferredMode | Should Be 'Prompt'
            Set-NetworkPreference -Name Theme -Value 'Classic' -Path $path
            Set-NetworkPreference -Name AutoRefresh -Value $false -Path $path
            $saved = Get-NetworkPreferences -Path $path
            $saved.Theme | Should Be 'Classic'
            $saved.AutoRefresh | Should Be $false
            { Set-NetworkPreference -Name Theme -Value 'Neon' -Path $path } | Should Throw
            { Set-NetworkPreference -Name FluentStyle -Value 'yes' -Path $path } | Should Throw
            (Get-NetworkPreferences -Path $path).PowerShell7Prompt | Should Be 'Ask'
            Set-NetworkPreference -Name PowerShell7Prompt -Value 'Declined' -Path $path
            (Get-NetworkPreferences -Path $path).PowerShell7Prompt | Should Be 'Declined'
            { Set-NetworkPreference -Name PowerShell7Prompt -Value 'Never' -Path $path } | Should Throw
            '{"Theme":"Neon","PreferredMode":"GUI","Extra":1}' | Set-Content -LiteralPath $path
            $mixed = Get-NetworkPreferences -Path $path
            $mixed.Theme | Should Be 'Modern'
            $mixed.PreferredMode | Should Be 'GUI'
            '{broken' | Set-Content -LiteralPath $path
            (Get-NetworkPreferences -Path $path).Theme | Should Be 'Modern'
        }
        It 'reads, validates and saves the update source' {
            (ConvertTo-NetworkScriptRepository -Text ' example-org/My.Fork_1 ') | Should Be 'example-org/My.Fork_1'
            (ConvertTo-NetworkScriptRepository -Text 'https://github.com/example-org/fork.git/') | Should Be 'example-org/fork'
            (ConvertTo-NetworkScriptRepository -Text 'github.com/example-org/fork') | Should Be 'example-org/fork'
            foreach ($bad in @('', 'fork', 'http://github.com/a/b', 'https://example.com/a/b', 'a/b/c', '-a/b', 'a--/b', 'a/..', 'a b/c', 'a/b?x=1', ('a' * 40) + '/b')) {
                (ConvertTo-NetworkScriptRepository -Text $bad) | Should BeNullOrEmpty
            }
            (Test-NetworkScriptRepository -Repository 'example-org/fork') | Should Be $true
            (Test-NetworkScriptRepository -Repository 'https://github.com/example-org/fork') | Should Be $false
            (Test-NetworkScriptOfficialRepository -Repository 'dantdmnl/network_configuration_script') | Should Be $true
            (Test-NetworkScriptOfficialRepository -Repository 'example-org/fork') | Should Be $false

            $path = Join-Path $script:caseRoot 'preferences-update.json'
            (Get-NetworkPreferences -Path $path).UpdateRepository | Should Be (Get-NetworkScriptDefaultRepository)
            Set-NetworkPreference -Name UpdateRepository -Value 'example-org/fork' -Path $path
            (Get-NetworkPreferences -Path $path).UpdateRepository | Should Be 'example-org/fork'
            { Set-NetworkPreference -Name UpdateRepository -Value 'https://evil.example/x' -Path $path } | Should Throw
            '{"UpdateRepository":"../../x"}' | Set-Content -LiteralPath $path
            (Get-NetworkPreferences -Path $path).UpdateRepository | Should Be (Get-NetworkScriptDefaultRepository)

            # No mocks here: Pester 3.4 keeps a mock made in an It for the rest of the context.
            $script:PreferencesPath = Join-Path $script:caseRoot 'preferences-source.json'
            Set-NetworkScriptUpdateRepository -Text 'https://github.com/example-org/fork' | Should Be 'example-org/fork'
            Get-NetworkScriptUpdateRepository | Should Be 'example-org/fork'
            Set-NetworkScriptUpdateRepository -Text 'default' | Should Be (Get-NetworkScriptDefaultRepository)
            Get-NetworkScriptUpdateRepository | Should Be (Get-NetworkScriptDefaultRepository)
            Set-NetworkScriptUpdateRepository -Text 'example-org/fork' | Out-Null
            Set-NetworkScriptUpdateRepository -Text '' | Should Be (Get-NetworkScriptDefaultRepository)
            { Set-NetworkScriptUpdateRepository -Text 'nope' } | Should Throw
            Get-NetworkScriptUpdateRepository | Should Be (Get-NetworkScriptDefaultRepository)
            '{"UpdateRepository":"not valid"}' | Set-Content -LiteralPath $script:PreferencesPath
            Get-NetworkScriptUpdateRepository | Should Be (Get-NetworkScriptDefaultRepository)
        }
        It 'checks release metadata against another update source' {
            $release = [pscustomobject]@{ tag_name = 'v2.0'; draft = $false; prerelease = $false; assets = @([pscustomobject]@{
                name = 'Network_Configuration.ps1'; state = 'uploaded'; size = 1000; digest = 'sha256:' + ('a' * 64)
                browser_download_url = 'https://github.com/example-org/fork/releases/download/v2.0/Network_Configuration.ps1' }) }
            $info = ConvertTo-NetworkScriptReleaseInfo -Release $release -Repository 'example-org/fork'
            $info.Repository | Should Be 'example-org/fork'
            $info.ReleaseUrl | Should Be 'https://github.com/example-org/fork/releases/tag/v2.0'
            { ConvertTo-NetworkScriptReleaseInfo -Release $release } | Should Throw
            { ConvertTo-NetworkScriptReleaseInfo -Release $release -Repository 'bad source' } | Should Throw
        }
        It 'saves profiles without prompting and reports conflicts' {
            $profilesPath = Join-Path $script:caseRoot 'profiles'
            $ipProfile = @{ Name = 'Lab'; Environment = 'Work'; Description = ''; InterfaceName = 'Ethernet'; IPAddress = '10.0.0.5'
                SubnetMask = '24'; Gateway = '10.0.0.1'; PrimaryDNS = '10.0.0.53'; SecondaryDNS = '' }
            (Save-IPProfile @ipProfile).Status | Should Be 'Saved'
            (Save-IPProfile @ipProfile).Status | Should Be 'Exists'
            $ipProfile.IPAddress = '10.0.0.6'
            $replaced = Save-IPProfile @ipProfile -Replace
            $replaced.Status | Should Be 'Saved'
            (Get-Content -LiteralPath $replaced.Path -Raw | ConvertFrom-Json).IPAddress | Should Be '10.0.0.6'
            $ipProfile.Name = 'Lab?'
            (Save-IPProfile @ipProfile).Status | Should Be 'NameConflict'
        }
        It 'passes the startup signal to the new process only when it is a plain name' {
            (Get-NetworkScriptLaunchArguments -Mode GUI -ScriptPath 'C:\s.ps1' -StartupSignal 'Local\NetworkConfiguration-0123abcd') |
                Should Be '-NoProfile -ExecutionPolicy Bypass -STA -File "C:\s.ps1" -StartupMode GUI -StartupSignal Local\NetworkConfiguration-0123abcd'
            (Get-NetworkScriptLaunchArguments -Mode GUI -ScriptPath 'C:\s.ps1' -StartupSignal 'x" -Evil') | Should Not Match 'Evil'
        }
        It 'offers the desktop shortcut command that fits its state' {
            (Get-DesktopShortcutAction -State 'Missing').Action | Should Be 'Create'
            (Get-DesktopShortcutAction -State 'Current').Action | Should Be 'Remove'
            (Get-DesktopShortcutAction -State 'Broken').Action | Should Be 'Update'
            (Get-DesktopShortcutAction -State 'Other').Label | Should Be 'Update desktop shortcut'
            (Get-DesktopShortcutAction -State 'Outdated').Action | Should Be 'Update'
        }
        It 'creates, recognizes and removes a desktop shortcut' {
            $link = Join-Path $script:caseRoot 'Network Configuration.lnk'
            $scriptFile = Join-Path $script:caseRoot 'Network_Configuration.ps1'
            Set-Content -LiteralPath $scriptFile -Value '# Version: 1.0'
            (Get-DesktopShortcutStatus -ShortcutPath $link -ScriptPath $scriptFile) | Should Be 'Missing'
            (Set-DesktopShortcut -ShortcutPath $link -ScriptPath $scriptFile) | Should Be $true
            (Get-DesktopShortcutStatus -ShortcutPath $link -ScriptPath $scriptFile) | Should Be 'Current'
            $shell = New-Object -ComObject WScript.Shell
            $saved = $shell.CreateShortcut($link)
            if (Test-HeadlessShortcutSupported) {
                (Split-Path -Leaf $saved.TargetPath) | Should Be 'conhost.exe'
                $saved.Arguments | Should Match '^--headless "[^"]+\\powershell\.exe" -NoProfile -ExecutionPolicy Bypass -File "[^"]+" -NoConsole$'
                # A shortcut from before, with a console window, is offered an update.
                $saved.TargetPath = Get-WindowsPowerShellPath
                $saved.Arguments = '-NoProfile -ExecutionPolicy Bypass -File "{0}"' -f $scriptFile
                $saved.Save()
                (Get-DesktopShortcutStatus -ShortcutPath $link -ScriptPath $scriptFile) | Should Be 'Outdated'
            } else {
                $saved.Arguments | Should Not Match '-NoConsole'
            }
            [void][Runtime.InteropServices.Marshal]::ReleaseComObject($shell)
            (Get-DesktopShortcutStatus -ShortcutPath $link -ScriptPath (Join-Path $script:caseRoot 'other.ps1')) | Should Be 'Other'
            Remove-Item -LiteralPath $scriptFile
            (Get-DesktopShortcutStatus -ShortcutPath $link -ScriptPath $scriptFile) | Should Be 'Broken'
            (Remove-DesktopShortcut -ShortcutPath $link) | Should Be $true
            Test-Path -LiteralPath $link | Should Be $false
        }
        It 'treats a launch without a logging choice and preferences as the first one' {
            $script:ConsentPath = Join-Path $script:caseRoot 'consent.json'
            $script:PreferencesPath = Join-Path $script:caseRoot 'preferences.json'
            Test-NetworkFirstRun | Should Be $true
            Set-Content -LiteralPath $script:ConsentPath -Value '{"LoggingConsent": false}'
            Test-NetworkFirstRun | Should Be $false
        }
        It 'saves the first launch choices' {
            $script:ConsentPath = Join-Path $script:caseRoot 'consent.json'
            $script:PreferencesPath = Join-Path $script:caseRoot 'preferences.json'
            $script:savedInterface = $null
            Mock Save-SelectedInterface { $script:savedInterface = $InterfaceName }
            Mock Set-DesktopShortcut { $true }
            $notes = @(Save-FirstRunChoices -Logging $true -PreferredMode GUI -Theme Classic -FluentStyle $false -InterfaceName 'Lab' -DesktopShortcut $true)
            $notes.Count | Should Be 0
            $script:LoggingConsent | Should Be $true
            $saved = Get-NetworkPreferences
            $saved.PreferredMode | Should Be 'GUI'
            $saved.Theme | Should Be 'Classic'
            $saved.FluentStyle | Should Be $false
            $script:savedInterface | Should Be 'Lab'
            Assert-MockCalled Set-DesktopShortcut -Times 1 -Exactly -Scope It
            Test-NetworkFirstRun | Should Be $false
        }
        It 'turns traffic counters into rates, peaks, totals and graph points' {
            $history = New-GuiTrafficHistory -Name 'Lab' -Capacity 3
            $start = [DateTime]::UtcNow
            (Add-GuiTrafficSample -History $history -Sample ([pscustomobject]@{ Time = $start; Received = 1000; Sent = 500 })) | Should Be $false
            (Add-GuiTrafficSample -History $history -Sample ([pscustomobject]@{ Time = $start.AddSeconds(2); Received = 251000; Sent = 13000 })) | Should Be $true
            $history.LastDown | Should Be 1000000
            $history.LastUp | Should Be 50000
            # A counter that goes back (the adapter restarted) counts as no traffic.
            [void](Add-GuiTrafficSample -History $history -Sample ([pscustomobject]@{ Time = $start.AddSeconds(3); Received = 10; Sent = 10 }))
            $history.LastDown | Should Be 0
            # The same time twice adds nothing.
            (Add-GuiTrafficSample -History $history -Sample ([pscustomobject]@{ Time = $start.AddSeconds(3); Received = 20; Sent = 20 })) | Should Be $false
            foreach ($second in 4..6) { [void](Add-GuiTrafficSample -History $history -Sample ([pscustomobject]@{ Time = $start.AddSeconds($second); Received = 10 + $second * 1000; Sent = 10 })) }
            $history.Down.Count | Should Be 3
            $history.PeakDown | Should Be 1000000
            $history.Received | Should Be (250000 + 3990 + 2000)
            Reset-GuiTrafficHistory -History $history -Name 'Ethernet'
            $history.Name | Should Be 'Ethernet'
            $history.Down.Count | Should Be 0
            $history.Previous | Should BeNullOrEmpty

            (Format-GuiTrafficRate 0) | Should Be '0 bit/s'
            (Format-GuiTrafficRate 999) | Should Be '999 bit/s'
            (Format-GuiTrafficRate 1234) | Should Be '1.23 kbit/s'
            (Format-GuiTrafficRate 12345678) | Should Be '12.3 Mbit/s'
            (Format-GuiTrafficRate 999999) | Should Be '1.00 Mbit/s'
            (Format-GuiTrafficRate 2.5e9) | Should Be '2.50 Gbit/s'
            (Format-GuiTrafficBytes 512) | Should Be '512 B'
            (Format-GuiTrafficBytes 3565158) | Should Be '3.40 MB'
            (Format-GuiTrafficBytes 125829120) | Should Be '120 MB'

            (Get-GuiTrafficScale 0) | Should Be 10000
            (Get-GuiTrafficScale 15000) | Should Be 20000
            (Get-GuiTrafficScale 4.6e6) | Should Be 1e7
            (Get-GuiTrafficScale 16.7e6) | Should Be 2e7

            $points = @(Get-GuiTrafficPoints -Values @(0, 50, 100, 200) -Width 300 -Height 100 -Scale 100 -Capacity 4)
            $points.Count | Should Be 4
            $points[0].X | Should Be 0
            $points[3].X | Should Be 300
            $points[0].Y | Should Be 100
            $points[1].Y | Should Be 50
            $points[3].Y | Should Be 0
            # Fewer readings than the capacity start further right, so the newest is always at the edge.
            (@(Get-GuiTrafficPoints -Values @(10) -Width 300 -Height 100 -Scale 100 -Capacity 4))[0].X | Should Be 300
            @(Get-GuiTrafficPoints -Values @(10) -Width 0 -Height 100 -Scale 100).Count | Should Be 0

            $view = Get-GuiTrafficView -History (New-GuiTrafficHistory -Name 'Lab') -Width 100 -Height 50
            $view.DownText | Should Be '-'
            $view.Summary | Should Be 'Measuring'
            $view.SpanText | Should Be '2 minutes ago'
        }
        It 'hides the last part of IP and MAC addresses but keeps subnet masks' {
            (Hide-GuiAddressText -Text 'Ethernet: IPv4 192.168.1.42/24 -> 10.0.0.7') | Should Be 'Ethernet: IPv4 192.168.1.xxx/24 -> 10.0.0.xxx'
            (Hide-GuiAddressText -Text 'Mask 255.255.255.0, route 0.0.0.0') | Should Be 'Mask 255.255.255.0, route 0.0.0.0'
            (Hide-GuiAddressText -Text 'MAC 00-11-22-33-44-55 or aa:bb:cc:dd:ee:ff') | Should Be 'MAC 00-11-22-xx-xx-xx or aa:bb:cc:xx:xx:xx'
            (Hide-GuiAddressText -Text 'Version 1.2.3.4.5 and build 10.0.26100') | Should Be 'Version 1.2.3.4.5 and build 10.0.26100'
            (Hide-GuiAddressText -Text '') | Should Be ''
        }
        It 'shows hidden addresses only when Hide addresses is on' {
            $script:GuiHideAddresses = $false
            (Get-GuiDisplayText -Text '10.1.2.3') | Should Be '10.1.2.3'
            $script:GuiHideAddresses = $true
            try { (Get-GuiDisplayText -Text '10.1.2.3') | Should Be '10.1.2.xxx' } finally { $script:GuiHideAddresses = $false }
        }
        It 'copies the full addresses of an adapter' {
            $row = [pscustomobject]@{ Name = 'Lab'; Addresses = @('10.0.0.5/24', '10.0.0.6/24'); MacAddress = '00-11-22-33-44-55' }
            (Get-GuiAdapterCopyText -Row $row -What IPv4) | Should Be ('10.0.0.5' + [Environment]::NewLine + '10.0.0.6')
            (Get-GuiAdapterCopyText -Row $row -What MAC) | Should Be '00-11-22-33-44-55'
            (Get-GuiAdapterCopyText -Row $row -What Name) | Should Be 'Lab'
        }
        It 'checks new adapter names' {
            (Test-AdapterNewName -NewName 'Lab' -CurrentName 'Ethernet' -ExistingNames @('Ethernet', 'Wi-Fi')) | Should Be ''
            (Test-AdapterNewName -NewName '  ' -CurrentName 'Ethernet') | Should Be 'Enter a name.'
            (Test-AdapterNewName -NewName 'a/b' -CurrentName 'Ethernet') | Should Match 'cannot contain'
            (Test-AdapterNewName -NewName ('x' * 65) -CurrentName 'Ethernet') | Should Match '64'
            (Test-AdapterNewName -NewName 'wi-fi' -CurrentName 'Ethernet' -ExistingNames @('Ethernet', 'Wi-Fi')) | Should Match 'already called'
            (Test-AdapterNewName -NewName 'ETHERNET' -CurrentName 'Ethernet' -ExistingNames @('Ethernet')) | Should Be ''
            (Test-AdapterNewName -NewName 'Ethernet [Dock]' -CurrentName 'Ethernet') | Should Match 'cannot contain \['
        }
        It 'refuses network changes on adapter names that Windows reads as a pattern' {
            (Get-AdapterNameProblem -Name 'Ethernet 2') | Should Be ''
            (Get-AdapterNameProblem -Name 'Wi-Fi (5 GHz)') | Should Be ''
            foreach ($name in @('Ethernet [Dock]', 'LAN*', 'Lab?', 'a`b')) { (Get-AdapterNameProblem -Name $name) | Should Match 'Rename the adapter first' }
        }
        It 'recognizes locally administered MAC addresses and does not look them up online' {
            (Test-LocallyAdministeredMac -MACAddress '0A-00-27-00-00-0F') | Should Be $true
            (Test-LocallyAdministeredMac -MACAddress '02:00:4c:4f:4f:50') | Should Be $true
            (Test-LocallyAdministeredMac -MACAddress 'D8-5E-D3-A6-FF-8F') | Should Be $false
            (Test-LocallyAdministeredMac -MACAddress 'not a mac') | Should Be $false
            (Get-MACVendor -MACAddress '0A-00-27-00-00-0F') | Should Be 'Locally administered'
        }
        It 'shows the details from the adapter row at once, marked as pending' {
            $row = ConvertTo-GuiAdapterRow -Adapter ([pscustomobject]@{ Name = 'Ethernet'; InterfaceDescription = 'Realtek PCIe GbE'; ifIndex = 7; Status = 'Up'
                    NdisPhysicalMedium = 14; MacAddress = ''; LinkSpeed = '1 Gbps'; Virtual = $false; InterfaceGuid = '{1}'; MtuSize = 1500 }) `
                -IPInterface ([pscustomobject]@{ Dhcp = 'Enabled' }) -Addresses @([pscustomobject]@{ IPAddress = '10.0.0.5'; PrefixLength = 24 })
            $quick = ConvertTo-GuiAdapterDetails -Row $row -Pending
            $quick.Pending | Should Be $true
            $labels = @($quick.Sections | ForEach-Object { $_.Rows } | ForEach-Object { $_.Label })
            ($labels -join ',') | Should Match 'IPv4 address'
            ($labels -contains 'MTU') | Should Be $true
            ($labels -contains 'Lease expires') | Should Be $false
            @($quick.Sections | ForEach-Object { $_.Rows } | Where-Object { $_.Label -eq 'MAC address' })[0].Value | Should Be 'None'
            $full = ConvertTo-GuiAdapterDetails -Row $row -Extra @{ NetworkName = 'Office'; NetworkCategory = 'DomainAuthenticated'; Connectivity = 'LocalNetwork'
                Lease = [pscustomobject]@{ Server = '10.0.0.1'; Obtained = [datetime]'2026-01-01 08:00'; Expires = [datetime]'2026-01-02 08:00' }
                Stats = @{ ReceivedBytes = 1536; SentBytes = 512; Errors = 2 } }
            $full.Pending | Should Be $false
            $rows = @($full.Sections | ForEach-Object { $_.Rows })
            @($rows | Where-Object { $_.Label -eq 'Network category' })[0].Value | Should Be 'Domain'
            @($rows | Where-Object { $_.Label -eq 'IPv4 connectivity' })[0].Kind | Should Be 'Warning'
            @($rows | Where-Object { $_.Label -eq 'Lease expires' })[0].Value | Should Be '2026-01-02 08:00'
            @($rows | Where-Object { $_.Label -eq 'Packet errors' })[0].Kind | Should Be 'Warning'
        }
        It 'reports an address conflict in the row, the details and the change list' {
            $adapterObject = [pscustomobject]@{ Name = 'Ethernet'; InterfaceDescription = 'Realtek PCIe GbE'; ifIndex = 7; Status = 'Up'; NdisPhysicalMedium = 14
                MacAddress = '00-11-22-33-44-55'; LinkSpeed = '1 Gbps'; Virtual = $false; InterfaceGuid = '{1}' }
            $clean = ConvertTo-GuiAdapterRow -Adapter $adapterObject -IPInterface ([pscustomobject]@{ Dhcp = 'Disabled' }) `
                -Addresses @([pscustomobject]@{ IPAddress = '10.0.0.5'; PrefixLength = 24; AddressState = 'Preferred' })
            $conflict = ConvertTo-GuiAdapterRow -Adapter $adapterObject -IPInterface ([pscustomobject]@{ Dhcp = 'Disabled' }) `
                -Addresses @([pscustomobject]@{ IPAddress = '10.0.0.5'; PrefixLength = 24; AddressState = 'Duplicate' })
            $clean.HasConflict | Should Be $false
            $conflict.HasConflict | Should Be $true
            $conflict.Summary | Should Match 'address conflict'
            (Get-GuiDetailKey -Row $clean) | Should Not Be (Get-GuiDetailKey -Row $conflict)
            (Get-GuiDetailKey -Row $clean) | Should Be (Get-GuiDetailKey -Row $clean)
            $rows = @((ConvertTo-GuiAdapterDetails -Row $conflict).Sections | ForEach-Object { $_.Rows })
            @($rows | Where-Object { $_.Label -eq 'IPv4 address' })[0].Kind | Should Be 'Error'
            @($rows | Where-Object { $_.Label -eq 'Address conflict' }).Count | Should Be 1
            $events = @(Compare-GuiAdapterRows -Previous @($clean) -Current @($conflict))
            @($events | Where-Object { $_.Kind -eq 'Error' -and $_.Text -match 'address conflict' }).Count | Should Be 1
        }
        It 'says when Windows did not give Wi-Fi details instead of reporting no network' {
            $row = [pscustomobject]@{ Name = 'Wi-Fi'; State = 'Up'; StatusText = 'Connected'; Kind = 'Wi-Fi'; Description = 'Intel Wi-Fi'; MacAddress = ''; Index = 3
                Mode = 'DHCP'; Addresses = @('10.0.0.5/24'); Conflicts = @(); IsApipa = $false; GatewayText = '10.0.0.1'; DnsText = '10.0.0.1'; LinkSpeed = ''; Mtu = $null }
            $blocked = ConvertTo-GuiAdapterDetails -Row $row -Extra @{ NetworkName = 'Home'; Wlan = [pscustomobject]@{ Unavailable = $true; Message = 'Access is denied.'; Hint = 'Turn on location.' } }
            $wifi = @($blocked.Sections | Where-Object { $_.Title -eq 'Wi-Fi' })[0].Rows
            ($wifi | ForEach-Object { $_.Value }) -join '|' | Should Be 'Home|Not available: Access is denied.|Turn on location.'
            $off = ConvertTo-GuiAdapterDetails -Row $row -Extra @{ Wlan = $null }
            @($off.Sections | Where-Object { $_.Title -eq 'Wi-Fi' })[0].Rows[0].Value | Should Match 'Not connected'
            @((ConvertTo-GuiAdapterDetails -Row $row -Pending).Sections | Where-Object { $_.Title -eq 'Wi-Fi' }).Count | Should Be 0
        }
        It 'names Bluetooth, mobile broadband and USB tethering adapters' {
            $make = { param($Medium, $Description, $Virtual = $false) ConvertTo-GuiAdapterRow -Adapter ([pscustomobject]@{ Name = 'x'; InterfaceDescription = $Description
                ifIndex = 1; Status = 'Up'; NdisPhysicalMedium = $Medium; MacAddress = ''; LinkSpeed = ''; Virtual = $Virtual; InterfaceGuid = '{1}' }) }
            (& $make 10 'Bluetooth Device (Personal Area Network)' $true).Kind | Should Be 'Bluetooth'
            (& $make 8 'Generic Mobile Broadband Adapter').Kind | Should Be 'Mobile broadband'
            (& $make 0 'Fibocom L850-GL LTE Modem').Kind | Should Be 'Mobile broadband'
            (& $make 14 'Remote NDIS based Internet Sharing Device').Kind | Should Be 'USB tethering'
            (& $make 14 'Wintun Userspace Tunnel').Kind | Should Be 'Virtual'
            (& $make 14 'Realtek PCIe GbE').Kind | Should Be 'Ethernet'
        }
        It 'runs one-line tools from the menu and calculates subnets while typing' {
            $tools = @(Get-GuiToolDefinitions)
            (Get-GuiToolMenuText -Tool @($tools | Where-Object Id -eq 'FlushDns')[0]) | Should Be 'Flush DNS cache'
            (Get-GuiToolMenuText -Tool @($tools | Where-Object Id -eq 'Ping')[0]) | Should Be 'Ping...'
            (Get-GuiToolMenuText -Tool @($tools | Where-Object Id -eq 'WifiNetworks')[0]) | Should Be 'Wi-Fi networks'
            (Get-GuiToolMenuText -Tool @($tools | Where-Object Id -eq 'WlanReport')[0]) | Should Be 'Wi-Fi report'
            @($tools | Where-Object Id -eq 'Subnet')[0].Live | Should Be $true
            @($tools | Where-Object { $_.Direct -and @($_.Fields).Count }).Count | Should Be 0
        }
        It 'counts one answering DNS server as one, and passes DNS when ping is blocked but names resolve' {
            Mock Test-ValidInterfaceName { $true }
            Mock Get-NetIPConfiguration { [pscustomobject]@{ IPv4Address = @([pscustomobject]@{ IPAddress = '10.0.0.5' }); IPv4DefaultGateway = $null
                DnsServer = [pscustomobject]@{ ServerAddresses = @('10.0.0.53') } } }
            Mock Resolve-DnsName { [pscustomobject]@{ Type = 'A'; IPAddress = '192.0.2.10' } }
            $script:hostText = New-Object System.Collections.Generic.List[string]
            Mock Write-Host { $script:hostText.Add([string]$Object) }
            Mock Get-IPv4PingStatistics { foreach ($t in $Target) { [pscustomobject]@{ Target = $t; Received = $(if ($t -eq '1.1.1.1') { 3 } else { 0 }); Average = 5 } } }
            [void](Test-NetworkConnectivity -InterfaceName 'Ethernet')
            ($script:hostText -join "`n") | Should Match 'DNS Connectivity: \[PASS\] \(1/6 servers\)'
            ($script:hostText -join "`n") | Should Match 'DNS Resolution: \[PASS\] \(2/2 domains\)'
            Assert-MockCalled Get-IPv4PingStatistics -Scope It -ParameterFilter { $SourceAddress -eq '10.0.0.5' } -Times 2 -Exactly
            Assert-MockCalled Resolve-DnsName -Scope It -ParameterFilter { $Server -eq '10.0.0.53' -and $DnsOnly } -Times 2 -Exactly
            $script:hostText.Clear()
            Mock Get-IPv4PingStatistics { foreach ($t in $Target) { [pscustomobject]@{ Target = $t; Received = 0; Average = $null } } }
            [void](Test-NetworkConnectivity -InterfaceName 'Ethernet')
            ($script:hostText -join "`n") | Should Match 'DNS Connectivity: \[WARN\]'
            ($script:hostText -join "`n") | Should Match 'no default gateway'
        }
        It 'reads the IPv6 state of an adapter and leaves out placeholder DNS servers' {
            $interface = [pscustomobject]@{ InterfaceIndex = 12 }
            $addresses = @(
                [pscustomobject]@{ IPAddress = 'fe80::1:2:3:4%12'; PrefixLength = 64; PrefixOrigin = 'WellKnown'; SuffixOrigin = 'Link'; AddressState = 'Preferred' },
                [pscustomobject]@{ IPAddress = '2001:db8:1:2::50'; PrefixLength = 64; PrefixOrigin = 'RouterAdvertisement'; SuffixOrigin = 'Link'; AddressState = 'Preferred' },
                [pscustomobject]@{ IPAddress = '2001:db8:1:2:a:b:c:d'; PrefixLength = 64; PrefixOrigin = 'RouterAdvertisement'; SuffixOrigin = 'Random'; AddressState = 'Preferred' },
                [pscustomobject]@{ IPAddress = '2001:db8:1:2:e:f:a:b'; PrefixLength = 64; PrefixOrigin = 'RouterAdvertisement'; SuffixOrigin = 'Random'; AddressState = 'Deprecated' })
            $routes = @([pscustomobject]@{ NextHop = 'fe80::1'; RouteMetric = 256 }, [pscustomobject]@{ NextHop = '::'; RouteMetric = 0 })
            $info = ConvertTo-IPv6AdapterInfo -Interface $interface -Addresses $addresses -Routes $routes -DnsServers @('fec0:0:0:ffff::1', 'fec0:0:0:ffff::2', '2001:db8::53') -Connectivity 'Internet'
            $info.Enabled | Should Be $true
            $info.Mode | Should Be 'Automatic (router advertisement)'
            @($info.DnsServers) | Should Be @('2001:db8::53')
            $info.Gateway | Should Be 'fe80::1'
            $info.GatewayTarget | Should Be 'fe80::1%12'
            $info.Source | Should Be '2001:db8:1:2:a:b:c:d'
            $info.LinkLocalSource | Should Be 'fe80::1:2:3:4%12'
            @($info.Addresses | Where-Object Temporary).Count | Should Be 2
            @($info.Addresses)[-1].Scope | Should Be 'Link-local'
            (ConvertTo-IPv6AdapterInfo -Interface $null).Mode | Should Be 'Off'
            (ConvertTo-IPv6AdapterInfo -Interface $interface -Addresses @($addresses[0])).Mode | Should Be 'Link-local only'
            $manual = ConvertTo-IPv6AdapterInfo -Interface $interface -Addresses @([pscustomobject]@{ IPAddress = 'fd00::5'; PrefixLength = 64; PrefixOrigin = 'Manual'; SuffixOrigin = 'Manual' })
            $manual.Mode | Should Be 'Manual (static)'
            $manual.SourceScope | Should Be 'Unique local'
        }
        It 'shows IPv6 in the adapter details' {
            $row = [pscustomobject]@{ Name = 'Ethernet'; State = 'Up'; StatusText = 'Connected'; Kind = 'Ethernet'; Description = 'NIC'; MacAddress = '00-11-22-33-44-55'
                Mode = 'DHCP'; Addresses = @('192.168.1.20/24'); Conflicts = @(); IsApipa = $false; GatewayText = '192.168.1.1'; DnsText = '192.168.1.1'; Index = 12 }
            $v6 = ConvertTo-IPv6AdapterInfo -Interface ([pscustomobject]@{ InterfaceIndex = 12 }) -Connectivity 'NoTraffic' -Addresses @(
                [pscustomobject]@{ IPAddress = '2001:db8::5'; PrefixLength = 64; PrefixOrigin = 'RouterAdvertisement'; SuffixOrigin = 'Random'; AddressState = 'Duplicate' },
                [pscustomobject]@{ IPAddress = 'fe80::5%12'; PrefixLength = 64; PrefixOrigin = 'WellKnown'; SuffixOrigin = 'Link' })
            $rows = @(@((ConvertTo-GuiAdapterDetails -Row $row -Extra @{ IPv6 = $v6 }).Sections | Where-Object Title -eq 'IPv6')[0].Rows)
            @($rows | Where-Object Label -eq 'Temporary IPv6 address')[0].Kind | Should Be 'Error'
            @($rows | Where-Object Label -eq 'Link-local address')[0].Value | Should Be 'fe80::5/64'
            @($rows | Where-Object Label -eq 'IPv6 connectivity')[0].Value | Should Be 'No IPv6 traffic'
            $off = @((ConvertTo-GuiAdapterDetails -Row $row -Extra @{ IPv6 = (ConvertTo-IPv6AdapterInfo -Interface $null) }).Sections | Where-Object Title -eq 'IPv6')[0].Rows
            @($off)[0].Value | Should Match 'turned off'
            @((ConvertTo-GuiAdapterDetails -Row $row -Pending).Sections | Where-Object Title -eq 'IPv6').Count | Should Be 0
        }
        It 'calculates IPv6 networks and validates IPv6 input' {
            $net = Get-IPv6NetworkDetails -IPAddress '2001:db8:abcd:12::1' -PrefixLength 48
            $net.Network | Should Be '2001:db8:abcd::'
            $net.Last | Should Be '2001:db8:abcd:ffff:ffff:ffff:ffff:ffff'
            $net.Subnets64.ToString() | Should Be '65536'
            $net.Type | Should Match 'Documentation'
            (Get-IPv6NetworkDetails -IPAddress '2a01:4f8::1' -PrefixLength 64).Type | Should Match 'Global unicast'
            (Get-IPv6NetworkDetails -IPAddress 'fd12:3456::1' -PrefixLength 64).Type | Should Match 'Unique local'
            (Get-IPv6NetworkDetails -IPAddress 'fe80::1%7' -PrefixLength 64).Type | Should Be 'Link-local'
            (Get-IPv6NetworkDetails -IPAddress '::ffff:192.0.2.1' -PrefixLength 128).Type | Should Be 'IPv4-mapped'
            (Get-IPv6NetworkDetails -IPAddress '2001:db8::1' -PrefixLength 0).AddressCount.ToString() | Should Be '340282366920938463463374607431768211456'
            (Get-IPv6NetworkDetails -IPAddress '2001:db8::1' -PrefixLength 127).Last | Should Be '2001:db8::1'
            foreach ($good in @('::1', 'fe80::1%12', '2001:db8::1', '::ffff:192.0.2.1')) { (Test-ValidIPv6Address -IPAddress $good) | Should Be $true }
            foreach ($bad in @('', '192.168.1.1', '10:30', '2001:db8::1::2', 'gggg::1', '00:11:22:33:44:55')) { (Test-ValidIPv6Address -IPAddress $bad) | Should Be $false }
            (Get-IPv6PrefixLength -Text '/64') | Should Be 64
            (Get-IPv6PrefixLength -Text '0') | Should Be 0
            (Get-IPv6PrefixLength -Text '129') | Should BeNullOrEmpty
            (Test-ValidDnsServerAddress -Address '2606:4700:4700::1111') | Should Be $true
            (Test-ValidDnsServerAddress -Address 'ff02::1') | Should Be $false
            (Test-ValidDnsServerAddress -Address '::') | Should Be $false
        }
        It 'hides the interface part of IPv6 addresses but leaves times and MAC addresses with colons alone' {
            (Hide-GuiAddressText -Text '2001:db8:1:2:aaaa:bbbb:cccc:dddd/64 at 10:30:15') | Should Be '2001:db8:1:2:xxxx:xxxx:xxxx:xxxx/64 at 10:30:15'
            (Hide-GuiAddressText -Text 'gw fe80::1%12') | Should Be 'gw fe80:0:0:0:xxxx:xxxx:xxxx:xxxx'
            (Hide-GuiAddressText -Text '00:11:22:33:44:55') | Should Be '00:11:22:xx:xx:xx'
        }
        It 'tests IPv6 from the adapter''s own addresses and reports when the network has none' {
            $script:hostText = New-Object System.Collections.Generic.List[string]
            Mock Write-Host { $script:hostText.Add([string]$Object) }
            Mock Get-IPv6AdapterInfo { ConvertTo-IPv6AdapterInfo -Interface ([pscustomobject]@{ InterfaceIndex = 12 }) -Addresses @(
                [pscustomobject]@{ IPAddress = 'fe80::5%12'; PrefixLength = 64; PrefixOrigin = 'WellKnown'; SuffixOrigin = 'Link' }) }
            (Test-IPv6Connectivity -InterfaceIndex 12) | Should Be 'Unavailable'
            Mock Get-IPv6AdapterInfo { ConvertTo-IPv6AdapterInfo -Interface ([pscustomobject]@{ InterfaceIndex = 12 }) -Routes @([pscustomobject]@{ NextHop = 'fe80::1'; RouteMetric = 1 }) -Addresses @(
                [pscustomobject]@{ IPAddress = 'fe80::5%12'; PrefixLength = 64; PrefixOrigin = 'WellKnown'; SuffixOrigin = 'Link' },
                [pscustomobject]@{ IPAddress = '2001:db8::5'; PrefixLength = 64; PrefixOrigin = 'RouterAdvertisement'; SuffixOrigin = 'Link' }) }
            Mock Get-IPv6PingStatistics { foreach ($t in $Target) { [pscustomobject]@{ Target = $t; Received = $(if ($t -like 'fe80*') { 2 } else { 0 }); Average = 1 } } }
            (Test-IPv6Connectivity -InterfaceIndex 12) | Should Be 'NoInternet'
            Assert-MockCalled Get-IPv6PingStatistics -Scope It -ParameterFilter { $SourceAddress -eq 'fe80::5%12' -and $Target -eq 'fe80::1%12' } -Times 1 -Exactly
            Assert-MockCalled Get-IPv6PingStatistics -Scope It -ParameterFilter { $SourceAddress -eq '2001:db8::5' -and @($Target).Count -eq 2 } -Times 1 -Exactly
            Mock Get-IPv6PingStatistics { foreach ($t in $Target) { [pscustomobject]@{ Target = $t; Received = 1; Average = 9 } } }
            (Test-IPv6Connectivity -InterfaceIndex 12) | Should Be 'Works'
            Mock Get-IPv6AdapterInfo { ConvertTo-IPv6AdapterInfo -Interface $null }
            (Test-IPv6Connectivity -InterfaceIndex 12) | Should Be 'Off'
        }
        It 'adds IPv6 to the connection summary without failing an IPv4 network that has none' {
            Mock Test-ValidInterfaceName { $true }
            Mock Get-NetIPConfiguration { [pscustomobject]@{ InterfaceIndex = 12; IPv4Address = @([pscustomobject]@{ IPAddress = '10.0.0.5' })
                IPv4DefaultGateway = @([pscustomobject]@{ NextHop = '10.0.0.1'; RouteMetric = 0 }); DnsServer = [pscustomobject]@{ ServerAddresses = @('10.0.0.1') } } }
            Mock Resolve-DnsName { [pscustomobject]@{ Type = 'A'; IPAddress = '192.0.2.10' } }
            Mock Get-IPv4PingStatistics { foreach ($t in $Target) { [pscustomobject]@{ Target = $t; Received = 2; Average = 5 } } }
            Mock Test-MTUSize { 1500 }
            Mock Test-IPv6Connectivity { 'Unavailable' }
            $script:hostText = New-Object System.Collections.Generic.List[string]
            Mock Write-Host { $script:hostText.Add([string]$Object) }
            (Test-NetworkConnectivity -InterfaceName 'Ethernet') | Should Be $true
            ($script:hostText -join "`n") | Should Match 'IPv6: \[INFO\] not offered'
            Mock Test-IPv6Connectivity { 'NoInternet' }
            (Test-NetworkConnectivity -InterfaceName 'Ethernet') | Should Be $true
            ($script:hostText -join "`n") | Should Match 'IPv6: \[WARN\]'
            Mock Get-NetIPConfiguration { [pscustomobject]@{ InterfaceIndex = 12; IPv4Address = @(); IPv4DefaultGateway = $null; DnsServer = $null } }
            Mock Test-IPv6Connectivity { 'Works' }
            (Test-NetworkConnectivity -InterfaceName 'Ethernet') | Should Be $true
            ($script:hostText -join "`n") | Should Match 'IPv6 only'
        }
    }
    Context 'IPv6 settings' {
        It 'checks static IPv6 input and writes addresses in their short form' {
            $ok = Test-IPv6StaticInput -IPAddress ' FD12:3456:789A:0001:0000:0000:0000:0010 ' -PrefixLength '' -Gateway 'FE80::1%12' -PrimaryDNS '2606:4700:4700::1111'
            $ok.IsValid | Should Be $true
            $ok.Values.IPAddress | Should Be 'fd12:3456:789a:1::10'
            $ok.Values.PrefixLength | Should Be 64
            $ok.Values.Gateway | Should Be 'fe80::1'
            @($ok.Warnings).Count | Should Be 0
            (Test-IPv6StaticInput -IPAddress 'fe80::5').Errors.IPAddress | Should Match 'link-local'
            (Test-IPv6StaticInput -IPAddress '2001:db8::5/64').Errors.IPAddress | Should Match 'own field'
            (Test-IPv6StaticInput -IPAddress 'ff02::1').Errors.IPAddress | Should Match 'multicast'
            (Test-IPv6StaticInput -IPAddress '2001:db8::5' -PrefixLength '0').Errors.PrefixLength | Should Not BeNullOrEmpty
            (Test-IPv6StaticInput -IPAddress '2001:db8:1::5' -Gateway '2001:db8:2::1').Errors.Gateway | Should Match 'must be in 2001:db8:1::/64'
            (Test-IPv6StaticInput -IPAddress '2001:db8:1::5' -Gateway '2001:db8:1::5').Errors.Gateway | Should Match 'own address'
            (Test-IPv6StaticInput -IPAddress '2001:db8:1::5' -PrimaryDNS '1.1.1.1').Errors.PrimaryDNS | Should Not BeNullOrEmpty
            $moved = Test-IPv6StaticInput -IPAddress '2001:db8:1::5' -SecondaryDNS '2001:db8::53'
            $moved.Values.PrimaryDNS | Should Be '2001:db8::53'
            $moved.Values.SecondaryDNS | Should Be ''
            $warn = Test-IPv6StaticInput -IPAddress '2001:db8:1::' -PrefixLength '/48'
            $warn.IsValid | Should Be $true
            @($warn.Warnings).Count | Should Be 2
        }
    }
    Context 'IPv6 settings' {
        It 'applies static IPv6 after a backup, keeps the link-local address and restores on failure' {
            $script:v6Backup = @{ Interface = 'Ethernet'; IPv6 = @{ Enabled = $true; Addresses = @(); PersistentAddresses = @(); Routes = @(); PersistentRoutes = @(); DNSServers = @(); DNSAutomatic = $true } }
            Mock Get-AdapterNameProblem { $null }
            Mock Get-NetworkAdapterSafe { [pscustomobject]@{ Name = 'Ethernet'; ifIndex = 12; Status = 'Up' } }
            Mock Backup-NetworkConfiguration { $script:v6Backup }
            Mock Get-NetIPAddress { @() }
            Mock Set-NetIPInterface { }
            Mock Get-IPv4StoreState { @(
                [pscustomobject]@{ IPAddress = 'fe80::5%12'; PrefixLength = 64; PrefixOrigin = 'WellKnown' },
                [pscustomobject]@{ IPAddress = '2001:db8::abcd'; PrefixLength = 64; PrefixOrigin = 'RouterAdvertisement' }) } -ParameterFilter { $PolicyStore -ne 'PersistentStore' }
            Mock Get-IPv4StoreState { @() } -ParameterFilter { $PolicyStore -eq 'PersistentStore' }
            Mock Remove-IPv4AddressSafe { $true }
            Mock New-NetIPAddress { }
            Mock Wait-IPv4AddressReady { }
            Mock Set-IPv4DefaultGatewaySafe { $true }
            Mock Set-IPv4DnsServersSafe { $true }
            Mock Reset-IPv4DnsServersSafe { $true }
            Mock Clear-DnsClientCache { }
            Mock Write-IPv6ConfigurationSummary { }
            Mock Restore-IPv6Configuration { $true }
            (Set-StaticIPv6 -InterfaceName 'Ethernet' -IPAddress '2001:DB8::10' -Gateway 'fe80::1' -PrimaryDNS '2001:db8::53' -Confirm:$false) | Should Be $true
            Assert-MockCalled Backup-NetworkConfiguration -Scope It -ParameterFilter { $IncludeIPv6 } -Times 1 -Exactly
            Assert-MockCalled Set-NetIPInterface -Scope It -ParameterFilter { $AddressFamily -eq 'IPv6' -and $RouterDiscovery -eq 'Disabled' -and $Dhcp -eq 'Disabled' } -Times 1 -Exactly
            Assert-MockCalled Remove-IPv4AddressSafe -Scope It -ParameterFilter { $IPAddress -eq '2001:db8::abcd' -and $AddressFamily -eq 'IPv6' } -Times 1 -Exactly
            Assert-MockCalled Remove-IPv4AddressSafe -Scope It -ParameterFilter { $IPAddress -like 'fe80*' } -Times 0 -Exactly
            Assert-MockCalled New-NetIPAddress -Scope It -ParameterFilter { $IPAddress -eq '2001:db8::10' -and $PrefixLength -eq 64 -and $AddressFamily -eq 'IPv6' } -Times 1 -Exactly
            Assert-MockCalled Set-IPv4DefaultGatewaySafe -Scope It -ParameterFilter { $Gateway -eq 'fe80::1' -and $AddressFamily -eq 'IPv6' } -Times 1 -Exactly
            Assert-MockCalled Set-IPv4DnsServersSafe -Scope It -ParameterFilter { @($DNSServers) -join ',' -eq '2001:db8::53' -and $AddressFamily -eq 'IPv6' } -Times 1 -Exactly
            Assert-MockCalled Restore-IPv6Configuration -Scope It -Times 0 -Exactly

            Mock Wait-IPv4AddressReady { throw 'Windows detected a duplicate address: 2001:db8::10' }
            (Set-StaticIPv6 -InterfaceName 'Ethernet' -IPAddress '2001:db8::10' -Confirm:$false) | Should Be $false
            Assert-MockCalled Restore-IPv6Configuration -Scope It -Times 1 -Exactly

            (Set-StaticIPv6 -InterfaceName 'Ethernet' -IPAddress 'fe80::10' -Confirm:$false) | Should Be $false
            Mock Get-NetIPAddress { [pscustomobject]@{ IPAddress = '2001:db8::10'; InterfaceAlias = 'Wi-Fi' } }
            (Set-StaticIPv6 -InterfaceName 'Ethernet' -IPAddress '2001:db8::10' -Confirm:$false) | Should Be $false
            Mock Get-NetIPAddress { @() }
            $script:v6Backup.IPv6.Enabled = $false
            (Set-StaticIPv6 -InterfaceName 'Ethernet' -IPAddress '2001:db8::10' -Confirm:$false) | Should Be $false
            Assert-MockCalled Backup-NetworkConfiguration -Scope It -Times 3 -Exactly
            Assert-MockCalled Set-NetIPInterface -Scope It -Times 2 -Exactly
        }
    }
    Context 'IPv6 settings' {
        It 'switches IPv6 back to automatic and turns it on and off' {
            Mock Get-AdapterNameProblem { $null }
            Mock Get-NetworkAdapterSafe { [pscustomobject]@{ Name = 'Ethernet'; ifIndex = 12; Status = 'Up' } }
            Mock Backup-NetworkConfiguration { @{ Interface = 'Ethernet'; IPv6 = @{ Enabled = $true } } }
            Mock Get-IPv4StoreState { @([pscustomobject]@{ IPAddress = 'fd00::5'; PrefixLength = 64; PrefixOrigin = 'Manual' }) }
            Mock Remove-IPv4AddressSafe { $true }
            Mock Set-IPv4DefaultGatewaySafe { $true }
            Mock Reset-IPv4DnsServersSafe { $true }
            Mock Set-NetIPInterface { }
            Mock Get-NetIPInterface { [pscustomobject]@{ RouterDiscovery = 'Enabled'; Dhcp = 'Enabled' } }
            Mock Clear-DnsClientCache { }
            Mock Write-IPv6ConfigurationSummary { }
            Mock Restore-IPv6Configuration { $true }
            (Set-IPv6Automatic -InterfaceName 'Ethernet' -WaitSeconds 0 -Confirm:$false) | Should Be $true
            Assert-MockCalled Remove-IPv4AddressSafe -Scope It -ParameterFilter { $IPAddress -eq 'fd00::5' } -Times 1 -Exactly
            Assert-MockCalled Set-IPv4DefaultGatewaySafe -Scope It -ParameterFilter { -not $Gateway -and $AddressFamily -eq 'IPv6' } -Times 1 -Exactly
            Assert-MockCalled Set-NetIPInterface -Scope It -ParameterFilter { $RouterDiscovery -eq 'Enabled' -and $Dhcp -eq 'Enabled' } -Times 1 -Exactly
            Mock Get-NetIPInterface { [pscustomobject]@{ RouterDiscovery = 'Disabled'; Dhcp = 'Enabled' } }
            (Set-IPv6Automatic -InterfaceName 'Ethernet' -WaitSeconds 0 -Confirm:$false) | Should Be $false
            Assert-MockCalled Restore-IPv6Configuration -Scope It -Times 1 -Exactly

            Mock Enable-NetAdapterBinding { }
            Mock Disable-NetAdapterBinding { }
            Mock Wait-IPv6Interface { }
            (Set-IPv6Enabled -InterfaceName 'Ethernet' -Enabled $true -Confirm:$false) | Should Be $true
            Assert-MockCalled Enable-NetAdapterBinding -Scope It -Times 0 -Exactly
            Mock Get-NetAdapterBinding { [pscustomobject]@{ Enabled = $false } }
            (Set-IPv6Enabled -InterfaceName 'Ethernet' -Enabled $false -Confirm:$false) | Should Be $true
            Assert-MockCalled Disable-NetAdapterBinding -Scope It -ParameterFilter { $ComponentID -eq 'ms_tcpip6' } -Times 1 -Exactly
            Mock Backup-NetworkConfiguration { @{ Interface = 'Ethernet'; IPv6 = @{ Enabled = $false } } }
            Mock Get-NetAdapterBinding { [pscustomobject]@{ Enabled = $false } }
            (Set-IPv6Enabled -InterfaceName 'Ethernet' -Enabled $true -Confirm:$false) | Should Be $false
            Assert-MockCalled Restore-IPv6Configuration -Scope It -Times 2 -Exactly
        }
    }
    Context 'IPv6 settings' {
        It 'records and restores the IPv6 settings of an adapter' {
            Mock Get-NetAdapterBinding { [pscustomobject]@{ Enabled = $true } }
            Mock Get-NetIPInterface { [pscustomobject]@{ RouterDiscovery = 'Disabled'; Dhcp = 'Disabled' } }
            Mock Get-IPv4StoreState { @([pscustomobject]@{ IPAddress = 'fd00::5'; PrefixLength = 64; PrefixOrigin = 'Manual'; SkipAsSource = $false },
                [pscustomobject]@{ IPAddress = '2001:db8::9'; PrefixLength = 64; PrefixOrigin = 'RouterAdvertisement' }) } -ParameterFilter { $Kind -eq 'Address' }
            Mock Get-IPv4StoreState { @([pscustomobject]@{ DestinationPrefix = '::/0'; NextHop = 'fe80::1'; RouteMetric = 0; Protocol = 'NetMgmt' },
                [pscustomobject]@{ DestinationPrefix = '::/0'; NextHop = 'fe80::2'; RouteMetric = 0; Protocol = 'RouterAdvertisement' }) } -ParameterFilter { $Kind -eq 'Route' }
            Mock Get-ItemProperty { [pscustomobject]@{ NameServer = '' } }
            Mock Get-DnsClientServerAddress { [pscustomobject]@{ ServerAddresses = @('fec0:0:0:ffff::1', 'fec0:0:0:ffff::2') } }
            $snapshot = Get-IPv6ConfigurationSnapshot -InterfaceName 'Ethernet' -InterfaceGuid ([guid]::NewGuid())
            $snapshot.Enabled | Should Be $true
            $snapshot.RouterDiscovery | Should Be 'Disabled'
            @($snapshot.Addresses).Count | Should Be 1
            @($snapshot.PersistentRoutes)[0].NextHop | Should Be 'fe80::1'
            @($snapshot.DNSServers).Count | Should Be 0
            $snapshot.DNSAutomatic | Should Be $true
            ($snapshot | ConvertTo-Json -Depth 5 | ConvertFrom-Json).Addresses[0].IPAddress | Should Be 'fd00::5'
            Mock Get-NetAdapterBinding { [pscustomobject]@{ Enabled = $false } }
            (Get-IPv6ConfigurationSnapshot -InterfaceName 'Ethernet' -InterfaceGuid ([guid]::NewGuid())).Enabled | Should Be $false

            $backup = @{ Interface = 'Ethernet'; IPv6 = $snapshot }
            Mock Get-NetAdapterBinding { [pscustomobject]@{ Enabled = $true } }
            Mock Remove-IPv4AddressSafe { $true }
            Mock Set-IPv4DefaultGatewaySafe { $true }
            Mock New-NetIPAddress { }
            Mock New-NetRoute { }
            Mock Remove-NetIPAddress { }
            Mock Remove-NetRoute { }
            Mock Set-NetIPInterface { }
            Mock Reset-IPv4DnsServersSafe { $true }
            Mock Disable-NetAdapterBinding { }
            (Restore-IPv6Configuration -Backup $backup) | Should Be $true
            Assert-MockCalled New-NetIPAddress -Scope It -ParameterFilter { $IPAddress -eq 'fd00::5' -and -not $PolicyStore } -Times 1 -Exactly
            Assert-MockCalled Remove-NetIPAddress -Scope It -Times 0 -Exactly
            Assert-MockCalled New-NetRoute -Scope It -ParameterFilter { $NextHop -eq 'fe80::1' -and -not $PolicyStore } -Times 1 -Exactly
            Assert-MockCalled Set-NetIPInterface -Scope It -ParameterFilter { $RouterDiscovery -eq 'Disabled' -and $Dhcp -eq 'Disabled' } -Times 1 -Exactly
            Assert-MockCalled Reset-IPv4DnsServersSafe -Scope It -ParameterFilter { $AddressFamily -eq 'IPv6' } -Times 1 -Exactly
            $backup.IPv6 = @{ Enabled = $false }
            Mock Get-NetAdapterBinding { [pscustomobject]@{ Enabled = $true } }
            (Restore-IPv6Configuration -Backup $backup) | Should Be $false
            Assert-MockCalled Disable-NetAdapterBinding -Scope It -Times 1 -Exactly
            (Restore-IPv6Configuration -Backup @{ Interface = 'Ethernet' }) | Should Be $false
        }
    }
    Context 'IPv6 settings' {
        It 'replaces a learned IPv6 default route with the static gateway' {
            $script:routeState = @{ ActiveStore = @([pscustomobject]@{ DestinationPrefix = '::/0'; NextHop = 'fe80::1'; Protocol = 'RouterAdvertisement' }); PersistentStore = @() }
            Mock Get-IPv4StoreState { @($script:routeState[$(if ($PolicyStore) { $PolicyStore } else { 'ActiveStore' })]) } -ParameterFilter { $Kind -eq 'Route' -and $AddressFamily -eq 'IPv6' }
            Mock Remove-NetRoute { $script:routeState[$PolicyStore] = @($script:routeState[$PolicyStore] | Where-Object NextHop -ne $NextHop) }
            Mock New-NetRoute {
                $stores = if ($PolicyStore) { @($PolicyStore) } else { @('ActiveStore', 'PersistentStore') }
                foreach ($store in $stores) { $script:routeState[$store] = @($script:routeState[$store]) + [pscustomobject]@{ DestinationPrefix = $DestinationPrefix; NextHop = $NextHop; Protocol = 'NetMgmt' } }
            }
            (Set-IPv4DefaultGatewaySafe -InterfaceName 'Ethernet' -Gateway 'fe80::1' -AddressFamily IPv6) | Should Be $true
            @($script:routeState.ActiveStore).Count | Should Be 1
            @($script:routeState.ActiveStore)[0].Protocol | Should Be 'NetMgmt'
            @($script:routeState.PersistentStore).Count | Should Be 1
            Assert-MockCalled New-NetRoute -Scope It -ParameterFilter { $DestinationPrefix -eq '::/0' -and $AddressFamily -eq 'IPv6' } -Times 1 -Exactly
        }
    }
    Context 'IPv6 settings' {
        It 'opens the IPv6 settings from the adapter and keeps typed values after Go back' {
            $info = ConvertTo-IPv6AdapterInfo -Interface ([pscustomobject]@{ InterfaceIndex = 12 }) -DnsServers @('2001:db8::53') -Routes @([pscustomobject]@{ NextHop = 'fe80::1'; RouteMetric = 1 }) -Addresses @(
                [pscustomobject]@{ IPAddress = 'fd00::5'; PrefixLength = 64; PrefixOrigin = 'Manual'; SuffixOrigin = 'Manual' })
            $defaults = Get-GuiIPv6DialogDefaults -Info $info
            $defaults.Mode | Should Be 'Static'
            $defaults.IPAddress | Should Be 'fd00::5'
            $defaults.Gateway | Should Be 'fe80::1'
            $defaults.PrimaryDNS | Should Be '2001:db8::53'
            (Get-GuiIPv6DialogDefaults -Info (ConvertTo-IPv6AdapterInfo -Interface ([pscustomobject]@{ InterfaceIndex = 12 }))).Mode | Should Be 'Automatic'
            (Get-GuiIPv6DialogDefaults -Info $info -Prefill @{ IPAddress = '2001:db8::7'; PrefixLength = 56 }).PrefixLength | Should Be '56'
            (Get-GuiIPv6StateText -Info $info) | Should Be 'Now: Manual (static), fd00::5/64'

            $row = [pscustomobject]@{ Name = 'Ethernet'; Index = 12 }
            Mock Test-GuiAdapterNameUsable { $true }
            Mock Set-GuiStatus { }
            Mock Invoke-GuiRunner { $script:v6Info }
            Mock Invoke-GuiIPv6Change { $true }
            $script:v6Info = ConvertTo-IPv6AdapterInfo -Interface $null
            Mock Show-GuiMessage { 'Yes' }
            (Invoke-GuiIPv6Settings -Row $row) | Should Be $true
            Assert-MockCalled Invoke-GuiIPv6Change -Scope It -ParameterFilter { $Action -eq 'On' } -Times 1 -Exactly

            $script:v6Info = $info
            $script:dialogCalls = New-Object System.Collections.Generic.List[object]
            Mock Show-GuiIPv6Dialog { $script:dialogCalls.Add($Prefill); [pscustomobject]@{ Mode = 'Static'; Check = (Test-IPv6StaticInput -IPAddress '2001:db8::' -PrefixLength '64') } }
            Mock Show-GuiMessage { if ($script:dialogCalls.Count -eq 1) { 'No' } else { 'Yes' } }
            (Invoke-GuiIPv6Settings -Row $row) | Should Be $true
            $script:dialogCalls.Count | Should Be 2
            $script:dialogCalls[1].IPAddress | Should Be '2001:db8::'
            Assert-MockCalled Invoke-GuiIPv6Change -Scope It -ParameterFilter { $Action -eq 'Static' -and $Values.IPAddress -eq '2001:db8::' } -Times 1 -Exactly
            Mock Show-GuiIPv6Dialog { [pscustomobject]@{ Mode = 'Off'; Check = $null } }
            Mock Show-GuiMessage { 'No' }
            (Invoke-GuiIPv6Settings -Row $row) | Should Be $false
            Assert-MockCalled Invoke-GuiIPv6Change -Scope It -ParameterFilter { $Action -eq 'Off' } -Times 0 -Exactly
        }
    }
    Context 'IPv6 settings' {
        It 'keeps the stable IPv6 addresses of an adapter row for Copy IPv6 address' {
            $adapter = [pscustomobject]@{ Name = 'Ethernet'; Status = 'Up'; ifIndex = 12; InterfaceDescription = 'NIC'; MacAddress = '00-11-22-33-44-55' }
            $row = ConvertTo-GuiAdapterRow -Adapter $adapter -IPv6Addresses @(
                [pscustomobject]@{ IPAddress = 'fe80::5%12'; PrefixLength = 64; PrefixOrigin = 'WellKnown'; SuffixOrigin = 'Link'; AddressState = 'Preferred' },
                [pscustomobject]@{ IPAddress = 'fd00::5'; PrefixLength = 64; PrefixOrigin = 'Manual'; SuffixOrigin = 'Manual'; AddressState = 'Preferred' },
                [pscustomobject]@{ IPAddress = '2001:db8::5'; PrefixLength = 64; PrefixOrigin = 'RouterAdvertisement'; SuffixOrigin = 'Link'; AddressState = 'Preferred' },
                [pscustomobject]@{ IPAddress = '2001:db8::a:b'; PrefixLength = 64; PrefixOrigin = 'RouterAdvertisement'; SuffixOrigin = 'Random'; AddressState = 'Preferred' },
                [pscustomobject]@{ IPAddress = '2001:db8::c'; PrefixLength = 64; PrefixOrigin = 'RouterAdvertisement'; SuffixOrigin = 'Link'; AddressState = 'Deprecated' })
            @($row.IPv6Addresses) | Should Be @('2001:db8::5/64', 'fd00::5/64')
            (Get-GuiAdapterCopyText -Row $row -What IPv6) | Should Be ('2001:db8::5' + [Environment]::NewLine + 'fd00::5')
        }
    }
    Context 'IPv6 settings' {
        It 'asks for static IPv6 in the console and applies it' {
            Mock Get-NetworkAdapterSafe { [pscustomobject]@{ Name = 'Ethernet'; ifIndex = 12; Status = 'Up' } }
            Mock Get-IPv6AdapterInfo { ConvertTo-IPv6AdapterInfo -Interface ([pscustomobject]@{ InterfaceIndex = 12 }) }
            Mock Write-IPv6ConfigurationSummary { }
            Mock Get-AdapterNameProblem { $null }
            Mock Set-StaticIPv6 { $true }
            Mock Set-IPv6Enabled { $true }
            $script:replies = @('1', 'fe80::9', '', '', '', '', 'y', 'FD00::10', '', '', '', '', 'y'); $script:replyIndex = 0
            Invoke-IPv6Settings -InterfaceName 'Ethernet'
            Assert-MockCalled Set-StaticIPv6 -Scope It -ParameterFilter { $IPAddress -eq 'fd00::10' -and $PrefixLength -eq 64 -and -not $Gateway } -Times 1 -Exactly
            $script:replies = @('3', 'n'); $script:replyIndex = 0
            Invoke-IPv6Settings -InterfaceName 'Ethernet'
            Assert-MockCalled Set-IPv6Enabled -Scope It -Times 0 -Exactly
        }
    }
    Context 'IPv6 settings' {
        It 'backs up an adapter for an IPv6 change when its IPv4 is turned off' {
            Mock Get-NetAdapter { [pscustomobject]@{ Name = 'Ethernet'; InterfaceGuid = '{00000000-0000-0000-0000-000000000001}' } }
            Mock Get-ItemProperty { [pscustomobject]@{ NameServer = '' } }
            Mock Get-NetAdapterBinding { [pscustomobject]@{ Enabled = $false } } -ParameterFilter { $ComponentID -eq 'ms_tcpip' }
            Mock Get-IPv4StoreState { @() }
            Mock Get-NetIPInterface { throw 'IPv4 is not bound' }
            Mock Get-DnsClientServerAddress { throw 'IPv4 is not bound' }
            Mock Get-IPv6ConfigurationSnapshot { @{ Enabled = $true; Addresses = @() } }
            Mock New-ManagedBackupPath { Join-Path $script:caseRoot 'network_Ethernet.json' }
            Mock Invoke-BackupRetention { }
            $backup = Backup-NetworkConfiguration -InterfaceName 'Ethernet' -IncludeIPv6
            $backup.DHCPEnabled | Should Be 'IPv4 off'
            $backup.IPv6.Enabled | Should Be $true
            (Get-Content -LiteralPath (Join-Path $script:caseRoot 'network_Ethernet.json') -Raw | ConvertFrom-Json).IPv6.Enabled | Should Be $true
            (Backup-NetworkConfiguration -InterfaceName 'Ethernet') | Should BeNullOrEmpty
        }
    }
    Context 'IPv6 in profiles' {
        It 'checks the IPv6 part of a profile in the editor and applies it after IPv4' {
            $none = Test-ProfileIPv6Input
            $none.IsValid | Should Be $true
            $none.HasIPv6 | Should Be $false
            (Test-ProfileIPv6Input -IPv6Gateway 'fe80::1').Errors.IPv6Address | Should Match 'clear the other'
            (Test-GuiProfileInput -Name 'Lab' -IPAddress '10.0.0.5' -SubnetMask '24' -PrimaryDNS '10.0.0.53' -IPv6Address 'fe80::5').Errors.Contains('IPv6Address') | Should Be $true
            $ok = Test-GuiProfileInput -Name 'Lab' -IPAddress '10.0.0.5' -SubnetMask '24' -PrimaryDNS '10.0.0.53' -IPv6Address 'FD00::5'
            $ok.IsValid | Should Be $true
            $ok.Request.IPv6Address | Should Be 'fd00::5'
            $ok.Request.IPv6PrefixLength | Should Be '64'
            $ipProfile = [pscustomobject]@{ Name = 'Lab'; Environment = 'Work'; IPAddress = '10.0.0.5'; SubnetMask = '24'; IPv6Address = 'fd00::5'; IPv6PrefixLength = '64' }
            (ConvertTo-GuiProfileRow -IPProfile $ipProfile).AddressText | Should Be '10.0.0.5 / 24, fd00::5/64'
            (Get-GuiProfileEditorDefaults -IPProfile $ipProfile).IPv6Address | Should Be 'fd00::5'
            (Get-GuiProfileEditorDefaults).IPv6Address | Should Be ''
            (Get-GuiIPDialogNote -Prefill $ipProfile) | Should Match 'also sets the static IPv6 address fd00::5/64'
            (Get-GuiIPDialogNote) | Should Not Match 'IPv6'

            $row = [pscustomobject]@{ Name = 'Ethernet' }
            Mock Test-GuiAdapterNameUsable { $true }
            Mock Show-GuiIPDialog { [pscustomobject]@{ Mode = 'Static'; Check = [pscustomobject]@{ Values = @{} }; SaveProfile = $null } }
            Mock Invoke-GuiApplyStatic { 'Applied' }
            Mock Invoke-GuiIPv6Change { $true }
            (Invoke-GuiConfigureAdapter -Row $row -Prefill ([pscustomobject]@{ IPAddress = '10.0.0.5'; IPv6Address = 'fd00::5'; IPv6PrefixLength = '' })) | Should Be $true
            Assert-MockCalled Invoke-GuiIPv6Change -Scope It -ParameterFilter { $Action -eq 'Static' -and $Values.IPAddress -eq 'fd00::5' -and $Values.PrefixLength -eq 64 } -Times 1 -Exactly
            (Invoke-GuiConfigureAdapter -Row $row -Prefill ([pscustomobject]@{ IPAddress = '10.0.0.5' })) | Should Be $true
            Assert-MockCalled Invoke-GuiIPv6Change -Scope It -Times 1 -Exactly
            Mock Show-GuiIPDialog { [pscustomobject]@{ Mode = 'IPv6' } }
            Mock Invoke-GuiIPv6Settings { $true }
            (Invoke-GuiConfigureAdapter -Row $row) | Should Be $true
            Assert-MockCalled Invoke-GuiIPv6Settings -Scope It -Times 1 -Exactly
        }
    }
    Context 'IPv6 of a profile chosen in the IP dialog' {
        It 'applies the IPv6 part of the profile picked in the dialog, not the one it opened with' {
            $row = [pscustomobject]@{ Name = 'Ethernet' }
            Mock Test-GuiAdapterNameUsable { $true }
            Mock Invoke-GuiApplyStatic { 'Applied' }
            Mock Invoke-GuiIPv6Change { $true }
            Mock Show-GuiIPDialog { [pscustomobject]@{ Mode = 'Static'; Check = [pscustomobject]@{ Values = @{} }; SaveProfile = $null; Profile = [pscustomobject]@{ Name = 'Office'; IPAddress = '10.0.0.6'; IPv6Address = 'fd00::6'; IPv6PrefixLength = '64' } } }
            (Invoke-GuiConfigureAdapter -Row $row) | Should Be $true
            (Invoke-GuiConfigureAdapter -Row $row -Prefill ([pscustomobject]@{ IPAddress = '10.0.0.5'; IPv6Address = 'fd00::5' })) | Should Be $true
            Assert-MockCalled Invoke-GuiIPv6Change -Scope It -ParameterFilter { $Values.IPAddress -eq 'fd00::6' } -Times 2 -Exactly
            Assert-MockCalled Invoke-GuiIPv6Change -Scope It -ParameterFilter { $Values.IPAddress -eq 'fd00::5' } -Times 0 -Exactly
        }
    }
    Context 'DNS server presets' {
        It 'finds a public DNS service by name and lists it for both IP versions' {
            (Get-DnsServerPreset -Name ' CLOUDFLARE ').IPv4 | Should Be @('1.1.1.1', '1.0.0.1')
            (Get-DnsServerPreset -Name 'quad9').IPv6[0] | Should Be '2620:fe::fe'
            Get-DnsServerPreset -Name 'unknown' | Should Be $null
            Get-DnsServerPreset -Name '' | Should Be $null
            foreach ($preset in @(Get-DnsServerPresets)) {
                foreach ($server in @($preset.IPv4)) { Test-ValidDNSServer -DNSServer $server | Should Be $true }
                foreach ($server in @($preset.IPv6)) { (Test-IPv6StaticInput -IPAddress 'fd00::5' -PrimaryDNS $server).IsValid | Should Be $true }
            }
            (Get-DnsServerPresetNames) | Should Match '^cloudflare, google'
            $items = @(Get-GuiDnsPresetItems -Family IPv6)
            $items[0] | Should Be 'Choose a service'
            $items[1] | Should Be 'Cloudflare (2606:4700:4700::1111)'
            Get-GuiDnsPresetServers -Index 0 | Should Be $null
            Get-GuiDnsPresetServers -Index 2 | Should Be @('8.8.8.8', '8.8.4.4')
            Get-GuiDnsPresetServers -Index 99 -Family IPv6 | Should Be $null
        }
        It 'fills in both IPv6 DNS servers when the console prompt gets a service name' {
            $script:replies = @('fd00::5', '', '', 'google', '')
            $values = Read-IPv6StaticSettings
            $values.PrimaryDNS | Should Be '2001:4860:4860::8888'
            $values.SecondaryDNS | Should Be '2001:4860:4860::8844'
        }
    }
    Context 'Tool input history' {
        It 'keeps the last ten different values per kind, most recent first' {
            $path = Join-Path $script:caseRoot 'tool_history.json'
            Get-ToolHistory -Kind Host -Path $path | Should Be $null
            foreach ($number in 1..12) { Add-ToolHistory -Kind Host -Value "host$number.example" -Path $path }
            Add-ToolHistory -Kind Host -Value 'HOST5.example' -Path $path
            Add-ToolHistory -Kind DnsServer -Value ' 9.9.9.9 ' -Path $path
            Add-ToolHistory -Kind Host -Value "two`nlines" -Path $path
            Add-ToolHistory -Kind Host -Value ('x' * 300) -Path $path
            $hosts = @(Get-ToolHistory -Kind Host -Path $path)
            $hosts.Count | Should Be 10
            $hosts[0] | Should Be 'HOST5.example'
            $hosts[1] | Should Be 'host12.example'
            @($hosts | Where-Object { $_ -ieq 'host5.example' }).Count | Should Be 1
            @(Get-ToolHistory -Kind DnsServer -Path $path) | Should Be @('9.9.9.9')
            Get-ToolHistory -Kind Ports -Path $path | Should Be $null
            Set-Content -LiteralPath $path -Value 'not json'
            Get-ToolHistory -Kind Host -Path $path | Should Be $null
        }
        It 'lets a number pick a recent value in the console' {
            (Resolve-ToolHistoryChoice -Text ' 2 ' -History @('a.example', 'b.example')) | Should Be 'b.example'
            (Resolve-ToolHistoryChoice -Text '3' -History @('a.example', 'b.example')) | Should Be '3'
            (Resolve-ToolHistoryChoice -Text 'c.example' -History @('a.example')) | Should Be 'c.example'
            $script:ToolHistoryPath = Join-Path $script:caseRoot 'tool_history.json'
            try {
                Add-ToolHistory -Kind Host -Value 'router.example'
                $script:replies = @('1')
                (Read-ToolInput -Prompt 'Host' -Kind Host) | Should Be 'router.example'
            } finally { $script:ToolHistoryPath = $null }
        }
        It 'offers the history in the window only while addresses are shown' {
            $script:ToolHistoryPath = Join-Path $script:caseRoot 'tool_history.json'
            try {
                $tool = @(Get-GuiToolDefinitions | Where-Object Id -eq 'PortCheck')[0]
                Save-GuiToolHistory -Tool $tool -Values @{ Target = ' 10.0.0.1 '; Ports = '80,443' }
                $target = @($tool.Fields | Where-Object Name -eq 'Target')[0]
                $script:GuiHideAddresses = $false
                @(Get-GuiToolHistory -Field $target) | Should Be @('10.0.0.1')
                @(Get-ToolHistory -Kind Ports) | Should Be @('80,443')
                $script:GuiHideAddresses = $true
                @(Get-GuiToolHistory -Field $target).Count | Should Be 0
            } finally { $script:ToolHistoryPath = $null; $script:GuiHideAddresses = $false }
        }
    }
    Context 'Adapter export' {
        It 'writes adapters to CSV with joined lists and to JSON with lists' {
            $adapter = [pscustomobject]@{ Name = 'Ethernet'; InterfaceDescription = 'Example NIC'; ifIndex = 4; Status = 'Up'; MacAddress = '00-11-22-33-44-55'; LinkSpeed = '1 Gbps'; MtuSize = 1500; InterfaceGuid = [guid]::NewGuid() }
            $row = ConvertTo-GuiAdapterRow -Adapter $adapter `
                -Addresses @([pscustomobject]@{ IPAddress = '192.168.1.20'; PrefixLength = 24 }, [pscustomobject]@{ IPAddress = '192.168.1.21'; PrefixLength = 24 }) `
                -Gateways @([pscustomobject]@{ NextHop = '192.168.1.1'; RouteMetric = 0 }) -DnsServers @('192.168.1.1') `
                -IPInterface ([pscustomobject]@{ Dhcp = 'Enabled' }) `
                -IPv6Addresses @([pscustomobject]@{ IPAddress = '2001:db8::20'; PrefixLength = 64; PrefixOrigin = 'Dhcp'; SuffixOrigin = 'Dhcp'; AddressState = 'Preferred' })
            $row.IPv6FromDhcp | Should Be $true
            $csv = Join-Path $script:caseRoot 'adapters.csv'
            (Export-AdapterReport -Rows @($row, $null) -Path $csv -Format Csv) | Should Be 1
            $read = @(Import-Csv -LiteralPath $csv)
            $read.Count | Should Be 1
            $read[0].IPv4Addresses | Should Be '192.168.1.20/24; 192.168.1.21/24'
            $read[0].IPv6Addresses | Should Be '2001:db8::20/64'
            $read[0].IPv4Mode | Should Be 'DHCP'
            $json = Join-Path $script:caseRoot 'adapters.json'
            (Export-AdapterReport -Rows @($row) -Path $json -Format Json) | Should Be 1
            $data = Get-Content -LiteralPath $json -Raw | ConvertFrom-Json
            @($data.Adapters[0].IPv4Addresses).Count | Should Be 2
            $data.Adapters[0].Mtu | Should Be 1500
            (Export-AdapterReport -Rows @() -Path $csv -Format Csv) | Should Be 0
        }
    }
    Context 'DHCPv6 lease renewal' {
        It 'renews through ipconfig only when IPv6 takes its settings from the network' {
            Mock Get-NetIPInterface { [pscustomobject]@{ Dhcp = 'Enabled' } }
            Mock Invoke-IpconfigCommand { [pscustomobject]@{ ExitCode = 0; Output = @('Windows IP Configuration'); TimedOut = $false } }
            Invoke-IPv6DhcpRenewal -InterfaceName 'Ethernet 2'
            Assert-MockCalled Invoke-IpconfigCommand -Scope It -ParameterFilter { $Arguments -eq '/renew6 "Ethernet 2"' } -Times 1 -Exactly
            { Invoke-IPv6DhcpRenewal -InterfaceName 'Eth*' } | Should Throw 'Rename the adapter'
            { Invoke-IPv6DhcpRenewal -InterfaceName 'Eth"1' } | Should Throw 'Rename the adapter'
            Assert-MockCalled Invoke-IpconfigCommand -Scope It -Times 1 -Exactly
        }
    }
    Context 'DHCPv6 lease renewal failures' {
        It 'explains static IPv6, IPv6 off, a timeout and an ipconfig error' {
            Mock Get-NetIPInterface { [pscustomobject]@{ Dhcp = 'Disabled' } }
            { Invoke-IPv6DhcpRenewal -InterfaceName 'Ethernet' } | Should Throw 'static IPv6'
            Mock Get-NetIPInterface { $null }
            { Invoke-IPv6DhcpRenewal -InterfaceName 'Ethernet' } | Should Throw 'turned off'
            Mock Get-NetIPInterface { [pscustomobject]@{ Dhcp = 'Enabled' } }
            Mock Invoke-IpconfigCommand { [pscustomobject]@{ ExitCode = $null; Output = @(); TimedOut = $true } }
            { Invoke-IPv6DhcpRenewal -InterfaceName 'Ethernet' -TimeoutSeconds 5 } | Should Throw 'within 5 seconds'
            Mock Invoke-IpconfigCommand { [pscustomobject]@{ ExitCode = 1; Output = @('Windows IP Configuration', 'An error occurred while renewing interface Ethernet : no server.'); TimedOut = $false } }
            { Invoke-IPv6DhcpRenewal -InterfaceName 'Ethernet' } | Should Throw 'no server.'
        }
    }
    Context 'Renew lease in the window' {
        It 'renews DHCPv6 for an adapter with static IPv4 and an address from DHCPv6' {
            $script:runnerFamilies = @()
            Mock Invoke-GuiRunner { $script:runnerFamilies += $ArgumentList[1] }
            Mock Set-GuiStatus { }
            Mock Add-GuiActivity { }
            Mock Show-GuiMessage { 'OK' }
            (Invoke-GuiRenewLease -Row ([pscustomobject]@{ Name = 'Ethernet'; Mode = 'Static'; IPv6FromDhcp = $true })) | Should Be $true
            $script:runnerFamilies | Should Be @('IPv6')
            (Invoke-GuiRenewLease -Row ([pscustomobject]@{ Name = 'Ethernet'; Mode = 'DHCP'; IPv6FromDhcp = $true })) | Should Be $true
            $script:runnerFamilies | Should Be @('IPv6', 'IPv4', 'IPv6')
            (Invoke-GuiRenewLease -Row ([pscustomobject]@{ Name = 'Ethernet'; Mode = 'Static'; IPv6FromDhcp = $false })) | Should Be $false
            Assert-MockCalled Show-GuiMessage -Scope It -Times 1 -Exactly
        }
    }
    Context 'Window actions' {
        It 'renames an adapter and keeps the remembered adapter pointing at it' {
            Mock Get-NetAdapter { @([pscustomobject]@{ Name = 'Ethernet' }, [pscustomobject]@{ Name = 'Wi-Fi' }) }
            Mock Rename-NetAdapter { }
            Mock Get-SavedInterface { 'Ethernet' }
            Mock Save-SelectedInterface { }
            Rename-NetworkAdapterSafe -Name 'Ethernet' -NewName ' Lab '
            Assert-MockCalled Rename-NetAdapter -Times 1 -Exactly -Scope It -ParameterFilter { $Name -eq 'Ethernet' -and $NewName -eq 'Lab' }
            Assert-MockCalled Save-SelectedInterface -Times 1 -Exactly -Scope It -ParameterFilter { $InterfaceName -eq 'Lab' }
            { Rename-NetworkAdapterSafe -Name 'Ethernet' -NewName 'Wi-Fi' } | Should Throw 'already called'
            Assert-MockCalled Rename-NetAdapter -Times 1 -Exactly -Scope It
        }
        It 'hands lines to OnLines and still returns them when the work runs inline' {
            $script:GuiRunnerMode = 'Inline'
            $script:streamed = @()
            try {
                $result = Invoke-GuiRunner -ScriptBlock {
                    # Write-Host is mocked in this suite; write the host records it would write.
                    Write-Information -InformationAction Continue -MessageData (New-Object System.Management.Automation.HostInformationMessage -Property @{ Message = '[OK] one'; ForegroundColor = 'Green' })
                    Write-Information -InformationAction Continue -MessageData 'two'; 42 } -OnLines { param($Lines) $script:streamed += @($Lines) }
            } finally { $script:GuiRunnerMode = $null }
            @($script:streamed).Count | Should Be 2
            $script:streamed[0].Kind | Should Be 'Success'
            @($result.Lines).Count | Should Be 2
            @($result.Output)[0] | Should Be 42
        }
        It 'uses a spare runner instead of waiting for a busy one, which could never finish' {
            # The window asks from one thread: a busy runner belongs to an outer request that waits
            # for this one to return.
            $main = [runspacefactory]::CreateRunspace(); $main.Open()
            $other = [runspacefactory]::CreateRunspace(); $other.Open()
            $savedFlavor = $script:GuiFlavor
            $script:GuiFlavor = $null
            $script:GuiRunner = @{ Runspace = $main; Ready = $true; InUse = $true; Stopped = $false }
            $spare = @{ Runspace = $other; Ready = $true; InUse = $false; Stopped = $false }
            $script:GuiRunnerSpares = [object[]]@(, $spare)
            try {
                Invoke-GuiRunner -Background -TimeoutSeconds 5 -ScriptBlock { 'from the spare' } | Should Be 'from the spare'
                $script:GuiRunner.InUse | Should Be $true
                $spare.InUse | Should Be $false
            } finally {
                $script:GuiRunner.InUse = $false
                Stop-GuiRunner
                $script:GuiFlavor = $savedFlavor
            }
            $spare.Stopped | Should Be $true
            $script:GuiRunnerSpares | Should BeNullOrEmpty
        }
        It 'closes only over variables of its own scope (GetNewClosure copies no others)' {
            $ast = [System.Management.Automation.Language.Parser]::ParseFile((Resolve-Path $sourcePath), [ref]$null, [ref]$null)
            $closures = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.InvokeMemberExpressionAst] -and
                [string]$n.Member.Value -eq 'GetNewClosure' -and $n.Expression -is [System.Management.Automation.Language.ScriptBlockExpressionAst] }, $true)
            $automatic = @('_', 'true', 'false', 'null', 'this', 'args', 'input', 'PSItem', 'Matches', 'LASTEXITCODE', 'PSVersionTable', 'env', 'Error')
            $problems = @()
            foreach ($closure in $closures) {
                $body = $closure.Expression.ScriptBlock
                # The scope the closure is made in: the nearest enclosing script block.
                $scope = $closure.Parent
                while ($scope -and $scope -isnot [System.Management.Automation.Language.ScriptBlockAst]) { $scope = $scope.Parent }
                $known = @{}
                foreach ($assignment in $scope.FindAll({ param($n) $n -is [System.Management.Automation.Language.AssignmentStatementAst] -or $n -is [System.Management.Automation.Language.ParameterAst] -or $n -is [System.Management.Automation.Language.ForEachStatementAst] }, $true)) {
                    $owner = $assignment.Parent
                    while ($owner -and $owner -isnot [System.Management.Automation.Language.ScriptBlockAst]) { $owner = $owner.Parent }
                    $target = switch ($assignment.GetType().Name) { 'AssignmentStatementAst' { $assignment.Left } 'ParameterAst' { $assignment.Name } default { $assignment.Variable } }
                    if ($target -is [System.Management.Automation.Language.ConvertExpressionAst]) { $target = $target.Child }
                    if ($target -is [System.Management.Automation.Language.VariableExpressionAst] -and ($owner -eq $scope -or $owner -eq $body -or ($owner.Parent -and $owner.Parent.Parent -eq $scope -and $owner.Parent -is [System.Management.Automation.Language.FunctionDefinitionAst]))) {
                        $known[$target.VariablePath.UserPath] = $true
                    }
                }
                foreach ($used in $body.FindAll({ param($n) $n -is [System.Management.Automation.Language.VariableExpressionAst] }, $true)) {
                    $name = $used.VariablePath.UserPath
                    if ($used.VariablePath.IsScript -or $used.VariablePath.IsGlobal -or $used.VariablePath.DriveName -or $name -in $automatic -or $known.ContainsKey($name)) { continue }
                    $problems += "line $($used.Extent.StartLineNumber): `$$name"
                }
            }
            @($closures).Count | Should BeGreaterThan 2
            ($problems | Select-Object -Unique) -join '; ' | Should Be ''
        }
        It 'gives up on work that Windows does not answer and leaves the stuck runner behind' {
            $runspace = [runspacefactory]::CreateRunspace()
            $runspace.Open()
            $savedPath = $script:ApplicationPath
            $savedFlavor = $script:GuiFlavor
            $script:ApplicationPath = $null
            $script:GuiFlavor = $null
            $script:GuiRunner = @{ Runspace = $runspace; Ready = $true; InUse = $false }
            $started = [DateTime]::UtcNow
            try {
                { Invoke-GuiRunner -Background -TimeoutSeconds 1 -ScriptBlock { Start-Sleep -Seconds 20 } } | Should Throw 'did not answer within 1 seconds'
                ([DateTime]::UtcNow - $started).TotalSeconds | Should BeLessThan 10
                $script:GuiRunner | Should BeNullOrEmpty
                $script:GuiAbandonedRunners.Count | Should Be 1
            } finally {
                Stop-GuiRunner
                $script:ApplicationPath = $savedPath
                $script:GuiFlavor = $savedFlavor
            }
            $script:GuiAbandonedRunners | Should BeNullOrEmpty
        }
    }
}
