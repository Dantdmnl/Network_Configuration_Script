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
    'Compare-GuiAdapterRows', 'Test-GuiStaticInput', 'Get-GuiAdapterSummary', 'Get-GuiIPDialogDefaults', 'Get-FluentRequirement', 'Get-GuiHostPlan',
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
function Resolve-DnsName { [CmdletBinding()]param($Name, $Type, $Server) throw 'Unmocked DNS boundary' }
function tracert.exe { param([Parameter(ValueFromRemainingArguments)]$Arguments) }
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
            $script:replies = @('d', '1', 'n')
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
            $script:replies = @('example.test', '999', 'n')
            $null = Invoke-Traceroute
            Assert-MockCalled tracert.exe -Times 1 -Exactly -Scope It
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
            $plan = { param($Theme = 'Modern', $Fluent = $true, $Edition = 'Desktop', $Version = '5.1', $Build = 22631, $Pwsh = $pwsh, [switch]$NoSwitch)
                Get-GuiHostPlan -Theme $Theme -FluentStyle $Fluent -Edition $Edition -HostVersion $Version -WindowsBuild $Build -PowerShell7 $Pwsh -NoHostSwitch:$NoSwitch }
            (& $plan) | Should Be 'RelaunchFluent'
            (& $plan -NoSwitch) | Should Be 'Standard'
            (& $plan -Edition 'Core' -Version '7.5.0') | Should Be 'Fluent'
            (& $plan -Edition 'Core' -Version '7.4.6' -Pwsh $null) | Should Be 'RelaunchStandard'
            (& $plan -Theme 'Classic' -Edition 'Core' -Version '7.5.0') | Should Be 'RelaunchStandard'
            (& $plan -Pwsh ([pscustomobject]@{ Path = 'x'; Version = [version]'7.4.0' })) | Should Be 'Standard'
            (& $plan -Build 17134) | Should Be 'Standard'
            (& $plan -Fluent $false) | Should Be 'Standard'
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
            $view.Summary | Should Be 'Measuring...'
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
        }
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
    }
}
