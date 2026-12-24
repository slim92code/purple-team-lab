# Pre-flight for step 9: is the hardening of November still in place?
#
# It only reads. Nothing is changed, and no password, hash or key is read or printed.
#
# After the reboot, paste the whole file into an elevated Windows PowerShell window on each of the
# three Windows hosts. Each line starts with one of three words:
#
#   pass    the value is the one the matrix recorded
#   CHECK   it is not, or it could not be read: find out why before the run
#   note    the repository has nothing to compare it with, so write it down
#
# A setting that reads right is not proof that the control works. The matrix holds the proof for
# each, and only the LSASS line below reads an effect. The patch level, the update policy and
# Defender's definitions have a block of their own in the README.

& {
    $ErrorActionPreference = 'Stop'
    $me = $env:COMPUTERNAME
    $total = @{ pass = 0; CHECK = 0; note = 0 }

    function Write-Row($tag, $text) {
        $total[$tag]++
        '{0,-6} {1}' -f $tag, $text
    }

    function ConvertTo-Text($value) {
        if ($null -eq $value -or "$value" -eq '') { 'absent' } else { "$value" }
    }

    # A read that fails is a CHECK and never a pass.
    function Compare-Setting($name, $expected, [scriptblock]$read) {
        try { $text = ConvertTo-Text (& $read) }
        catch { Write-Row 'CHECK' "$name could not be read: $($_.Exception.Message)"; return }
        if ($expected -contains $text) { Write-Row 'pass' "$name = $text" }
        else { Write-Row 'CHECK' "$name = $text, expected $($expected -join ' or ')" }
    }

    function Show-Setting($name, $why, [scriptblock]$read) {
        try { $text = ConvertTo-Text (& $read) }
        catch { Write-Row 'CHECK' "$name could not be read: $($_.Exception.Message)"; return }
        Write-Row 'note' "$name = $text ($why)"
    }

    function Get-RegistryValue($path, $name) {
        if (-not (Test-Path -LiteralPath $path)) { return $null }
        (Get-ItemProperty -LiteralPath $path).$name
    }

    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $admin = ([Security.Principal.WindowsPrincipal]$identity).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    if (-not $admin) { 'CHECK  this window is not elevated: open PowerShell as administrator and paste again'; return }
    if ('HYDRA-DC', 'THEPUNISHER', 'SPIDERMAN' -notcontains $me) { "CHECK  $me is not one of the three Windows hosts"; return }

    $isDC = $me -eq 'HYDRA-DC'
    $lsa = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
    $system = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
    $logging = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell'
    "=== $me, $([DateTime]::UtcNow.ToString('yyyy-MM-dd HH:mm')) UTC ==="

    # Bundle 2: credentials
    $protected = if ($me -eq 'THEPUNISHER') { '1' } else { 'absent' }
    Compare-Setting 'RunAsPPL' $protected { Get-RegistryValue $lsa 'RunAsPPL' }
    if ($me -eq 'THEPUNISHER') {
        Compare-Setting 'LSASS came up as a protected process at this boot' 'yes' {
            $boot = (Get-CimInstance Win32_OperatingSystem).LastBootUpTime
            $last = Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-Wininit'; Id = 12 } -MaxEvents 1
            if ($last.TimeCreated -ge $boot.AddMinutes(-10)) { 'yes' } else { "no, last recorded $($last.TimeCreated)" }
        }
    }
    Compare-Setting 'WDigest UseLogonCredential' '0' { Get-RegistryValue 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' 'UseLogonCredential' }
    Compare-Setting 'LmCompatibilityLevel' '5' { Get-RegistryValue $lsa 'LmCompatibilityLevel' }
    Compare-Setting 'NoLMHash' '1' { Get-RegistryValue $lsa 'NoLMHash' }
    Compare-Setting 'RestrictAnonymousSAM' '1' { Get-RegistryValue $lsa 'RestrictAnonymousSAM' }

    # Bundle 5: Defender and logging
    Compare-Setting 'Defender real-time, behaviour, downloads, tamper protection' 'True True True True' {
        $state = Get-MpComputerStatus
        "$($state.RealTimeProtectionEnabled) $($state.BehaviorMonitorEnabled) $($state.IoavProtectionEnabled) $($state.IsTamperProtected)"
    }
    Compare-Setting 'Defender exclusions' 'none' {
        $set = Get-MpPreference
        $found = @(@($set.ExclusionPath) + @($set.ExclusionProcess) + @($set.ExclusionExtension) | Where-Object { $_ })
        if ($found.Count) { $found -join ', ' } else { 'none' }
    }
    Compare-Setting 'five attack surface reduction rules, in audit' '2 2 2 2 2' {
        @((Get-MpPreference).AttackSurfaceReductionRules_Actions | Where-Object { $null -ne $_ }) -join ' '
    }
    Compare-Setting 'PowerShell script-block logging' '1' { Get-RegistryValue "$logging\ScriptBlockLogging" 'EnableScriptBlockLogging' }
    Compare-Setting 'PowerShell module logging' '1' { Get-RegistryValue "$logging\ModuleLogging" 'EnableModuleLogging' }
    Show-Setting 'PowerShell transcription' 'absent in November, and still owed' { Get-RegistryValue "$logging\Transcription" 'EnableTranscripting' }

    # Bundle 1: audit
    $on = 'Success', 'Success and Failure'
    foreach ($category in 'Process Creation', 'Directory Service Access', 'Other Object Access Events') {
        $query = { (auditpol /get /subcategory:"$category" /r | Where-Object { $_ } | ConvertFrom-Csv).'Inclusion Setting' }
        if ($category -eq 'Process Creation') { Compare-Setting "audit $category" $on $query }
        else { Show-Setting "audit $category" 'the matrix does not record its state' $query }
    }
    Compare-Setting 'command line in process events' '1' { Get-RegistryValue "$system\Audit" 'ProcessCreationIncludeCmdLine_Enabled' }

    # Bundle 3: network
    Compare-Setting 'default inbound action, Domain Private Public' 'Block Block Block' {
        (Get-NetFirewallProfile | Sort-Object Name | ForEach-Object { "$($_.DefaultInboundAction)" }) -join ' '
    }
    Compare-Setting 'LLMNR, EnableMulticast' '0' { Get-RegistryValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient' 'EnableMulticast' }
    Compare-Setting 'NetBIOS over TCP/IP, 2 is off' '2' {
        (Get-CimInstance Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=TRUE' | ForEach-Object { $_.TcpipNetbiosOptions } | Sort-Object -Unique) -join ' '
    }
    Show-Setting 'mDNS, EnableMDNS' 'the matrix records the effect and not the value' { Get-RegistryValue 'HKLM:\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters' 'EnableMDNS' }
    Compare-Setting 'wpad in the hosts file' '255.255.255.255' {
        $lines = Get-Content -LiteralPath "$env:SystemRoot\System32\drivers\etc\hosts"
        ($lines | ForEach-Object { if ($_ -match '^\s*([\d.]+)\s.*\bwpad\b') { $Matches[1] } } | Sort-Object -Unique) -join ' '
    }
    Compare-Setting 'SMBv1' 'False' { (Get-SmbServerConfiguration).EnableSMB1Protocol }
    if ($isDC) { Compare-Setting 'SMB signing required, server side' 'True' { (Get-SmbServerConfiguration).RequireSecuritySignature } }
    else { Show-Setting 'SMB signing required, server side' 'missing before 10 November, no reading since' { (Get-SmbServerConfiguration).RequireSecuritySignature } }

    # The conditions of 4 and 6 December
    Compare-Setting 'IPv6 on the network adapters' 'off' {
        $bindings = @(Get-NetAdapterBinding -ComponentID ms_tcpip6)
        if (-not $bindings.Count) { throw 'no adapter was returned' }
        if (@($bindings | Where-Object { $_.Enabled }).Count) { 'on' } else { 'off' }
    }
    $resolvers = if ($isDC) { '127.0.0.1' } else { '192.168.182.135 8.8.8.8' }
    Compare-Setting 'DNS servers, in order' $resolvers {
        (Get-DnsClientServerAddress -AddressFamily IPv4 | ForEach-Object { $_.ServerAddresses } | Where-Object { $_ }) -join ' '
    }

    Show-Setting 'User Account Control, EnableLUA' 'v2 set it to 0 on THEPUNISHER, and nothing records it being put back' { Get-RegistryValue $system 'EnableLUA' }

    if (-not $isDC) {
        Compare-Setting 'File and Printer Sharing rules enabled for inbound' '0' {
            $rules = @(Get-NetFirewallRule -DisplayGroup 'File and Printer Sharing' | Where-Object { "$($_.Direction)" -eq 'Inbound' })
            if (-not $rules.Count) { throw 'the group was not found' }
            @($rules | Where-Object { "$($_.Enabled)" -eq 'True' }).Count
        }
        $peer = if ($me -eq 'THEPUNISHER') { 'Block-SPIDERMAN-SMB' } else { 'Block-THEPUNISHER-SMB' }
        Compare-Setting "firewall rule $peer" 'Inbound Block, enabled True' {
            $rules = @(Get-NetFirewallRule | Where-Object { $_.DisplayName -eq $peer -or $_.Name -eq $peer })
            if (-not $rules.Count) { throw 'there is no such rule' }
            ($rules | ForEach-Object { "$($_.Direction) $($_.Action), enabled $($_.Enabled)" }) -join '; '
        }
        # On 10 November THEPUNISHER's Kerberos client was set to RC4 only for a test, and nothing
        # records it being undone.
        Compare-Setting 'Kerberos client left at RC4 only' 'no' {
            if ((Get-RegistryValue "$system\Kerberos\Parameters" 'SupportedEncryptionTypes') -eq 4) { 'yes' } else { 'no' }
        }
    }

    if ($isDC) {
        # Bundle 4, and the DC's part of bundles 3 and 5
        Compare-Setting 'Kerberos policy of the DC, 24 is AES only' '24' { Get-RegistryValue "$system\Kerberos\Parameters" 'SupportedEncryptionTypes' }
        Compare-Setting 'DefaultDomainSupportedEncTypes' '24' { Get-RegistryValue 'HKLM:\SYSTEM\CurrentControlSet\Services\KDC' 'DefaultDomainSupportedEncTypes' }
        Compare-Setting 'Protected Users' 'fcastle SQLService' { (Get-ADGroupMember 'Protected Users' | ForEach-Object { $_.SamAccountName } | Sort-Object) -join ' ' }
        Compare-Setting 'MachineAccountQuota' '0' { (Get-ADObject (Get-ADDomain).DistinguishedName -Properties 'ms-DS-MachineAccountQuota').'ms-DS-MachineAccountQuota' }
        Compare-Setting 'Strong-Users, lockout threshold and minimum length' '5 14' {
            $policy = Get-ADFineGrainedPasswordPolicy -Filter "Name -eq 'Strong-Users'"
            "$($policy.LockoutThreshold) $($policy.MinPasswordLength)"
        }
        Compare-Setting 'LDAPServerIntegrity' '2' { Get-RegistryValue 'HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters' 'LDAPServerIntegrity' }
        Compare-Setting 'LdapEnforceChannelBinding' '2' { Get-RegistryValue 'HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters' 'LdapEnforceChannelBinding' }
        Compare-Setting 'Print Spooler' 'Disabled' { (Get-Service -Name Spooler).StartType }
        Show-Setting 'encryption types of krbtgt, Administrator and the computers' '24 is AES only, and krbtgt was tried at 24' {
            $accounts = Get-ADObject -LDAPFilter '(|(sAMAccountName=krbtgt)(sAMAccountName=Administrator)(objectClass=computer))' -Properties 'sAMAccountName', 'msDS-SupportedEncryptionTypes'
            ($accounts | Sort-Object { $_.sAMAccountName } | ForEach-Object { "$($_.sAMAccountName) $(ConvertTo-Text $_.'msDS-SupportedEncryptionTypes')" }) -join ', '
        }
        Show-Setting 'test account rc4test' 'made for the test of 10 November' {
            $account = Get-ADUser -Filter "SamAccountName -eq 'rc4test'"
            if ($account) { "present, enabled $($account.Enabled)" } else { 'gone' }
        }
        Show-Setting 'time source' 'Kali was listed here in early November' {
            $time = 'HKLM:\SYSTEM\CurrentControlSet\Services\W32Time\Parameters'
            "$(Get-RegistryValue $time 'Type') $(Get-RegistryValue $time 'NtpServer')"
        }
        $policies = @()
        try { $policies = @(Get-GPO -All | Sort-Object DisplayName) }
        catch { Write-Row 'CHECK' "group policies could not be read: $($_.Exception.Message)" }
        foreach ($gpo in $policies) {
            Show-Setting "group policy '$($gpo.DisplayName)'" 'where it is linked' {
                $links = @(([xml](Get-GPOReport -Guid $gpo.Id -ReportType Xml)).GPO.LinksTo | Where-Object { $_ })
                if ($links.Count) { ($links | ForEach-Object { "$($_.SOMPath), enabled $($_.Enabled)" }) -join '; ' } else { 'nowhere' }
            }
        }
    }

    "=== $me done: $($total.pass) pass, $($total.CHECK) CHECK, $($total.note) note ==="
}
