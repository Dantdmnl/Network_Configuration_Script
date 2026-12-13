#region Standard Window (Windows Forms: Modern and Classic)

# Modern uses visual styles and the Explorer look for lists; Classic keeps the flat look with grid
# lines and colored rows. Both offer the same commands as the Windows 11 style window.

function Set-ExplorerControlTheme {
    <# .SYNOPSIS
        Gives a list the native Explorer look (hover, selection, flat header) where available.
    #>
    param ([Parameter(Mandatory=$true)][System.Windows.Forms.Control]$Control)
    try {
        if (-not ('NetworkConfigUxTheme' -as [type])) {
            Add-Type -ErrorAction Stop -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
public static class NetworkConfigUxTheme {
    [DllImport("uxtheme.dll", CharSet = CharSet.Unicode)]
    public static extern int SetWindowTheme(IntPtr hWnd, string appName, string idList);
}
"@
        }
        [void][NetworkConfigUxTheme]::SetWindowTheme($Control.Handle, 'Explorer', $null)
    } catch {
        Write-LogMessage -Message "Explorer list style unavailable: $($_.Exception.Message)" -Level "DEBUG"
    }
}

function Get-WinFormsKindColor {
    <# .SYNOPSIS
        Text color for a line kind in the standard window.
    #>
    param ([string]$Kind)
    switch ($Kind) {
        'Success' { return [System.Drawing.Color]::FromArgb(0, 120, 40) }
        'Warning' { return [System.Drawing.Color]::FromArgb(150, 90, 0) }
        'Error' { return [System.Drawing.Color]::FromArgb(190, 20, 20) }
        'Heading' { return [System.Drawing.Color]::FromArgb(0, 84, 153) }
        'Muted' { return [System.Drawing.SystemColors]::GrayText }
        default { return [System.Drawing.SystemColors]::WindowText }
    }
}

function New-WinFormsDialog {
    <# .SYNOPSIS
        A fixed dialog with the standard font, centered on the main window.
    #>
    param ([string]$Title, [int]$Width = 480, [int]$Height = 400, [switch]$Resizable)
    $form = New-Object System.Windows.Forms.Form
    $form.Text = $Title
    $form.Font = $script:WinFormsFont
    $form.AutoScaleMode = [System.Windows.Forms.AutoScaleMode]::Font
    $form.ClientSize = New-Object System.Drawing.Size($Width, $Height)
    $form.StartPosition = if ($script:WinFormsMainWindow) { 'CenterParent' } else { 'CenterScreen' }
    $form.ShowInTaskbar = -not $script:WinFormsMainWindow
    $form.MinimizeBox = $false
    if ($Resizable) {
        $form.FormBorderStyle = 'Sizable'
        $form.MinimumSize = New-Object System.Drawing.Size([Math]::Min($Width, 460), [Math]::Min($Height, 320))
    } else {
        $form.FormBorderStyle = 'FixedDialog'
        $form.MaximizeBox = $false
    }
    return $form
}

function Set-WinFormsDialogFit {
    <# .SYNOPSIS
        Sizes a dialog to its stacked (docked top or bottom) content. Form.AutoSize ignores docked
        controls and shrinks the dialog to nothing, so the size is measured here instead.
    #>
    param ([Parameter(Mandatory=$true)][System.Windows.Forms.Form]$Form)
    $width = 0
    $height = 0
    foreach ($control in $Form.Controls) {
        $size = $control.GetPreferredSize([System.Drawing.Size]::Empty)
        $width = [Math]::Max($width, $size.Width)
        $height += $size.Height
    }
    $Form.ClientSize = New-Object System.Drawing.Size([Math]::Max($width, 360), [Math]::Max($height, 160))
}

function Show-WinFormsDialog {
    param ([Parameter(Mandatory=$true)][System.Windows.Forms.Form]$Form, $Owner)
    $owner = if ($Owner -is [System.Windows.Forms.Form]) { $Owner } else { $script:WinFormsMainWindow }
    if ($owner -and -not $owner.IsDisposed -and $owner.Visible) { return $Form.ShowDialog($owner) }
    return $Form.ShowDialog()
}

function New-WinFormsLabel {
    param ([string]$Text, [switch]$Muted, [switch]$Bold, [int]$Width = 0)
    $label = New-Object System.Windows.Forms.Label
    $label.Text = $Text
    $label.AutoSize = $true
    if ($Width -gt 0) { $label.MaximumSize = New-Object System.Drawing.Size($Width, 0) }
    if ($Muted) { $label.ForeColor = [System.Drawing.SystemColors]::GrayText }
    if ($Bold) { $label.Font = New-Object System.Drawing.Font($script:WinFormsFont, [System.Drawing.FontStyle]::Bold) }
    $label.Margin = New-Object System.Windows.Forms.Padding(0, 3, 0, 3)
    return $label
}

function New-WinFormsButton {
    param ([string]$Text, [int]$Width = 96)
    $button = New-Object System.Windows.Forms.Button
    $button.Text = $Text
    $button.AutoSize = $true
    $button.MinimumSize = New-Object System.Drawing.Size($Width, 28)
    $button.Margin = New-Object System.Windows.Forms.Padding(6, 0, 0, 0)
    return $button
}

function New-WinFormsButtonBar {
    <# .SYNOPSIS
        A right-aligned row of buttons for the bottom of a dialog.
    #>
    param ([System.Windows.Forms.Control[]]$Buttons)
    $bar = New-Object System.Windows.Forms.FlowLayoutPanel
    $bar.FlowDirection = 'RightToLeft'
    $bar.Dock = 'Bottom'
    $bar.AutoSize = $true
    $bar.Padding = New-Object System.Windows.Forms.Padding(12, 10, 12, 12)
    foreach ($button in $Buttons) { [void]$bar.Controls.Add($button) }
    return $bar
}

function New-WinFormsDnsPresetBox {
    <# .SYNOPSIS
        The "Fill in public DNS servers" list; choosing a service fills in both DNS server boxes.
    #>
    param ([Parameter(Mandatory=$true)]$Primary, [Parameter(Mandatory=$true)]$Secondary, [ValidateSet('IPv4', 'IPv6')][string]$Family = 'IPv4')
    $presetBox = New-Object System.Windows.Forms.ComboBox
    $presetBox.DropDownStyle = 'DropDownList'
    $presetBox.Width = 290
    foreach ($item in @(Get-GuiDnsPresetItems -Family $Family)) { [void]$presetBox.Items.Add($item) }
    $presetBox.SelectedIndex = 0
    # The handler runs after this function returned, so it finds its boxes through the sender.
    $presetBox.Tag = @{ Primary = $Primary; Secondary = $Secondary; Family = $Family }
    $presetBox.Add_SelectedIndexChanged({
        $presetSender = $args[0]
        $presetServers = Get-GuiDnsPresetServers -Index $presetSender.SelectedIndex -Family $presetSender.Tag.Family
        if (-not $presetServers) { return }
        $presetSender.Tag.Primary.Text = $presetServers[0]
        $presetSender.Tag.Secondary.Text = $presetServers[1]
    })
    return $presetBox
}

function Show-WinFormsIPDialog {
    <#
    .SYNOPSIS
        The Configure IP dialog. Returns Mode, Check and SaveProfile, or $null when cancelled.
    #>
    param ([Parameter(Mandatory=$true)]$Row, $Prefill, [object[]]$Profiles = @())
    $ipProfiles = $Profiles
    $ipRow = $Row
    $ipForm = New-WinFormsDialog -Title "IP settings for $($ipRow.Name)" -Width 560 -Height 596
    $ipErrors = New-Object System.Windows.Forms.ErrorProvider
    $ipErrors.BlinkStyle = 'NeverBlink'

    $ipLayout = New-Object System.Windows.Forms.TableLayoutPanel
    $ipLayout.ColumnCount = 2
    $ipLayout.AutoSize = $true
    $ipLayout.Dock = 'Top'
    $ipLayout.Padding = New-Object System.Windows.Forms.Padding(16, 14, 28, 4)
    [void]$ipLayout.ColumnStyles.Add((New-Object System.Windows.Forms.ColumnStyle([System.Windows.Forms.SizeType]::Absolute, 190)))
    [void]$ipLayout.ColumnStyles.Add((New-Object System.Windows.Forms.ColumnStyle([System.Windows.Forms.SizeType]::Absolute, 300)))
    $addRow = {
        param($Left, $Right)
        if ($Left) { $ipLayout.Controls.Add($Left) } else { $ipLayout.Controls.Add((New-Object System.Windows.Forms.Label)) }
        if ($Right) { $ipLayout.Controls.Add($Right) } else { $ipLayout.Controls.Add((New-Object System.Windows.Forms.Label)) }
    }
    $now = New-WinFormsLabel -Text "Now: $($ipRow.Mode), $($ipRow.AddressText)" -Muted -Width 480
    $ipLayout.Controls.Add($now)
    $ipLayout.SetColumnSpan($now, 2)
    $dhcp = New-Object System.Windows.Forms.RadioButton
    $dhcp.Text = 'Get settings automatically (DHCP)'
    $dhcp.AutoSize = $true
    $static = New-Object System.Windows.Forms.RadioButton
    $static.Text = 'Use these settings:'
    $static.AutoSize = $true
    foreach ($radio in @($dhcp, $static)) { $ipLayout.Controls.Add($radio); $ipLayout.SetColumnSpan($radio, 2) }

    $profileBox = New-Object System.Windows.Forms.ComboBox
    $profileBox.DropDownStyle = 'DropDownList'
    $profileBox.Width = 290
    if ($ipProfiles.Count) {
        [void]$profileBox.Items.Add('Choose a profile')
        foreach ($ipProfile in $ipProfiles) { [void]$profileBox.Items.Add((Get-GuiProfileLabel -IPProfile $ipProfile)) }
        $profileBox.SelectedIndex = 0
        & $addRow (New-WinFormsLabel -Text 'Fill in from a profile') $profileBox
    }
    $boxes = @{}
    $fieldLabels = [ordered]@{ IPAddress = 'IPv4 address'; SubnetMask = 'Subnet mask or prefix'; Gateway = 'Default gateway (optional)'; PrimaryDNS = 'Preferred DNS server'; SecondaryDNS = 'Alternate DNS server (optional)' }
    foreach ($field in $fieldLabels.Keys) {
        $box = New-Object System.Windows.Forms.TextBox
        $box.Width = 290
        $boxes[$field] = $box
        & $addRow (New-WinFormsLabel -Text $fieldLabels[$field]) $box
    }
    $ipDnsPreset = New-WinFormsDnsPresetBox -Primary $boxes.PrimaryDNS -Secondary $boxes.SecondaryDNS
    & $addRow (New-WinFormsLabel -Text 'Fill in public DNS servers') $ipDnsPreset
    $saveCheck = New-Object System.Windows.Forms.CheckBox
    $saveCheck.Text = 'Also save these settings as a profile'
    $saveCheck.AutoSize = $true
    $ipLayout.Controls.Add($saveCheck)
    $ipLayout.SetColumnSpan($saveCheck, 2)
    $nameBox = New-Object System.Windows.Forms.TextBox
    $nameBox.Width = 290
    $groupBox = New-Object System.Windows.Forms.TextBox
    $groupBox.Width = 290
    $nameLabel = New-WinFormsLabel -Text 'Profile name'
    $groupLabel = New-WinFormsLabel -Text 'Group (optional)'
    & $addRow $nameLabel $nameBox
    & $addRow $groupLabel $groupBox
    $note = New-WinFormsLabel -Text (Get-GuiIPDialogNote -Prefill $Prefill -Row $ipRow) -Muted -Width 480
    $note.Margin = New-Object System.Windows.Forms.Padding(0, 10, 0, 0)
    $ipLayout.Controls.Add($note)
    $ipLayout.SetColumnSpan($note, 2)

    $initial = Get-GuiIPDialogDefaults -Row $ipRow -Prefill $Prefill
    foreach ($field in $fieldLabels.Keys) { $boxes[$field].Text = [string]$initial[$field] }
    $nameBox.Text = "$($ipRow.Name) $($initial.IPAddress)".Trim()
    if ($Prefill -or $ipRow.Mode -ne 'DHCP') { $static.Checked = $true } else { $dhcp.Checked = $true }
    $syncMode = {
        $enabled = $static.Checked
        foreach ($box in $boxes.Values) { $box.Enabled = $enabled }
        $ipDnsPreset.Enabled = $enabled
        $profileBox.Enabled = $enabled
        $saveCheck.Enabled = $enabled
        $showSave = $enabled -and $saveCheck.Checked
        foreach ($control in @($nameBox, $groupBox, $nameLabel, $groupLabel)) { $control.Visible = $showSave }
    }
    $dhcp.Add_CheckedChanged($syncMode)
    $static.Add_CheckedChanged($syncMode)
    $saveCheck.Add_CheckedChanged($syncMode)
    & $syncMode
    $ipPickedProfile = @{ Profile = $null }
    $profileBox.Add_SelectedIndexChanged({
        $index = $profileBox.SelectedIndex - 1
        if ($index -lt 0) { return }
        foreach ($field in $fieldLabels.Keys) { $boxes[$field].Text = [string]$ipProfiles[$index].$field }
        # Its IPv6 part is applied after IPv4 (see Invoke-GuiConfigureAdapter).
        $ipPickedProfile.Profile = $ipProfiles[$index]
    })

    $apply = New-WinFormsButton -Text 'Apply'
    $cancel = New-WinFormsButton -Text 'Cancel'
    $cancel.DialogResult = 'Cancel'
    $ipForm.AcceptButton = $apply
    $ipForm.CancelButton = $cancel
    $script:WinFormsIPDialogResult = $null
    $apply.Add_Click({
        foreach ($box in @($boxes.Values) + @($nameBox)) { $ipErrors.SetError($box, '') }
        if ($dhcp.Checked) {
            $script:WinFormsIPDialogResult = [pscustomobject]@{ Mode = 'DHCP'; Check = $null; SaveProfile = $null }
            $ipForm.DialogResult = 'OK'
            return
        }
        $check = Test-GuiStaticInput -IPAddress $boxes.IPAddress.Text -SubnetMask $boxes.SubnetMask.Text -Gateway $boxes.Gateway.Text `
            -PrimaryDNS $boxes.PrimaryDNS.Text -SecondaryDNS $boxes.SecondaryDNS.Text
        $first = $null
        foreach ($field in $check.Errors.Keys) {
            $ipErrors.SetError($boxes[$field], $check.Errors[$field])
            if (-not $first) { $first = $boxes[$field] }
        }
        $save = $null
        if ($saveCheck.Checked) {
            if ([string]::IsNullOrWhiteSpace($nameBox.Text)) {
                $ipErrors.SetError($nameBox, 'Enter a name for the profile.')
                if (-not $first) { $first = $nameBox }
            } elseif ($check.IsValid) {
                $save = New-GuiProfileRequest -Name $nameBox.Text -Environment $groupBox.Text -InterfaceName $ipRow.Name -Values $check.Values
            }
        }
        if ($first) {
            [void]$first.Focus(); $first.SelectAll()
            if ($check.Errors.Count) { [void](Show-GuiMessage -Icon Warning -Title 'Check the settings' -Message (@($check.Errors.Values) -join "`n")) }
            return
        }
        $script:WinFormsIPDialogResult = [pscustomobject]@{ Mode = 'Static'; Check = $check; SaveProfile = $save; Profile = $ipPickedProfile.Profile }
        $ipForm.DialogResult = 'OK'
    })
    $ipv6Button = New-WinFormsButton -Text 'IPv6 settings...'
    $ipv6Button.Add_Click({
        $script:WinFormsIPDialogResult = [pscustomobject]@{ Mode = 'IPv6'; Check = $null; SaveProfile = $null }
        $ipForm.DialogResult = 'OK'
    })
    $ipForm.Controls.Add($ipLayout)
    $ipForm.Controls.Add((New-WinFormsButtonBar -Buttons @($cancel, $apply, $ipv6Button)))
    $ipForm.Add_Shown({ if ($static.Checked) { [void]$boxes.IPAddress.Focus(); $boxes.IPAddress.SelectAll() } })
    Set-WinFormsDialogFit -Form $ipForm
    try { $answer = Show-WinFormsDialog -Form $ipForm } finally { $ipErrors.Dispose(); $ipForm.Dispose() }
    if ($answer -ne 'OK') { return $null }
    return $script:WinFormsIPDialogResult
}

function Show-WinFormsIPv6Dialog {
    <#
    .SYNOPSIS
        The IPv6 settings dialog. Returns Mode (Automatic, Static or Off) and Check, or $null when
        cancelled.
    #>
    param ([Parameter(Mandatory=$true)]$Row, [Parameter(Mandatory=$true)]$Info, $Prefill)
    $v6Form = New-WinFormsDialog -Title "IPv6 settings for $($Row.Name)" -Width 560 -Height 516
    $v6Errors = New-Object System.Windows.Forms.ErrorProvider
    $v6Errors.BlinkStyle = 'NeverBlink'
    $v6Layout = New-Object System.Windows.Forms.TableLayoutPanel
    $v6Layout.ColumnCount = 2
    $v6Layout.AutoSize = $true
    $v6Layout.Dock = 'Top'
    $v6Layout.Padding = New-Object System.Windows.Forms.Padding(16, 14, 28, 4)
    [void]$v6Layout.ColumnStyles.Add((New-Object System.Windows.Forms.ColumnStyle([System.Windows.Forms.SizeType]::Absolute, 190)))
    [void]$v6Layout.ColumnStyles.Add((New-Object System.Windows.Forms.ColumnStyle([System.Windows.Forms.SizeType]::Absolute, 300)))
    $addWide = { param($Control) $v6Layout.Controls.Add($Control); $v6Layout.SetColumnSpan($Control, 2) }
    & $addWide (New-WinFormsLabel -Text (Get-GuiIPv6StateText -Info $Info) -Muted -Width 480)
    $v6Auto = New-Object System.Windows.Forms.RadioButton
    $v6Auto.Text = 'Get IPv6 settings automatically'
    $v6Static = New-Object System.Windows.Forms.RadioButton
    $v6Static.Text = 'Use these settings:'
    $v6Off = New-Object System.Windows.Forms.RadioButton
    $v6Off.Text = 'Turn IPv6 off for this adapter'
    foreach ($radio in @($v6Auto, $v6Static)) { $radio.AutoSize = $true; & $addWide $radio }
    $v6Boxes = [ordered]@{}
    $v6Labels = [ordered]@{ IPAddress = 'IPv6 address'; PrefixLength = 'Prefix length'; Gateway = 'Default gateway (optional)'; PrimaryDNS = 'Preferred DNS server (optional)'; SecondaryDNS = 'Alternate DNS server (optional)' }
    foreach ($field in $v6Labels.Keys) {
        $box = New-Object System.Windows.Forms.TextBox
        $box.Width = if ($field -eq 'PrefixLength') { 60 } else { 290 }
        $v6Boxes[$field] = $box
        $v6Layout.Controls.Add((New-WinFormsLabel -Text $v6Labels[$field]))
        $v6Layout.Controls.Add($box)
    }
    $v6DnsPreset = New-WinFormsDnsPresetBox -Primary $v6Boxes.PrimaryDNS -Secondary $v6Boxes.SecondaryDNS -Family IPv6
    $v6Layout.Controls.Add((New-WinFormsLabel -Text 'Fill in public DNS servers'))
    $v6Layout.Controls.Add($v6DnsPreset)
    $v6Off.AutoSize = $true
    & $addWide $v6Off
    $note = New-WinFormsLabel -Text ("IPv4 does not change. Static settings replace the automatic IPv6 addresses; the link-local address (fe80::) stays. A backup is made first and restored if something fails." + (Get-GuiRemoteSessionWarning)) -Muted -Width 480
    $note.Margin = New-Object System.Windows.Forms.Padding(0, 10, 0, 0)
    & $addWide $note

    $initial = Get-GuiIPv6DialogDefaults -Info $Info -Prefill $Prefill
    foreach ($field in $v6Labels.Keys) { $v6Boxes[$field].Text = [string]$initial[$field] }
    if ($initial.Mode -eq 'Static') { $v6Static.Checked = $true } else { $v6Auto.Checked = $true }
    $v6Sync = { foreach ($box in $v6Boxes.Values) { $box.Enabled = $v6Static.Checked }; $v6DnsPreset.Enabled = $v6Static.Checked }
    foreach ($radio in @($v6Auto, $v6Static, $v6Off)) { $radio.Add_CheckedChanged($v6Sync) }
    & $v6Sync

    $v6Apply = New-WinFormsButton -Text 'Apply'
    $cancel = New-WinFormsButton -Text 'Cancel'
    $cancel.DialogResult = 'Cancel'
    $v6Form.AcceptButton = $v6Apply
    $v6Form.CancelButton = $cancel
    $script:WinFormsIPv6DialogResult = $null
    $v6Apply.Add_Click({
        foreach ($box in $v6Boxes.Values) { $v6Errors.SetError($box, '') }
        if (-not $v6Static.Checked) {
            $script:WinFormsIPv6DialogResult = [pscustomobject]@{ Mode = $(if ($v6Off.Checked) { 'Off' } else { 'Automatic' }); Check = $null }
            $v6Form.DialogResult = 'OK'
            return
        }
        $check = Test-IPv6StaticInput -IPAddress $v6Boxes.IPAddress.Text -PrefixLength $v6Boxes.PrefixLength.Text -Gateway $v6Boxes.Gateway.Text `
            -PrimaryDNS $v6Boxes.PrimaryDNS.Text -SecondaryDNS $v6Boxes.SecondaryDNS.Text
        if (-not $check.IsValid) {
            $first = $null
            foreach ($field in $check.Errors.Keys) {
                $v6Errors.SetError($v6Boxes[$field], $check.Errors[$field])
                if (-not $first) { $first = $v6Boxes[$field] }
            }
            [void]$first.Focus(); $first.SelectAll()
            [void](Show-GuiMessage -Icon Warning -Title 'Check the settings' -Message (@($check.Errors.Values) -join "`n"))
            return
        }
        $script:WinFormsIPv6DialogResult = [pscustomobject]@{ Mode = 'Static'; Check = $check }
        $v6Form.DialogResult = 'OK'
    })
    $v6Form.Controls.Add($v6Layout)
    $v6Form.Controls.Add((New-WinFormsButtonBar -Buttons @($cancel, $v6Apply)))
    $v6Form.Add_Shown({ if ($v6Static.Checked) { [void]$v6Boxes.IPAddress.Focus(); $v6Boxes.IPAddress.SelectAll() } })
    Set-WinFormsDialogFit -Form $v6Form
    try { $answer = Show-WinFormsDialog -Form $v6Form } finally { $v6Errors.Dispose(); $v6Form.Dispose() }
    if ($answer -ne 'OK') { return $null }
    return $script:WinFormsIPv6DialogResult
}

function Add-WinFormsOutputLine {
    param ([System.Windows.Forms.RichTextBox]$Box, [string]$Text, [string]$Kind, [string]$Prefix = '')
    $Box.SelectionStart = $Box.TextLength
    $Box.SelectionLength = 0
    if ($Prefix) {
        $Box.SelectionColor = [System.Drawing.SystemColors]::GrayText
        $Box.AppendText($Prefix)
    }
    $Box.SelectionColor = Get-WinFormsKindColor -Kind $Kind
    $Box.AppendText($Text + [Environment]::NewLine)
    $Box.SelectionColor = $Box.ForeColor
}

function Show-WinFormsToolDialog {
    param ([Parameter(Mandatory=$true)]$Tool, $Row)
    $toolRow = $Row
    $toolDefinition = $Tool
    $form = New-WinFormsDialog -Title $toolDefinition.Title -Width 720 -Height $(if ($toolDefinition.Height) { [int]$toolDefinition.Height - 40 } else { 520 }) -Resizable
    $description = New-WinFormsLabel -Text $toolDefinition.Description -Muted -Width 680
    $description.Dock = 'Top'
    $description.Padding = New-Object System.Windows.Forms.Padding(12, 10, 12, 6)
    $inputs = New-Object System.Windows.Forms.FlowLayoutPanel
    $inputs.Dock = 'Top'
    $inputs.AutoSize = $true
    $inputs.Padding = New-Object System.Windows.Forms.Padding(10, 0, 10, 4)
    $toolControls = @{}
    $toolFirstInput = $null
    foreach ($field in $toolDefinition.Fields) {
        $default = Get-GuiToolDefault -Tool $toolDefinition -Field $field -Row $toolRow
        $panel = New-Object System.Windows.Forms.FlowLayoutPanel
        $panel.FlowDirection = 'TopDown'
        $panel.AutoSize = $true
        $panel.Margin = New-Object System.Windows.Forms.Padding(0, 0, 12, 4)
        if ($field.Kind -eq 'Check') {
            $control = New-Object System.Windows.Forms.CheckBox
            $control.Text = $field.Label
            $control.AutoSize = $true
            $control.Checked = [bool]$default
            $control.Margin = New-Object System.Windows.Forms.Padding(0, 22, 0, 0)
        } else {
            [void]$panel.Controls.Add((New-WinFormsLabel -Text $field.Label))
            if ($field.Kind -eq 'Choice') {
                $control = New-Object System.Windows.Forms.ComboBox
                $control.Width = 120
                foreach ($choice in $field.Choices) { [void]$control.Items.Add($choice) }
                $control.Text = [string]$default
            } elseif ($field.History) {
                # Typed like a text box; the list holds what was used before.
                $control = New-Object System.Windows.Forms.ComboBox
                $control.DropDownStyle = 'DropDown'
                $control.Width = 240
                foreach ($recent in @(Get-GuiToolHistory -Field $field)) { [void]$control.Items.Add($recent) }
                $control.Text = [string]$default
                if (-not $toolFirstInput) { $toolFirstInput = $control }
            } else {
                $control = New-Object System.Windows.Forms.TextBox
                $control.Width = 240
                $control.Text = [string]$default
                if (-not $toolFirstInput) { $toolFirstInput = $control }
            }
        }
        [void]$panel.Controls.Add($control)
        $toolControls[$field.Name] = $control
        [void]$inputs.Controls.Add($panel)
    }
    $toolOutput = New-Object System.Windows.Forms.RichTextBox
    $toolOutput.ReadOnly = $true
    $toolOutput.BackColor = [System.Drawing.SystemColors]::Window
    $toolOutput.Font = New-Object System.Drawing.Font('Consolas', 9.5)
    $toolOutput.WordWrap = $false
    $toolOutput.Dock = 'Fill'
    $toolOutput.Text = ''
    $outputPanel = New-Object System.Windows.Forms.Panel
    $outputPanel.Dock = 'Fill'
    $outputPanel.Padding = New-Object System.Windows.Forms.Padding(12, 4, 12, 0)
    $outputPanel.Controls.Add($toolOutput)
    $progress = New-Object System.Windows.Forms.ProgressBar
    $progress.Style = 'Marquee'
    $progress.Dock = 'Top'
    $progress.Height = 4
    $progress.Visible = $false
    $outputPanel.Controls.Add($progress)

    $run = New-WinFormsButton -Text $toolDefinition.RunText
    $toolClose = New-WinFormsButton -Text 'Close'
    $toolClose.DialogResult = 'Cancel'
    $toolCopy = New-WinFormsButton -Text 'Copy result'
    $toolCopy.Enabled = $false
    $toolSave = New-WinFormsButton -Text 'Save...'
    $toolSave.Enabled = $false
    $form.AcceptButton = $run
    $form.CancelButton = $toolClose
    $toolReadValues = {
        $values = @{}
        foreach ($field in $toolDefinition.Fields) {
            $control = $toolControls[$field.Name]
            $values[$field.Name] = if ($field.Kind -eq 'Check') { [bool]$control.Checked } else { [string]$control.Text }
        }
        $values
    }
    # Live: the tool is quick and local, so it runs here on every change.
    $toolLiveRun = {
        $result = Invoke-GuiInline -CaptureHost -ArgumentList @($toolDefinition.Id, (& $toolReadValues)) -ScriptBlock {
            param($Id, $Values) Invoke-GuiTool -Id $Id -Values $Values }
        $toolOutput.Clear()
        # Half-typed input is not a failure: its message is shown quietly.
        foreach ($line in @($result.Lines)) { Add-WinFormsOutputLine -Box $toolOutput -Text $line.Text -Kind $(if ($line.Kind -eq 'Error') { 'Muted' } else { $line.Kind }) }
        $toolCopy.Enabled = $toolOutput.TextLength -gt 0
        $toolSave.Enabled = $toolCopy.Enabled
    }
    if ($toolDefinition.Live) {
        $run.Visible = $false
        foreach ($control in $toolControls.Values) {
            if ($control -is [System.Windows.Forms.CheckBox]) { $control.Add_CheckedChanged({ & $toolLiveRun }) }
            else { $control.Add_TextChanged({ & $toolLiveRun }) }
        }
    }
    $run.Add_Click({
        if (Test-GuiBusy) { return }
        $values = & $toolReadValues
        Save-GuiToolHistory -Tool $toolDefinition -Values $values
        $toolOutput.Clear()
        $run.Enabled = $false
        $toolClose.Enabled = $false
        $progress.Visible = $true
        try {
            $interfaceName = if ($toolRow) { $toolRow.Name } else { '' }
            # Lines appear as the tool prints them.
            [void](Invoke-GuiRunner -ArgumentList @($toolDefinition.Id, $values, $interfaceName) -ScriptBlock {
                param($Id, $Values, $InterfaceName) Invoke-GuiTool -Id $Id -Values $Values -InterfaceName $InterfaceName } -OnLines {
                param($Lines)
                foreach ($line in $Lines) { Add-WinFormsOutputLine -Box $toolOutput -Text $line.Text -Kind $line.Kind }
                $toolOutput.ScrollToCaret()
            })
            if (-not $toolOutput.TextLength) { Add-WinFormsOutputLine -Box $toolOutput -Text 'No result.' -Kind 'Muted' }
        } catch {
            Add-WinFormsOutputLine -Box $toolOutput -Text "[ERROR] $($_.Exception.Message)" -Kind 'Error'
        } finally {
            $progress.Visible = $false
            $run.Enabled = $true
            $toolClose.Enabled = $true
            $toolCopy.Enabled = $true
            $toolSave.Enabled = $true
        }
    })
    $toolCopy.Add_Click({ [void](Set-GuiClipboardText -What 'Result' -Text $toolOutput.Text) })
    $toolSave.Add_Click({ [void](Save-GuiToolOutput -Tool $toolDefinition -Lines @($toolOutput.Lines)) })
    # One result, or a few: select text, then Ctrl+C or right-click.
    $outputMenu = New-Object System.Windows.Forms.ContextMenuStrip
    $outputCopy = $outputMenu.Items.Add('Copy')
    $outputCopy.ShortcutKeyDisplayString = 'Ctrl+C'
    $outputCopy.Add_Click({ if ($toolOutput.SelectionLength) { [void](Set-GuiClipboardText -What 'Selection' -Text $toolOutput.SelectedText) } })
    [void]$outputMenu.Items.Add('Copy all').Add_Click({ [void](Set-GuiClipboardText -What 'Result' -Text $toolOutput.Text) })
    $outputMenu.Add_Opening({ $outputCopy.Enabled = $toolOutput.SelectionLength -gt 0 })
    $toolOutput.ContextMenuStrip = $outputMenu
    $form.Add_FormClosing({ $closingEvent = $args[1]; if (-not $run.Enabled) { $closingEvent.Cancel = $true } })
    $bar = New-WinFormsButtonBar -Buttons @($toolClose, $run)
    $copyHost = New-Object System.Windows.Forms.FlowLayoutPanel
    $copyHost.AutoSize = $true
    $copyHost.Dock = 'Left'
    [void]$copyHost.Controls.Add($toolCopy)
    [void]$copyHost.Controls.Add($toolSave)
    $bar.Controls.Add($copyHost)
    $form.Controls.Add($outputPanel)
    $form.Controls.Add($inputs)
    $form.Controls.Add($description)
    $form.Controls.Add($bar)
    if ($toolDefinition.Live) { $form.AcceptButton = $null }
    $form.Add_Shown({
        if ($toolDefinition.Live) { & $toolLiveRun }
        if ($toolDefinition.RunOnOpen) { $run.PerformClick() }
        if ($toolFirstInput) { [void]$toolFirstInput.Focus(); $toolFirstInput.SelectAll() } else { [void]$run.Focus() }
    })
    try { [void](Show-WinFormsDialog -Form $form) } finally { $form.Dispose() }
}

function Show-WinFormsProfileEditor {
    <#
    .SYNOPSIS
        Edits a profile's name, group and settings. Returns the Save-IPProfile parameters, or $null
        when cancelled.
    #>
    param ([string]$Title, [Parameter(Mandatory=$true)][hashtable]$Values, $Owner)
    $profEdForm = New-WinFormsDialog -Title $Title -Width 540 -Height 400
    $profEdErrors = New-Object System.Windows.Forms.ErrorProvider
    $profEdErrors.BlinkStyle = 'NeverBlink'
    $profEdLayout = New-Object System.Windows.Forms.TableLayoutPanel
    $profEdLayout.ColumnCount = 2
    $profEdLayout.AutoSize = $true
    $profEdLayout.Dock = 'Top'
    $profEdLayout.Padding = New-Object System.Windows.Forms.Padding(16, 14, 28, 4)
    [void]$profEdLayout.ColumnStyles.Add((New-Object System.Windows.Forms.ColumnStyle([System.Windows.Forms.SizeType]::Absolute, 190)))
    [void]$profEdLayout.ColumnStyles.Add((New-Object System.Windows.Forms.ColumnStyle([System.Windows.Forms.SizeType]::Absolute, 300)))
    $intro = New-WinFormsLabel -Text 'Saving changes only the profile. Apply it to an adapter from the IP profiles list.' -Muted -Width 480
    $intro.Margin = New-Object System.Windows.Forms.Padding(0, 0, 0, 8)
    $profEdLayout.Controls.Add($intro)
    $profEdLayout.SetColumnSpan($intro, 2)
    $labels = [ordered]@{ ProfileName = 'Profile name'; ProfileGroup = 'Group (optional)'; IPAddress = 'IPv4 address'; SubnetMask = 'Subnet mask or prefix'
        Gateway = 'Default gateway (optional)'; PrimaryDNS = 'Preferred DNS server'; SecondaryDNS = 'Alternate DNS server (optional)'
        IPv6Address = 'IPv6 address (optional)'; IPv6PrefixLength = 'IPv6 prefix length'; IPv6Gateway = 'IPv6 gateway (optional)'
        IPv6PrimaryDNS = 'IPv6 preferred DNS (optional)'; IPv6SecondaryDNS = 'IPv6 alternate DNS (optional)' }
    $profEdBoxes = @{}
    foreach ($field in $labels.Keys) {
        if ($field -eq 'IPv6Address') {
            $v6Intro = New-WinFormsLabel -Text 'IPv6 is optional: leave the address empty to keep the adapter''s IPv6 as it is.' -Muted -Width 480
            $v6Intro.Margin = New-Object System.Windows.Forms.Padding(0, 10, 0, 4)
            $profEdLayout.Controls.Add($v6Intro)
            $profEdLayout.SetColumnSpan($v6Intro, 2)
        }
        $box = New-Object System.Windows.Forms.TextBox
        $box.Width = if ($field -eq 'IPv6PrefixLength') { 60 } else { 290 }
        $profEdBoxes[$field] = $box
        $profEdLayout.Controls.Add((New-WinFormsLabel -Text $labels[$field]))
        $profEdLayout.Controls.Add($box)
    }
    $profEdBoxes.ProfileName.Text = [string]$Values.Name
    $profEdBoxes.ProfileGroup.Text = [string]$Values.Environment
    foreach ($field in @($labels.Keys | Select-Object -Skip 2)) { $profEdBoxes[$field].Text = [string]$Values[$field] }

    $save = New-WinFormsButton -Text 'Save'
    $cancel = New-WinFormsButton -Text 'Cancel'
    $cancel.DialogResult = 'Cancel'
    $profEdForm.AcceptButton = $save
    $profEdForm.CancelButton = $cancel
    $script:WinFormsProfileEditorResult = $null
    $save.Add_Click({
        foreach ($profEdBox in $profEdBoxes.Values) { $profEdErrors.SetError($profEdBox, '') }
        $profEdCheck = Test-GuiProfileInput -Name $profEdBoxes.ProfileName.Text -Environment $profEdBoxes.ProfileGroup.Text `
            -IPAddress $profEdBoxes.IPAddress.Text -SubnetMask $profEdBoxes.SubnetMask.Text -Gateway $profEdBoxes.Gateway.Text `
            -PrimaryDNS $profEdBoxes.PrimaryDNS.Text -SecondaryDNS $profEdBoxes.SecondaryDNS.Text `
            -IPv6Address $profEdBoxes.IPv6Address.Text -IPv6PrefixLength $profEdBoxes.IPv6PrefixLength.Text -IPv6Gateway $profEdBoxes.IPv6Gateway.Text `
            -IPv6PrimaryDNS $profEdBoxes.IPv6PrimaryDNS.Text -IPv6SecondaryDNS $profEdBoxes.IPv6SecondaryDNS.Text
        if (-not $profEdCheck.IsValid) {
            $profEdFirst = $null
            foreach ($profEdField in $profEdCheck.Errors.Keys) {
                $profEdErrors.SetError($profEdBoxes[$profEdField], $profEdCheck.Errors[$profEdField])
                if (-not $profEdFirst) { $profEdFirst = $profEdBoxes[$profEdField] }
            }
            [void]$profEdFirst.Focus(); $profEdFirst.SelectAll()
            [void](Show-GuiMessage -Icon Warning -Title 'Check the profile' -Message (@($profEdCheck.Errors.Values) -join "`n"))
            return
        }
        $script:WinFormsProfileEditorResult = $profEdCheck.Request
        $profEdForm.DialogResult = 'OK'
    })
    $profEdForm.Controls.Add($profEdLayout)
    $profEdForm.Controls.Add((New-WinFormsButtonBar -Buttons @($cancel, $save)))
    $profEdForm.Add_Shown({ [void]$profEdBoxes.ProfileName.Focus(); $profEdBoxes.ProfileName.SelectAll() })
    Set-WinFormsDialogFit -Form $profEdForm
    try { $answer = Show-WinFormsDialog -Form $profEdForm -Owner $Owner } finally { $profEdErrors.Dispose(); $profEdForm.Dispose() }
    if ($answer -ne 'OK') { return $null }
    return $script:WinFormsProfileEditorResult
}

function Show-WinFormsProfilesDialog {
    <#
    .SYNOPSIS
        Lists saved IP profiles to apply, make, edit or delete. Returns the profile and the name of
        the adapter to apply it to, or $null.
    #>
    param ([object[]]$Rows = @(), $Selected, [string]$Theme)
    $profForm = New-WinFormsDialog -Title 'IP profiles' -Width 760 -Height 460 -Resizable
    $intro = New-WinFormsLabel -Text 'Saved static IPv4 settings. Choose a profile and an adapter, then Apply: the settings are shown before anything changes.' -Muted -Width 720
    $intro.Dock = 'Top'
    $intro.Padding = New-Object System.Windows.Forms.Padding(12, 10, 12, 8)
    $profList = New-Object System.Windows.Forms.ListView
    $profList.View = 'Details'
    $profList.FullRowSelect = $true
    $profList.MultiSelect = $false
    $profList.HideSelection = $false
    $profList.GridLines = ($Theme -eq 'Classic')
    $profList.Dock = 'Fill'
    foreach ($column in @(@('Group', 100), @('Name', 170), @('Address', 160), @('Gateway', 110), @('DNS', 160))) { [void]$profList.Columns.Add($column[0], $column[1]) }
    $listHost = New-Object System.Windows.Forms.Panel
    $listHost.Dock = 'Fill'
    $listHost.Padding = New-Object System.Windows.Forms.Padding(12, 0, 12, 0)
    $listHost.Controls.Add($profList)

    $adapterPanel = New-Object System.Windows.Forms.TableLayoutPanel
    $adapterPanel.ColumnCount = 2
    $adapterPanel.Dock = 'Bottom'
    $adapterPanel.AutoSize = $true
    $adapterPanel.Padding = New-Object System.Windows.Forms.Padding(12, 10, 12, 0)
    [void]$adapterPanel.ColumnStyles.Add((New-Object System.Windows.Forms.ColumnStyle([System.Windows.Forms.SizeType]::AutoSize)))
    [void]$adapterPanel.ColumnStyles.Add((New-Object System.Windows.Forms.ColumnStyle([System.Windows.Forms.SizeType]::Percent, 100)))
    $adapterLabel = New-WinFormsLabel -Text 'Apply to'
    $adapterLabel.Anchor = 'Left'
    $adapterLabel.Margin = New-Object System.Windows.Forms.Padding(0, 3, 12, 3)
    $profAdapterBox = New-Object System.Windows.Forms.ComboBox
    $profAdapterBox.DropDownStyle = 'DropDownList'
    $profAdapterBox.Dock = 'Fill'
    $adapterPanel.Controls.Add($adapterLabel)
    $adapterPanel.Controls.Add($profAdapterBox)
    $profRows = @($Rows | Where-Object { $_ })
    $profSelectedRow = $Selected
    foreach ($adapterRow in $profRows) { [void]$profAdapterBox.Items.Add((Get-GuiAdapterChoiceLabel -Row $adapterRow)) }
    if ($profRows.Count) {
        $profAdapterBox.SelectedIndex = 0
        for ($index = 0; $index -lt $profRows.Count; $index++) {
            if ($Selected -and $profRows[$index].Name -eq $Selected.Name) { $profAdapterBox.SelectedIndex = $index; break }
        }
    } else {
        $profAdapterBox.Enabled = $false
    }

    $profApply = New-WinFormsButton -Text 'Apply...'
    $profNew = New-WinFormsButton -Text 'New...'
    $profEdit = New-WinFormsButton -Text 'Edit...'
    $profDelete = New-WinFormsButton -Text 'Delete'
    $folder = New-WinFormsButton -Text 'Open folder'
    $close = New-WinFormsButton -Text 'Close'
    $close.DialogResult = 'Cancel'
    $profForm.CancelButton = $close
    $profUpdateButtons = {
        $profHas = $profList.SelectedItems.Count -gt 0
        $profApply.Enabled = $profHas -and $profAdapterBox.SelectedIndex -ge 0
        $profEdit.Enabled = $profHas
        $profDelete.Enabled = $profHas
    }
    $profReload = {
        param([string]$SelectPath)
        $profList.BeginUpdate()
        $profList.Items.Clear()
        foreach ($profEntry in @(Get-IPProfiles)) {
            $profRowItem = ConvertTo-GuiProfileRow -IPProfile $profEntry
            $profItem = New-Object System.Windows.Forms.ListViewItem($profRowItem.Environment)
            foreach ($profValue in @($profRowItem.Name, $profRowItem.AddressText, $profRowItem.Gateway, $profRowItem.DnsText)) { [void]$profItem.SubItems.Add([string]$profValue) }
            $profItem.Tag = $profRowItem
            [void]$profList.Items.Add($profItem)
            if ($SelectPath -and $profRowItem.Path -eq $SelectPath) { $profItem.Selected = $true; $profItem.Focused = $true; $profItem.EnsureVisible() }
        }
        $profList.EndUpdate()
        & $profUpdateButtons
    }
    & $profReload
    $profList.Add_SelectedIndexChanged($profUpdateButtons)
    $profAdapterBox.Add_SelectedIndexChanged($profUpdateButtons)
    $script:WinFormsProfileChoice = $null
    $profChoose = {
        if (-not $profList.SelectedItems.Count -or $profAdapterBox.SelectedIndex -lt 0) { return }
        $script:WinFormsProfileChoice = [pscustomobject]@{ Profile = $profList.SelectedItems[0].Tag.Profile; AdapterName = $profRows[$profAdapterBox.SelectedIndex].Name }
        $profForm.DialogResult = 'OK'
    }
    $profApply.Add_Click($profChoose)
    $profList.Add_ItemActivate($profChoose)
    $profCreate = {
        $profSaved = Invoke-GuiEditProfile -Row $profSelectedRow -Owner $profForm
        if ($profSaved) { & $profReload $profSaved }
    }
    $profChange = {
        if (-not $profList.SelectedItems.Count) { return }
        $profSaved = Invoke-GuiEditProfile -IPProfile $profList.SelectedItems[0].Tag.Profile -Owner $profForm
        if ($profSaved) { & $profReload $profSaved }
    }
    $profNew.Add_Click($profCreate)
    $profEdit.Add_Click($profChange)
    $profRemove = {
        if (-not $profList.SelectedItems.Count) { return }
        $profTarget = $profList.SelectedItems[0].Tag
        $answer = Show-GuiMessage -Title 'Delete profile' -Icon Warning -Buttons YesNo -DefaultButton Second -YesText 'Delete' -NoText 'Cancel' `
            -Message "Delete the profile '$($profTarget.Name)' ($($profTarget.Environment))?"
        if ($answer -ne 'Yes') { return }
        try { [void](Remove-IPProfile -Path $profTarget.Path 6>$null) } catch { [void](Show-GuiMessage -Icon Error -Title 'Profile' -Message $_.Exception.Message) }
        & $profReload
    }
    $profDelete.Add_Click($profRemove)
    $profList.Add_KeyDown({ if ($args[1].KeyCode -eq 'Delete') { $args[1].Handled = $true; & $profRemove } })
    $profOpenFolder = {
        if (-not (Test-Path -LiteralPath $script:ProfilesPath)) { New-Item -Path $script:ProfilesPath -ItemType Directory -Force | Out-Null }
        Start-Process -FilePath 'explorer.exe' -ArgumentList "`"$script:ProfilesPath`"" }
    $folder.Add_Click($profOpenFolder)
    $profTips = New-Object System.Windows.Forms.ToolTip
    $profTips.SetToolTip($profNew, 'New profile (Ctrl+N)')
    $profTips.SetToolTip($profEdit, 'Edit the profile (F2)')
    $profTips.SetToolTip($profDelete, 'Delete the profile (Delete)')
    $profTips.SetToolTip($folder, 'Open the profiles folder (Ctrl+O)')
    $profForm.KeyPreview = $true
    $profForm.Add_KeyDown({
        $profKeyEvent = $args[1]
        $profHandled = $true
        if ($profKeyEvent.Control -and $profKeyEvent.KeyCode -eq 'N') { & $profCreate }
        elseif (($profKeyEvent.KeyCode -eq 'F2' -and -not $profKeyEvent.Control) -or ($profKeyEvent.Control -and $profKeyEvent.KeyCode -eq 'E')) { & $profChange }
        elseif ($profKeyEvent.Control -and $profKeyEvent.KeyCode -eq 'O') { & $profOpenFolder }
        else { $profHandled = $false }
        if ($profHandled) { $profKeyEvent.SuppressKeyPress = $true; $profKeyEvent.Handled = $true }
    })
    $bar = New-WinFormsButtonBar -Buttons @($close, $profApply, $folder, $profDelete, $profEdit, $profNew)
    $profForm.Controls.Add($listHost)
    $profForm.Controls.Add($intro)
    $profForm.Controls.Add($adapterPanel)
    $profForm.Controls.Add($bar)
    if ($Theme -ne 'Classic') { $profForm.Add_Shown({ Set-ExplorerControlTheme -Control $profList }) }
    try { [void](Show-WinFormsDialog -Form $profForm) } finally { $profTips.Dispose(); $profForm.Dispose() }
    return $script:WinFormsProfileChoice
}

function Show-WinFormsTrafficDialog {
    <#
    .SYNOPSIS
        Traffic monitor: the download and upload speed of an adapter, live, with a graph of the
        last two minutes. The adapter can be changed in the dialog.
    #>
    param ([string]$AdapterName)
    $trafficForm = New-WinFormsDialog -Title 'Traffic monitor' -Width 680 -Height 470 -Resizable
    $trafficState = New-GuiTrafficHistory -Name $null
    $trafficDownColor = [System.Drawing.Color]::FromArgb(0, 120, 215)
    $trafficUpColor = [System.Drawing.Color]::FromArgb(218, 84, 10)
    $trafficPens = @{
        Down = New-Object System.Drawing.Pen($trafficDownColor, 2)
        Up = New-Object System.Drawing.Pen($trafficUpColor, 2)
        Grid = New-Object System.Drawing.Pen([System.Drawing.SystemColors]::ControlLight, 1)
        Fill = New-Object System.Drawing.SolidBrush([System.Drawing.Color]::FromArgb(40, $trafficDownColor))
        Text = New-Object System.Drawing.SolidBrush([System.Drawing.SystemColors]::GrayText)
    }
    $trafficPens.Down.LineJoin = 'Round'; $trafficPens.Up.LineJoin = 'Round'

    $trafficLayout = New-Object System.Windows.Forms.TableLayoutPanel
    $trafficLayout.Dock = 'Fill'
    $trafficLayout.ColumnCount = 1
    $trafficLayout.RowCount = 5
    $trafficLayout.Padding = New-Object System.Windows.Forms.Padding(12, 10, 12, 0)
    foreach ($trafficRowStyle in @('AutoSize', 'AutoSize', 'Percent', 'AutoSize', 'AutoSize')) {
        [void]$trafficLayout.RowStyles.Add($(if ($trafficRowStyle -eq 'Percent') { New-Object System.Windows.Forms.RowStyle('Percent', 100) } else { New-Object System.Windows.Forms.RowStyle('AutoSize') }))
    }

    $trafficTop = New-Object System.Windows.Forms.FlowLayoutPanel
    $trafficTop.AutoSize = $true
    $trafficTop.WrapContents = $false
    $trafficTop.Margin = New-Object System.Windows.Forms.Padding(0, 0, 0, 6)
    $trafficAdapterLabel = New-WinFormsLabel -Text 'Adapter:'
    $trafficAdapterLabel.Margin = New-Object System.Windows.Forms.Padding(0, 6, 6, 0)
    $trafficAdapterBox = New-Object System.Windows.Forms.ComboBox
    $trafficAdapterBox.DropDownStyle = 'DropDownList'
    $trafficAdapterBox.Width = 260
    $trafficAdapterBox.DisplayMember = 'Label'
    $trafficPause = New-WinFormsButton -Text 'Pause'
    $trafficPause.Margin = New-Object System.Windows.Forms.Padding(8, 0, 0, 0)
    [void]$trafficTop.Controls.AddRange(@($trafficAdapterLabel, $trafficAdapterBox, $trafficPause))

    $trafficValues = New-Object System.Windows.Forms.FlowLayoutPanel
    $trafficValues.AutoSize = $true
    $trafficValues.WrapContents = $false
    $trafficBigFont = New-Object System.Drawing.Font($script:WinFormsFont.FontFamily, [float]($script:WinFormsFont.Size * 1.8), [System.Drawing.FontStyle]::Bold)
    $trafficNewValue = {
        param($Caption, $Color)
        $panel = New-Object System.Windows.Forms.FlowLayoutPanel
        $panel.FlowDirection = 'TopDown'; $panel.AutoSize = $true; $panel.WrapContents = $false
        $panel.Margin = New-Object System.Windows.Forms.Padding(0, 0, 40, 4)
        $caption = New-WinFormsLabel -Text $Caption -Muted
        $value = New-Object System.Windows.Forms.Label
        $value.AutoSize = $true; $value.Text = '-'; $value.Font = $trafficBigFont; $value.ForeColor = $Color
        $value.MinimumSize = New-Object System.Drawing.Size(170, 0)
        [void]$panel.Controls.AddRange(@($caption, $value))
        [void]$trafficValues.Controls.Add($panel)
        return $value
    }
    $trafficDownLabel = & $trafficNewValue 'Download' $trafficDownColor
    $trafficUpLabel = & $trafficNewValue 'Upload' $trafficUpColor

    $trafficGraph = New-Object System.Windows.Forms.PictureBox
    $trafficGraph.Dock = 'Fill'
    $trafficGraph.BackColor = [System.Drawing.SystemColors]::Window
    $trafficGraph.BorderStyle = 'FixedSingle'
    $trafficGraph.MinimumSize = New-Object System.Drawing.Size(200, 120)
    $trafficSpan = New-Object System.Windows.Forms.TableLayoutPanel
    $trafficSpan.Dock = 'Fill'; $trafficSpan.AutoSize = $true; $trafficSpan.ColumnCount = 2
    [void]$trafficSpan.ColumnStyles.Add((New-Object System.Windows.Forms.ColumnStyle('Percent', 50)))
    [void]$trafficSpan.ColumnStyles.Add((New-Object System.Windows.Forms.ColumnStyle('Percent', 50)))
    $trafficSpanLeft = New-WinFormsLabel -Text '' -Muted
    $trafficSpanRight = New-WinFormsLabel -Text 'now' -Muted
    $trafficSpanRight.Anchor = 'Right'
    $trafficSpan.Controls.Add($trafficSpanLeft, 0, 0)
    $trafficSpan.Controls.Add($trafficSpanRight, 1, 0)
    $trafficSummary = New-WinFormsLabel -Text '' -Muted -Width 640
    $trafficSummary.Margin = New-Object System.Windows.Forms.Padding(0, 4, 0, 4)

    $trafficLayout.Controls.Add($trafficTop, 0, 0)
    $trafficLayout.Controls.Add($trafficValues, 0, 1)
    $trafficLayout.Controls.Add($trafficGraph, 0, 2)
    $trafficLayout.Controls.Add($trafficSpan, 0, 3)
    $trafficLayout.Controls.Add($trafficSummary, 0, 4)

    $trafficGraph.Add_Paint({
        param($paintSender, $paintArgs)
        $trafficCanvas = $paintArgs.Graphics
        $trafficCanvas.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
        $trafficWidth = [double]($paintSender.ClientSize.Width - 1); $trafficHeight = [double]($paintSender.ClientSize.Height - 1)
        if ($trafficWidth -le 0 -or $trafficHeight -le 0) { return }
        $trafficView = Get-GuiTrafficView -History $trafficState -Width $trafficWidth -Height $trafficHeight
        for ($trafficIndex = 1; $trafficIndex -le 3; $trafficIndex++) {
            $trafficY = [float][Math]::Round($trafficHeight * $trafficIndex / 4)
            $trafficCanvas.DrawLine($trafficPens.Grid, [float]0, $trafficY, [float]$trafficWidth, $trafficY)
        }
        $trafficDown = [System.Drawing.PointF[]]@($trafficView.DownPoints | ForEach-Object { New-Object System.Drawing.PointF([float]$_.X, [float]$_.Y) })
        $trafficUp = [System.Drawing.PointF[]]@($trafficView.UpPoints | ForEach-Object { New-Object System.Drawing.PointF([float]$_.X, [float]$_.Y) })
        if ($trafficDown.Count -ge 2) {
            $trafficArea = [System.Drawing.PointF[]](@($trafficDown) + @((New-Object System.Drawing.PointF($trafficDown[-1].X, [float]$trafficHeight)), (New-Object System.Drawing.PointF($trafficDown[0].X, [float]$trafficHeight))))
            $trafficCanvas.FillPolygon($trafficPens.Fill, $trafficArea)
            $trafficCanvas.DrawLines($trafficPens.Down, $trafficDown)
        }
        if ($trafficUp.Count -ge 2) { $trafficCanvas.DrawLines($trafficPens.Up, $trafficUp) }
        $trafficCanvas.DrawString($trafficView.ScaleText, $script:WinFormsFont, $trafficPens.Text, [float]4, [float]2)
    })
    $trafficShow = {
        $trafficView = Get-GuiTrafficView -History $trafficState -Width 0 -Height 0
        $trafficDownLabel.Text = $trafficView.DownText
        $trafficUpLabel.Text = $trafficView.UpText
        $trafficSpanLeft.Text = $trafficView.SpanText
        $trafficSummary.Text = $(if ($trafficState.Paused) { 'Paused. ' + $trafficView.Summary } else { $trafficView.Summary })
        $trafficGraph.Invalidate()
    }
    $trafficRead = {
        if (-not $trafficState.Name) { return }
        try {
            $trafficSample = Read-GuiTrafficCounters -Name $trafficState.Name
            if (-not $trafficSample) { $trafficState.Previous = $null; $trafficSummary.Text = "$($trafficState.Name) is no longer available."; return }
            [void](Add-GuiTrafficSample -History $trafficState -Sample $trafficSample)
            & $trafficShow
        } catch {
            Write-LogMessage -Message "Traffic monitor could not read $($trafficState.Name): $($_.Exception.Message)" -Level "DEBUG"
        }
    }

    $trafficAdapters = @(Get-GuiTrafficAdapters)
    foreach ($trafficAdapter in $trafficAdapters) { [void]$trafficAdapterBox.Items.Add($trafficAdapter) }
    $trafficStart = @($trafficAdapters | Where-Object { $_.Name -eq $AdapterName })[0]
    if (-not $trafficStart) { $trafficStart = @($trafficAdapters | Where-Object { $_.Up })[0] }
    if (-not $trafficStart) { $trafficStart = $trafficAdapters[0] }
    $trafficAdapterBox.Add_SelectedIndexChanged({
        $trafficChosen = $trafficAdapterBox.SelectedItem
        Reset-GuiTrafficHistory -History $trafficState -Name $(if ($trafficChosen) { $trafficChosen.Name } else { $null })
        & $trafficRead
        & $trafficShow
    })
    if ($trafficStart) { $trafficAdapterBox.SelectedItem = $trafficStart } else { $trafficSummary.Text = 'No network adapters found.' }

    $trafficTimer = New-Object System.Windows.Forms.Timer
    $trafficTimer.Interval = Get-GuiTrafficInterval
    $trafficTimer.Add_Tick({ if (-not $trafficState.Paused) { & $trafficRead } })
    $trafficPause.Add_Click({
        $trafficState.Paused = -not $trafficState.Paused
        $trafficPause.Text = $(if ($trafficState.Paused) { 'Resume' } else { 'Pause' })
        # Resuming starts a new measurement: the pause is not counted as a quiet period.
        if (-not $trafficState.Paused) { $trafficState.Previous = $null; & $trafficRead }
        & $trafficShow
    })
    $trafficGraph.Add_Resize({ $trafficGraph.Invalidate() })
    $trafficClose = New-WinFormsButton -Text 'Close'
    $trafficClose.DialogResult = 'Cancel'
    $trafficForm.CancelButton = $trafficClose
    $trafficForm.Controls.Add($trafficLayout)
    $trafficForm.Controls.Add((New-WinFormsButtonBar -Buttons @($trafficClose)))
    $trafficForm.Add_Shown({ $trafficTimer.Start(); & $trafficShow })
    $trafficForm.Add_FormClosed({ $trafficTimer.Stop() })
    Set-WinFormsDialogFit -Form $trafficForm
    try { [void](Show-WinFormsDialog -Form $trafficForm) }
    finally {
        $trafficTimer.Dispose()
        foreach ($trafficResource in $trafficPens.Values) { $trafficResource.Dispose() }
        $trafficBigFont.Dispose()
        $trafficForm.Dispose()
    }
}

function Show-WinFormsPreferencesDialog {
    <# .SYNOPSIS
        Preferences. Returns $true when a change needs a restart of the window.
    #>
    $prefCurrent = Get-NetworkPreferences
    $prefFluent = Get-FluentAvailability
    $prefForm = New-WinFormsDialog -Title 'Preferences' -Width 500 -Height 600
    $prefLayout = New-Object System.Windows.Forms.FlowLayoutPanel
    $prefLayout.FlowDirection = 'TopDown'
    $prefLayout.WrapContents = $false
    $prefLayout.AutoSize = $true
    $prefLayout.Dock = 'Top'
    $prefLayout.Padding = New-Object System.Windows.Forms.Padding(16, 12, 16, 4)
    $newGroup = {
        param($Title)
        $group = New-Object System.Windows.Forms.GroupBox
        $group.Text = $Title
        $group.AutoSize = $true
        $group.AutoSizeMode = 'GrowAndShrink'
        $group.MinimumSize = New-Object System.Drawing.Size(460, 0)
        $group.Padding = New-Object System.Windows.Forms.Padding(10, 6, 10, 8)
        $inner = New-Object System.Windows.Forms.FlowLayoutPanel
        $inner.FlowDirection = 'TopDown'
        $inner.WrapContents = $false
        $inner.AutoSize = $true
        $inner.Dock = 'Fill'
        $group.Controls.Add($inner)
        [void]$prefLayout.Controls.Add($group)
        return $inner
    }
    $newRadio = { param($Panel, $Text, $Checked) $radio = New-Object System.Windows.Forms.RadioButton; $radio.Text = $Text; $radio.AutoSize = $true; $radio.Checked = $Checked; [void]$Panel.Controls.Add($radio); return $radio }
    $start = & $newGroup 'When the script starts'
    $modePrompt = & $newRadio $start 'Ask whether to open the window or the console menu' ($prefCurrent.PreferredMode -eq 'Prompt')
    $modeGui = & $newRadio $start 'Open this window' ($prefCurrent.PreferredMode -eq 'GUI')
    $modeCli = & $newRadio $start 'Open the console menu' ($prefCurrent.PreferredMode -eq 'CLI')
    $look = & $newGroup 'Look'
    $modern = & $newRadio $look 'Modern' ($prefCurrent.Theme -eq 'Modern')
    $fluentCheck = New-Object System.Windows.Forms.CheckBox
    $fluentCheck.Text = 'Windows 11 style (follows light and dark mode)'
    $fluentCheck.AutoSize = $true
    $fluentCheck.Checked = $prefCurrent.FluentStyle
    $fluentCheck.Margin = New-Object System.Windows.Forms.Padding(20, 2, 0, 0)
    [void]$look.Controls.Add($fluentCheck)
    $prefFluentNote = New-WinFormsLabel -Text $prefFluent.Reason -Muted -Width 420
    $prefFluentNote.Margin = New-Object System.Windows.Forms.Padding(20, 0, 0, 4)
    [void]$look.Controls.Add($prefFluentNote)
    # Without PowerShell 7.5+ the Windows 11 style cannot run: offer to install or update it here.
    $pwshButton = New-Object System.Windows.Forms.Button
    $pwshButton.Text = $(if ($prefFluent.Action -eq 'Upgrade') { 'Update PowerShell 7...' } else { 'Install PowerShell 7...' })
    $pwshButton.AutoSize = $true
    $pwshButton.Margin = New-Object System.Windows.Forms.Padding(20, 0, 0, 6)
    $pwshButton.Visible = $prefFluent.Action -in @('Install', 'Upgrade')
    [void]$look.Controls.Add($pwshButton)
    $pwshButton.Add_Click({
        $pwshButton.Enabled = $false
        try { $ready = Invoke-PowerShell7Setup -Upgrade:($prefFluent.Action -eq 'Upgrade') }
        catch { $ready = $null; Write-LogMessage -Message "PowerShell 7 setup failed: $($_.Exception.Message)" -Level "WARN" }
        $pwshButton.Enabled = $true
        if ($ready) {
            $script:WinFormsPowerShell7Ready = $true
            $pwshButton.Visible = $false
            $prefFluentNote.Text = "PowerShell $($ready.Version) is ready. Save, and the window restarts in the Windows 11 style."
            $modern.Checked = $true
            $fluentCheck.Checked = $true
        }
    })
    $classic = & $newRadio $look 'Classic' ($prefCurrent.Theme -eq 'Classic')
    $monitor = & $newGroup 'Monitoring'
    $autoRefresh = New-Object System.Windows.Forms.CheckBox
    $autoRefresh.Text = 'Watch adapters and report changes in Activity'
    $autoRefresh.AutoSize = $true
    $autoRefresh.Checked = $prefCurrent.AutoRefresh
    [void]$monitor.Controls.Add($autoRefresh)
    $prefScreen = & $newGroup 'On screen'
    $prefHide = New-Object System.Windows.Forms.CheckBox
    $prefHide.Text = 'Hide addresses: mask IP and MAC addresses, for screen sharing'
    $prefHide.AutoSize = $true
    $prefHide.Checked = $prefCurrent.HideAddresses
    [void]$prefScreen.Controls.Add($prefHide)
    $prefHideNote = New-WinFormsLabel -Text 'Stays on until you turn it off. Copy still gives the full values. Ctrl+H switches it in the window.' -Muted -Width 420
    $prefHideNote.Margin = New-Object System.Windows.Forms.Padding(18, 0, 0, 4)
    [void]$prefScreen.Controls.Add($prefHideNote)
    $updates = & $newGroup 'Updates'
    $prefSourceLabel = New-WinFormsLabel -Text 'Update source (GitHub owner/repository)' -Width 420
    [void]$updates.Controls.Add($prefSourceLabel)
    $prefSourceRow = New-Object System.Windows.Forms.FlowLayoutPanel
    $prefSourceRow.FlowDirection = 'LeftToRight'
    $prefSourceRow.WrapContents = $false
    $prefSourceRow.AutoSize = $true
    $prefSourceRow.Margin = New-Object System.Windows.Forms.Padding(0)
    $prefSourceBox = New-Object System.Windows.Forms.TextBox
    $prefSourceBox.Width = 330
    $prefSourceBox.Text = $prefCurrent.UpdateRepository
    $prefSourceDefault = New-Object System.Windows.Forms.Button
    $prefSourceDefault.Text = 'Official'
    $prefSourceDefault.AutoSize = $true
    $prefSourceDefault.Margin = New-Object System.Windows.Forms.Padding(6, 0, 0, 0)
    [void]$prefSourceRow.Controls.Add($prefSourceBox)
    [void]$prefSourceRow.Controls.Add($prefSourceDefault)
    [void]$updates.Controls.Add($prefSourceRow)
    $prefSourceNote = New-WinFormsLabel -Text '' -Muted -Width 420
    [void]$updates.Controls.Add($prefSourceNote)
    $prefSyncSource = {
        $prefTyped = ConvertTo-NetworkScriptRepository -Text $prefSourceBox.Text
        $prefSourceNote.Text = $(if (-not $prefTyped) { 'Enter owner/repository. Only stable releases with a SHA-256 digest are installed.' }
            elseif (Test-NetworkScriptOfficialRepository -Repository $prefTyped) { 'The official repository. Only stable releases with a SHA-256 digest are installed.' }
            else { 'Not the official repository: use only a source you trust. Only stable releases with a SHA-256 digest are installed.' })
        $prefSourceDefault.Enabled = -not (Test-NetworkScriptOfficialRepository -Repository $prefTyped)
    }
    $prefSourceBox.Add_TextChanged($prefSyncSource)
    $prefSourceDefault.Add_Click({ $prefSourceBox.Text = Get-NetworkScriptDefaultRepository })
    & $prefSyncSource
    $syncFluent = { $fluentCheck.Enabled = $modern.Checked }
    $modern.Add_CheckedChanged($syncFluent)
    & $syncFluent

    $save = New-WinFormsButton -Text 'Save'
    $cancel = New-WinFormsButton -Text 'Cancel'
    $cancel.DialogResult = 'Cancel'
    $prefForm.AcceptButton = $save
    $prefForm.CancelButton = $cancel
    $script:WinFormsPreferencesRestart = $false
    $script:WinFormsPowerShell7Ready = $false
    $save.Add_Click({
        $mode = if ($modeGui.Checked) { 'GUI' } elseif ($modeCli.Checked) { 'CLI' } else { 'Prompt' }
        $theme = if ($classic.Checked) { 'Classic' } else { 'Modern' }
        $prefRepository = Resolve-GuiUpdateRepository -Text $prefSourceBox.Text -Current $prefCurrent.UpdateRepository
        if (-not $prefRepository) { [void]$prefSourceBox.Focus(); return }
        try { $script:WinFormsPreferencesRestart = Save-GuiPreferences -Changes @{ PreferredMode = $mode; Theme = $theme; FluentStyle = $fluentCheck.Checked; AutoRefresh = $autoRefresh.Checked; HideAddresses = $prefHide.Checked; UpdateRepository = $prefRepository } }
        catch { [void](Show-GuiMessage -Icon Error -Title 'Preferences' -Message "The preferences could not be saved: $($_.Exception.Message)"); return }
        # PowerShell 7 was just installed: restart to move to the Windows 11 style.
        if ($script:WinFormsPowerShell7Ready -and $modern.Checked -and $fluentCheck.Checked) { $script:WinFormsPreferencesRestart = $true }
        $prefForm.DialogResult = 'OK'
    })
    [void]$modePrompt
    $prefForm.Controls.Add($prefLayout)
    $prefForm.Controls.Add((New-WinFormsButtonBar -Buttons @($cancel, $save)))
    Set-WinFormsDialogFit -Form $prefForm
    try { [void](Show-WinFormsDialog -Form $prefForm) } finally { $prefForm.Dispose() }
    return $script:WinFormsPreferencesRestart
}

function Show-WinFormsPrivacyDialog {
    $form = New-WinFormsDialog -Title 'Privacy and data' -Width 520 -Height 400
    $layout = New-Object System.Windows.Forms.FlowLayoutPanel
    $layout.FlowDirection = 'TopDown'
    $layout.WrapContents = $false
    $layout.AutoSize = $true
    $layout.Dock = 'Top'
    $layout.Padding = New-Object System.Windows.Forms.Padding(16, 12, 16, 4)
    $privLogging = New-Object System.Windows.Forms.CheckBox
    $privLogging.Text = 'Keep a log (IP addresses are masked)'
    $privLogging.AutoSize = $true
    $privLogging.Checked = [bool]$script:LoggingConsent
    [void]$layout.Controls.Add($privLogging)
    [void]$layout.Controls.Add((New-WinFormsLabel -Text (Get-GuiPrivacySummary) -Muted -Width 480))
    $privButtons = New-Object System.Windows.Forms.FlowLayoutPanel
    $privButtons.AutoSize = $true
    $privButtons.Margin = New-Object System.Windows.Forms.Padding(0, 10, 0, 0)
    $make = { param($Text, $Action) $button = New-WinFormsButton -Text $Text; $button.Margin = New-Object System.Windows.Forms.Padding(0, 0, 6, 6); $button.Add_Click($Action); [void]$privButtons.Controls.Add($button) }
    & $make 'Open log' { Open-GuiLogFile }
    & $make 'Open data folder' { Open-GuiDataFolder }
    & $make 'Export my data...' { Invoke-GuiExportData }
    & $make 'Delete logs...' { if (Invoke-GuiDeleteLogs) { $privLogging.Checked = $false } }
    & $make 'Delete all local data...' { if (Invoke-GuiDeleteAllData) { $privLogging.Checked = $false } }
    $privButtons.MaximumSize = New-Object System.Drawing.Size(490, 0)
    [void]$layout.Controls.Add($privButtons)
    $privLogging.Add_Click({
        Set-LoggingConsent -Enabled $privLogging.Checked
        Set-GuiStatus -Message $(if ($privLogging.Checked) { 'Logging is on.' } else { 'Logging is off.' })
    })
    $close = New-WinFormsButton -Text 'Close'
    $close.DialogResult = 'Cancel'
    $form.CancelButton = $close
    $form.Controls.Add($layout)
    $form.Controls.Add((New-WinFormsButtonBar -Buttons @($close)))
    Set-WinFormsDialogFit -Form $form
    try { [void](Show-WinFormsDialog -Form $form) } finally { $form.Dispose() }
}

function Show-WinFormsInputDialog {
    <# .SYNOPSIS
        Asks for one line of text. Returns it, or $null when cancelled.
    #>
    param ([string]$Title, [string]$Prompt, [string]$Text = '', [string]$OkText = 'OK', [scriptblock]$Validate)
    $entryValidate = $Validate
    $entryForm = New-WinFormsDialog -Title $Title -Width 420 -Height 160
    $entryLayout = New-Object System.Windows.Forms.FlowLayoutPanel
    $entryLayout.FlowDirection = 'TopDown'
    $entryLayout.WrapContents = $false
    $entryLayout.AutoSize = $true
    $entryLayout.Dock = 'Top'
    $entryLayout.Padding = New-Object System.Windows.Forms.Padding(14, 12, 14, 4)
    [void]$entryLayout.Controls.Add((New-WinFormsLabel -Text $Prompt -Width 380))
    $entryBox = New-Object System.Windows.Forms.TextBox
    $entryBox.Width = 380
    $entryBox.Text = $Text
    [void]$entryLayout.Controls.Add($entryBox)
    $entryError = New-WinFormsLabel -Text '' -Width 380
    $entryError.ForeColor = Get-WinFormsKindColor -Kind 'Error'
    [void]$entryLayout.Controls.Add($entryError)
    $entryOk = New-WinFormsButton -Text $OkText
    $cancel = New-WinFormsButton -Text 'Cancel'
    $cancel.DialogResult = 'Cancel'
    $entryForm.AcceptButton = $entryOk
    $entryForm.CancelButton = $cancel
    $script:GuiInputResult = $null
    $entryCheck = {
        $problem = if ($entryValidate) { [string](& $entryValidate $entryBox.Text) } else { '' }
        $entryError.Text = $problem
        $entryOk.Enabled = -not $problem
        return (-not $problem)
    }
    $entryBox.Add_TextChanged({ [void](& $entryCheck) })
    $entryOk.Add_Click({ if (& $entryCheck) { $script:GuiInputResult = $entryBox.Text; $entryForm.DialogResult = 'OK' } })
    $entryForm.Controls.Add($entryLayout)
    $entryForm.Controls.Add((New-WinFormsButtonBar -Buttons @($cancel, $entryOk)))
    Set-WinFormsDialogFit -Form $entryForm
    $entryForm.Add_Shown({ [void]$entryBox.Focus(); $entryBox.SelectAll() })
    try { [void](Show-WinFormsDialog -Form $entryForm) } finally { $entryForm.Dispose() }
    return $script:GuiInputResult
}

function Show-WinFormsFirstRunDialog {
    <#
    .SYNOPSIS
        The first launch setup: logging, how the script starts, the look, the adapter to start with
        and a desktop shortcut. Returns $true when the choices were saved, $false when cancelled.
    #>
    Add-Type -AssemblyName System.Windows.Forms, System.Drawing
    if (-not $script:WinFormsFont) { $script:WinFormsFont = New-Object System.Drawing.Font('Segoe UI', 9) }
    $fluent = Get-FluentAvailability
    $firstForm = New-WinFormsDialog -Title 'Welcome to Network Configuration' -Width 520 -Height 560
    $firstForm.ShowInTaskbar = $true
    $firstLayout = New-Object System.Windows.Forms.FlowLayoutPanel
    $firstLayout.FlowDirection = 'TopDown'
    $firstLayout.WrapContents = $false
    $firstLayout.AutoSize = $true
    $firstLayout.Dock = 'Top'
    $firstLayout.Padding = New-Object System.Windows.Forms.Padding(16, 14, 16, 4)
    $title = New-WinFormsLabel -Text 'Welcome' -Bold
    $title.Font = New-Object System.Drawing.Font($script:WinFormsFont.FontFamily, ($script:WinFormsFont.Size + 5), [System.Drawing.FontStyle]::Bold)
    [void]$firstLayout.Controls.Add($title)
    [void]$firstLayout.Controls.Add((New-WinFormsLabel -Text 'A few choices to get started. You can change all of them later under Preferences and Privacy.' -Muted -Width 470))
    $newGroup = {
        param($Title)
        $group = New-Object System.Windows.Forms.GroupBox
        $group.Text = $Title
        $group.AutoSize = $true
        $group.AutoSizeMode = 'GrowAndShrink'
        $group.MinimumSize = New-Object System.Drawing.Size(480, 0)
        $group.Margin = New-Object System.Windows.Forms.Padding(0, 10, 0, 0)
        $group.Padding = New-Object System.Windows.Forms.Padding(10, 6, 10, 8)
        $panel = New-Object System.Windows.Forms.FlowLayoutPanel
        $panel.FlowDirection = 'TopDown'
        $panel.WrapContents = $false
        $panel.AutoSize = $true
        $panel.Dock = 'Fill'
        $group.Controls.Add($panel)
        [void]$firstLayout.Controls.Add($group)
        return $panel
    }
    $newRadio = { param($Panel, $Text, $Checked) $radio = New-Object System.Windows.Forms.RadioButton; $radio.Text = $Text; $radio.AutoSize = $true; $radio.Checked = $Checked; [void]$Panel.Controls.Add($radio); return $radio }
    $newCheck = { param($Panel, $Text, $Checked) $box = New-Object System.Windows.Forms.CheckBox; $box.Text = $Text; $box.AutoSize = $true; $box.Checked = $Checked; [void]$Panel.Controls.Add($box); return $box }

    $logging = & $newGroup 'Logging'
    $firstLogging = & $newCheck $logging 'Keep a log on this PC (IP addresses are masked)' $false
    [void]$logging.Controls.Add((New-WinFormsLabel -Text 'A log helps to find out what happened after a change. It stays on this PC. The script works the same without it.' -Muted -Width 440))
    $privacyLink = New-Object System.Windows.Forms.LinkLabel
    $privacyLink.Text = 'What is logged, and what leaves this PC?'
    $privacyLink.AutoSize = $true
    $privacyLink.Add_LinkClicked({ [void](Show-GuiMessage -Title 'Privacy and logging' -Message (Get-GuiPrivacySummary)) })
    [void]$logging.Controls.Add($privacyLink)

    $start = & $newGroup 'When the script starts'
    $firstAsk = & $newRadio $start 'Ask: GUI or CLI' $true
    $firstGui = & $newRadio $start 'Always open this window (GUI)' $false
    $firstCli = & $newRadio $start 'Always open the console menu (CLI)' $false

    $look = & $newGroup 'Look'
    $firstModern = & $newRadio $look 'Modern' $true
    $firstFluent = New-Object System.Windows.Forms.CheckBox
    $firstFluent.Text = 'Windows 11 style (follows light and dark mode)'
    $firstFluent.AutoSize = $true
    # On by default where Windows supports it: without PowerShell 7.5+ the script offers to install
    # it right after this setup, and the standard window opens when the user says no.
    $firstFluent.Checked = [bool]$fluent.Available -or $fluent.Action -in @('Install', 'Upgrade')
    $firstFluent.Margin = New-Object System.Windows.Forms.Padding(20, 2, 0, 0)
    [void]$look.Controls.Add($firstFluent)
    $firstFluentText = if ($fluent.Action -in @('Install', 'Upgrade')) { "$($fluent.Reason) Next you can $(if ($fluent.Action -eq 'Upgrade') { 'update' } else { 'install' }) it, or use the standard window." } else { $fluent.Reason }
    $fluentNote = New-WinFormsLabel -Text $firstFluentText -Muted -Width 420
    $fluentNote.Margin = New-Object System.Windows.Forms.Padding(20, 0, 0, 4)
    [void]$look.Controls.Add($fluentNote)
    $firstClassic = & $newRadio $look 'Classic' $false
    $firstModern.Add_CheckedChanged({ $firstFluent.Enabled = $firstModern.Checked })

    $adapter = & $newGroup 'Adapter to start with'
    $firstAdapters = @(Get-FirstRunAdapterChoices)
    $firstAdapter = New-Object System.Windows.Forms.ComboBox
    $firstAdapter.DropDownStyle = 'DropDownList'
    $firstAdapter.Width = 456
    foreach ($choice in $firstAdapters) { [void]$firstAdapter.Items.Add($choice.Text) }
    if ($firstAdapters.Count) { $firstAdapter.SelectedIndex = 0 }
    else { [void]$firstAdapter.Items.Add('No adapters found'); $firstAdapter.SelectedIndex = 0; $firstAdapter.Enabled = $false }
    [void]$adapter.Controls.Add($firstAdapter)

    $desktop = & $newGroup 'Desktop'
    $firstShortcut = & $newCheck $desktop 'Add a shortcut to the desktop' $false

    $go = New-WinFormsButton -Text 'Get started' -Width 112
    $cancel = New-WinFormsButton -Text 'Cancel'
    $cancel.DialogResult = 'Cancel'
    $firstForm.AcceptButton = $go
    $firstForm.CancelButton = $cancel
    $script:WinFormsFirstRunSaved = $false
    $go.Add_Click({
        $mode = if ($firstGui.Checked) { 'GUI' } elseif ($firstCli.Checked) { 'CLI' } else { 'Prompt' }
        $theme = if ($firstClassic.Checked) { 'Classic' } else { 'Modern' }
        $name = if ($firstAdapters.Count -and $firstAdapter.SelectedIndex -ge 0) { $firstAdapters[$firstAdapter.SelectedIndex].Name } else { $null }
        try {
            $notes = @(Save-FirstRunChoices -Logging $firstLogging.Checked -PreferredMode $mode -Theme $theme -FluentStyle $firstFluent.Checked `
                -InterfaceName $name -DesktopShortcut $firstShortcut.Checked)
        } catch {
            [void](Show-GuiMessage -Icon Error -Title 'Setup' -Message "The choices could not be saved: $($_.Exception.Message)")
            return
        }
        if ($notes.Count) { [void](Show-GuiMessage -Icon Warning -Title 'Setup' -Message ($notes -join "`n")) }
        $script:WinFormsFirstRunSaved = $true
        $firstForm.DialogResult = 'OK'
    })
    [void]$firstAsk
    # The choices scroll on a small screen; the buttons stay visible.
    $firstLayout.Dock = 'None'
    $firstLayout.Location = New-Object System.Drawing.Point(0, 0)
    $scroll = New-Object System.Windows.Forms.Panel
    $scroll.Dock = 'Fill'
    $scroll.AutoScroll = $true
    $scroll.Controls.Add($firstLayout)
    $bar = New-WinFormsButtonBar -Buttons @($cancel, $go)
    $firstForm.Controls.Add($scroll)
    $firstForm.Controls.Add($bar)
    $layoutSize = $firstLayout.GetPreferredSize([System.Drawing.Size]::Empty)
    $barSize = $bar.GetPreferredSize([System.Drawing.Size]::Empty)
    $workArea = [System.Windows.Forms.Screen]::PrimaryScreen.WorkingArea
    $frame = $firstForm.Height - $firstForm.ClientSize.Height
    $height = [Math]::Min($layoutSize.Height + $barSize.Height, $workArea.Height - $frame - 16)
    $width = $layoutSize.Width + $(if ($height -lt $layoutSize.Height + $barSize.Height) { [System.Windows.Forms.SystemInformation]::VerticalScrollBarWidth } else { 0 })
    $firstForm.ClientSize = New-Object System.Drawing.Size([Math]::Max($width, 360), $height)
    $firstForm.Add_Shown({ Complete-StartupSplash; [void](Set-GuiForeground -Handle $firstForm.Handle); [void]$go.Focus() })
    try { [void]$firstForm.ShowDialog() } finally { $firstForm.Dispose() }
    return [bool]$script:WinFormsFirstRunSaved
}

function Show-WinFormsShortcuts {
    <# .SYNOPSIS
        The keyboard shortcuts in a list with a column for the keys, grouped as in the Windows 11 style.
    #>
    if (-not $script:WinFormsFont) { $script:WinFormsFont = New-Object System.Drawing.Font('Segoe UI', 9) }
    $keysForm = New-WinFormsDialog -Title 'Keyboard shortcuts' -Width 460 -Height 680 -Resizable
    $keysList = New-Object System.Windows.Forms.ListView
    $keysList.View = 'Details'
    $keysList.FullRowSelect = $true
    $keysList.HeaderStyle = 'Nonclickable'
    $keysList.Dock = 'Fill'
    [void]$keysList.Columns.Add('Key', 130)
    [void]$keysList.Columns.Add('Action', 290)
    $groups = Get-GuiShortcutList
    foreach ($groupName in $groups.Keys) {
        $keysGroup = New-Object System.Windows.Forms.ListViewGroup($groupName, $groupName)
        [void]$keysList.Groups.Add($keysGroup)
        foreach ($entry in $groups[$groupName]) {
            $keysItem = New-Object System.Windows.Forms.ListViewItem([string]$entry[0], $keysGroup)
            [void]$keysItem.SubItems.Add([string]$entry[1])
            [void]$keysList.Items.Add($keysItem)
        }
    }
    $keysHost = New-Object System.Windows.Forms.Panel
    $keysHost.Dock = 'Fill'
    $keysHost.Padding = New-Object System.Windows.Forms.Padding(12, 12, 12, 0)
    $keysHost.Controls.Add($keysList)
    $keysClose = New-WinFormsButton -Text 'Close'
    $keysClose.DialogResult = 'Cancel'
    $keysForm.AcceptButton = $keysClose
    $keysForm.CancelButton = $keysClose
    $keysForm.Controls.Add($keysHost)
    $keysForm.Controls.Add((New-WinFormsButtonBar -Buttons @($keysClose)))
    $keysForm.Add_Shown({ $keysList.Columns[1].Width = [Math]::Max(200, $keysList.ClientSize.Width - $keysList.Columns[0].Width - 4); if ([System.Windows.Forms.Application]::RenderWithVisualStyles) { Set-ExplorerControlTheme -Control $keysList } })
    try { [void](Show-WinFormsDialog -Form $keysForm) } finally { $keysForm.Dispose() }
}

function Show-WinFormsGUI {
    <#
    .SYNOPSIS
        Shows the standard main window. Returns Closed, SwitchToCli or Restart.
    #>
    param ([string]$Theme = 'Modern')
    $mainTheme = $Theme
    Write-StartupStep -Text 'Building the window'
    Add-Type -AssemblyName System.Windows.Forms, System.Drawing
    $classicLook = $mainTheme -eq 'Classic'
    $script:WinFormsFont = if ($classicLook) { New-Object System.Drawing.Font('Tahoma', 8.25) } else { New-Object System.Drawing.Font('Segoe UI', 9) }
    $script:GuiExitResult = 'Closed'
    $mainPreferences = Get-NetworkPreferences
    $mainState = @{ Rows = $null; Selected = $null; Generation = 0; DetailGeneration = 0; DetailKey = ''; DetailCache = @{}; StatusSummary = 'Ready'; Rendering = $false; Details = $null; LoadError = '' }
    $script:GuiHideAddresses = [bool]$mainPreferences.HideAddresses

    $mainForm = New-Object System.Windows.Forms.Form
    $mainForm.Text = 'Network Configuration'
    $mainForm.Font = $script:WinFormsFont
    $mainForm.AutoScaleMode = [System.Windows.Forms.AutoScaleMode]::Font
    $mainForm.ClientSize = New-Object System.Drawing.Size(1080, 700)
    $mainForm.MinimumSize = New-Object System.Drawing.Size(560, 420)
    $mainForm.StartPosition = 'CenterScreen'
    $mainForm.KeyPreview = $true
    try { $mainForm.Icon = [System.Drawing.Icon]::ExtractAssociatedIcon((Join-Path $env:SystemRoot 'System32\ncpa.cpl')) } catch { Write-Verbose "No icon: $_" }
    $script:WinFormsMainWindow = $mainForm

    # ---- Menu and toolbar ------------------------------------------------------------------
    $menu = New-Object System.Windows.Forms.MenuStrip
    $addMenu = { param($Parent, $Text, $Action, $Keys, $Display)
        $item = New-Object System.Windows.Forms.ToolStripMenuItem($Text)
        if ($Action) { $item.Add_Click($Action) }
        if ($Keys) { $item.ShortcutKeys = $Keys }
        if ($Display) { $item.ShortcutKeyDisplayString = $Display }
        [void]$Parent.DropDownItems.Add($item)
        return $item }
    $fileMenu = New-Object System.Windows.Forms.ToolStripMenuItem('&File')
    $adapterMenu = New-Object System.Windows.Forms.ToolStripMenuItem('&Adapter')
    $viewMenu = New-Object System.Windows.Forms.ToolStripMenuItem('&View')
    $toolsMenu = New-Object System.Windows.Forms.ToolStripMenuItem('&Tools')
    $helpMenu = New-Object System.Windows.Forms.ToolStripMenuItem('&Help')
    [void]$menu.Items.AddRange(@($fileMenu, $adapterMenu, $viewMenu, $toolsMenu, $helpMenu))

    $toolbar = New-Object System.Windows.Forms.ToolStrip
    $toolbar.GripStyle = 'Hidden'
    $toolbar.Padding = New-Object System.Windows.Forms.Padding(6, 2, 6, 2)
    $newToolButton = { param($Text, $Tip) $button = New-Object System.Windows.Forms.ToolStripButton($Text); $button.ToolTipText = $Tip; $button.Margin = New-Object System.Windows.Forms.Padding(0, 1, 4, 2); [void]$toolbar.Items.Add($button); return $button }
    $configureButton = & $newToolButton 'Configure IP' 'Change the IPv4 settings of the selected adapter (Ctrl+E)'
    $configureButton.Font = New-Object System.Drawing.Font($script:WinFormsFont, [System.Drawing.FontStyle]::Bold)
    $dhcpButton = & $newToolButton 'Use DHCP' 'Get IPv4 settings automatically from the network (Ctrl+D)'
    $renewButton = & $newToolButton 'Renew lease' 'Ask the DHCP server for a new lease (Ctrl+R)'
    $testButton = & $newToolButton 'Test connection' 'Test the gateway, DNS and internet connection (Ctrl+T)'
    [void]$toolbar.Items.Add((New-Object System.Windows.Forms.ToolStripSeparator))
    $refreshButton = & $newToolButton 'Refresh' 'Refresh (F5)'
    $connectedOnly = New-Object System.Windows.Forms.ToolStripButton('Connected only')
    $connectedOnly.CheckOnClick = $true
    $connectedOnly.Alignment = 'Right'
    $connectedOnly.ToolTipText = 'Show only connected adapters'
    [void]$toolbar.Items.Add($connectedOnly)

    # ---- Adapter list, details and activity ----------------------------------------------
    $outer = New-Object System.Windows.Forms.SplitContainer
    $outer.Dock = 'Fill'
    $outer.Orientation = 'Horizontal'
    # A new SplitContainer is 150x100; minimum sizes larger than that throw until it has a real size.
    $outer.Size = New-Object System.Drawing.Size(1080, 640)
    $outer.Panel1MinSize = 160
    $outer.Panel2MinSize = 70
    $mainInner = New-Object System.Windows.Forms.SplitContainer
    $mainInner.Dock = 'Fill'
    $mainInner.Size = New-Object System.Drawing.Size(1080, 420)
    $mainInner.Panel1MinSize = 160
    $mainInner.Panel2MinSize = 160
    $outer.Panel1.Controls.Add($mainInner)

    $adapterList = New-Object System.Windows.Forms.ListView
    $adapterList.View = 'Details'
    $adapterList.FullRowSelect = $true
    $adapterList.MultiSelect = $false
    $adapterList.HideSelection = $false
    $adapterList.Dock = 'Fill'
    $adapterList.GridLines = $classicLook
    foreach ($column in @(@('Status', 100), @('Adapter', 150), @('IPv4', 150), @('Mode', 60))) { [void]$adapterList.Columns.Add($column[0], $column[1]) }
    $mainInner.Panel1.Controls.Add($adapterList)

    $mainDetails = New-Object System.Windows.Forms.ListView
    $mainDetails.View = 'Details'
    $mainDetails.FullRowSelect = $true
    $mainDetails.HeaderStyle = 'Nonclickable'
    $mainDetails.Dock = 'Fill'
    $mainDetails.GridLines = $classicLook
    [void]$mainDetails.Columns.Add('Setting', 180)
    [void]$mainDetails.Columns.Add('Value', 420)
    # Value fills the rest, with room for a vertical scroll bar, so no horizontal one appears.
    $mainDetails.Add_Resize({ $mainDetails.Columns[1].Width = [Math]::Max(160, $mainDetails.ClientSize.Width - $mainDetails.Columns[0].Width - [System.Windows.Forms.SystemInformation]::VerticalScrollBarWidth - 4) })
    # A note over an empty list (why it is empty), wrapped instead of cut off by a column.
    $mainNoteBounds = {
        param($List, $Label)
        $top = [int]($List.Font.Height * 1.8) + 8
        $Label.SetBounds(12, $top, [Math]::Max(60, $List.ClientSize.Width - 24), [Math]::Max(40, $List.ClientSize.Height - $top - 8))
    }
    $listNote = New-Object System.Windows.Forms.Label
    $listNote.AutoSize = $false
    $listNote.TextAlign = 'TopCenter'
    $listNote.ForeColor = [System.Drawing.SystemColors]::GrayText
    $listNote.BackColor = [System.Drawing.SystemColors]::Window
    $listNote.Visible = $false
    $adapterList.Controls.Add($listNote)
    $adapterList.Add_Resize({ & $mainNoteBounds $adapterList $listNote })
    $detailsNote = New-Object System.Windows.Forms.Label
    $detailsNote.AutoSize = $false
    $detailsNote.ForeColor = [System.Drawing.SystemColors]::GrayText
    $detailsNote.BackColor = [System.Drawing.SystemColors]::Window
    $detailsNote.Visible = $false
    $mainDetails.Controls.Add($detailsNote)
    $mainDetails.Add_Resize({ & $mainNoteBounds $mainDetails $detailsNote })
    $detailsMenu = New-Object System.Windows.Forms.ContextMenuStrip
    $copyValue = $detailsMenu.Items.Add('Copy value')
    $copyAll = $detailsMenu.Items.Add('Copy all details')
    $mainDetails.ContextMenuStrip = $detailsMenu
    $mainInner.Panel2.Controls.Add($mainDetails)

    $activityHeader = New-Object System.Windows.Forms.Panel
    $activityHeader.Dock = 'Top'
    $activityHeader.Height = 26
    $activityTitle = New-WinFormsLabel -Text 'Activity' -Bold
    $activityTitle.Location = New-Object System.Drawing.Point(4, 5)
    $clearActivity = New-Object System.Windows.Forms.LinkLabel
    $clearActivity.Text = 'Clear'
    $clearActivity.AutoSize = $true
    $clearActivity.Anchor = 'Top, Right'
    $copyActivity = New-Object System.Windows.Forms.LinkLabel
    $copyActivity.Text = 'Copy'
    $copyActivity.AutoSize = $true
    $copyActivity.Anchor = 'Top, Right'
    $activityHeader.Controls.AddRange(@($activityTitle, $clearActivity, $copyActivity))
    $activityHeader.Add_Resize({
        $clearActivity.Location = New-Object System.Drawing.Point(($activityHeader.Width - $clearActivity.Width - 8), 5)
        $copyActivity.Location = New-Object System.Drawing.Point(($clearActivity.Left - $copyActivity.Width - 12), 5)
    })
    $mainActivity = New-Object System.Windows.Forms.RichTextBox
    $mainActivity.ReadOnly = $true
    $mainActivity.BackColor = [System.Drawing.SystemColors]::Window
    $mainActivity.Font = New-Object System.Drawing.Font('Consolas', 9)
    $mainActivity.WordWrap = $false
    $mainActivity.Dock = 'Fill'
    $mainActivity.BorderStyle = if ($classicLook) { 'Fixed3D' } else { 'FixedSingle' }
    $outer.Panel2.Controls.Add($mainActivity)
    $outer.Panel2.Controls.Add($activityHeader)

    $status = New-Object System.Windows.Forms.StatusStrip
    $statusLabel = New-Object System.Windows.Forms.ToolStripStatusLabel('Ready')
    $statusLabel.Spring = $true
    $statusLabel.TextAlign = 'MiddleLeft'
    $busyBar = New-Object System.Windows.Forms.ToolStripProgressBar
    $busyBar.Style = 'Marquee'
    $busyBar.Visible = $false
    $versionLabel = New-Object System.Windows.Forms.ToolStripStatusLabel("v$script:ScriptVersion  |  PowerShell $($PSVersionTable.PSVersion.Major).$($PSVersionTable.PSVersion.Minor)")
    $versionLabel.ForeColor = [System.Drawing.SystemColors]::GrayText
    [void]$status.Items.AddRange(@($statusLabel, $busyBar, $versionLabel))

    $mainForm.Controls.Add($outer)
    $mainForm.Controls.Add($toolbar)
    $mainForm.Controls.Add($menu)
    $mainForm.Controls.Add($status)
    $mainForm.MainMenuStrip = $menu

    # ---- Activity and status sinks --------------------------------------------------------
    $mainActivityEntries = New-Object System.Collections.Generic.List[object]
    $mainRenderActivity = {
        param([object[]]$Entries, [switch]$All)
        if ($All) { $mainActivity.Clear(); $Entries = $mainActivityEntries.ToArray() }
        foreach ($entry in $Entries) {
            $raw = if ($entry.PSObject.Properties['Raw']) { $entry.Raw } else { $entry.Text }
            Add-WinFormsOutputLine -Box $mainActivity -Text (Get-GuiDisplayText -Text $raw) -Kind $entry.Kind -Prefix ("{0}  " -f $entry.Time)
        }
        $mainActivity.SelectionStart = $mainActivity.TextLength
        $mainActivity.ScrollToCaret()
    }
    $script:GuiActivitySink = {
        param($Entries)
        $mainActivityEntries.AddRange([object[]]@($Entries))
        if ($mainActivityEntries.Count -gt 2000) {
            $mainActivityEntries.RemoveRange(0, $mainActivityEntries.Count - 1000)
            & $mainRenderActivity -All
        } else {
            & $mainRenderActivity -Entries @($Entries)
        }
    }
    $mainStatusTimer = New-Object System.Windows.Forms.Timer
    $mainStatusTimer.Add_Tick({ $mainStatusTimer.Stop(); $statusLabel.Text = $mainState.StatusSummary })
    $script:GuiStatusSink = {
        param($Message, $DurationMs)
        $mainStatusTimer.Stop()
        $statusLabel.Text = $Message
        if ($DurationMs -gt 0) { $mainStatusTimer.Interval = [Math]::Max(1, $DurationMs); $mainStatusTimer.Start() }
    }

    # ---- Commands ----------------------------------------------------------------------------
    $menuItems = @{}
    $mainUpdateCommands = {
        $row = $mainState.Selected
        $busy = Test-GuiBusy
        $usable = $row -and $row.State -ne 'Disabled'
        $flags = @{
            Configure = -not $busy -and $usable
            IPv6 = -not $busy -and $usable
            Dhcp = -not $busy -and $usable -and $row.Mode -ne 'DHCP'
            Renew = -not $busy -and $usable -and ($row.Mode -eq 'DHCP' -or $row.IPv6FromDhcp) -and $row.State -eq 'Up'
            Test = -not $busy -and $row -and $row.State -eq 'Up'
            Refresh = -not $busy
            Rename = -not $busy -and [bool]$row
            Traffic = -not $busy -and [bool]$row
        }
        $configureButton.Enabled = $flags.Configure; $dhcpButton.Enabled = $flags.Dhcp; $renewButton.Enabled = $flags.Renew
        $testButton.Enabled = $flags.Test; $refreshButton.Enabled = $flags.Refresh
        foreach ($name in $flags.Keys) { if ($menuItems[$name]) { $menuItems[$name].Enabled = $flags[$name] } }
        $toolsMenu.Enabled = -not $busy
    }
    $script:GuiBusyChanged = {
        param($Busy)
        $busyBar.Visible = $Busy
        $mainForm.UseWaitCursor = $false
        & $mainUpdateCommands
    }

    $mainShowRows = {
        $rows = @($mainState.Rows | Where-Object { $_ })
        $visible = @(if ($connectedOnly.Checked) { $rows | Where-Object { $_.State -eq 'Up' -or ($mainState.Selected -and $_.Name -eq $mainState.Selected.Name) } } else { $rows })
        $mainState.Rendering = $true
        $adapterList.BeginUpdate()
        try {
            $adapterList.Items.Clear()
            foreach ($row in $visible) {
                $item = New-Object System.Windows.Forms.ListViewItem($row.StatusText)
                [void]$item.SubItems.Add($row.Name)
                [void]$item.SubItems.Add((Get-GuiDisplayText -Text $row.Summary))
                [void]$item.SubItems.Add($row.ModeText)
                $item.Tag = $row
                $item.ToolTipText = "$($row.Description)`n$($row.Kind)"
                $kind = if ($row.HasConflict) { 'Error' } elseif ($row.State -eq 'Up' -and $row.IsApipa) { 'Warning' } elseif ($row.State -eq 'Up') { 'Success' } elseif ($row.State -eq 'Disabled') { 'Muted' } else { 'Normal' }
                $item.UseItemStyleForSubItems = $classicLook
                $item.ForeColor = Get-WinFormsKindColor -Kind $kind
                if ($classicLook -and $row.State -ne 'Up') { $item.BackColor = [System.Drawing.SystemColors]::Control }
                [void]$adapterList.Items.Add($item)
                if ($mainState.Selected -and $row.Name -eq $mainState.Selected.Name) { $item.Selected = $true; $item.Focused = $true }
            }
            # Nothing to show: a note says why.
            $empty = Get-GuiEmptyListText -Rows $mainState.Rows -VisibleCount $visible.Count -LoadError $mainState.LoadError
            if ($empty) { $listNote.Text = $empty.List; & $mainNoteBounds $adapterList $listNote }
            $listNote.Visible = [bool]$empty
        } finally {
            $adapterList.EndUpdate()
            $mainState.Rendering = $false
        }
        $adapterList.ShowItemToolTips = $true
        $mainState.StatusSummary = if ($null -eq $mainState.Rows -and $mainState.LoadError) { 'Adapters not read' } else { Get-GuiAdapterSummary -Rows $rows }
        $mainForm.Text = "Network Configuration - $($mainState.StatusSummary)"
        if (-not $mainStatusTimer.Enabled -and -not (Test-GuiBusy)) { $statusLabel.Text = $mainState.StatusSummary }
    }
    $mainRenderDetails = {
        param($Data, [string]$Message)
        $previous = $mainState.Details
        $sameAdapter = $Data -and $previous -and $previous.Row.Name -eq $Data.Row.Name
        $topIndex = if ($sameAdapter -and $mainDetails.TopItem) { $mainDetails.TopItem.Index } else { 0 }
        $mainState.Details = $Data
        $mainDetails.BeginUpdate()
        try {
            $mainDetails.Items.Clear()
            $detailsNote.Visible = -not $Data
            if (-not $Data) {
                $detailsNote.Text = if ($Message) { $Message } else { 'Select an adapter to see its settings.' }
                & $mainNoteBounds $mainDetails $detailsNote
                return
            }
            $bold = New-Object System.Drawing.Font($script:WinFormsFont, [System.Drawing.FontStyle]::Bold)
            $title = New-Object System.Windows.Forms.ListViewItem($Data.Row.Name)
            [void]$title.SubItems.Add($Data.Row.Description)
            $title.Font = $bold
            [void]$mainDetails.Items.Add($title)
            foreach ($section in $Data.Sections) {
                [void]$mainDetails.Items.Add((New-Object System.Windows.Forms.ListViewItem('')))
                $header = New-Object System.Windows.Forms.ListViewItem($section.Title)
                $header.Font = $bold
                $header.ForeColor = Get-WinFormsKindColor -Kind 'Heading'
                [void]$mainDetails.Items.Add($header)
                foreach ($entry in $section.Rows) {
                    $item = New-Object System.Windows.Forms.ListViewItem("    $($entry.Label)")
                    # The full value stays in Tag, for Copy value.
                    $value = $item.SubItems.Add((Get-GuiDisplayText -Text ([string]$entry.Value)))
                    $value.Tag = [string]$entry.Value
                    $item.UseItemStyleForSubItems = $false
                    $value.ForeColor = Get-WinFormsKindColor -Kind $entry.Kind
                    [void]$mainDetails.Items.Add($item)
                }
            }
            if ($Data.Pending) {
                [void]$mainDetails.Items.Add((New-Object System.Windows.Forms.ListViewItem('')))
                $note = New-Object System.Windows.Forms.ListViewItem('Reading the lease, network and traffic details')
                $note.ForeColor = [System.Drawing.SystemColors]::GrayText
                [void]$mainDetails.Items.Add($note)
            }
            # The same adapter again (newer values): keep the scroll position.
            if ($sameAdapter -and $topIndex -gt 0 -and $topIndex -lt $mainDetails.Items.Count) { $mainDetails.TopItem = $mainDetails.Items[$topIndex] }
        } finally { $mainDetails.EndUpdate() }
    }
    # What the list already knows shows at once (or the last full details of this adapter); the
    # rest is read in the background. A newer selection skips reads that are still waiting.
    $mainLoadDetails = {
        param([switch]$Force)
        $row = $mainState.Selected
        if (-not $row) {
            $empty = Get-GuiEmptyListText -Rows $mainState.Rows -LoadError $mainState.LoadError
            & $mainRenderDetails $null $(if ($empty) { $empty.Details } else { '' })
            $mainState.DetailKey = ''
            return
        }
        $key = Get-GuiDetailKey -Row $row
        if (-not $Force -and $key -eq $mainState.DetailKey) { return }
        $mainState.DetailKey = $key
        $mainState.DetailGeneration++
        $generation = $mainState.DetailGeneration
        $cached = $mainState.DetailCache[$row.Name]
        $shown = $mainState.Details
        if ($cached -and $cached.Key -eq $key) { & $mainRenderDetails $cached.Details }
        elseif (-not ($shown -and -not $shown.Pending -and $shown.Row.Name -eq $row.Name -and (Get-GuiDetailKey -Row $shown.Row) -eq $key)) {
            & $mainRenderDetails (ConvertTo-GuiAdapterDetails -Row $row -Pending)
        }
        # GetNewClosure copies only this scope's variables, so $mainState gets a local name first;
        # without it the check saw no state and skipped every read.
        $detailState = $mainState
        $stale = { $generation -ne $detailState.DetailGeneration }.GetNewClosure()
        try {
            $data = Invoke-GuiRunner -Background -Skip $stale -ArgumentList @($row.Name, $row) -ScriptBlock {
                param($Name, $Row) Get-GuiAdapterDetails -InterfaceName $Name -Row $Row } | Select-Object -Last 1
        } catch {
            if ($generation -eq $mainState.DetailGeneration -and -not $mainForm.IsDisposed) { & $mainRenderDetails $null "The details could not be read: $($_.Exception.Message)"; $mainState.DetailKey = '' }
            return
        }
        if ($generation -ne $mainState.DetailGeneration -or -not $data -or $mainForm.IsDisposed) { return }
        $mainState.DetailCache[$row.Name] = @{ Key = $key; Details = $data }
        & $mainRenderDetails $data
    }
    $mainRefresh = {
        param([switch]$Quiet, [switch]$ForceDetails)
        # An automatic refresh is quiet: the buttons stay as they are, so nothing flickers.
        if ($Quiet -and $mainState.Refreshing) { return }
        $mainState.Generation++
        $generation = $mainState.Generation
        try {
            $mainState.Refreshing = $true
            $rows = @(Invoke-GuiRunner -Background:$Quiet -TimeoutSeconds 30 -ScriptBlock { Get-GuiAdapterSnapshot })
        } catch {
            $reason = $_.Exception.Message
            if (-not $Quiet) { Set-GuiStatus -Message "The adapters could not be read: $reason" -DurationMs 8000 }
            Write-LogMessage -Message "Adapter refresh failed: $reason" -Level "WARN"
            # Report a new failure once, not at every automatic refresh.
            if ($mainState.LoadError -ne $reason) { Add-GuiActivity -Text "[ERROR] The network adapters could not be read: $reason" -Kind 'Error' }
            $mainState.LoadError = $reason
            # Never read: the list and details say why, instead of staying empty.
            if ($null -eq $mainState.Rows -and -not $mainForm.IsDisposed) { & $mainShowRows; & $mainUpdateCommands; & $mainLoadDetails -Force }
            return
        } finally { $mainState.Refreshing = $false }
        if ($generation -ne $mainState.Generation -or $mainForm.IsDisposed) { return }
        if ($mainState.LoadError) { Add-GuiActivity -Text 'The network adapters were read again.' -Kind 'Success' }
        $mainState.LoadError = ''
        if ($null -ne $mainState.Rows) {
            foreach ($change in @(Compare-GuiAdapterRows -Previous $mainState.Rows -Current $rows)) {
                Add-GuiActivity -Text $change.Text -Kind $change.Kind
                Write-LogMessage -Message "Change detected: $($change.Text)" -Level "INFO"
            }
        }
        $mainState.Rows = $rows
        if ($mainState.Selected) {
            $match = @($rows | Where-Object { $_.Name -eq $mainState.Selected.Name })
            $mainState.Selected = if ($match.Count) { $match[0] } else { $null }
        }
        if (-not $mainState.Selected -and $rows.Count) {
            $saved = Get-SavedInterface
            $match = @($rows | Where-Object { $_.Name -eq $saved })
            $mainState.Selected = if ($match.Count) { $match[0] } else { @(@($rows | Where-Object { $_.State -eq 'Up' }) + @($rows))[0] }
        }
        & $mainShowRows
        & $mainUpdateCommands
        & $mainLoadDetails -Force:$ForceDetails
    }
    $mainAfterChange = { & $mainRefresh -ForceDetails }
    $mainRunAction = {
        param([scriptblock]$Action)
        if (Test-GuiBusy) { Set-GuiStatus -Message 'Wait until the current task finishes.'; return }
        try { & $Action }
        catch {
            Write-LogMessage -Message "Window action failed: $($_.Exception.Message)" -Level "ERROR"
            Add-GuiActivity -Text "[ERROR] $($_.Exception.Message)" -Kind 'Error'
            [void](Show-GuiMessage -Icon Error -Title 'Something went wrong' -Message $_.Exception.Message)
        }
        # The adapter disappeared before the action: show the list as it is now.
        if ($script:GuiAdapterGone -and -not $mainForm.IsDisposed) { $script:GuiAdapterGone = $false; & $mainRefresh -ForceDetails }
        if (-not $mainForm.IsDisposed) { & $mainUpdateCommands }
    }
    # An action on the selected adapter runs only while that adapter is still there.
    $mainAdapterAction = {
        param([scriptblock]$AdapterAction)
        # A name of its own: inside mainRunAction, $Action is the block below.
        $adapterWork = $AdapterAction
        & $mainRunAction { if (Test-GuiAdapterPresent -Row $mainState.Selected) { & $adapterWork } }
    }
    $doConfigure = { & $mainAdapterAction { if ($mainState.Selected) { [void](Invoke-GuiConfigureAdapter -Row $mainState.Selected); & $mainAfterChange } } }
    $doDhcp = { & $mainAdapterAction { if ($mainState.Selected -and (Invoke-GuiEnableDhcp -Row $mainState.Selected)) { & $mainAfterChange } } }
    $doIPv6 = { & $mainAdapterAction { if ($mainState.Selected) { [void](Invoke-GuiIPv6Settings -Row $mainState.Selected); & $mainAfterChange } } }
    $doRenew = { & $mainAdapterAction { if ($mainState.Selected) { [void](Invoke-GuiRenewLease -Row $mainState.Selected); & $mainAfterChange } } }
    $doTest = { & $mainAdapterAction { if ($mainState.Selected -and $mainState.Selected.State -eq 'Up') { [void](Invoke-GuiConnectivityTest -Row $mainState.Selected) } } }
    $doRefresh = { & $mainRunAction { & $mainRefresh -ForceDetails; Set-GuiStatus -Message 'Refreshed.' -DurationMs 2000 } }
    $doProfiles = { & $mainRunAction {
        if ($null -ne (Invoke-GuiProfiles -Rows $mainState.Rows -Selected $mainState.Selected -Theme $mainTheme)) { & $mainAfterChange }
    } }
    $doPreferences = { & $mainRunAction {
        if (Show-WinFormsPreferencesDialog) {
            $answer = Show-GuiMessage -Title 'Restart the window?' -Icon Question -Buttons YesNo -YesText 'Restart now' -NoText 'Later' -Message 'The new look is used after the window restarts.'
            if ($answer -eq 'Yes') { $script:GuiExitResult = 'Restart'; $mainForm.Close() }
        }
        $mainSaved = Get-NetworkPreferences
        if ($mainSaved.AutoRefresh) { $mainWatchTimer.Start() } else { $mainWatchTimer.Stop() }
        if ([bool]$mainSaved.HideAddresses -ne [bool]$script:GuiHideAddresses) { & $doToggleHide }
    } }
    $doSwitchCli = { if (-not (Test-GuiBusy)) { $script:GuiExitResult = 'SwitchToCli'; $mainForm.Close() } }
    $doRename = { & $mainAdapterAction { if ($mainState.Selected -and (Invoke-GuiRenameAdapter -Row $mainState.Selected)) { $mainState.Selected = $null; & $mainAfterChange } } }
    # Hide addresses: for screen sharing and screenshots. Copy still gives the full values.
    $doToggleHide = {
        Set-GuiHideAddresses -Hidden (-not $script:GuiHideAddresses)
        $hideItem.Checked = $script:GuiHideAddresses
        & $mainShowRows
        & $mainRenderDetails $mainState.Details
        & $mainRenderActivity -All
    }

    $configureButton.Add_Click($doConfigure)
    $dhcpButton.Add_Click($doDhcp)
    $renewButton.Add_Click($doRenew)
    $testButton.Add_Click($doTest)
    $refreshButton.Add_Click($doRefresh)
    $connectedOnly.Add_Click({ & $mainShowRows })

    [void](& $addMenu $fileMenu 'IP &profiles...' $doProfiles ([System.Windows.Forms.Keys]'Control, P'))
    [void](& $addMenu $fileMenu 'Export &adapters...' { & $mainRunAction { Invoke-GuiExportAdapters } } ([System.Windows.Forms.Keys]'Control, S'))
    [void](& $addMenu $fileMenu '&Preferences...' $doPreferences $null 'Ctrl+,')
    $shortcutItem = & $addMenu $fileMenu 'Add desktop &shortcut' { Set-GuiStatus -Message (Invoke-DesktopShortcutAction) -DurationMs 5000 }
    $fileMenu.Add_DropDownOpening({ $shortcutItem.Text = (Get-DesktopShortcutAction -State (Get-DesktopShortcutStatus)).Label })
    [void]$fileMenu.DropDownItems.Add((New-Object System.Windows.Forms.ToolStripSeparator))
    [void](& $addMenu $fileMenu 'Switch to the &console menu' $doSwitchCli ([System.Windows.Forms.Keys]'Control, L'))
    [void](& $addMenu $fileMenu 'E&xit' { $mainForm.Close() })
    $menuItems.Configure = & $addMenu $adapterMenu '&Configure IP...' $doConfigure ([System.Windows.Forms.Keys]'Control, E')
    $menuItems.IPv6 = & $addMenu $adapterMenu 'IPv&6 settings...' $doIPv6 ([System.Windows.Forms.Keys]'Control, D6') 'Ctrl+6'
    $menuItems.Dhcp = & $addMenu $adapterMenu 'Use &DHCP' $doDhcp ([System.Windows.Forms.Keys]'Control, D')
    $menuItems.Renew = & $addMenu $adapterMenu '&Renew lease' $doRenew ([System.Windows.Forms.Keys]'Control, R')
    $menuItems.Test = & $addMenu $adapterMenu '&Test connection' $doTest ([System.Windows.Forms.Keys]'Control, T')
    [void]$adapterMenu.DropDownItems.Add((New-Object System.Windows.Forms.ToolStripSeparator))
    $menuItems.Refresh = & $addMenu $adapterMenu 'Re&fresh' $doRefresh ([System.Windows.Forms.Keys]'F5')
    [void]$adapterMenu.DropDownItems.Add((New-Object System.Windows.Forms.ToolStripSeparator))
    $menuItems.Rename = & $addMenu $adapterMenu 'Re&name...' $doRename ([System.Windows.Forms.Keys]'F2')
    [void](& $addMenu $adapterMenu 'Open &Network Connections' { Open-GuiNetworkConnections })
    $hideItem = & $addMenu $viewMenu '&Hide addresses' $doToggleHide ([System.Windows.Forms.Keys]'Control, H')
    $hideItem.Checked = $script:GuiHideAddresses
    $connectedItem = & $addMenu $viewMenu '&Connected adapters only' { $connectedOnly.Checked = -not $connectedOnly.Checked; & $mainShowRows }
    $viewMenu.Add_DropDownOpening({ $connectedItem.Checked = $connectedOnly.Checked })
    $menuItems.Traffic = & $addMenu $toolsMenu '&Traffic monitor' { & $mainRunAction { if ($mainState.Selected) { Show-GuiTrafficMonitor -Row $mainState.Selected } } } ([System.Windows.Forms.Keys]'Control, M')
    [void]$toolsMenu.DropDownItems.Add((New-Object System.Windows.Forms.ToolStripSeparator))
    foreach ($tool in @(Get-GuiToolDefinitions)) {
        $item = & $addMenu $toolsMenu (Get-GuiToolMenuText -Tool $tool) $null
        $item.Tag = $tool
        $item.Add_Click({ param($itemSender) $chosen = $itemSender.Tag; & $mainRunAction {
            if ($chosen.Direct) { Invoke-GuiDirectTool -Tool $chosen -Row $mainState.Selected } else { Show-WinFormsToolDialog -Tool $chosen -Row $mainState.Selected } } })
    }
    [void](& $addMenu $helpMenu '&Documentation' { Show-GuiDocumentation })
    [void](& $addMenu $helpMenu '&Keyboard shortcuts' { Show-WinFormsShortcuts } ([System.Windows.Forms.Keys]'F1'))
    [void](& $addMenu $helpMenu '&Privacy and data...' { & $mainRunAction { Show-WinFormsPrivacyDialog } })
    [void](& $addMenu $helpMenu 'Check for &updates' { & $mainRunAction { if ((Invoke-GuiCheckUpdates) -eq 'Restart') { $script:GuiExitResult = 'Restart'; $mainForm.Close() } } })
    [void]$helpMenu.DropDownItems.Add((New-Object System.Windows.Forms.ToolStripSeparator))
    [void](& $addMenu $helpMenu '&About' { Show-GuiAbout })

    $mainForm.Add_KeyDown({
        $keyEvent = $args[1]
        if ($keyEvent.Control -and $keyEvent.KeyCode -eq 'Oemcomma') { $keyEvent.SuppressKeyPress = $true; & $doPreferences }
        elseif ($keyEvent.Control -and $keyEvent.Shift -and $keyEvent.KeyCode -eq 'C') {
            $keyEvent.SuppressKeyPress = $true
            if ($mainState.Selected -and @($mainState.Selected.Addresses).Count) { [void](Set-GuiClipboardText -What 'IPv4 address' -Text (Get-GuiAdapterCopyText -Row $mainState.Selected -What IPv4)) }
        }
        elseif ($keyEvent.Control -and -not $keyEvent.Shift -and ($keyEvent.KeyCode -eq 'K') -and $toolsMenu.Enabled) { $keyEvent.SuppressKeyPress = $true; $toolsMenu.ShowDropDown() }
    })
    $adapterList.Add_SelectedIndexChanged({
        if ($mainState.Rendering) { return }
        if (-not $adapterList.SelectedItems.Count) {
            # Clicking empty space clears the selection, but commands still act on the current
            # adapter, so select it again once the click is handled.
            if ($mainState.Selected) {
                $adapterList.BeginInvoke([Action]{
                    if ($adapterList.SelectedItems.Count -or -not $mainState.Selected) { return }
                    foreach ($listItem in $adapterList.Items) { if ($listItem.Tag.Name -eq $mainState.Selected.Name) { $listItem.Selected = $true; $listItem.Focused = $true; break } }
                }) | Out-Null
            }
            return
        }
        $row = $adapterList.SelectedItems[0].Tag
        if (-not $row) { return }
        if ($mainState.Selected -and $row.Name -eq $mainState.Selected.Name) { return }
        $mainState.Selected = $row
        try { Save-SelectedInterface -InterfaceName $row.Name } catch { Write-LogMessage -Message "Could not remember the adapter: $($_.Exception.Message)" -Level "DEBUG" }
        & $mainUpdateCommands
        & $mainLoadDetails
    })
    $adapterList.Add_DoubleClick($doConfigure)
    $mainFullValue = { param($SubItem) if ($null -ne $SubItem.Tag) { [string]$SubItem.Tag } else { $SubItem.Text } }
    $copyValue.Add_Click({ if ($mainDetails.SelectedItems.Count) { $item = $mainDetails.SelectedItems[0]; $text = if ($item.SubItems.Count -gt 1) { & $mainFullValue $item.SubItems[1] } else { $item.Text }; [void](Set-GuiClipboardText -What 'Value' -Text $text) } })
    $copyAll.Add_Click({
        $text = @($mainDetails.Items | ForEach-Object { if ($_.SubItems.Count -gt 1) { "$($_.Text.Trim()): $(& $mainFullValue $_.SubItems[1])" } else { $_.Text } }) -join [Environment]::NewLine
        if ($text.Trim()) { [void](Set-GuiClipboardText -What 'Details' -Text $text) }
    })
    $detailsMenu.Add_Opening({ $copyValue.Enabled = $mainDetails.SelectedItems.Count -gt 0 -and $mainDetails.SelectedItems[0].SubItems.Count -gt 1 })

    # Activity: copy the selected lines (or the line with the cursor) with full addresses, or all.
    $mainClearActivity = { $mainActivityEntries.Clear(); $mainActivity.Clear() }
    $mainCopyActivityAll = { if ($mainActivityEntries.Count) { [void](Set-GuiClipboardText -What 'Activity' -Text (@($mainActivityEntries | ForEach-Object { "$($_.Time)  $($_.Raw)" }) -join [Environment]::NewLine)) } }
    $mainCopyActivityLines = {
        if (-not $mainActivityEntries.Count) { return }
        $first = $mainActivity.GetLineFromCharIndex($mainActivity.SelectionStart)
        $last = $mainActivity.GetLineFromCharIndex($mainActivity.SelectionStart + [Math]::Max(0, $mainActivity.SelectionLength - 1))
        $first = [Math]::Min($first, $mainActivityEntries.Count - 1); $last = [Math]::Min([Math]::Max($first, $last), $mainActivityEntries.Count - 1)
        $chosen = @($mainActivityEntries.GetRange($first, $last - $first + 1))
        [void](Set-GuiClipboardText -What $(if ($chosen.Count -eq 1) { 'Line' } else { 'Lines' }) -Text (@($chosen | ForEach-Object { "$($_.Time)  $($_.Raw)" }) -join [Environment]::NewLine))
    }
    $clearActivity.Add_LinkClicked($mainClearActivity)
    $copyActivity.Add_LinkClicked($mainCopyActivityAll)
    $activityMenu = New-Object System.Windows.Forms.ContextMenuStrip
    $activityCopy = $activityMenu.Items.Add('Copy line')
    $activityCopy.ShortcutKeyDisplayString = 'Ctrl+C'
    $activityCopy.Add_Click($mainCopyActivityLines)
    [void]$activityMenu.Items.Add('Copy all').Add_Click($mainCopyActivityAll)
    [void]$activityMenu.Items.Add((New-Object System.Windows.Forms.ToolStripSeparator))
    [void]$activityMenu.Items.Add('Clear').Add_Click($mainClearActivity)
    $activityMenu.Add_Opening({ $activityCopy.Text = $(if ($mainActivity.SelectionLength -gt 0 -and $mainActivity.SelectedText.Contains("`n")) { 'Copy lines' } else { 'Copy line' }) })
    $mainActivity.ContextMenuStrip = $activityMenu
    $mainActivity.Add_KeyDown({
        $keyEvent = $args[1]
        if ($keyEvent.Control -and $keyEvent.KeyCode -eq 'C') { $keyEvent.SuppressKeyPress = $true; & $mainCopyActivityLines }
    })

    # Adapter list: the commands, rename and copy for the adapter that was right-clicked.
    $adapterContext = New-Object System.Windows.Forms.ContextMenuStrip
    $newContextItem = { param($Text, $Action, $Keys) $entry = New-Object System.Windows.Forms.ToolStripMenuItem($Text); if ($Action) { $entry.Add_Click($Action) }; if ($Keys) { $entry.ShortcutKeyDisplayString = $Keys }; [void]$adapterContext.Items.Add($entry); return $entry }
    $contextItems = @{}
    $contextItems.Configure = & $newContextItem 'Configure IP...' $doConfigure 'Ctrl+E'
    $contextItems.IPv6 = & $newContextItem 'IPv6 settings...' $doIPv6 'Ctrl+6'
    $contextItems.Dhcp = & $newContextItem 'Use DHCP' $doDhcp 'Ctrl+D'
    $contextItems.Renew = & $newContextItem 'Renew lease' $doRenew 'Ctrl+R'
    $contextItems.Test = & $newContextItem 'Test connection' $doTest 'Ctrl+T'
    $contextItems.Traffic = & $newContextItem 'Traffic monitor' { & $mainRunAction { Show-GuiTrafficMonitor -Row $mainState.Selected } } 'Ctrl+M'
    [void]$adapterContext.Items.Add((New-Object System.Windows.Forms.ToolStripSeparator))
    $contextItems.Rename = & $newContextItem 'Rename...' $doRename 'F2'
    [void]$adapterContext.Items.Add((New-Object System.Windows.Forms.ToolStripSeparator))
    $contextItems.CopyIp = & $newContextItem 'Copy IPv4 address' $null 'Ctrl+Shift+C'
    $contextItems.CopyIp.Add_Click({ if ($mainState.Selected) { [void](Set-GuiClipboardText -What 'IPv4 address' -Text (Get-GuiAdapterCopyText -Row $mainState.Selected -What IPv4)) } })
    $contextItems.CopyIPv6 = & $newContextItem 'Copy IPv6 address' { if ($mainState.Selected) { [void](Set-GuiClipboardText -What 'IPv6 address' -Text (Get-GuiAdapterCopyText -Row $mainState.Selected -What IPv6)) } }
    $contextItems.CopyMac = & $newContextItem 'Copy MAC address' { if ($mainState.Selected) { [void](Set-GuiClipboardText -What 'MAC address' -Text (Get-GuiAdapterCopyText -Row $mainState.Selected -What MAC)) } }
    $contextItems.CopyName = & $newContextItem 'Copy name' { if ($mainState.Selected) { [void](Set-GuiClipboardText -What 'Name' -Text (Get-GuiAdapterCopyText -Row $mainState.Selected -What Name)) } }
    [void]$adapterContext.Items.Add((New-Object System.Windows.Forms.ToolStripSeparator))
    [void](& $newContextItem 'Open Network Connections' { Open-GuiNetworkConnections })
    $adapterContext.Add_Opening({
        $row = $mainState.Selected
        $contextItems.Configure.Enabled = $configureButton.Enabled
        $contextItems.IPv6.Enabled = $configureButton.Enabled
        $contextItems.CopyIPv6.Enabled = $row -and @($row.IPv6Addresses).Count -gt 0
        $contextItems.Dhcp.Enabled = $dhcpButton.Enabled
        $contextItems.Renew.Enabled = $renewButton.Enabled
        $contextItems.Test.Enabled = $testButton.Enabled
        $contextItems.Rename.Enabled = $row -and -not (Test-GuiBusy)
        $contextItems.Traffic.Enabled = $row -and -not (Test-GuiBusy)
        $contextItems.CopyIp.Enabled = $row -and @($row.Addresses).Count -gt 0
        $contextItems.CopyMac.Enabled = $row -and [bool]$row.MacAddress
        $contextItems.CopyName.Enabled = [bool]$row
    })
    $adapterList.ContextMenuStrip = $adapterContext

    $mainWatchTimer = New-Object System.Windows.Forms.Timer
    $mainWatchTimer.Interval = 5000
    $mainWatchTimer.Add_Tick({ if (-not (Test-GuiBusy) -and $mainForm.Visible -and $mainForm.WindowState -ne 'Minimized') { & $mainRefresh -Quiet } })

    $mainForm.Add_FormClosing({
        $closingEvent = $args[1];
        if (Test-GuiBusy) {
            $closingEvent.Cancel = $true
            $script:GuiExitResult = 'Closed'
            Set-GuiStatus -Message 'Wait until the current task finishes, then close the window.' -DurationMs 6000
            return
        }
        $mainWatchTimer.Stop()
        $mainStatusTimer.Stop()
    })
    # ---- Smaller screens --------------------------------------------------------------------
    # The window fits the work area of its screen; when narrow, the details move below the list.
    $mainSetSplit = {
        param($Split, [int]$Distance)
        $size = if ($Split.Orientation -eq 'Vertical') { $Split.Width } else { $Split.Height }
        $maximum = $size - $Split.Panel2MinSize - $Split.SplitterWidth
        if ($maximum -ge $Split.Panel1MinSize) { $Split.SplitterDistance = [Math]::Max($Split.Panel1MinSize, [Math]::Min($Distance, $maximum)) }
    }
    $mainUpdateLayout = {
        if ($mainForm.WindowState -eq 'Minimized' -or $mainForm.ClientSize.Width -le 0) { return }
        $stacked = $mainForm.ClientSize.Width -lt 760
        $orientation = if ($stacked) { 'Horizontal' } else { 'Vertical' }
        if ($mainInner.Orientation -ne $orientation) {
            try {
                $mainInner.Orientation = $orientation
                $distance = if ($stacked) { [int]($mainInner.Height * 0.42) } else { [int]($mainInner.Width * 0.45) }
                & $mainSetSplit $mainInner $distance
            } catch { Write-LogMessage -Message "Layout change failed: $($_.Exception.Message)" -Level "DEBUG" }
        }
    }
    $mainForm.Add_Load({
        $workArea = [System.Windows.Forms.Screen]::FromControl($mainForm).WorkingArea
        $width = [Math]::Min($mainForm.Width, $workArea.Width - 16)
        $height = [Math]::Min($mainForm.Height, $workArea.Height - 16)
        $mainForm.Size = New-Object System.Drawing.Size($width, $height)
        $mainForm.Location = New-Object System.Drawing.Point(($workArea.X + [int](($workArea.Width - $width) / 2)), ($workArea.Y + [int](($workArea.Height - $height) / 2)))
    })
    $mainForm.Add_Resize({ & $mainUpdateLayout })
    $mainForm.Add_Shown({
        & $mainSetSplit $outer ($outer.Height - [Math]::Max(90, [Math]::Min(210, [int]($outer.Height * 0.3))))
        & $mainSetSplit $mainInner 470
        & $mainUpdateLayout
        if (-not $classicLook) { Set-ExplorerControlTheme -Control $adapterList; Set-ExplorerControlTheme -Control $mainDetails }
        $adapterList.Columns[2].Width = [Math]::Max(120, $mainInner.Panel1.ClientSize.Width - 330)
        & $mainRenderDetails $null 'Reading the network adapters'
        Complete-StartupSplash
        if (-not (Set-GuiForeground -Handle $mainForm.Handle)) { $mainForm.Activate() }
        Set-GuiStatus -Message 'Reading the network adapters' -DurationMs 0
        & $mainRefresh -ForceDetails
        Set-GuiStatus -Message $mainState.StatusSummary -DurationMs 1
        if ($mainPreferences.AutoRefresh) { $mainWatchTimer.Start() }
        Add-GuiActivity -Text "Network Configuration $script:ScriptVersion started. Logging is $(if ($script:LoggingConsent) { 'on' } else { 'off' })." -Kind 'Muted'
    })

    Write-LogMessage -Message "Entering window mode ($mainTheme)" -Level "INFO"
    Write-StartupStep -Text 'Drawing the window'
    try { [void]$mainForm.ShowDialog() }
    finally {
        $mainWatchTimer.Dispose()
        $mainStatusTimer.Dispose()
        $mainForm.Dispose()
        $script:WinFormsMainWindow = $null
        $script:GuiActivitySink = $null
        $script:GuiStatusSink = $null
        $script:GuiBusyChanged = $null
    }
    return $script:GuiExitResult
}

#endregion
