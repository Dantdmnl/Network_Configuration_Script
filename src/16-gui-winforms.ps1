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
    param ([Parameter(Mandatory=$true)][System.Windows.Forms.Form]$Form)
    $owner = $script:WinFormsMainWindow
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

function Show-WinFormsIPDialog {
    <#
    .SYNOPSIS
        The Configure IP dialog. Returns Mode, Check and SaveProfile, or $null when cancelled.
    #>
    param ([Parameter(Mandatory=$true)]$Row, $Prefill, [object[]]$Profiles = @())
    $form = New-WinFormsDialog -Title "IP settings for $($Row.Name)" -Width 560 -Height 560
    $errors = New-Object System.Windows.Forms.ErrorProvider
    $errors.BlinkStyle = 'NeverBlink'

    $layout = New-Object System.Windows.Forms.TableLayoutPanel
    $layout.ColumnCount = 2
    $layout.AutoSize = $true
    $layout.Dock = 'Top'
    $layout.Padding = New-Object System.Windows.Forms.Padding(16, 14, 28, 4)
    [void]$layout.ColumnStyles.Add((New-Object System.Windows.Forms.ColumnStyle([System.Windows.Forms.SizeType]::Absolute, 190)))
    [void]$layout.ColumnStyles.Add((New-Object System.Windows.Forms.ColumnStyle([System.Windows.Forms.SizeType]::Absolute, 300)))
    $addRow = {
        param($Left, $Right)
        if ($Left) { $layout.Controls.Add($Left) } else { $layout.Controls.Add((New-Object System.Windows.Forms.Label)) }
        if ($Right) { $layout.Controls.Add($Right) } else { $layout.Controls.Add((New-Object System.Windows.Forms.Label)) }
    }
    $now = New-WinFormsLabel -Text "Now: $($Row.Mode), $($Row.AddressText)" -Muted -Width 480
    $layout.Controls.Add($now)
    $layout.SetColumnSpan($now, 2)
    $dhcp = New-Object System.Windows.Forms.RadioButton
    $dhcp.Text = 'Get settings automatically (DHCP)'
    $dhcp.AutoSize = $true
    $static = New-Object System.Windows.Forms.RadioButton
    $static.Text = 'Use these settings:'
    $static.AutoSize = $true
    foreach ($radio in @($dhcp, $static)) { $layout.Controls.Add($radio); $layout.SetColumnSpan($radio, 2) }

    $profileBox = New-Object System.Windows.Forms.ComboBox
    $profileBox.DropDownStyle = 'DropDownList'
    $profileBox.Width = 290
    if ($Profiles.Count) {
        [void]$profileBox.Items.Add('Choose a profile...')
        foreach ($ipProfile in $Profiles) { [void]$profileBox.Items.Add((Get-GuiProfileLabel -IPProfile $ipProfile)) }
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
    $saveCheck = New-Object System.Windows.Forms.CheckBox
    $saveCheck.Text = 'Also save these settings as a profile'
    $saveCheck.AutoSize = $true
    $layout.Controls.Add($saveCheck)
    $layout.SetColumnSpan($saveCheck, 2)
    $nameBox = New-Object System.Windows.Forms.TextBox
    $nameBox.Width = 290
    $groupBox = New-Object System.Windows.Forms.TextBox
    $groupBox.Width = 290
    $nameLabel = New-WinFormsLabel -Text 'Profile name'
    $groupLabel = New-WinFormsLabel -Text 'Group (optional)'
    & $addRow $nameLabel $nameBox
    & $addRow $groupLabel $groupBox
    $note = New-WinFormsLabel -Text ("Applying replaces the adapter's IPv4 address, gateway and DNS servers. A backup is made first and restored if something fails." + (Get-GuiRemoteSessionWarning)) -Muted -Width 480
    $note.Margin = New-Object System.Windows.Forms.Padding(0, 10, 0, 0)
    $layout.Controls.Add($note)
    $layout.SetColumnSpan($note, 2)

    $initial = Get-GuiIPDialogDefaults -Row $Row -Prefill $Prefill
    foreach ($field in $fieldLabels.Keys) { $boxes[$field].Text = [string]$initial[$field] }
    $nameBox.Text = "$($Row.Name) $($initial.IPAddress)".Trim()
    if ($Prefill -or $Row.Mode -ne 'DHCP') { $static.Checked = $true } else { $dhcp.Checked = $true }
    $syncMode = {
        $enabled = $static.Checked
        foreach ($box in $boxes.Values) { $box.Enabled = $enabled }
        $profileBox.Enabled = $enabled
        $saveCheck.Enabled = $enabled
        $showSave = $enabled -and $saveCheck.Checked
        foreach ($control in @($nameBox, $groupBox, $nameLabel, $groupLabel)) { $control.Visible = $showSave }
    }
    $dhcp.Add_CheckedChanged($syncMode)
    $static.Add_CheckedChanged($syncMode)
    $saveCheck.Add_CheckedChanged($syncMode)
    & $syncMode
    $profileBox.Add_SelectedIndexChanged({
        $index = $profileBox.SelectedIndex - 1
        if ($index -lt 0) { return }
        foreach ($field in $fieldLabels.Keys) { $boxes[$field].Text = [string]$Profiles[$index].$field }
    })

    $apply = New-WinFormsButton -Text 'Apply'
    $cancel = New-WinFormsButton -Text 'Cancel'
    $cancel.DialogResult = 'Cancel'
    $form.AcceptButton = $apply
    $form.CancelButton = $cancel
    $script:WinFormsIPDialogResult = $null
    $apply.Add_Click({
        foreach ($box in @($boxes.Values) + @($nameBox)) { $errors.SetError($box, '') }
        if ($dhcp.Checked) {
            $script:WinFormsIPDialogResult = [pscustomobject]@{ Mode = 'DHCP'; Check = $null; SaveProfile = $null }
            $form.DialogResult = 'OK'
            return
        }
        $check = Test-GuiStaticInput -IPAddress $boxes.IPAddress.Text -SubnetMask $boxes.SubnetMask.Text -Gateway $boxes.Gateway.Text `
            -PrimaryDNS $boxes.PrimaryDNS.Text -SecondaryDNS $boxes.SecondaryDNS.Text
        $first = $null
        foreach ($field in $check.Errors.Keys) {
            $errors.SetError($boxes[$field], $check.Errors[$field])
            if (-not $first) { $first = $boxes[$field] }
        }
        $save = $null
        if ($saveCheck.Checked) {
            if ([string]::IsNullOrWhiteSpace($nameBox.Text)) {
                $errors.SetError($nameBox, 'Enter a name for the profile.')
                if (-not $first) { $first = $nameBox }
            } elseif ($check.IsValid) {
                $save = New-GuiProfileRequest -Name $nameBox.Text -Environment $groupBox.Text -InterfaceName $Row.Name -Values $check.Values
            }
        }
        if ($first) {
            [void]$first.Focus(); $first.SelectAll()
            if ($check.Errors.Count) { [void](Show-GuiMessage -Icon Warning -Title 'Check the settings' -Message (@($check.Errors.Values) -join "`n")) }
            return
        }
        $script:WinFormsIPDialogResult = [pscustomobject]@{ Mode = 'Static'; Check = $check; SaveProfile = $save }
        $form.DialogResult = 'OK'
    })
    $form.Controls.Add($layout)
    $form.Controls.Add((New-WinFormsButtonBar -Buttons @($cancel, $apply)))
    $form.Add_Shown({ if ($static.Checked) { [void]$boxes.IPAddress.Focus(); $boxes.IPAddress.SelectAll() } })
    Set-WinFormsDialogFit -Form $form
    try { $answer = Show-WinFormsDialog -Form $form } finally { $errors.Dispose(); $form.Dispose() }
    if ($answer -ne 'OK') { return $null }
    return $script:WinFormsIPDialogResult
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
    $form = New-WinFormsDialog -Title $Tool.Title -Width 720 -Height 520 -Resizable
    $description = New-WinFormsLabel -Text $Tool.Description -Muted -Width 680
    $description.Dock = 'Top'
    $description.Padding = New-Object System.Windows.Forms.Padding(12, 10, 12, 6)
    $inputs = New-Object System.Windows.Forms.FlowLayoutPanel
    $inputs.Dock = 'Top'
    $inputs.AutoSize = $true
    $inputs.Padding = New-Object System.Windows.Forms.Padding(10, 0, 10, 4)
    $controls = @{}
    $firstInput = $null
    foreach ($field in $Tool.Fields) {
        $default = Get-GuiToolDefault -Tool $Tool -Field $field -Row $Row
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
            } else {
                $control = New-Object System.Windows.Forms.TextBox
                $control.Width = 240
                $control.Text = [string]$default
                if (-not $firstInput) { $firstInput = $control }
            }
        }
        [void]$panel.Controls.Add($control)
        $controls[$field.Name] = $control
        [void]$inputs.Controls.Add($panel)
    }
    $output = New-Object System.Windows.Forms.RichTextBox
    $output.ReadOnly = $true
    $output.BackColor = [System.Drawing.SystemColors]::Window
    $output.Font = New-Object System.Drawing.Font('Consolas', 9.5)
    $output.WordWrap = $false
    $output.Dock = 'Fill'
    $output.Text = ''
    $outputPanel = New-Object System.Windows.Forms.Panel
    $outputPanel.Dock = 'Fill'
    $outputPanel.Padding = New-Object System.Windows.Forms.Padding(12, 4, 12, 0)
    $outputPanel.Controls.Add($output)
    $progress = New-Object System.Windows.Forms.ProgressBar
    $progress.Style = 'Marquee'
    $progress.Dock = 'Top'
    $progress.Height = 4
    $progress.Visible = $false
    $outputPanel.Controls.Add($progress)

    $run = New-WinFormsButton -Text $Tool.RunText
    $close = New-WinFormsButton -Text 'Close'
    $close.DialogResult = 'Cancel'
    $copy = New-WinFormsButton -Text 'Copy result'
    $copy.Enabled = $false
    $form.AcceptButton = $run
    $form.CancelButton = $close
    $run.Add_Click({
        if (Test-GuiBusy) { return }
        $values = @{}
        foreach ($field in $Tool.Fields) {
            $control = $controls[$field.Name]
            $values[$field.Name] = if ($field.Kind -eq 'Check') { [bool]$control.Checked } else { [string]$control.Text }
        }
        $output.Clear()
        $run.Enabled = $false
        $close.Enabled = $false
        $progress.Visible = $true
        try {
            $interfaceName = if ($Row) { $Row.Name } else { '' }
            $result = Invoke-GuiRunner -CaptureHost -ArgumentList @($Tool.Id, $values, $interfaceName) -ScriptBlock {
                param($Id, $Values, $InterfaceName) Invoke-GuiTool -Id $Id -Values $Values -InterfaceName $InterfaceName }
            foreach ($line in $result.Lines) { Add-WinFormsOutputLine -Box $output -Text $line.Text -Kind $line.Kind }
            if (-not $result.Lines.Count) { Add-WinFormsOutputLine -Box $output -Text 'No result.' -Kind 'Muted' }
        } catch {
            Add-WinFormsOutputLine -Box $output -Text "[ERROR] $($_.Exception.Message)" -Kind 'Error'
        } finally {
            $progress.Visible = $false
            $run.Enabled = $true
            $close.Enabled = $true
            $copy.Enabled = $true
        }
    })
    $copy.Add_Click({ [void](Set-GuiClipboardText -What 'Result' -Text $output.Text) })
    $form.Add_FormClosing({ $closingEvent = $args[1]; if (-not $run.Enabled) { $closingEvent.Cancel = $true } })
    $bar = New-WinFormsButtonBar -Buttons @($close, $run)
    $copyHost = New-Object System.Windows.Forms.FlowLayoutPanel
    $copyHost.AutoSize = $true
    $copyHost.Dock = 'Left'
    [void]$copyHost.Controls.Add($copy)
    $bar.Controls.Add($copyHost)
    $form.Controls.Add($outputPanel)
    $form.Controls.Add($inputs)
    $form.Controls.Add($description)
    $form.Controls.Add($bar)
    $form.Add_Shown({ if ($firstInput) { [void]$firstInput.Focus(); $firstInput.SelectAll() } else { [void]$run.Focus() } })
    try { [void](Show-WinFormsDialog -Form $form) } finally { $form.Dispose() }
}

function Show-WinFormsProfilesDialog {
    <# .SYNOPSIS
        Lists saved IP profiles. Returns the profile to apply, or $null.
    #>
    param ([string]$Theme)
    $form = New-WinFormsDialog -Title 'IP profiles' -Width 720 -Height 420 -Resizable
    $intro = New-WinFormsLabel -Text 'Saved static IPv4 settings. Apply one to the selected adapter, or save new ones from Configure IP.' -Muted -Width 680
    $intro.Dock = 'Top'
    $intro.Padding = New-Object System.Windows.Forms.Padding(12, 10, 12, 8)
    $list = New-Object System.Windows.Forms.ListView
    $list.View = 'Details'
    $list.FullRowSelect = $true
    $list.MultiSelect = $false
    $list.HideSelection = $false
    $list.GridLines = ($Theme -eq 'Classic')
    $list.Dock = 'Fill'
    foreach ($column in @(@('Group', 100), @('Name', 170), @('Address', 150), @('Gateway', 110), @('DNS', 150))) { [void]$list.Columns.Add($column[0], $column[1]) }
    $listHost = New-Object System.Windows.Forms.Panel
    $listHost.Dock = 'Fill'
    $listHost.Padding = New-Object System.Windows.Forms.Padding(12, 0, 12, 0)
    $listHost.Controls.Add($list)
    $reload = {
        $list.Items.Clear()
        foreach ($ipProfile in @(Get-IPProfiles)) {
            $row = ConvertTo-GuiProfileRow -IPProfile $ipProfile
            $item = New-Object System.Windows.Forms.ListViewItem($row.Environment)
            foreach ($value in @($row.Name, $row.AddressText, $row.Gateway, $row.DnsText)) { [void]$item.SubItems.Add([string]$value) }
            $item.Tag = $row
            [void]$list.Items.Add($item)
        }
    }
    & $reload
    $apply = New-WinFormsButton -Text 'Apply to adapter...'
    $apply.Enabled = $false
    $delete = New-WinFormsButton -Text 'Delete'
    $delete.Enabled = $false
    $folder = New-WinFormsButton -Text 'Open folder'
    $close = New-WinFormsButton -Text 'Close'
    $close.DialogResult = 'Cancel'
    $form.CancelButton = $close
    $list.Add_SelectedIndexChanged({
        $has = $list.SelectedItems.Count -gt 0
        $apply.Enabled = $has -and $null -ne $Row
        $delete.Enabled = $has
    })
    $script:WinFormsProfileChoice = $null
    $choose = { if ($list.SelectedItems.Count -and $Row) { $script:WinFormsProfileChoice = $list.SelectedItems[0].Tag.Profile; $form.DialogResult = 'OK' } }
    $apply.Add_Click($choose)
    $list.Add_DoubleClick($choose)
    $delete.Add_Click({
        if (-not $list.SelectedItems.Count) { return }
        $row = $list.SelectedItems[0].Tag
        $answer = Show-GuiMessage -Title 'Delete profile' -Icon Warning -Buttons YesNo -DefaultButton Second -Message "Delete the profile '$($row.Name)' ($($row.Environment))?"
        if ($answer -ne 'Yes') { return }
        try { [void](Remove-IPProfile -Path $row.Path 6>$null) } catch { [void](Show-GuiMessage -Icon Error -Title 'Profile' -Message $_.Exception.Message) }
        & $reload
    })
    $folder.Add_Click({ Start-Process -FilePath 'explorer.exe' -ArgumentList "`"$script:ProfilesPath`"" })
    $bar = New-WinFormsButtonBar -Buttons @($close, $apply, $delete, $folder)
    $form.Controls.Add($listHost)
    $form.Controls.Add($intro)
    $form.Controls.Add($bar)
    if ($Theme -ne 'Classic') { $form.Add_Shown({ Set-ExplorerControlTheme -Control $list }) }
    try { [void](Show-WinFormsDialog -Form $form) } finally { $form.Dispose() }
    return $script:WinFormsProfileChoice
}

function Show-WinFormsPreferencesDialog {
    <# .SYNOPSIS
        Preferences. Returns $true when a change needs a restart of the window.
    #>
    $preferences = Get-NetworkPreferences
    $fluent = Get-FluentAvailability
    $form = New-WinFormsDialog -Title 'Preferences' -Width 500 -Height 420
    $layout = New-Object System.Windows.Forms.FlowLayoutPanel
    $layout.FlowDirection = 'TopDown'
    $layout.WrapContents = $false
    $layout.AutoSize = $true
    $layout.Dock = 'Top'
    $layout.Padding = New-Object System.Windows.Forms.Padding(16, 12, 16, 4)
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
        [void]$layout.Controls.Add($group)
        return $inner
    }
    $newRadio = { param($Panel, $Text, $Checked) $radio = New-Object System.Windows.Forms.RadioButton; $radio.Text = $Text; $radio.AutoSize = $true; $radio.Checked = $Checked; [void]$Panel.Controls.Add($radio); return $radio }
    $start = & $newGroup 'When the script starts'
    $modePrompt = & $newRadio $start 'Ask whether to open the window or the console menu' ($preferences.PreferredMode -eq 'Prompt')
    $modeGui = & $newRadio $start 'Open this window' ($preferences.PreferredMode -eq 'GUI')
    $modeCli = & $newRadio $start 'Open the console menu' ($preferences.PreferredMode -eq 'CLI')
    $look = & $newGroup 'Look'
    $modern = & $newRadio $look 'Modern' ($preferences.Theme -eq 'Modern')
    $fluentCheck = New-Object System.Windows.Forms.CheckBox
    $fluentCheck.Text = 'Windows 11 style (follows light and dark mode)'
    $fluentCheck.AutoSize = $true
    $fluentCheck.Checked = $preferences.FluentStyle
    $fluentCheck.Margin = New-Object System.Windows.Forms.Padding(20, 2, 0, 0)
    [void]$look.Controls.Add($fluentCheck)
    $fluentNote = New-WinFormsLabel -Text $fluent.Reason -Muted -Width 420
    $fluentNote.Margin = New-Object System.Windows.Forms.Padding(20, 0, 0, 4)
    [void]$look.Controls.Add($fluentNote)
    $classic = & $newRadio $look 'Classic' ($preferences.Theme -eq 'Classic')
    $monitor = & $newGroup 'Monitoring'
    $autoRefresh = New-Object System.Windows.Forms.CheckBox
    $autoRefresh.Text = 'Watch adapters and report changes in Activity'
    $autoRefresh.AutoSize = $true
    $autoRefresh.Checked = $preferences.AutoRefresh
    [void]$monitor.Controls.Add($autoRefresh)
    $syncFluent = { $fluentCheck.Enabled = $modern.Checked }
    $modern.Add_CheckedChanged($syncFluent)
    & $syncFluent

    $save = New-WinFormsButton -Text 'Save'
    $cancel = New-WinFormsButton -Text 'Cancel'
    $cancel.DialogResult = 'Cancel'
    $form.AcceptButton = $save
    $form.CancelButton = $cancel
    $script:WinFormsPreferencesRestart = $false
    $save.Add_Click({
        $mode = if ($modeGui.Checked) { 'GUI' } elseif ($modeCli.Checked) { 'CLI' } else { 'Prompt' }
        $theme = if ($classic.Checked) { 'Classic' } else { 'Modern' }
        try { $script:WinFormsPreferencesRestart = Save-GuiPreferences -Changes @{ PreferredMode = $mode; Theme = $theme; FluentStyle = $fluentCheck.Checked; AutoRefresh = $autoRefresh.Checked } }
        catch { [void](Show-GuiMessage -Icon Error -Title 'Preferences' -Message "The preferences could not be saved: $($_.Exception.Message)"); return }
        $form.DialogResult = 'OK'
    })
    [void]$modePrompt
    $form.Controls.Add($layout)
    $form.Controls.Add((New-WinFormsButtonBar -Buttons @($cancel, $save)))
    Set-WinFormsDialogFit -Form $form
    try { [void](Show-WinFormsDialog -Form $form) } finally { $form.Dispose() }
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
    $logging = New-Object System.Windows.Forms.CheckBox
    $logging.Text = 'Keep a log (IP addresses are masked)'
    $logging.AutoSize = $true
    $logging.Checked = [bool]$script:LoggingConsent
    [void]$layout.Controls.Add($logging)
    [void]$layout.Controls.Add((New-WinFormsLabel -Text (Get-GuiPrivacySummary) -Muted -Width 480))
    $buttons = New-Object System.Windows.Forms.FlowLayoutPanel
    $buttons.AutoSize = $true
    $buttons.Margin = New-Object System.Windows.Forms.Padding(0, 10, 0, 0)
    $make = { param($Text, $Action) $button = New-WinFormsButton -Text $Text; $button.Margin = New-Object System.Windows.Forms.Padding(0, 0, 6, 6); $button.Add_Click($Action); [void]$buttons.Controls.Add($button) }
    & $make 'Open log' { Open-GuiLogFile }
    & $make 'Open data folder' { Open-GuiDataFolder }
    & $make 'Export my data...' { Invoke-GuiExportData }
    & $make 'Delete logs...' { if (Invoke-GuiDeleteLogs) { $logging.Checked = $false } }
    & $make 'Delete all local data...' { if (Invoke-GuiDeleteAllData) { $logging.Checked = $false } }
    $buttons.MaximumSize = New-Object System.Drawing.Size(490, 0)
    [void]$layout.Controls.Add($buttons)
    $logging.Add_Click({
        Set-LoggingConsent -Enabled $logging.Checked
        Set-GuiStatus -Message $(if ($logging.Checked) { 'Logging is on.' } else { 'Logging is off.' })
    })
    $close = New-WinFormsButton -Text 'Close'
    $close.DialogResult = 'Cancel'
    $form.CancelButton = $close
    $form.Controls.Add($layout)
    $form.Controls.Add((New-WinFormsButtonBar -Buttons @($close)))
    Set-WinFormsDialogFit -Form $form
    try { [void](Show-WinFormsDialog -Form $form) } finally { $form.Dispose() }
}

function Show-WinFormsShortcuts {
    $lines = @()
    $groups = Get-GuiShortcutList
    foreach ($group in $groups.Keys) {
        $lines += $group
        foreach ($entry in $groups[$group]) { $lines += ('    {0,-10} {1}' -f $entry[0], $entry[1]) }
        $lines += ''
    }
    [void](Show-GuiMessage -Title 'Keyboard shortcuts' -Message (($lines -join "`n").TrimEnd()))
}

function Show-WinFormsGUI {
    <#
    .SYNOPSIS
        Shows the standard main window. Returns Closed, SwitchToCli or Restart.
    #>
    param ([string]$Theme = 'Modern')
    Add-Type -AssemblyName System.Windows.Forms, System.Drawing
    $classicLook = $Theme -eq 'Classic'
    $script:WinFormsFont = if ($classicLook) { New-Object System.Drawing.Font('Tahoma', 8.25) } else { New-Object System.Drawing.Font('Segoe UI', 9) }
    $script:GuiExitResult = 'Closed'
    $preferences = Get-NetworkPreferences
    $state = @{ Rows = $null; Selected = $null; Generation = 0; DetailGeneration = 0; DetailKey = ''; StatusSummary = 'Ready'; Rendering = $false }

    $form = New-Object System.Windows.Forms.Form
    $form.Text = 'Network Configuration'
    $form.Font = $script:WinFormsFont
    $form.AutoScaleMode = [System.Windows.Forms.AutoScaleMode]::Font
    $form.ClientSize = New-Object System.Drawing.Size(1080, 700)
    $form.MinimumSize = New-Object System.Drawing.Size(760, 520)
    $form.StartPosition = 'CenterScreen'
    $form.KeyPreview = $true
    try { $form.Icon = [System.Drawing.Icon]::ExtractAssociatedIcon((Join-Path $env:SystemRoot 'System32\ncpa.cpl')) } catch { Write-Verbose "No icon: $_" }
    $script:WinFormsMainWindow = $form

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
    $toolsMenu = New-Object System.Windows.Forms.ToolStripMenuItem('&Tools')
    $helpMenu = New-Object System.Windows.Forms.ToolStripMenuItem('&Help')
    [void]$menu.Items.AddRange(@($fileMenu, $adapterMenu, $toolsMenu, $helpMenu))

    $toolbar = New-Object System.Windows.Forms.ToolStrip
    $toolbar.GripStyle = 'Hidden'
    $toolbar.Padding = New-Object System.Windows.Forms.Padding(6, 2, 6, 2)
    $newToolButton = { param($Text, $Tip) $button = New-Object System.Windows.Forms.ToolStripButton($Text); $button.ToolTipText = $Tip; $button.Margin = New-Object System.Windows.Forms.Padding(0, 1, 4, 2); [void]$toolbar.Items.Add($button); return $button }
    $configureButton = & $newToolButton 'Configure IP...' 'Change the IPv4 settings of the selected adapter (Ctrl+E)'
    $configureButton.Font = New-Object System.Drawing.Font($script:WinFormsFont, [System.Drawing.FontStyle]::Bold)
    $dhcpButton = & $newToolButton 'Use DHCP' 'Get IPv4 settings automatically from the network'
    $renewButton = & $newToolButton 'Renew lease' 'Ask the DHCP server for a new lease'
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
    $outer.Panel1MinSize = 200
    $outer.Panel2MinSize = 90
    $inner = New-Object System.Windows.Forms.SplitContainer
    $inner.Dock = 'Fill'
    $inner.Size = New-Object System.Drawing.Size(1080, 420)
    $inner.Panel1MinSize = 240
    $inner.Panel2MinSize = 280
    $outer.Panel1.Controls.Add($inner)

    $adapterList = New-Object System.Windows.Forms.ListView
    $adapterList.View = 'Details'
    $adapterList.FullRowSelect = $true
    $adapterList.MultiSelect = $false
    $adapterList.HideSelection = $false
    $adapterList.Dock = 'Fill'
    $adapterList.GridLines = $classicLook
    foreach ($column in @(@('Status', 100), @('Adapter', 150), @('IPv4', 150), @('Mode', 60))) { [void]$adapterList.Columns.Add($column[0], $column[1]) }
    $inner.Panel1.Controls.Add($adapterList)

    $details = New-Object System.Windows.Forms.ListView
    $details.View = 'Details'
    $details.FullRowSelect = $true
    $details.HeaderStyle = 'Nonclickable'
    $details.Dock = 'Fill'
    $details.GridLines = $classicLook
    [void]$details.Columns.Add('Setting', 180)
    [void]$details.Columns.Add('Value', 420)
    # Value fills the rest, with room for a vertical scroll bar, so no horizontal one appears.
    $details.Add_Resize({ $details.Columns[1].Width = [Math]::Max(160, $details.ClientSize.Width - $details.Columns[0].Width - [System.Windows.Forms.SystemInformation]::VerticalScrollBarWidth - 4) })
    $detailsMenu = New-Object System.Windows.Forms.ContextMenuStrip
    $copyValue = $detailsMenu.Items.Add('Copy value')
    $copyAll = $detailsMenu.Items.Add('Copy all details')
    $details.ContextMenuStrip = $detailsMenu
    $inner.Panel2.Controls.Add($details)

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
    $activity = New-Object System.Windows.Forms.RichTextBox
    $activity.ReadOnly = $true
    $activity.BackColor = [System.Drawing.SystemColors]::Window
    $activity.Font = New-Object System.Drawing.Font('Consolas', 9)
    $activity.WordWrap = $false
    $activity.Dock = 'Fill'
    $activity.BorderStyle = if ($classicLook) { 'Fixed3D' } else { 'FixedSingle' }
    $outer.Panel2.Controls.Add($activity)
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

    $form.Controls.Add($outer)
    $form.Controls.Add($toolbar)
    $form.Controls.Add($menu)
    $form.Controls.Add($status)
    $form.MainMenuStrip = $menu

    # ---- Activity and status sinks --------------------------------------------------------
    $script:GuiActivitySink = {
        param($Entries)
        if ($activity.Lines.Length -gt 2000) {
            $activity.ReadOnly = $false
            $activity.Select(0, $activity.GetFirstCharIndexFromLine(1000))
            $activity.SelectedText = ''
            $activity.ReadOnly = $true
        }
        foreach ($entry in $Entries) { Add-WinFormsOutputLine -Box $activity -Text $entry.Text -Kind $entry.Kind -Prefix ("{0}  " -f $entry.Time) }
        $activity.SelectionStart = $activity.TextLength
        $activity.ScrollToCaret()
    }
    $statusTimer = New-Object System.Windows.Forms.Timer
    $statusTimer.Add_Tick({ $statusTimer.Stop(); $statusLabel.Text = $state.StatusSummary })
    $script:GuiStatusSink = {
        param($Message, $DurationMs)
        $statusTimer.Stop()
        $statusLabel.Text = $Message
        if ($DurationMs -gt 0) { $statusTimer.Interval = [Math]::Max(1, $DurationMs); $statusTimer.Start() }
    }

    # ---- Commands ----------------------------------------------------------------------------
    $menuItems = @{}
    $updateCommands = {
        $row = $state.Selected
        $busy = Test-GuiBusy
        $usable = $row -and $row.State -ne 'Disabled'
        $flags = @{
            Configure = -not $busy -and $usable
            Dhcp = -not $busy -and $usable -and $row.Mode -ne 'DHCP'
            Renew = -not $busy -and $usable -and $row.Mode -eq 'DHCP' -and $row.State -eq 'Up'
            Test = -not $busy -and $row -and $row.State -eq 'Up'
            Refresh = -not $busy
        }
        $configureButton.Enabled = $flags.Configure; $dhcpButton.Enabled = $flags.Dhcp; $renewButton.Enabled = $flags.Renew
        $testButton.Enabled = $flags.Test; $refreshButton.Enabled = $flags.Refresh
        foreach ($name in $flags.Keys) { if ($menuItems[$name]) { $menuItems[$name].Enabled = $flags[$name] } }
        $toolsMenu.Enabled = -not $busy
    }
    $script:GuiBusyChanged = {
        param($Busy)
        $busyBar.Visible = $Busy
        $form.UseWaitCursor = $false
        & $updateCommands
    }

    $showRows = {
        $rows = @($state.Rows)
        $visible = @(if ($connectedOnly.Checked) { $rows | Where-Object { $_.State -eq 'Up' -or ($state.Selected -and $_.Name -eq $state.Selected.Name) } } else { $rows })
        $state.Rendering = $true
        $adapterList.BeginUpdate()
        try {
            $adapterList.Items.Clear()
            foreach ($row in $visible) {
                $item = New-Object System.Windows.Forms.ListViewItem($row.StatusText)
                [void]$item.SubItems.Add($row.Name)
                [void]$item.SubItems.Add($row.Summary)
                [void]$item.SubItems.Add($row.ModeText)
                $item.Tag = $row
                $item.ToolTipText = "$($row.Description)`n$($row.Kind)"
                $kind = if ($row.State -eq 'Up' -and $row.IsApipa) { 'Warning' } elseif ($row.State -eq 'Up') { 'Success' } elseif ($row.State -eq 'Disabled') { 'Muted' } else { 'Normal' }
                $item.UseItemStyleForSubItems = $classicLook
                $item.ForeColor = Get-WinFormsKindColor -Kind $kind
                if ($classicLook -and $row.State -ne 'Up') { $item.BackColor = [System.Drawing.SystemColors]::Control }
                [void]$adapterList.Items.Add($item)
                if ($state.Selected -and $row.Name -eq $state.Selected.Name) { $item.Selected = $true; $item.Focused = $true }
            }
        } finally {
            $adapterList.EndUpdate()
            $state.Rendering = $false
        }
        $adapterList.ShowItemToolTips = $true
        $state.StatusSummary = Get-GuiAdapterSummary -Rows $rows
        $form.Text = "Network Configuration - $($state.StatusSummary)"
        if (-not $statusTimer.Enabled -and -not (Test-GuiBusy)) { $statusLabel.Text = $state.StatusSummary }
    }
    $renderDetails = {
        param($Data, [string]$Message)
        $details.BeginUpdate()
        try {
            $details.Items.Clear()
            if (-not $Data) {
                $item = New-Object System.Windows.Forms.ListViewItem($(if ($Message) { $Message } else { 'Select an adapter to see its settings.' }))
                $item.ForeColor = [System.Drawing.SystemColors]::GrayText
                [void]$details.Items.Add($item)
                return
            }
            $bold = New-Object System.Drawing.Font($script:WinFormsFont, [System.Drawing.FontStyle]::Bold)
            $title = New-Object System.Windows.Forms.ListViewItem($Data.Row.Name)
            [void]$title.SubItems.Add($Data.Row.Description)
            $title.Font = $bold
            [void]$details.Items.Add($title)
            foreach ($section in $Data.Sections) {
                [void]$details.Items.Add((New-Object System.Windows.Forms.ListViewItem('')))
                $header = New-Object System.Windows.Forms.ListViewItem($section.Title)
                $header.Font = $bold
                $header.ForeColor = Get-WinFormsKindColor -Kind 'Heading'
                [void]$details.Items.Add($header)
                foreach ($entry in $section.Rows) {
                    $item = New-Object System.Windows.Forms.ListViewItem("    $($entry.Label)")
                    $value = $item.SubItems.Add($entry.Value)
                    $item.UseItemStyleForSubItems = $false
                    $value.ForeColor = Get-WinFormsKindColor -Kind $entry.Kind
                    [void]$details.Items.Add($item)
                }
            }
        } finally { $details.EndUpdate() }
    }
    $loadDetails = {
        param([switch]$Force)
        $row = $state.Selected
        if (-not $row) { & $renderDetails $null; return }
        $key = ($row | ConvertTo-Json -Compress -Depth 3)
        if (-not $Force -and $key -eq $state.DetailKey) { return }
        $state.DetailKey = $key
        $state.DetailGeneration++
        $generation = $state.DetailGeneration
        try {
            $data = Invoke-GuiRunner -ArgumentList @($row.Name) -ScriptBlock { param($Name) Get-GuiAdapterDetails -InterfaceName $Name } | Select-Object -Last 1
        } catch {
            if ($generation -eq $state.DetailGeneration) { & $renderDetails $null "The details could not be read: $($_.Exception.Message)"; $state.DetailKey = '' }
            return
        }
        if ($generation -eq $state.DetailGeneration) { & $renderDetails $data }
    }
    $refresh = {
        param([switch]$Quiet, [switch]$ForceDetails)
        $state.Generation++
        $generation = $state.Generation
        try { $rows = @(Invoke-GuiRunner -ScriptBlock { Get-GuiAdapterSnapshot }) }
        catch {
            if (-not $Quiet) { Set-GuiStatus -Message "The adapters could not be read: $($_.Exception.Message)" -DurationMs 8000 }
            Write-LogMessage -Message "Adapter refresh failed: $($_.Exception.Message)" -Level "WARN"
            return
        }
        if ($generation -ne $state.Generation -or $form.IsDisposed) { return }
        if ($null -ne $state.Rows) {
            foreach ($change in @(Compare-GuiAdapterRows -Previous $state.Rows -Current $rows)) {
                Add-GuiActivity -Text $change.Text -Kind $change.Kind
                Write-LogMessage -Message "Change detected: $($change.Text)" -Level "INFO"
            }
        }
        $state.Rows = $rows
        if ($state.Selected) {
            $match = @($rows | Where-Object { $_.Name -eq $state.Selected.Name })
            $state.Selected = if ($match.Count) { $match[0] } else { $null }
        }
        if (-not $state.Selected -and $rows.Count) {
            $saved = Get-SavedInterface
            $match = @($rows | Where-Object { $_.Name -eq $saved })
            $state.Selected = if ($match.Count) { $match[0] } else { @(@($rows | Where-Object { $_.State -eq 'Up' }) + @($rows))[0] }
        }
        & $showRows
        & $updateCommands
        & $loadDetails -Force:$ForceDetails
    }
    $afterChange = { & $refresh -ForceDetails }
    $runAction = {
        param([scriptblock]$Action)
        if (Test-GuiBusy) { Set-GuiStatus -Message 'Wait until the current task finishes.'; return }
        try { & $Action }
        catch {
            Write-LogMessage -Message "Window action failed: $($_.Exception.Message)" -Level "ERROR"
            Add-GuiActivity -Text "[ERROR] $($_.Exception.Message)" -Kind 'Error'
            [void](Show-GuiMessage -Icon Error -Title 'Something went wrong' -Message $_.Exception.Message)
        }
        if (-not $form.IsDisposed) { & $updateCommands }
    }
    $doConfigure = { & $runAction { if ($state.Selected) { [void](Invoke-GuiConfigureAdapter -Row $state.Selected); & $afterChange } } }
    $doDhcp = { & $runAction { if ($state.Selected -and (Invoke-GuiEnableDhcp -Row $state.Selected)) { & $afterChange } } }
    $doRenew = { & $runAction { if ($state.Selected) { [void](Invoke-GuiRenewLease -Row $state.Selected); & $afterChange } } }
    $doTest = { & $runAction { if ($state.Selected -and $state.Selected.State -eq 'Up') { [void](Invoke-GuiConnectivityTest -Row $state.Selected) } } }
    $doRefresh = { & $runAction { & $refresh -ForceDetails; Set-GuiStatus -Message 'Refreshed.' -DurationMs 2000 } }
    $doProfiles = { & $runAction {
        $ipProfile = Show-WinFormsProfilesDialog -Theme $Theme
        if ($ipProfile -and $state.Selected) { [void](Invoke-GuiConfigureAdapter -Row $state.Selected -Prefill $ipProfile); & $afterChange }
    } }
    $doPreferences = { & $runAction {
        if (Show-WinFormsPreferencesDialog) {
            $answer = Show-GuiMessage -Title 'Restart the window?' -Icon Question -Buttons YesNo -YesText 'Restart now' -NoText 'Later' -Message 'The new look is used after the window restarts.'
            if ($answer -eq 'Yes') { $script:GuiExitResult = 'Restart'; $form.Close() }
        }
        if ((Get-NetworkPreferences).AutoRefresh) { $watchTimer.Start() } else { $watchTimer.Stop() }
    } }
    $doSwitchCli = { if (-not (Test-GuiBusy)) { $script:GuiExitResult = 'SwitchToCli'; $form.Close() } }

    $configureButton.Add_Click($doConfigure)
    $dhcpButton.Add_Click($doDhcp)
    $renewButton.Add_Click($doRenew)
    $testButton.Add_Click($doTest)
    $refreshButton.Add_Click($doRefresh)
    $connectedOnly.Add_Click({ & $showRows })

    [void](& $addMenu $fileMenu 'IP &profiles...' $doProfiles)
    [void](& $addMenu $fileMenu '&Preferences...' $doPreferences $null 'Ctrl+,')
    [void]$fileMenu.DropDownItems.Add((New-Object System.Windows.Forms.ToolStripSeparator))
    [void](& $addMenu $fileMenu 'Switch to the &console menu' $doSwitchCli ([System.Windows.Forms.Keys]'Control, L'))
    [void](& $addMenu $fileMenu 'E&xit' { $form.Close() })
    $menuItems.Configure = & $addMenu $adapterMenu '&Configure IP...' $doConfigure ([System.Windows.Forms.Keys]'Control, E')
    $menuItems.Dhcp = & $addMenu $adapterMenu 'Use &DHCP' $doDhcp
    $menuItems.Renew = & $addMenu $adapterMenu '&Renew lease' $doRenew
    $menuItems.Test = & $addMenu $adapterMenu '&Test connection' $doTest ([System.Windows.Forms.Keys]'Control, T')
    [void]$adapterMenu.DropDownItems.Add((New-Object System.Windows.Forms.ToolStripSeparator))
    $menuItems.Refresh = & $addMenu $adapterMenu 'Re&fresh' $doRefresh ([System.Windows.Forms.Keys]'F5')
    foreach ($tool in @(Get-GuiToolDefinitions)) {
        $item = & $addMenu $toolsMenu ($tool.Title + '...') $null
        $item.Tag = $tool
        $item.Add_Click({ param($itemSender) $chosen = $itemSender.Tag; & $runAction { Show-WinFormsToolDialog -Tool $chosen -Row $state.Selected } })
    }
    [void](& $addMenu $helpMenu '&Documentation' { Show-GuiDocumentation })
    [void](& $addMenu $helpMenu '&Keyboard shortcuts' { Show-WinFormsShortcuts } ([System.Windows.Forms.Keys]'F1'))
    [void](& $addMenu $helpMenu '&Privacy and data...' { & $runAction { Show-WinFormsPrivacyDialog } })
    [void](& $addMenu $helpMenu 'Check for &updates' { & $runAction { if ((Invoke-GuiCheckUpdates) -eq 'Restart') { $script:GuiExitResult = 'Restart'; $form.Close() } } })
    [void]$helpMenu.DropDownItems.Add((New-Object System.Windows.Forms.ToolStripSeparator))
    [void](& $addMenu $helpMenu '&About' { Show-GuiAbout })

    $form.Add_KeyDown({
        $keyEvent = $args[1]
        if ($keyEvent.Control -and $keyEvent.KeyCode -eq 'Oemcomma') { $keyEvent.SuppressKeyPress = $true; & $doPreferences }
    })
    $adapterList.Add_SelectedIndexChanged({
        if ($state.Rendering) { return }
        if (-not $adapterList.SelectedItems.Count) {
            # Clicking empty space clears the selection, but commands still act on the current
            # adapter, so select it again once the click is handled.
            if ($state.Selected) {
                $adapterList.BeginInvoke([Action]{
                    if ($adapterList.SelectedItems.Count -or -not $state.Selected) { return }
                    foreach ($listItem in $adapterList.Items) { if ($listItem.Tag.Name -eq $state.Selected.Name) { $listItem.Selected = $true; $listItem.Focused = $true; break } }
                }) | Out-Null
            }
            return
        }
        $row = $adapterList.SelectedItems[0].Tag
        if ($state.Selected -and $row.Name -eq $state.Selected.Name) { return }
        $state.Selected = $row
        try { Save-SelectedInterface -InterfaceName $row.Name } catch { Write-LogMessage -Message "Could not remember the adapter: $($_.Exception.Message)" -Level "DEBUG" }
        & $updateCommands
        & $loadDetails
    })
    $adapterList.Add_DoubleClick($doConfigure)
    $copyValue.Add_Click({ if ($details.SelectedItems.Count) { $item = $details.SelectedItems[0]; $text = if ($item.SubItems.Count -gt 1) { $item.SubItems[1].Text } else { $item.Text }; [void](Set-GuiClipboardText -What 'Value' -Text $text) } })
    $copyAll.Add_Click({
        $text = @($details.Items | ForEach-Object { if ($_.SubItems.Count -gt 1) { "$($_.Text.Trim()): $($_.SubItems[1].Text)" } else { $_.Text } }) -join [Environment]::NewLine
        if ($text.Trim()) { [void](Set-GuiClipboardText -What 'Details' -Text $text) }
    })
    $clearActivity.Add_LinkClicked({ $activity.Clear() })
    $copyActivity.Add_LinkClicked({ [void](Set-GuiClipboardText -What 'Activity' -Text $activity.Text) })

    $watchTimer = New-Object System.Windows.Forms.Timer
    $watchTimer.Interval = 5000
    $watchTimer.Add_Tick({ if (-not (Test-GuiBusy) -and $form.Visible -and $form.WindowState -ne 'Minimized') { & $refresh -Quiet } })

    $form.Add_FormClosing({
        $closingEvent = $args[1];
        if (Test-GuiBusy) {
            $closingEvent.Cancel = $true
            $script:GuiExitResult = 'Closed'
            Set-GuiStatus -Message 'Wait until the current task finishes, then close the window.' -DurationMs 6000
            return
        }
        $watchTimer.Stop()
        $statusTimer.Stop()
    })
    $form.Add_Shown({
        $outer.SplitterDistance = [Math]::Max($outer.Panel1MinSize, $outer.Height - 210)
        $inner.SplitterDistance = 470
        if (-not $classicLook) { Set-ExplorerControlTheme -Control $adapterList; Set-ExplorerControlTheme -Control $details }
        $adapterList.Columns[2].Width = [Math]::Max(150, $inner.Panel1.ClientSize.Width - 330)
        & $renderDetails $null
        $form.Activate()
        Set-GuiStatus -Message 'Reading adapters...' -DurationMs 0
        & $refresh -ForceDetails
        Set-GuiStatus -Message $state.StatusSummary -DurationMs 1
        if ($preferences.AutoRefresh) { $watchTimer.Start() }
        Add-GuiActivity -Text "Network Configuration $script:ScriptVersion started. Logging is $(if ($script:LoggingConsent) { 'on' } else { 'off' })." -Kind 'Muted'
    })

    Write-LogMessage -Message "Entering window mode ($Theme)" -Level "INFO"
    try { [void]$form.ShowDialog() }
    finally {
        $watchTimer.Dispose()
        $statusTimer.Dispose()
        $form.Dispose()
        $script:WinFormsMainWindow = $null
        $script:GuiActivitySink = $null
        $script:GuiStatusSink = $null
        $script:GuiBusyChanged = $null
    }
    return $script:GuiExitResult
}

#endregion
