#region Windows 11 Style Window (WPF, PowerShell 7.5+)

# Windows 11 styling comes from WPF ThemeMode: Mica, accent color, rounded controls and automatic
# light and dark mode. XAML uses XML character references for icons so this file stays ASCII.

function ConvertTo-XmlText {
    param ([string]$Text)
    return [System.Security.SecurityElement]::Escape([string]$Text)
}

function Get-FluentKindStyleXaml {
    <# .SYNOPSIS
        A TextBlock style that colors text by its Kind (Success, Warning, Error, Heading, Muted).
    #>
    param ([string]$Key = 'KindText')
    return @"
<Style x:Key="$Key" TargetType="TextBlock">
  <Setter Property="TextWrapping" Value="Wrap"/>
  <Style.Triggers>
    <DataTrigger Binding="{Binding Kind}" Value="Success"><Setter Property="Foreground" Value="{DynamicResource SystemFillColorSuccessBrush}"/></DataTrigger>
    <DataTrigger Binding="{Binding Kind}" Value="Warning"><Setter Property="Foreground" Value="{DynamicResource SystemFillColorCautionBrush}"/></DataTrigger>
    <DataTrigger Binding="{Binding Kind}" Value="Error"><Setter Property="Foreground" Value="{DynamicResource SystemFillColorCriticalBrush}"/></DataTrigger>
    <DataTrigger Binding="{Binding Kind}" Value="Heading"><Setter Property="Foreground" Value="{DynamicResource AccentTextFillColorPrimaryBrush}"/><Setter Property="FontWeight" Value="SemiBold"/></DataTrigger>
    <DataTrigger Binding="{Binding Kind}" Value="Muted"><Setter Property="Foreground" Value="{DynamicResource TextFillColorSecondaryBrush}"/></DataTrigger>
  </Style.Triggers>
</Style>
"@
}

function Set-FluentWindowFit {
    <#
    .SYNOPSIS
        Keeps a window inside the work area of its screen. Call it when the window is loaded.
    #>
    param ([Parameter(Mandatory=$true)][System.Windows.Window]$Window)
    try {
        $handle = (New-Object System.Windows.Interop.WindowInteropHelper($Window)).Handle
        $screenArea = [System.Windows.Forms.Screen]::FromHandle($handle).WorkingArea
        $dpi = [System.Windows.Media.VisualTreeHelper]::GetDpi($Window)
        $areaLeft = $screenArea.X / $dpi.DpiScaleX; $areaTop = $screenArea.Y / $dpi.DpiScaleY
        $areaWidth = $screenArea.Width / $dpi.DpiScaleX; $areaHeight = $screenArea.Height / $dpi.DpiScaleY
        if ($Window.MinWidth -gt $areaWidth - 16) { $Window.MinWidth = [Math]::Max(0, $areaWidth - 16) }
        if ($Window.MinHeight -gt $areaHeight - 16) { $Window.MinHeight = [Math]::Max(0, $areaHeight - 16) }
        $width = $Window.ActualWidth; $height = $Window.ActualHeight
        if ($width -gt $areaWidth - 16) { $width = $areaWidth - 16; $Window.Width = $width }
        if ($height -gt $areaHeight - 16) {
            $height = $areaHeight - 16
            if ($Window.SizeToContent -eq 'Height' -or $Window.SizeToContent -eq 'WidthAndHeight') { $Window.MaxHeight = $height } else { $Window.Height = $height }
        }
        $Window.Left = [Math]::Min([Math]::Max($Window.Left, $areaLeft), $areaLeft + [Math]::Max(0, $areaWidth - $width))
        $Window.Top = [Math]::Min([Math]::Max($Window.Top, $areaTop), $areaTop + [Math]::Max(0, $areaHeight - $height))
    } catch {
        Write-LogMessage -Message "Could not fit the window to the screen: $($_.Exception.Message)" -Level "DEBUG"
    }
}

function Set-FluentDisabledLook {
    <#
    .SYNOPSIS
        Makes unavailable buttons, check boxes and option buttons clearly faded. The Windows 11 theme
        only dims their text a little, and icon glyphs keep their color. Call it when the window is loaded.
    #>
    param ([Parameter(Mandatory=$true)][System.Windows.DependencyObject]$Root)
    $pending = New-Object System.Collections.Stack
    $pending.Push($Root)
    while ($pending.Count -gt 0) {
        $node = $pending.Pop()
        if ($node -is [System.Windows.Controls.Primitives.ButtonBase]) {
            $node.Opacity = $(if ($node.IsEnabled) { 1.0 } else { 0.4 })
            $node.Add_IsEnabledChanged({
                param($disabledSender)
                $disabledSender.Opacity = $(if ($disabledSender.IsEnabled) { 1.0 } else { 0.4 })
            })
        }
        foreach ($child in [System.Windows.LogicalTreeHelper]::GetChildren($node)) {
            if ($child -is [System.Windows.DependencyObject]) { $pending.Push($child) }
        }
    }
}

function Show-FluentWindowDialog {
    <# .SYNOPSIS
        Shows a dialog over Owner or the main window (or centered on screen before it exists).
    #>
    param ([Parameter(Mandatory=$true)][System.Windows.Window]$Window, $Owner)
    $owner = if ($Owner -is [System.Windows.Window]) { $Owner } else { $script:FluentMainWindow }
    if ($owner -and $owner.IsLoaded -and $owner.IsVisible) { $Window.Owner = $owner }
    else { $Window.WindowStartupLocation = [System.Windows.WindowStartupLocation]::CenterScreen; $Window.ShowInTaskbar = $true }
    $Window.Add_Loaded({ param($windowSender) Set-FluentWindowFit -Window $windowSender; Set-FluentDisabledLook -Root $windowSender })
    return $Window.ShowDialog()
}

function Get-FluentMessageButtonSpec {
    <# .SYNOPSIS
        The buttons of a message: Result (returned value) and Text (label). Pure function.
    #>
    param ([string]$Buttons = 'OK', [string]$YesText, [string]$NoText)
    $yes = [pscustomobject]@{ Result = 'Yes'; Text = $(if ($YesText) { $YesText } else { 'Yes' }) }
    $no = [pscustomobject]@{ Result = 'No'; Text = $(if ($NoText) { $NoText } else { 'No' }) }
    switch ($Buttons) {
        'YesNo' { $yes; $no }
        'YesNoCancel' { $yes; $no; [pscustomobject]@{ Result = 'Cancel'; Text = 'Cancel' } }
        'OKCancel' { [pscustomobject]@{ Result = 'OK'; Text = $(if ($YesText) { $YesText } else { 'OK' }) }; [pscustomobject]@{ Result = 'Cancel'; Text = 'Cancel' } }
        default { [pscustomobject]@{ Result = 'OK'; Text = 'OK' } }
    }
}

function Show-FluentMessage {
    <# .SYNOPSIS
        Windows 11 style message dialog. Returns OK, Yes, No or Cancel.
    #>
    param (
        [Parameter(Mandatory=$true)][string]$Message,
        [string]$Title = 'Network Configuration',
        [ValidateSet('OK', 'OKCancel', 'YesNo', 'YesNoCancel')][string]$Buttons = 'OK',
        [ValidateSet('None', 'Information', 'Warning', 'Error', 'Question')][string]$Icon = 'Information',
        [ValidateSet('First', 'Second')][string]$DefaultButton = 'First',
        [string]$YesText,
        [string]$NoText
    )
    $xaml = @'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="Network Configuration" Width="480" SizeToContent="Height" ResizeMode="NoResize"
        ShowInTaskbar="False" WindowStartupLocation="CenterOwner" ThemeMode="System" FontSize="14">
  <Grid>
    <Grid.RowDefinitions><RowDefinition Height="*"/><RowDefinition Height="Auto"/></Grid.RowDefinitions>
    <Grid Margin="24,20,24,24">
      <Grid.ColumnDefinitions><ColumnDefinition Width="Auto"/><ColumnDefinition Width="*"/></Grid.ColumnDefinitions>
      <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="*"/></Grid.RowDefinitions>
      <TextBlock x:Name="Glyph" FontFamily="Segoe Fluent Icons, Segoe MDL2 Assets" FontSize="24" Margin="0,4,16,0" VerticalAlignment="Top"/>
      <TextBlock x:Name="Heading" Grid.Column="1" FontSize="20" FontWeight="SemiBold" TextWrapping="Wrap"/>
      <ScrollViewer Grid.Row="1" Grid.Column="1" MaxHeight="380" Margin="0,10,0,0" VerticalScrollBarVisibility="Auto">
        <TextBlock x:Name="Body" TextWrapping="Wrap"/>
      </ScrollViewer>
    </Grid>
    <Border Grid.Row="1" Padding="24,20" BorderThickness="0,1,0,0"
            Background="{DynamicResource SolidBackgroundFillColorBaseBrush}" BorderBrush="{DynamicResource CardStrokeColorDefaultBrush}">
      <StackPanel x:Name="ButtonPanel" Orientation="Horizontal" HorizontalAlignment="Right"/>
    </Border>
  </Grid>
</Window>
'@
    $dialog = [System.Windows.Markup.XamlReader]::Parse($xaml)
    $dialog.Title = $Title
    $dialog.FindName('Heading').Text = $Title
    $dialog.FindName('Body').Text = $Message
    $glyph = $dialog.FindName('Glyph')
    $iconMap = @{
        Information = @([char]0xE946, 'AccentFillColorDefaultBrush')
        Question = @([char]0xE9CE, 'AccentFillColorDefaultBrush')
        Warning = @([char]0xE7BA, 'SystemFillColorCautionBrush')
        Error = @([char]0xEA39, 'SystemFillColorCriticalBrush')
    }
    if ($iconMap.ContainsKey($Icon)) {
        $glyph.Text = [string]$iconMap[$Icon][0]
        $glyph.SetResourceReference([System.Windows.Controls.TextBlock]::ForegroundProperty, $iconMap[$Icon][1])
    } else {
        $glyph.Visibility = [System.Windows.Visibility]::Collapsed
    }
    $specs = @(Get-FluentMessageButtonSpec -Buttons $Buttons -YesText $YesText -NoText $NoText)
    $defaultIndex = if ($DefaultButton -eq 'Second' -and $specs.Count -gt 1) { 1 } else { 0 }
    $cancelResult = switch ($Buttons) { 'YesNo' { 'No' } 'OK' { 'OK' } default { 'Cancel' } }
    $dialog.Tag = $cancelResult
    $msgPanel = $dialog.FindName('ButtonPanel')
    for ($i = 0; $i -lt $specs.Count; $i++) {
        $button = New-Object System.Windows.Controls.Button
        $button.Content = $specs[$i].Text
        $button.Tag = $specs[$i].Result
        $button.MinWidth = 96
        $button.Margin = [System.Windows.Thickness]::new($(if ($i -gt 0) { 8 } else { 0 }), 0, 0, 0)
        if ($i -eq $defaultIndex) {
            $button.IsDefault = $true
            $button.SetResourceReference([System.Windows.FrameworkElement]::StyleProperty, 'AccentButtonStyle')
        }
        if ($specs[$i].Result -eq $cancelResult) { $button.IsCancel = $true }
        $button.Add_Click({ param($eventSender) $dialog.Tag = [string]$eventSender.Tag; $dialog.Close() })
        [void]$msgPanel.Children.Add($button)
    }
    $dialog.Add_ContentRendered({ $msgPanel.Children[$defaultIndex].Focus() | Out-Null })
    [void](Show-FluentWindowDialog -Window $dialog)
    return [string]$dialog.Tag
}

function Show-FluentShortcuts {
    $xaml = @'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="Keyboard shortcuts" Width="460" SizeToContent="Height" ResizeMode="NoResize"
        ShowInTaskbar="False" WindowStartupLocation="CenterOwner" ThemeMode="System" FontSize="14">
  <StackPanel Margin="24,20,24,24">
    <TextBlock Text="Keyboard shortcuts" FontSize="20" FontWeight="SemiBold" Margin="0,0,0,4"/>
    <ScrollViewer MaxHeight="560" VerticalScrollBarVisibility="Auto"><StackPanel x:Name="Groups" Margin="0,0,8,0"/></ScrollViewer>
    <Button x:Name="CloseButton" Content="Close" HorizontalAlignment="Right" MinWidth="96" Margin="0,20,0,0" IsDefault="True" IsCancel="True"/>
  </StackPanel>
</Window>
'@
    $keysWindow = [System.Windows.Markup.XamlReader]::Parse($xaml)
    $groups = Get-GuiShortcutList
    $panel = $keysWindow.FindName('Groups')
    foreach ($groupName in $groups.Keys) {
        $header = New-Object System.Windows.Controls.TextBlock
        $header.Text = $groupName
        $header.FontWeight = [System.Windows.FontWeights]::SemiBold
        $header.Margin = [System.Windows.Thickness]::new(0, 14, 0, 6)
        [void]$panel.Children.Add($header)
        foreach ($entry in $groups[$groupName]) {
            $row = New-Object System.Windows.Controls.Grid
            $row.Margin = [System.Windows.Thickness]::new(0, 2, 0, 2)
            $column = New-Object System.Windows.Controls.ColumnDefinition
            $column.Width = [System.Windows.GridLength]::new(130)
            $row.ColumnDefinitions.Add($column)
            $row.ColumnDefinitions.Add((New-Object System.Windows.Controls.ColumnDefinition))
            $keyCap = New-Object System.Windows.Controls.Border
            $keyCap.CornerRadius = [System.Windows.CornerRadius]::new(4)
            $keyCap.BorderThickness = [System.Windows.Thickness]::new(1)
            $keyCap.Padding = [System.Windows.Thickness]::new(8, 2, 8, 2)
            $keyCap.HorizontalAlignment = [System.Windows.HorizontalAlignment]::Left
            $keyCap.SetResourceReference([System.Windows.Controls.Border]::BackgroundProperty, 'ControlFillColorDefaultBrush')
            $keyCap.SetResourceReference([System.Windows.Controls.Border]::BorderBrushProperty, 'ControlStrokeColorDefaultBrush')
            $keyText = New-Object System.Windows.Controls.TextBlock
            $keyText.Text = $entry[0]
            $keyText.FontSize = 12
            $keyCap.Child = $keyText
            $action = New-Object System.Windows.Controls.TextBlock
            $action.Text = $entry[1]
            $action.VerticalAlignment = [System.Windows.VerticalAlignment]::Center
            $action.SetResourceReference([System.Windows.Controls.TextBlock]::ForegroundProperty, 'TextFillColorSecondaryBrush')
            [System.Windows.Controls.Grid]::SetColumn($action, 1)
            [void]$row.Children.Add($keyCap)
            [void]$row.Children.Add($action)
            [void]$panel.Children.Add($row)
        }
    }
    $keysWindow.FindName('CloseButton').Add_Click({ $keysWindow.Close() })
    [void](Show-FluentWindowDialog -Window $keysWindow)
}

function New-FluentFieldXaml {
    <# .SYNOPSIS
        XAML for a labelled text box with a hint and an error line below it.
    #>
    param ([string]$Name, [string]$Label, [string]$Hint)
    $hintXaml = if ($Hint) { "<TextBlock Text=`"$(ConvertTo-XmlText $Hint)`" FontSize=`"12`" Margin=`"0,4,0,0`" TextWrapping=`"Wrap`" Foreground=`"{DynamicResource TextFillColorTertiaryBrush}`"/>" } else { '' }
    return @"
<StackPanel Margin="0,0,12,12">
  <TextBlock Text="$(ConvertTo-XmlText $Label)" Margin="0,0,0,4"/>
  <TextBox x:Name="${Name}Box"/>
  $hintXaml
  <TextBlock x:Name="${Name}Error" Visibility="Collapsed" FontSize="12" Margin="0,4,0,0" TextWrapping="Wrap" Foreground="{DynamicResource SystemFillColorCriticalBrush}"/>
</StackPanel>
"@
}

function New-FluentDnsPresetXaml {
    <# .SYNOPSIS
        XAML for the "Fill in public DNS servers" list (see Register-FluentDnsPresetBox).
    #>
    return @"
<StackPanel Margin="0,0,12,12">
  <TextBlock Text="Fill in public DNS servers" Margin="0,0,0,4"/>
  <ComboBox x:Name="DnsPresetBox" HorizontalAlignment="Stretch"/>
</StackPanel>
"@
}

function Register-FluentDnsPresetBox {
    <# .SYNOPSIS
        Fills the DNS service list; choosing a service fills in both DNS server boxes.
    #>
    param ([Parameter(Mandatory=$true)]$Box, [Parameter(Mandatory=$true)]$Primary, [Parameter(Mandatory=$true)]$Secondary, [ValidateSet('IPv4', 'IPv6')][string]$Family = 'IPv4')
    foreach ($item in @(Get-GuiDnsPresetItems -Family $Family)) { [void]$Box.Items.Add($item) }
    $Box.SelectedIndex = 0
    # The handler runs after this function returned, so it finds its boxes through the sender.
    $Box.Tag = @{ Primary = $Primary; Secondary = $Secondary; Family = $Family }
    $Box.Add_SelectionChanged({
        $presetSender = $args[0]
        $presetServers = Get-GuiDnsPresetServers -Index $presetSender.SelectedIndex -Family $presetSender.Tag.Family
        if (-not $presetServers) { return }
        $presetSender.Tag.Primary.Text = $presetServers[0]
        $presetSender.Tag.Secondary.Text = $presetServers[1]
    })
}

function Show-FluentIPDialog {
    <#
    .SYNOPSIS
        The Configure IP dialog. Returns Mode (DHCP or Static), Check (for static settings) and
        SaveProfile, or $null when cancelled.
    #>
    param ([Parameter(Mandatory=$true)]$Row, $Prefill, [object[]]$Profiles = @())
    $ipProfiles = $Profiles
    $ipRow = $Row
    $fieldXaml = @(
        '<UniformGrid Columns="2">',
        (New-FluentFieldXaml -Name 'IPAddress' -Label 'IPv4 address' -Hint 'For example 192.168.1.25'),
        (New-FluentFieldXaml -Name 'SubnetMask' -Label 'Subnet mask or prefix' -Hint 'For example 255.255.255.0 or 24'),
        (New-FluentFieldXaml -Name 'Gateway' -Label 'Default gateway (optional)' -Hint 'Usually your router'),
        (New-FluentDnsPresetXaml),
        (New-FluentFieldXaml -Name 'PrimaryDNS' -Label 'Preferred DNS server'),
        (New-FluentFieldXaml -Name 'SecondaryDNS' -Label 'Alternate DNS server (optional)'),
        '</UniformGrid>'
    ) -join "`n"
    $xaml = @"
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="Configure IP settings" Width="600" SizeToContent="Height" ResizeMode="NoResize"
        ShowInTaskbar="False" WindowStartupLocation="CenterOwner" ThemeMode="System" FontSize="14">
  <Grid>
    <Grid.RowDefinitions><RowDefinition Height="*"/><RowDefinition Height="Auto"/></Grid.RowDefinitions>
    <ScrollViewer VerticalScrollBarVisibility="Auto">
      <StackPanel Margin="24,20,12,8">
        <TextBlock x:Name="Heading" FontSize="20" FontWeight="SemiBold" Margin="0,0,12,0"/>
        <TextBlock x:Name="SubHeading" Margin="0,2,12,16" TextWrapping="Wrap" Foreground="{DynamicResource TextFillColorSecondaryBrush}"/>
        <RadioButton x:Name="DhcpOption" GroupName="Mode" Content="Get settings automatically (DHCP)"/>
        <RadioButton x:Name="StaticOption" GroupName="Mode" Content="Use these settings" Margin="0,6,0,0"/>
        <StackPanel x:Name="StaticPanel" Margin="28,12,0,0">
          <StackPanel x:Name="ProfileRow" Margin="0,0,12,12">
            <TextBlock Text="Fill in from a saved profile" Margin="0,0,0,4"/>
            <ComboBox x:Name="ProfileBox" HorizontalAlignment="Stretch"/>
          </StackPanel>
          $fieldXaml
          <CheckBox x:Name="SaveProfileCheck" Content="Also save these settings as a profile" Margin="0,0,0,8"/>
          <UniformGrid x:Name="SavePanel" Columns="2" Visibility="Collapsed">
            $(New-FluentFieldXaml -Name 'ProfileName' -Label 'Profile name')
            $(New-FluentFieldXaml -Name 'ProfileGroup' -Label 'Group (optional)' -Hint 'For example home, office or lab')
          </UniformGrid>
        </StackPanel>
        <TextBlock x:Name="Note" Margin="0,12,12,8" TextWrapping="Wrap" FontSize="12" Foreground="{DynamicResource TextFillColorSecondaryBrush}"/>
      </StackPanel>
    </ScrollViewer>
    <Border Grid.Row="1" Padding="24,20" BorderThickness="0,1,0,0"
            Background="{DynamicResource SolidBackgroundFillColorBaseBrush}" BorderBrush="{DynamicResource CardStrokeColorDefaultBrush}">
      <DockPanel LastChildFill="False">
        <Button x:Name="IPv6Button" Content="IPv6 settings..." MinWidth="96" DockPanel.Dock="Left"/>
        <Button x:Name="CancelButton" Content="Cancel" MinWidth="96" Margin="8,0,0,0" IsCancel="True" DockPanel.Dock="Right"/>
        <Button x:Name="ApplyButton" Content="Apply" MinWidth="96" IsDefault="True" Style="{DynamicResource AccentButtonStyle}" DockPanel.Dock="Right"/>
      </DockPanel>
    </Border>
  </Grid>
</Window>
"@
    $ipWindow = [System.Windows.Markup.XamlReader]::Parse($xaml)
    $ipUi = @{}
    foreach ($name in @('Heading', 'SubHeading', 'DhcpOption', 'StaticOption', 'StaticPanel', 'ProfileRow', 'ProfileBox', 'SaveProfileCheck', 'SavePanel',
            'Note', 'ApplyButton', 'CancelButton', 'IPv6Button', 'IPAddressBox', 'SubnetMaskBox', 'GatewayBox', 'PrimaryDNSBox', 'SecondaryDNSBox',
            'IPAddressError', 'SubnetMaskError', 'GatewayError', 'PrimaryDNSError', 'SecondaryDNSError', 'ProfileNameBox', 'ProfileGroupBox', 'ProfileNameError')) {
        $ipUi[$name] = $ipWindow.FindName($name)
    }
    $ipUi.Heading.Text = "IP settings for $($ipRow.Name)"
    $ipUi.SubHeading.Text = "Now: $($ipRow.Mode), $($ipRow.AddressText)"
    $ipUi.Note.Text = Get-GuiIPDialogNote -Prefill $Prefill -Row $ipRow
    Register-FluentDnsPresetBox -Box $ipWindow.FindName('DnsPresetBox') -Primary $ipUi.PrimaryDNSBox -Secondary $ipUi.SecondaryDNSBox

    $initial = Get-GuiIPDialogDefaults -Row $ipRow -Prefill $Prefill
    foreach ($field in @('IPAddress', 'SubnetMask', 'Gateway', 'PrimaryDNS', 'SecondaryDNS')) { $ipUi["${field}Box"].Text = [string]$initial[$field] }
    $ipUi.ProfileNameBox.Text = "$($ipRow.Name) $($initial.IPAddress)".Trim()
    if ($Prefill -or $ipRow.Mode -ne 'DHCP') { $ipUi.StaticOption.IsChecked = $true } else { $ipUi.DhcpOption.IsChecked = $true }

    if ($ipProfiles.Count) {
        [void]$ipUi.ProfileBox.Items.Add('Choose a profile')
        foreach ($ipProfile in $ipProfiles) { [void]$ipUi.ProfileBox.Items.Add((Get-GuiProfileLabel -IPProfile $ipProfile)) }
        $ipUi.ProfileBox.SelectedIndex = 0
        $ipUi.ProfileBox.Add_SelectionChanged({
            $index = $ipUi.ProfileBox.SelectedIndex - 1
            if ($index -lt 0) { return }
            $ipProfile = $ipProfiles[$index]
            # Its IPv6 part is applied after IPv4 (see Invoke-GuiConfigureAdapter).
            $ipUi['ChosenProfile'] = $ipProfile
            foreach ($field in @('IPAddress', 'SubnetMask', 'Gateway', 'PrimaryDNS', 'SecondaryDNS')) { $ipUi["${field}Box"].Text = [string]$ipProfile.$field }
            $ipUi.StaticOption.IsChecked = $true
        })
    } else {
        $ipUi.ProfileRow.Visibility = [System.Windows.Visibility]::Collapsed
    }
    $updateMode = {
        $static = [bool]$ipUi.StaticOption.IsChecked
        $ipUi.StaticPanel.IsEnabled = $static
        $ipUi.StaticPanel.Opacity = $(if ($static) { 1.0 } else { 0.5 })
    }
    $ipUi.DhcpOption.Add_Checked($updateMode)
    $ipUi.StaticOption.Add_Checked($updateMode)
    & $updateMode
    $ipUi.SaveProfileCheck.Add_Click({
        $ipUi.SavePanel.Visibility = $(if ($ipUi.SaveProfileCheck.IsChecked) { 'Visible' } else { 'Collapsed' })
    })

    $script:FluentIPDialogResult = $null
    $ipUi.CancelButton.Add_Click({ $ipWindow.Close() })
    $ipUi.IPv6Button.Add_Click({
        $script:FluentIPDialogResult = [pscustomobject]@{ Mode = 'IPv6'; Check = $null; SaveProfile = $null }
        $ipWindow.Close()
    })
    $ipUi.ApplyButton.Add_Click({
        foreach ($field in @('IPAddress', 'SubnetMask', 'Gateway', 'PrimaryDNS', 'SecondaryDNS', 'ProfileName')) { $ipUi["${field}Error"].Visibility = 'Collapsed' }
        if ($ipUi.DhcpOption.IsChecked) {
            $script:FluentIPDialogResult = [pscustomobject]@{ Mode = 'DHCP'; Check = $null; SaveProfile = $null }
            $ipWindow.Close()
            return
        }
        $check = Test-GuiStaticInput -IPAddress $ipUi.IPAddressBox.Text -SubnetMask $ipUi.SubnetMaskBox.Text -Gateway $ipUi.GatewayBox.Text `
            -PrimaryDNS $ipUi.PrimaryDNSBox.Text -SecondaryDNS $ipUi.SecondaryDNSBox.Text
        $firstError = $null
        foreach ($field in $check.Errors.Keys) {
            $ipUi["${field}Error"].Text = $check.Errors[$field]
            $ipUi["${field}Error"].Visibility = 'Visible'
            if (-not $firstError) { $firstError = $ipUi["${field}Box"] }
        }
        $save = $null
        if ($ipUi.SaveProfileCheck.IsChecked) {
            if ([string]::IsNullOrWhiteSpace($ipUi.ProfileNameBox.Text)) {
                $ipUi.ProfileNameError.Text = 'Enter a name for the profile.'
                $ipUi.ProfileNameError.Visibility = 'Visible'
                if (-not $firstError) { $firstError = $ipUi.ProfileNameBox }
            } elseif ($check.IsValid) {
                $save = New-GuiProfileRequest -Name $ipUi.ProfileNameBox.Text -Environment $ipUi.ProfileGroupBox.Text -InterfaceName $ipRow.Name -Values $check.Values
            }
        }
        if ($firstError) { [void]$firstError.Focus(); $firstError.SelectAll(); return }
        $script:FluentIPDialogResult = [pscustomobject]@{ Mode = 'Static'; Check = $check; SaveProfile = $save; Profile = $ipUi['ChosenProfile'] }
        $ipWindow.Close()
    })
    $ipWindow.Add_ContentRendered({ if ($ipUi.StaticOption.IsChecked) { [void]$ipUi.IPAddressBox.Focus(); $ipUi.IPAddressBox.SelectAll() } })
    [void](Show-FluentWindowDialog -Window $ipWindow)
    return $script:FluentIPDialogResult
}

function Show-FluentIPv6Dialog {
    <#
    .SYNOPSIS
        The IPv6 settings dialog. Returns Mode (Automatic, Static or Off) and Check (for static
        settings), or $null when cancelled.
    #>
    param ([Parameter(Mandatory=$true)]$Row, [Parameter(Mandatory=$true)]$Info, $Prefill)
    $fieldXaml = @(
        '<UniformGrid Columns="2">',
        (New-FluentFieldXaml -Name 'IPAddress' -Label 'IPv6 address' -Hint 'For example fd12:3456:789a:1::10'),
        (New-FluentFieldXaml -Name 'PrefixLength' -Label 'Prefix length' -Hint 'Almost always 64'),
        (New-FluentFieldXaml -Name 'Gateway' -Label 'Default gateway (optional)' -Hint 'Often the router''s link-local address, such as fe80::1'),
        (New-FluentDnsPresetXaml),
        (New-FluentFieldXaml -Name 'PrimaryDNS' -Label 'Preferred DNS server (optional)'),
        (New-FluentFieldXaml -Name 'SecondaryDNS' -Label 'Alternate DNS server (optional)'),
        '</UniformGrid>'
    ) -join "`n"
    $xaml = @"
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="IPv6 settings" Width="600" SizeToContent="Height" ResizeMode="NoResize"
        ShowInTaskbar="False" WindowStartupLocation="CenterOwner" ThemeMode="System" FontSize="14">
  <Grid>
    <Grid.RowDefinitions><RowDefinition Height="*"/><RowDefinition Height="Auto"/></Grid.RowDefinitions>
    <ScrollViewer VerticalScrollBarVisibility="Auto">
      <StackPanel Margin="24,20,12,8">
        <TextBlock x:Name="Heading" FontSize="20" FontWeight="SemiBold" Margin="0,0,12,0"/>
        <TextBlock x:Name="SubHeading" Margin="0,2,12,16" TextWrapping="Wrap" Foreground="{DynamicResource TextFillColorSecondaryBrush}"/>
        <RadioButton x:Name="AutoOption" GroupName="Mode" Content="Get IPv6 settings automatically"/>
        <RadioButton x:Name="StaticOption" GroupName="Mode" Content="Use these settings" Margin="0,6,0,0"/>
        <StackPanel x:Name="StaticPanel" Margin="28,12,0,0">
          $fieldXaml
        </StackPanel>
        <RadioButton x:Name="OffOption" GroupName="Mode" Content="Turn IPv6 off for this adapter" Margin="0,6,0,0"/>
        <TextBlock x:Name="Note" Margin="0,12,12,8" TextWrapping="Wrap" FontSize="12" Foreground="{DynamicResource TextFillColorSecondaryBrush}"/>
      </StackPanel>
    </ScrollViewer>
    <Border Grid.Row="1" Padding="24,20" BorderThickness="0,1,0,0"
            Background="{DynamicResource SolidBackgroundFillColorBaseBrush}" BorderBrush="{DynamicResource CardStrokeColorDefaultBrush}">
      <StackPanel Orientation="Horizontal" HorizontalAlignment="Right">
        <Button x:Name="ApplyButton" Content="Apply" MinWidth="96" IsDefault="True" Style="{DynamicResource AccentButtonStyle}"/>
        <Button x:Name="CancelButton" Content="Cancel" MinWidth="96" Margin="8,0,0,0" IsCancel="True"/>
      </StackPanel>
    </Border>
  </Grid>
</Window>
"@
    $v6Window = [System.Windows.Markup.XamlReader]::Parse($xaml)
    $v6Fields = @('IPAddress', 'PrefixLength', 'Gateway', 'PrimaryDNS', 'SecondaryDNS')
    $v6Ui = @{}
    foreach ($name in @('Heading', 'SubHeading', 'AutoOption', 'StaticOption', 'OffOption', 'StaticPanel', 'Note', 'ApplyButton', 'CancelButton')) {
        $v6Ui[$name] = $v6Window.FindName($name)
    }
    foreach ($field in $v6Fields) { $v6Ui["${field}Box"] = $v6Window.FindName("${field}Box"); $v6Ui["${field}Error"] = $v6Window.FindName("${field}Error") }
    $v6Ui.Heading.Text = "IPv6 settings for $($Row.Name)"
    $v6Ui.SubHeading.Text = Get-GuiIPv6StateText -Info $Info
    $v6Ui.Note.Text = "IPv4 does not change. Static settings replace the automatic IPv6 addresses; the link-local address (fe80::) stays. A backup is made first and restored if something fails." + (Get-GuiRemoteSessionWarning)
    $initial = Get-GuiIPv6DialogDefaults -Info $Info -Prefill $Prefill
    foreach ($field in $v6Fields) { $v6Ui["${field}Box"].Text = [string]$initial[$field] }
    Register-FluentDnsPresetBox -Box $v6Window.FindName('DnsPresetBox') -Primary $v6Ui.PrimaryDNSBox -Secondary $v6Ui.SecondaryDNSBox -Family IPv6
    if ($initial.Mode -eq 'Static') { $v6Ui.StaticOption.IsChecked = $true } else { $v6Ui.AutoOption.IsChecked = $true }
    $v6UpdateMode = {
        $v6IsStatic = [bool]$v6Ui.StaticOption.IsChecked
        $v6Ui.StaticPanel.IsEnabled = $v6IsStatic
        $v6Ui.StaticPanel.Opacity = $(if ($v6IsStatic) { 1.0 } else { 0.5 })
    }
    foreach ($option in @($v6Ui.AutoOption, $v6Ui.StaticOption, $v6Ui.OffOption)) { $option.Add_Checked($v6UpdateMode) }
    & $v6UpdateMode

    $script:FluentIPv6DialogResult = $null
    $v6Ui.CancelButton.Add_Click({ $v6Window.Close() })
    $v6Ui.ApplyButton.Add_Click({
        foreach ($field in $v6Fields) { $v6Ui["${field}Error"].Visibility = 'Collapsed' }
        if (-not $v6Ui.StaticOption.IsChecked) {
            $script:FluentIPv6DialogResult = [pscustomobject]@{ Mode = $(if ($v6Ui.OffOption.IsChecked) { 'Off' } else { 'Automatic' }); Check = $null }
            $v6Window.Close()
            return
        }
        $check = Test-IPv6StaticInput -IPAddress $v6Ui.IPAddressBox.Text -PrefixLength $v6Ui.PrefixLengthBox.Text -Gateway $v6Ui.GatewayBox.Text `
            -PrimaryDNS $v6Ui.PrimaryDNSBox.Text -SecondaryDNS $v6Ui.SecondaryDNSBox.Text
        $firstError = $null
        foreach ($field in $check.Errors.Keys) {
            $v6Ui["${field}Error"].Text = $check.Errors[$field]
            $v6Ui["${field}Error"].Visibility = 'Visible'
            if (-not $firstError) { $firstError = $v6Ui["${field}Box"] }
        }
        if ($firstError) { [void]$firstError.Focus(); $firstError.SelectAll(); return }
        $script:FluentIPv6DialogResult = [pscustomobject]@{ Mode = 'Static'; Check = $check }
        $v6Window.Close()
    })
    $v6Window.Add_ContentRendered({ if ($v6Ui.StaticOption.IsChecked) { [void]$v6Ui.IPAddressBox.Focus(); $v6Ui.IPAddressBox.SelectAll() } })
    [void](Show-FluentWindowDialog -Window $v6Window)
    return $script:FluentIPv6DialogResult
}

function Show-FluentInputDialog {
    <# .SYNOPSIS
        Windows 11 style dialog that asks for one line of text. Returns it, or $null when cancelled.
    #>
    param ([string]$Title, [string]$Prompt, [string]$Text = '', [string]$OkText = 'OK', [scriptblock]$Validate)
    $inputValidate = $Validate
    $xaml = @'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="Network Configuration" Width="460" SizeToContent="Height" ResizeMode="NoResize"
        ShowInTaskbar="False" WindowStartupLocation="CenterOwner" ThemeMode="System" FontSize="14">
  <Grid>
    <Grid.RowDefinitions><RowDefinition Height="*"/><RowDefinition Height="Auto"/></Grid.RowDefinitions>
    <StackPanel Margin="24,20,24,24">
      <TextBlock x:Name="Heading" FontSize="20" FontWeight="SemiBold" TextWrapping="Wrap"/>
      <TextBlock x:Name="PromptText" Margin="0,10,0,6" TextWrapping="Wrap"/>
      <TextBox x:Name="InputBox"/>
      <TextBlock x:Name="ErrorText" Margin="0,6,0,0" TextWrapping="Wrap" Foreground="{DynamicResource SystemFillColorCriticalBrush}" Visibility="Collapsed"/>
    </StackPanel>
    <Border Grid.Row="1" Padding="24,20" BorderThickness="0,1,0,0"
            Background="{DynamicResource SolidBackgroundFillColorBaseBrush}" BorderBrush="{DynamicResource CardStrokeColorDefaultBrush}">
      <StackPanel Orientation="Horizontal" HorizontalAlignment="Right">
        <Button x:Name="OkButton" MinWidth="96" IsDefault="True" Style="{DynamicResource AccentButtonStyle}"/>
        <Button x:Name="CancelButton" Content="Cancel" MinWidth="96" Margin="8,0,0,0" IsCancel="True"/>
      </StackPanel>
    </Border>
  </Grid>
</Window>
'@
    $inputWindow = [System.Windows.Markup.XamlReader]::Parse($xaml)
    $inputWindow.Title = $Title
    $inputWindow.FindName('Heading').Text = $Title
    $inputWindow.FindName('PromptText').Text = $Prompt
    $inputBox = $inputWindow.FindName('InputBox')
    $inputBox.Text = $Text
    $inputError = $inputWindow.FindName('ErrorText')
    $inputOk = $inputWindow.FindName('OkButton')
    $inputOk.Content = $OkText
    $script:GuiInputResult = $null
    $inputCheck = {
        $problem = if ($inputValidate) { [string](& $inputValidate $inputBox.Text) } else { '' }
        $inputError.Text = $problem
        $inputError.Visibility = $(if ($problem) { 'Visible' } else { 'Collapsed' })
        $inputOk.IsEnabled = -not $problem
        return (-not $problem)
    }
    $inputBox.Add_TextChanged({ [void](& $inputCheck) })
    $inputOk.Add_Click({ if (& $inputCheck) { $script:GuiInputResult = $inputBox.Text; $inputWindow.Close() } })
    $inputWindow.Add_ContentRendered({ [void]$inputBox.Focus(); $inputBox.SelectAll() })
    [void](Show-FluentWindowDialog -Window $inputWindow)
    return $script:GuiInputResult
}

function Show-FluentToolDialog {
    <#
    .SYNOPSIS
        Shows one network tool: its inputs, a Run button and the output. A Live tool has no button:
        its result follows the inputs.
    #>
    param ([Parameter(Mandatory=$true)]$Tool, $Row)
    $toolRow = $Row
    $toolDefinition = $Tool
    $toolHeight = if ($toolDefinition.Height) { [int]$toolDefinition.Height } else { 560 }
    $xaml = @"
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="$(ConvertTo-XmlText $toolDefinition.Title)" Width="720" Height="$toolHeight" MinWidth="460" MinHeight="340"
        ShowInTaskbar="False" WindowStartupLocation="CenterOwner" ThemeMode="System" FontSize="14">
  <Window.Resources>$(Get-FluentKindStyleXaml)</Window.Resources>
  <Grid Margin="24,20,24,20">
    <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="*"/><RowDefinition Height="Auto"/></Grid.RowDefinitions>
    <TextBlock Text="$(ConvertTo-XmlText $toolDefinition.Title)" FontSize="20" FontWeight="SemiBold"/>
    <TextBlock Grid.Row="1" Text="$(ConvertTo-XmlText $toolDefinition.Description)" TextWrapping="Wrap" Margin="0,2,0,12" Foreground="{DynamicResource TextFillColorSecondaryBrush}"/>
    <WrapPanel x:Name="Inputs" Grid.Row="2" Orientation="Horizontal"/>
    <Border Grid.Row="3" Margin="0,8,0,0" CornerRadius="8" BorderThickness="1" Padding="4"
            Background="{DynamicResource CardBackgroundFillColorDefaultBrush}" BorderBrush="{DynamicResource CardStrokeColorDefaultBrush}">
      <Grid>
        <ListBox x:Name="Output" BorderThickness="0" Background="Transparent" FontFamily="Cascadia Mono, Consolas" FontSize="13"
                 SelectionMode="Extended" ScrollViewer.HorizontalScrollBarVisibility="Auto">
          <ListBox.ContextMenu>
            <ContextMenu>
              <MenuItem x:Name="OutputCopy" Header="Copy" InputGestureText="Ctrl+C"/>
              <MenuItem x:Name="OutputCopyAll" Header="Copy all"/>
            </ContextMenu>
          </ListBox.ContextMenu>
          <ListBox.ItemTemplate><DataTemplate><TextBlock Text="{Binding Text}" Style="{StaticResource KindText}" TextWrapping="NoWrap"/></DataTemplate></ListBox.ItemTemplate>
        </ListBox>
        <TextBlock x:Name="Placeholder" Text="The result appears here." HorizontalAlignment="Center" VerticalAlignment="Center" Foreground="{DynamicResource TextFillColorTertiaryBrush}"/>
        <ProgressBar x:Name="Busy" IsIndeterminate="True" VerticalAlignment="Top" Height="3" MinHeight="0" Margin="6,0,6,0" Visibility="Collapsed"/>
      </Grid>
    </Border>
    <DockPanel Grid.Row="4" Margin="0,16,0,0" LastChildFill="False">
      <Button x:Name="CopyButton" Content="Copy result" DockPanel.Dock="Left" IsEnabled="False"/>
      <Button x:Name="SaveButton" Content="Save..." DockPanel.Dock="Left" Margin="8,0,0,0" IsEnabled="False" ToolTip="Save the result as a text file"/>
      <Button x:Name="CloseButton" Content="Close" MinWidth="96" Margin="8,0,0,0" DockPanel.Dock="Right" IsCancel="True"/>
      <Button x:Name="RunButton" MinWidth="96" DockPanel.Dock="Right" IsDefault="True" Style="{DynamicResource AccentButtonStyle}"/>
    </DockPanel>
  </Grid>
</Window>
"@
    $toolWindow = [System.Windows.Markup.XamlReader]::Parse($xaml)
    $inputs = $toolWindow.FindName('Inputs')
    $toolOutput = $toolWindow.FindName('Output')
    $placeholder = $toolWindow.FindName('Placeholder')
    $toolBusy = $toolWindow.FindName('Busy')
    $runButton = $toolWindow.FindName('RunButton')
    $copyButton = $toolWindow.FindName('CopyButton')
    $toolSaveButton = $toolWindow.FindName('SaveButton')
    $runButton.Content = $toolDefinition.RunText
    $toolControls = @{}
    $toolFirstInput = $null
    foreach ($field in $toolDefinition.Fields) {
        $default = Get-GuiToolDefault -Tool $toolDefinition -Field $field -Row $toolRow
        $panel = New-Object System.Windows.Controls.StackPanel
        $panel.Margin = [System.Windows.Thickness]::new(0, 0, 12, 8)
        if ($field.Kind -eq 'Check') {
            $box = New-Object System.Windows.Controls.CheckBox
            $box.Content = $field.Label
            $box.IsChecked = [bool]$default
            $box.Margin = [System.Windows.Thickness]::new(0, 26, 0, 0)
            [void]$panel.Children.Add($box)
        } else {
            $label = New-Object System.Windows.Controls.TextBlock
            $label.Text = $field.Label
            $label.Margin = [System.Windows.Thickness]::new(0, 0, 0, 4)
            [void]$panel.Children.Add($label)
            if ($field.Kind -eq 'Choice') {
                $box = New-Object System.Windows.Controls.ComboBox
                $box.IsEditable = $true
                $box.Width = 140
                foreach ($choice in $field.Choices) { [void]$box.Items.Add($choice) }
                $box.Text = [string]$default
            } elseif ($field.History) {
                # Typed like a text box; the list holds what was used before.
                $box = New-Object System.Windows.Controls.ComboBox
                $box.IsEditable = $true
                $box.Width = 240
                foreach ($recent in @(Get-GuiToolHistory -Field $field)) { [void]$box.Items.Add($recent) }
                $box.Text = [string]$default
                if ($field.Hint) { $box.ToolTip = $field.Hint }
                if (-not $toolFirstInput) { $toolFirstInput = $box }
            } else {
                $box = New-Object System.Windows.Controls.TextBox
                $box.Width = 240
                $box.Text = [string]$default
                if ($field.Hint) { $box.ToolTip = $field.Hint }
                if (-not $toolFirstInput) { $toolFirstInput = $box }
            }
            [void]$panel.Children.Add($box)
        }
        $toolControls[$field.Name] = $box
        [void]$inputs.Children.Add($panel)
    }
    if (-not $toolDefinition.Fields.Count) { $inputs.Visibility = 'Collapsed' }
    $toolLines = New-Object System.Collections.ObjectModel.ObservableCollection[object]
    $toolOutput.ItemsSource = $toolLines

    $toolReadValues = {
        $values = @{}
        foreach ($field in $toolDefinition.Fields) {
            $control = $toolControls[$field.Name]
            $values[$field.Name] = if ($field.Kind -eq 'Check') { [bool]$control.IsChecked } else { [string]$control.Text }
        }
        $values
    }
    # Live: the tool is quick and local, so it runs here on every change.
    $toolLiveRun = {
        $result = Invoke-GuiInline -CaptureHost -ArgumentList @($toolDefinition.Id, (& $toolReadValues)) -ScriptBlock {
            param($Id, $Values) Invoke-GuiTool -Id $Id -Values $Values }
        $toolLines.Clear()
        # Half-typed input is not a failure: its message is shown quietly.
        foreach ($line in @($result.Lines)) { if ($line.Kind -eq 'Error') { $line.Kind = 'Muted' }; $toolLines.Add($line) }
        $placeholder.Visibility = $(if ($toolLines.Count) { 'Collapsed' } else { 'Visible' })
        $copyButton.IsEnabled = $toolLines.Count -gt 0
        $toolSaveButton.IsEnabled = $copyButton.IsEnabled
    }
    if ($toolDefinition.Live) {
        $runButton.Visibility = 'Collapsed'
        $runButton.IsDefault = $false
        foreach ($control in $toolControls.Values) {
            if ($control -is [System.Windows.Controls.TextBox]) { $control.Add_TextChanged({ & $toolLiveRun }) }
            elseif ($control -is [System.Windows.Controls.CheckBox]) { $control.Add_Click({ & $toolLiveRun }) }
        }
    }
    $runButton.Add_Click({
        if (Test-GuiBusy) { return }
        $values = & $toolReadValues
        Save-GuiToolHistory -Tool $toolDefinition -Values $values
        $toolLines.Clear()
        $placeholder.Visibility = 'Collapsed'
        $toolBusy.Visibility = 'Visible'
        $runButton.IsEnabled = $false
        try {
            $interfaceName = if ($toolRow) { $toolRow.Name } else { '' }
            # Lines appear as the tool prints them.
            [void](Invoke-GuiRunner -ArgumentList @($toolDefinition.Id, $values, $interfaceName) -ScriptBlock {
                param($Id, $Values, $InterfaceName) Invoke-GuiTool -Id $Id -Values $Values -InterfaceName $InterfaceName } -OnLines {
                param($Lines)
                foreach ($line in $Lines) { $toolLines.Add($line) }
                if ($toolLines.Count) { $toolOutput.ScrollIntoView($toolLines[$toolLines.Count - 1]) }
            })
        } catch {
            $toolLines.Add([pscustomobject]@{ Text = "[ERROR] $($_.Exception.Message)"; Kind = 'Error' })
        } finally {
            $toolBusy.Visibility = 'Collapsed'
            $runButton.IsEnabled = $true
        }
        if (-not $toolLines.Count) { $toolLines.Add([pscustomobject]@{ Text = 'No result.'; Kind = 'Muted' }) }
        $copyButton.IsEnabled = $true
        $toolSaveButton.IsEnabled = $true
        $toolOutput.ScrollIntoView($toolLines[$toolLines.Count - 1])
    })
    $copyButton.Add_Click({
        [void](Set-GuiClipboardText -What 'Result' -Text (@($toolLines | ForEach-Object { $_.Text }) -join [Environment]::NewLine))
    })
    $toolSaveButton.Add_Click({ [void](Save-GuiToolOutput -Tool $toolDefinition -Lines @($toolLines | ForEach-Object { [string]$_.Text })) })
    # One result, or a few: select lines, then Ctrl+C or right-click.
    $toolCopySelected = {
        $chosen = @($toolLines | Where-Object { $toolOutput.SelectedItems.Contains($_) })
        if ($chosen.Count) { [void](Set-GuiClipboardText -What $(if ($chosen.Count -eq 1) { 'Line' } else { 'Lines' }) -Text (@($chosen | ForEach-Object { $_.Text }) -join [Environment]::NewLine)) }
    }
    $toolWindow.FindName('OutputCopy').Add_Click({ & $toolCopySelected })
    $toolWindow.FindName('OutputCopyAll').Add_Click({ $copyButton.RaiseEvent((New-Object System.Windows.RoutedEventArgs([System.Windows.Controls.Button]::ClickEvent))) })
    $toolOutput.Add_PreviewKeyDown({
        $keyEvent = $args[1]
        if ($keyEvent.Key -eq 'C' -and ([System.Windows.Input.Keyboard]::Modifiers -band [System.Windows.Input.ModifierKeys]::Control)) { & $toolCopySelected; $keyEvent.Handled = $true }
    })
    $toolWindow.FindName('CloseButton').Add_Click({ $toolWindow.Close() })
    $toolWindow.Add_Closing({ $closingEvent = $args[1]; if (-not $runButton.IsEnabled) { $closingEvent.Cancel = $true } })
    $toolWindow.Add_ContentRendered({
        if ($toolDefinition.Live) { & $toolLiveRun }
        if ($toolDefinition.RunOnOpen) { $runButton.RaiseEvent((New-Object System.Windows.RoutedEventArgs([System.Windows.Controls.Button]::ClickEvent))) }
        if ($toolFirstInput) {
            [void]$toolFirstInput.Focus()
            # An editable list selects its text through the text box inside it.
            $toolTextPart = if ($toolFirstInput -is [System.Windows.Controls.ComboBox]) { $toolFirstInput.Template.FindName('PART_EditableTextBox', $toolFirstInput) } else { $toolFirstInput }
            if ($toolTextPart) { $toolTextPart.SelectAll() }
        } else { [void]$runButton.Focus() }
    })
    [void](Show-FluentWindowDialog -Window $toolWindow)
}

function Show-FluentTrafficDialog {
    <#
    .SYNOPSIS
        Traffic monitor: the download and upload speed of an adapter, live, with a graph of the
        last two minutes. The adapter can be changed in the dialog.
    #>
    param ([string]$AdapterName)
    $xaml = @'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="Traffic monitor" Width="700" Height="500" MinWidth="460" MinHeight="380"
        ShowInTaskbar="False" WindowStartupLocation="CenterOwner" ThemeMode="System" FontSize="14">
  <Grid Margin="24,20,24,16">
    <Grid.RowDefinitions>
      <RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="*"/><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/>
    </Grid.RowDefinitions>
    <DockPanel>
      <TextBlock Text="Traffic" FontSize="20" FontWeight="SemiBold" VerticalAlignment="Center"/>
      <StackPanel Orientation="Horizontal" HorizontalAlignment="Right">
        <ComboBox x:Name="AdapterBox" MinWidth="220" DisplayMemberPath="Label" ToolTip="The adapter to show"/>
        <Button x:Name="PauseButton" Content="Pause" MinWidth="88" Margin="8,0,0,0"/>
      </StackPanel>
    </DockPanel>
    <StackPanel Grid.Row="1" Orientation="Horizontal" Margin="0,16,0,12">
      <StackPanel MinWidth="180">
        <StackPanel Orientation="Horizontal">
          <Rectangle x:Name="DownSwatch" Width="10" Height="10" RadiusX="2" RadiusY="2" Margin="0,0,6,0" VerticalAlignment="Center"/>
          <TextBlock Text="Download" FontSize="12" Foreground="{DynamicResource TextFillColorSecondaryBrush}"/>
        </StackPanel>
        <TextBlock x:Name="DownText" Text="-" FontSize="26" FontWeight="SemiBold"/>
      </StackPanel>
      <StackPanel MinWidth="180">
        <StackPanel Orientation="Horizontal">
          <Rectangle x:Name="UpSwatch" Width="10" Height="10" RadiusX="2" RadiusY="2" Margin="0,0,6,0" VerticalAlignment="Center"/>
          <TextBlock Text="Upload" FontSize="12" Foreground="{DynamicResource TextFillColorSecondaryBrush}"/>
        </StackPanel>
        <TextBlock x:Name="UpText" Text="-" FontSize="26" FontWeight="SemiBold"/>
      </StackPanel>
    </StackPanel>
    <Border Grid.Row="2" CornerRadius="8" BorderThickness="1" Padding="12,8,12,6"
            BorderBrush="{DynamicResource CardStrokeColorDefaultBrush}" Background="{DynamicResource CardBackgroundFillColorDefaultBrush}">
      <Grid>
        <Grid.RowDefinitions><RowDefinition Height="*"/><RowDefinition Height="Auto"/></Grid.RowDefinitions>
        <Canvas x:Name="Graph" ClipToBounds="True"/>
        <TextBlock x:Name="ScaleText" HorizontalAlignment="Left" VerticalAlignment="Top" FontSize="12" Foreground="{DynamicResource TextFillColorSecondaryBrush}"/>
        <DockPanel Grid.Row="1" Margin="0,4,0,0">
          <TextBlock x:Name="SpanText" FontSize="12" Foreground="{DynamicResource TextFillColorSecondaryBrush}"/>
          <TextBlock Text="now" FontSize="12" HorizontalAlignment="Right" Foreground="{DynamicResource TextFillColorSecondaryBrush}"/>
        </DockPanel>
      </Grid>
    </Border>
    <TextBlock x:Name="SummaryText" Grid.Row="3" Margin="0,10,0,0" FontSize="12" TextWrapping="Wrap" Foreground="{DynamicResource TextFillColorSecondaryBrush}"/>
    <DockPanel Grid.Row="4" Margin="0,12,0,0" LastChildFill="False">
      <Button x:Name="CloseButton" Content="Close" MinWidth="96" DockPanel.Dock="Right" IsCancel="True"/>
    </DockPanel>
  </Grid>
</Window>
'@
    $trafficWindow = [System.Windows.Markup.XamlReader]::Parse($xaml)
    $trafficUi = @{}
    foreach ($controlName in @('AdapterBox', 'PauseButton', 'DownSwatch', 'UpSwatch', 'DownText', 'UpText', 'Graph', 'ScaleText', 'SpanText', 'SummaryText', 'CloseButton')) {
        $trafficUi[$controlName] = $trafficWindow.FindName($controlName)
    }
    $trafficState = New-GuiTrafficHistory -Name $null

    # Download in the accent color, upload in orange; both readable in light and dark mode.
    $trafficUpBrush = New-Object System.Windows.Media.SolidColorBrush([System.Windows.Media.Color]::FromRgb(0xF7, 0x63, 0x0C))
    $trafficShapes = @{
        Grid = @(1..3 | ForEach-Object { $gridLine = New-Object System.Windows.Shapes.Line; $gridLine.StrokeThickness = 1; $gridLine.Opacity = 0.2; $gridLine.SetResourceReference([System.Windows.Shapes.Shape]::StrokeProperty, 'TextFillColorSecondaryBrush'); $gridLine })
        DownFill = New-Object System.Windows.Shapes.Polygon
        DownLine = New-Object System.Windows.Shapes.Polyline
        UpLine = New-Object System.Windows.Shapes.Polyline
    }
    $trafficShapes.DownFill.SetResourceReference([System.Windows.Shapes.Shape]::FillProperty, 'AccentFillColorDefaultBrush')
    $trafficShapes.DownFill.Opacity = 0.18
    $trafficShapes.DownLine.SetResourceReference([System.Windows.Shapes.Shape]::StrokeProperty, 'AccentFillColorDefaultBrush')
    $trafficShapes.DownLine.StrokeThickness = 2
    $trafficShapes.DownLine.StrokeLineJoin = 'Round'
    $trafficShapes.UpLine.Stroke = $trafficUpBrush
    $trafficShapes.UpLine.StrokeThickness = 2
    $trafficShapes.UpLine.StrokeLineJoin = 'Round'
    $trafficUi.DownSwatch.SetResourceReference([System.Windows.Shapes.Shape]::FillProperty, 'AccentFillColorDefaultBrush')
    $trafficUi.UpSwatch.Fill = $trafficUpBrush
    foreach ($shape in @($trafficShapes.Grid) + @($trafficShapes.DownFill, $trafficShapes.DownLine, $trafficShapes.UpLine)) { [void]$trafficUi.Graph.Children.Add($shape) }

    $trafficShow = {
        $trafficWidth = $trafficUi.Graph.ActualWidth; $trafficHeight = $trafficUi.Graph.ActualHeight
        $trafficView = Get-GuiTrafficView -History $trafficState -Width $trafficWidth -Height $trafficHeight
        $trafficUi.DownText.Text = $trafficView.DownText
        $trafficUi.UpText.Text = $trafficView.UpText
        $trafficUi.ScaleText.Text = $trafficView.ScaleText
        $trafficUi.SpanText.Text = $trafficView.SpanText
        $trafficUi.SummaryText.Text = $(if ($trafficState.Paused) { 'Paused. ' + $trafficView.Summary } else { $trafficView.Summary })
        for ($trafficIndex = 0; $trafficIndex -lt 3; $trafficIndex++) {
            $trafficLine = $trafficShapes.Grid[$trafficIndex]
            $trafficLine.X1 = 0; $trafficLine.X2 = $trafficWidth
            $trafficLine.Y1 = $trafficLine.Y2 = [Math]::Round($trafficHeight * ($trafficIndex + 1) / 4) + 0.5
        }
        $trafficDown = New-Object System.Windows.Media.PointCollection
        foreach ($trafficPoint in $trafficView.DownPoints) { $trafficDown.Add((New-Object System.Windows.Point($trafficPoint.X, $trafficPoint.Y))) }
        $trafficUp = New-Object System.Windows.Media.PointCollection
        foreach ($trafficPoint in $trafficView.UpPoints) { $trafficUp.Add((New-Object System.Windows.Point($trafficPoint.X, $trafficPoint.Y))) }
        $trafficFill = New-Object System.Windows.Media.PointCollection
        if ($trafficDown.Count -ge 2) {
            foreach ($trafficPoint in $trafficDown) { $trafficFill.Add($trafficPoint) }
            $trafficFill.Add((New-Object System.Windows.Point($trafficDown[$trafficDown.Count - 1].X, $trafficHeight)))
            $trafficFill.Add((New-Object System.Windows.Point($trafficDown[0].X, $trafficHeight)))
        }
        $trafficShapes.DownLine.Points = $trafficDown
        $trafficShapes.UpLine.Points = $trafficUp
        $trafficShapes.DownFill.Points = $trafficFill
    }
    $trafficRead = {
        if (-not $trafficState.Name) { return }
        try {
            $trafficSample = Read-GuiTrafficCounters -Name $trafficState.Name
            if (-not $trafficSample) { $trafficState.Previous = $null; $trafficUi.SummaryText.Text = "$($trafficState.Name) is no longer available."; return }
            [void](Add-GuiTrafficSample -History $trafficState -Sample $trafficSample)
            & $trafficShow
        } catch {
            Write-LogMessage -Message "Traffic monitor could not read $($trafficState.Name): $($_.Exception.Message)" -Level "DEBUG"
        }
    }

    $trafficAdapters = @(Get-GuiTrafficAdapters)
    foreach ($trafficAdapter in $trafficAdapters) { [void]$trafficUi.AdapterBox.Items.Add($trafficAdapter) }
    $trafficStart = @($trafficAdapters | Where-Object { $_.Name -eq $AdapterName })[0]
    if (-not $trafficStart) { $trafficStart = @($trafficAdapters | Where-Object { $_.Up })[0] }
    if (-not $trafficStart) { $trafficStart = $trafficAdapters[0] }
    $trafficUi.AdapterBox.Add_SelectionChanged({
        $trafficChosen = $trafficUi.AdapterBox.SelectedItem
        Reset-GuiTrafficHistory -History $trafficState -Name $(if ($trafficChosen) { $trafficChosen.Name } else { $null })
        & $trafficRead
        & $trafficShow
    })
    if ($trafficStart) { $trafficUi.AdapterBox.SelectedItem = $trafficStart } else { $trafficUi.SummaryText.Text = 'No network adapters found.' }

    $trafficTimer = New-Object System.Windows.Threading.DispatcherTimer
    $trafficTimer.Interval = [TimeSpan]::FromMilliseconds((Get-GuiTrafficInterval))
    $trafficTimer.Add_Tick({ if (-not $trafficState.Paused) { & $trafficRead } })
    $trafficUi.PauseButton.Add_Click({
        $trafficState.Paused = -not $trafficState.Paused
        $trafficUi.PauseButton.Content = $(if ($trafficState.Paused) { 'Resume' } else { 'Pause' })
        # Resuming starts a new measurement: the pause is not counted as a quiet period.
        if (-not $trafficState.Paused) { $trafficState.Previous = $null; & $trafficRead }
        & $trafficShow
    })
    $trafficUi.Graph.Add_SizeChanged({ & $trafficShow })
    $trafficUi.CloseButton.Add_Click({ $trafficWindow.Close() })
    $trafficWindow.Add_Loaded({ $trafficTimer.Start(); & $trafficShow })
    $trafficWindow.Add_Closed({ $trafficTimer.Stop() })
    [void](Show-FluentWindowDialog -Window $trafficWindow)
}

function Show-FluentProfileEditor {
    <#
    .SYNOPSIS
        Edits a profile's name, group and settings. Returns the Save-IPProfile parameters, or $null
        when cancelled.
    #>
    param ([string]$Title, [Parameter(Mandatory=$true)][hashtable]$Values, $Owner)
    $fieldXaml = @(
        '<UniformGrid Columns="2">',
        (New-FluentFieldXaml -Name 'ProfileName' -Label 'Profile name'),
        (New-FluentFieldXaml -Name 'ProfileGroup' -Label 'Group (optional)' -Hint 'For example home, office or lab'),
        (New-FluentFieldXaml -Name 'IPAddress' -Label 'IPv4 address' -Hint 'For example 192.168.1.25'),
        (New-FluentFieldXaml -Name 'SubnetMask' -Label 'Subnet mask or prefix' -Hint 'For example 255.255.255.0 or 24'),
        (New-FluentFieldXaml -Name 'Gateway' -Label 'Default gateway (optional)' -Hint 'Usually your router'),
        '<Border/>',
        (New-FluentFieldXaml -Name 'PrimaryDNS' -Label 'Preferred DNS server'),
        (New-FluentFieldXaml -Name 'SecondaryDNS' -Label 'Alternate DNS server (optional)'),
        '</UniformGrid>',
        '<TextBlock Text="IPv6 (optional)" FontWeight="SemiBold" Margin="0,4,12,2"/>',
        '<TextBlock Text="Leave the address empty to keep the adapter''s IPv6 as it is." FontSize="12" Margin="0,0,12,10" TextWrapping="Wrap" Foreground="{DynamicResource TextFillColorSecondaryBrush}"/>',
        '<UniformGrid Columns="2">',
        (New-FluentFieldXaml -Name 'IPv6Address' -Label 'IPv6 address' -Hint 'For example fd12:3456:789a:1::10'),
        (New-FluentFieldXaml -Name 'IPv6PrefixLength' -Label 'Prefix length' -Hint 'Empty means 64'),
        (New-FluentFieldXaml -Name 'IPv6Gateway' -Label 'IPv6 gateway (optional)'),
        '<Border/>',
        (New-FluentFieldXaml -Name 'IPv6PrimaryDNS' -Label 'IPv6 preferred DNS (optional)'),
        (New-FluentFieldXaml -Name 'IPv6SecondaryDNS' -Label 'IPv6 alternate DNS (optional)'),
        '</UniformGrid>'
    ) -join "`n"
    $xaml = @"
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="IP profile" Width="600" SizeToContent="Height" ResizeMode="NoResize"
        ShowInTaskbar="False" WindowStartupLocation="CenterOwner" ThemeMode="System" FontSize="14">
  <Grid>
    <Grid.RowDefinitions><RowDefinition Height="*"/><RowDefinition Height="Auto"/></Grid.RowDefinitions>
    <ScrollViewer VerticalScrollBarVisibility="Auto" MaxHeight="720">
    <StackPanel Margin="24,20,12,8">
      <TextBlock x:Name="Heading" FontSize="20" FontWeight="SemiBold" Margin="0,0,12,0" TextWrapping="Wrap"/>
      <TextBlock Margin="0,2,12,16" TextWrapping="Wrap" Foreground="{DynamicResource TextFillColorSecondaryBrush}"
                 Text="Saving changes only the profile. Apply it to an adapter from the IP profiles list."/>
      $fieldXaml
    </StackPanel>
    </ScrollViewer>
    <Border Grid.Row="1" Padding="24,20" BorderThickness="0,1,0,0"
            Background="{DynamicResource SolidBackgroundFillColorBaseBrush}" BorderBrush="{DynamicResource CardStrokeColorDefaultBrush}">
      <StackPanel Orientation="Horizontal" HorizontalAlignment="Right">
        <Button x:Name="SaveButton" Content="Save" MinWidth="96" IsDefault="True" Style="{DynamicResource AccentButtonStyle}"/>
        <Button x:Name="CancelButton" Content="Cancel" MinWidth="96" Margin="8,0,0,0" IsCancel="True"/>
      </StackPanel>
    </Border>
  </Grid>
</Window>
"@
    $profEdWindow = [System.Windows.Markup.XamlReader]::Parse($xaml)
    $profEdWindow.Title = $Title
    $profEdWindow.FindName('Heading').Text = $Title
    $profEdFields = @('ProfileName', 'ProfileGroup', 'IPAddress', 'SubnetMask', 'Gateway', 'PrimaryDNS', 'SecondaryDNS',
        'IPv6Address', 'IPv6PrefixLength', 'IPv6Gateway', 'IPv6PrimaryDNS', 'IPv6SecondaryDNS')
    $profEdUi = @{}
    foreach ($field in $profEdFields) {
        $profEdUi["${field}Box"] = $profEdWindow.FindName("${field}Box")
        $profEdUi["${field}Error"] = $profEdWindow.FindName("${field}Error")
    }
    $profEdUi.ProfileNameBox.Text = [string]$Values.Name
    $profEdUi.ProfileGroupBox.Text = [string]$Values.Environment
    foreach ($field in ($profEdFields | Select-Object -Skip 2)) { $profEdUi["${field}Box"].Text = [string]$Values[$field] }

    $script:FluentProfileEditorResult = $null
    $profEdWindow.FindName('CancelButton').Add_Click({ $profEdWindow.Close() })
    $profEdWindow.FindName('SaveButton').Add_Click({
        foreach ($field in $profEdFields) { $profEdUi["${field}Error"].Visibility = 'Collapsed' }
        $profEdCheck = Test-GuiProfileInput -Name $profEdUi.ProfileNameBox.Text -Environment $profEdUi.ProfileGroupBox.Text `
            -IPAddress $profEdUi.IPAddressBox.Text -SubnetMask $profEdUi.SubnetMaskBox.Text -Gateway $profEdUi.GatewayBox.Text `
            -PrimaryDNS $profEdUi.PrimaryDNSBox.Text -SecondaryDNS $profEdUi.SecondaryDNSBox.Text `
            -IPv6Address $profEdUi.IPv6AddressBox.Text -IPv6PrefixLength $profEdUi.IPv6PrefixLengthBox.Text -IPv6Gateway $profEdUi.IPv6GatewayBox.Text `
            -IPv6PrimaryDNS $profEdUi.IPv6PrimaryDNSBox.Text -IPv6SecondaryDNS $profEdUi.IPv6SecondaryDNSBox.Text
        if (-not $profEdCheck.IsValid) {
            $profEdFirst = $null
            foreach ($field in $profEdCheck.Errors.Keys) {
                $profEdUi["${field}Error"].Text = $profEdCheck.Errors[$field]
                $profEdUi["${field}Error"].Visibility = 'Visible'
                if (-not $profEdFirst) { $profEdFirst = $profEdUi["${field}Box"] }
            }
            [void]$profEdFirst.Focus(); $profEdFirst.SelectAll()
            return
        }
        $script:FluentProfileEditorResult = $profEdCheck.Request
        $profEdWindow.Close()
    })
    $profEdWindow.Add_ContentRendered({ [void]$profEdUi.ProfileNameBox.Focus(); $profEdUi.ProfileNameBox.SelectAll() })
    [void](Show-FluentWindowDialog -Window $profEdWindow -Owner $Owner)
    return $script:FluentProfileEditorResult
}

function Show-FluentProfilesDialog {
    <#
    .SYNOPSIS
        Lists saved IP profiles to apply, make, edit or delete. Returns the profile and the name of
        the adapter to apply it to, or $null.
    #>
    param ([object[]]$Rows = @(), $Selected)
    $xaml = @"
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="IP profiles" Width="780" Height="520" MinWidth="600" MinHeight="360"
        ShowInTaskbar="False" WindowStartupLocation="CenterOwner" ThemeMode="System" FontSize="14">
  <Grid Margin="24,20,24,20">
    <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="*"/><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/></Grid.RowDefinitions>
    <TextBlock Text="IP profiles" FontSize="20" FontWeight="SemiBold"/>
    <TextBlock Grid.Row="1" Margin="0,2,0,12" TextWrapping="Wrap" Foreground="{DynamicResource TextFillColorSecondaryBrush}"
               Text="Saved static IPv4 settings. Choose a profile and an adapter, then Apply: the settings are shown before anything changes."/>
    <Border Grid.Row="2" CornerRadius="8" BorderThickness="1" Padding="4"
            Background="{DynamicResource CardBackgroundFillColorDefaultBrush}" BorderBrush="{DynamicResource CardStrokeColorDefaultBrush}">
      <Grid>
        <ListView x:Name="ProfileList" BorderThickness="0" Background="Transparent" SelectionMode="Single">
          <ListView.View>
            <GridView>
              <GridViewColumn Header="Group" Width="110" DisplayMemberBinding="{Binding Environment}"/>
              <GridViewColumn Header="Name" Width="190" DisplayMemberBinding="{Binding Name}"/>
              <GridViewColumn Header="Address" Width="160" DisplayMemberBinding="{Binding AddressText}"/>
              <GridViewColumn Header="Gateway" Width="120" DisplayMemberBinding="{Binding Gateway}"/>
              <GridViewColumn Header="DNS" Width="140" DisplayMemberBinding="{Binding DnsText}"/>
            </GridView>
          </ListView.View>
        </ListView>
        <TextBlock x:Name="Empty" Text="No profiles yet. Choose New, or save one from Configure IP." HorizontalAlignment="Center" VerticalAlignment="Center"
                   TextWrapping="Wrap" Foreground="{DynamicResource TextFillColorSecondaryBrush}" Visibility="Collapsed"/>
      </Grid>
    </Border>
    <Grid Grid.Row="3" Margin="0,12,0,0">
      <Grid.ColumnDefinitions><ColumnDefinition Width="Auto"/><ColumnDefinition Width="*"/></Grid.ColumnDefinitions>
      <TextBlock Text="Apply to" VerticalAlignment="Center" Margin="0,0,12,0"/>
      <ComboBox x:Name="AdapterBox" Grid.Column="1" HorizontalAlignment="Stretch"/>
    </Grid>
    <DockPanel Grid.Row="4" Margin="0,16,0,0" LastChildFill="False">
      <Button x:Name="NewButton" Content="New..." DockPanel.Dock="Left" ToolTip="New profile (Ctrl+N)"/>
      <Button x:Name="EditButton" Content="Edit..." DockPanel.Dock="Left" Margin="8,0,0,0" IsEnabled="False" ToolTip="Edit the profile (F2)"/>
      <Button x:Name="DeleteButton" Content="Delete" DockPanel.Dock="Left" Margin="8,0,0,0" IsEnabled="False" ToolTip="Delete the profile (Delete)"/>
      <Button x:Name="FolderButton" Content="Open folder" DockPanel.Dock="Left" Margin="8,0,0,0" ToolTip="Open the profiles folder (Ctrl+O)"/>
      <Button x:Name="CloseButton" Content="Close" MinWidth="96" Margin="8,0,0,0" DockPanel.Dock="Right" IsCancel="True"/>
      <Button x:Name="ApplyButton" Content="Apply..." MinWidth="96" DockPanel.Dock="Right" IsEnabled="False" IsDefault="True" Style="{DynamicResource AccentButtonStyle}"/>
    </DockPanel>
  </Grid>
</Window>
"@
    $profWindow = [System.Windows.Markup.XamlReader]::Parse($xaml)
    $profList = $profWindow.FindName('ProfileList')
    $profEmpty = $profWindow.FindName('Empty')
    $profApply = $profWindow.FindName('ApplyButton')
    $profEdit = $profWindow.FindName('EditButton')
    $profDelete = $profWindow.FindName('DeleteButton')
    $profAdapterBox = $profWindow.FindName('AdapterBox')
    $profRows = @($Rows | Where-Object { $_ })
    $profSelectedRow = $Selected
    foreach ($adapterRow in $profRows) { [void]$profAdapterBox.Items.Add((Get-GuiAdapterChoiceLabel -Row $adapterRow)) }
    if ($profRows.Count) {
        $profAdapterBox.SelectedIndex = 0
        for ($index = 0; $index -lt $profRows.Count; $index++) {
            if ($Selected -and $profRows[$index].Name -eq $Selected.Name) { $profAdapterBox.SelectedIndex = $index; break }
        }
    } else {
        $profAdapterBox.IsEnabled = $false
    }
    $profUpdateButtons = {
        $profHas = $null -ne $profList.SelectedItem
        $profApply.IsEnabled = $profHas -and $profAdapterBox.SelectedIndex -ge 0
        $profEdit.IsEnabled = $profHas
        $profDelete.IsEnabled = $profHas
    }
    $profReload = {
        param([string]$SelectPath)
        $profItems = @(Get-IPProfiles | ForEach-Object { ConvertTo-GuiProfileRow -IPProfile $_ })
        $profList.ItemsSource = $profItems
        $profEmpty.Visibility = $(if ($profItems.Count) { 'Collapsed' } else { 'Visible' })
        if ($SelectPath) {
            $profMatch = @($profItems | Where-Object { $_.Path -eq $SelectPath } | Select-Object -First 1)
            if ($profMatch.Count) { $profList.SelectedItem = $profMatch[0]; $profList.ScrollIntoView($profMatch[0]) }
        }
        & $profUpdateButtons
    }
    & $profReload
    $profList.Add_SelectionChanged($profUpdateButtons)
    $profAdapterBox.Add_SelectionChanged($profUpdateButtons)
    $script:FluentProfileChoice = $null
    $profChoose = {
        if (-not $profList.SelectedItem -or $profAdapterBox.SelectedIndex -lt 0) { return }
        $script:FluentProfileChoice = [pscustomobject]@{ Profile = $profList.SelectedItem.Profile; AdapterName = $profRows[$profAdapterBox.SelectedIndex].Name }
        $profWindow.Close()
    }
    $profApply.Add_Click($profChoose)
    $profList.Add_MouseDoubleClick({
        $listArgs = $args[1]
        if ($listArgs.OriginalSource -is [System.Windows.FrameworkElement] -and $listArgs.OriginalSource.DataContext -is [pscustomobject]) { & $profChoose } })
    $profCreate = {
        $profSaved = Invoke-GuiEditProfile -Row $profSelectedRow -Owner $profWindow
        if ($profSaved) { & $profReload $profSaved }
    }
    $profChange = {
        if (-not $profList.SelectedItem) { return }
        $profSaved = Invoke-GuiEditProfile -IPProfile $profList.SelectedItem.Profile -Owner $profWindow
        if ($profSaved) { & $profReload $profSaved }
    }
    $profWindow.FindName('NewButton').Add_Click($profCreate)
    $profEdit.Add_Click($profChange)
    $profRemove = {
        $profItem = $profList.SelectedItem
        if (-not $profItem) { return }
        $answer = Show-GuiMessage -Title 'Delete profile' -Icon Warning -Buttons YesNo -DefaultButton Second -YesText 'Delete' -NoText 'Cancel' `
            -Message "Delete the profile '$($profItem.Name)' ($($profItem.Environment))?"
        if ($answer -ne 'Yes') { return }
        try { [void](Remove-IPProfile -Path $profItem.Path 6>$null) } catch { [void](Show-GuiMessage -Icon Error -Title 'Profile' -Message $_.Exception.Message) }
        & $profReload
    }
    $profDelete.Add_Click($profRemove)
    $profList.Add_KeyDown({ if ($args[1].Key -eq 'Delete') { $args[1].Handled = $true; & $profRemove } })
    $profOpenFolder = {
        if (-not (Test-Path -LiteralPath $script:ProfilesPath)) { New-Item -Path $script:ProfilesPath -ItemType Directory -Force | Out-Null }
        Start-Process -FilePath 'explorer.exe' -ArgumentList "`"$script:ProfilesPath`"" }
    $profWindow.FindName('FolderButton').Add_Click($profOpenFolder)
    $profWindow.Add_PreviewKeyDown({
        $profKeyEvent = $args[1]
        $profCtrl = ([System.Windows.Input.Keyboard]::Modifiers -band [System.Windows.Input.ModifierKeys]::Control) -ne 0
        $profHandled = $true
        if ($profCtrl -and $profKeyEvent.Key -eq 'N') { & $profCreate }
        elseif (($profKeyEvent.Key -eq 'F2' -and -not $profCtrl) -or ($profCtrl -and $profKeyEvent.Key -eq 'E')) { & $profChange }
        elseif ($profCtrl -and $profKeyEvent.Key -eq 'O') { & $profOpenFolder }
        else { $profHandled = $false }
        if ($profHandled) { $profKeyEvent.Handled = $true }
    })
    $profWindow.FindName('CloseButton').Add_Click({ $profWindow.Close() })
    [void](Show-FluentWindowDialog -Window $profWindow)
    return $script:FluentProfileChoice
}

function Show-FluentPreferencesDialog {
    <#
    .SYNOPSIS
        Preferences. Returns $true when a change needs a restart of the window.
    #>
    $prefCurrent = Get-NetworkPreferences
    $fluent = Get-FluentAvailability
    $xaml = @'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="Preferences" Width="520" SizeToContent="Height" ResizeMode="NoResize"
        ShowInTaskbar="False" WindowStartupLocation="CenterOwner" ThemeMode="System" FontSize="14">
  <Grid>
    <Grid.RowDefinitions><RowDefinition Height="*"/><RowDefinition Height="Auto"/></Grid.RowDefinitions>
    <StackPanel Margin="24,20,24,16">
      <TextBlock Text="Preferences" FontSize="20" FontWeight="SemiBold" Margin="0,0,0,12"/>
      <TextBlock Text="When the script starts" FontWeight="SemiBold" Margin="0,4,0,6"/>
      <RadioButton x:Name="ModePrompt" GroupName="StartMode" Content="Ask whether to open the window or the console menu"/>
      <RadioButton x:Name="ModeGui" GroupName="StartMode" Content="Open this window" Margin="0,4,0,0"/>
      <RadioButton x:Name="ModeCli" GroupName="StartMode" Content="Open the console menu" Margin="0,4,0,0"/>
      <TextBlock Text="Look" FontWeight="SemiBold" Margin="0,18,0,6"/>
      <RadioButton x:Name="ThemeModern" GroupName="Theme" Content="Modern"/>
      <CheckBox x:Name="FluentStyle" Content="Windows 11 style (follows light and dark mode)" Margin="28,6,0,0"/>
      <TextBlock x:Name="FluentNote" Margin="28,2,0,0" FontSize="12" TextWrapping="Wrap" Foreground="{DynamicResource TextFillColorSecondaryBrush}"/>
      <RadioButton x:Name="ThemeClassic" GroupName="Theme" Content="Classic" Margin="0,8,0,0"/>
      <TextBlock Text="Monitoring" FontWeight="SemiBold" Margin="0,18,0,6"/>
      <CheckBox x:Name="AutoRefresh" Content="Watch adapters and report changes in Activity"/>
      <TextBlock Text="On screen" FontWeight="SemiBold" Margin="0,18,0,6"/>
      <CheckBox x:Name="HideAddresses" Content="Hide addresses: mask IP and MAC addresses, for screen sharing"/>
      <TextBlock Margin="28,2,0,0" FontSize="12" TextWrapping="Wrap" Foreground="{DynamicResource TextFillColorSecondaryBrush}"
                 Text="Stays on until you turn it off. Copy still gives the full values. Ctrl+H switches it in the window."/>
      <TextBlock Text="Updates" FontWeight="SemiBold" Margin="0,18,0,6"/>
      <TextBlock Text="Update source (GitHub owner/repository)" Margin="0,0,0,4"/>
      <Grid>
        <Grid.ColumnDefinitions><ColumnDefinition Width="*"/><ColumnDefinition Width="Auto"/></Grid.ColumnDefinitions>
        <TextBox x:Name="UpdateRepository" ToolTip="For example Dantdmnl/Network_Configuration_Script, or the repository's github.com address"/>
        <Button x:Name="UpdateDefault" Grid.Column="1" Content="Official" Margin="8,0,0,0" ToolTip="Use the official repository"/>
      </Grid>
      <TextBlock x:Name="UpdateNote" Margin="0,4,0,0" FontSize="12" TextWrapping="Wrap" Foreground="{DynamicResource TextFillColorSecondaryBrush}"/>
    </StackPanel>
    <Border Grid.Row="1" Padding="24,20" BorderThickness="0,1,0,0"
            Background="{DynamicResource SolidBackgroundFillColorBaseBrush}" BorderBrush="{DynamicResource CardStrokeColorDefaultBrush}">
      <StackPanel Orientation="Horizontal" HorizontalAlignment="Right">
        <Button x:Name="SaveButton" Content="Save" MinWidth="96" IsDefault="True" Style="{DynamicResource AccentButtonStyle}"/>
        <Button x:Name="CancelButton" Content="Cancel" MinWidth="96" Margin="8,0,0,0" IsCancel="True"/>
      </StackPanel>
    </Border>
  </Grid>
</Window>
'@
    $prefWindow = [System.Windows.Markup.XamlReader]::Parse($xaml)
    $get = { param($Name) $prefWindow.FindName($Name) }
    (& $get "Mode$(if ($prefCurrent.PreferredMode -eq 'GUI') { 'Gui' } elseif ($prefCurrent.PreferredMode -eq 'CLI') { 'Cli' } else { 'Prompt' })").IsChecked = $true
    (& $get "Theme$($prefCurrent.Theme)").IsChecked = $true
    (& $get 'FluentStyle').IsChecked = $prefCurrent.FluentStyle
    (& $get 'FluentNote').Text = $fluent.Reason
    (& $get 'AutoRefresh').IsChecked = $prefCurrent.AutoRefresh
    (& $get 'HideAddresses').IsChecked = $prefCurrent.HideAddresses
    (& $get 'UpdateRepository').Text = $prefCurrent.UpdateRepository
    $prefSyncSource = {
        $prefTyped = ConvertTo-NetworkScriptRepository -Text (& $get 'UpdateRepository').Text
        (& $get 'UpdateNote').Text = $(if (-not $prefTyped) { 'Enter owner/repository. Only stable releases with a SHA-256 digest are installed.' }
            elseif (Test-NetworkScriptOfficialRepository -Repository $prefTyped) { 'The official repository. Only stable releases with a SHA-256 digest are installed.' }
            else { 'Not the official repository: use only a source you trust. Only stable releases with a SHA-256 digest are installed.' })
        (& $get 'UpdateDefault').IsEnabled = -not (Test-NetworkScriptOfficialRepository -Repository $prefTyped)
    }
    (& $get 'UpdateRepository').Add_TextChanged($prefSyncSource)
    (& $get 'UpdateDefault').Add_Click({ (& $get 'UpdateRepository').Text = Get-NetworkScriptDefaultRepository })
    & $prefSyncSource
    $syncFluent = { (& $get 'FluentStyle').IsEnabled = [bool](& $get 'ThemeModern').IsChecked }
    (& $get 'ThemeModern').Add_Checked($syncFluent)
    (& $get 'ThemeClassic').Add_Checked($syncFluent)
    & $syncFluent
    $script:FluentPreferencesRestart = $false
    (& $get 'CancelButton').Add_Click({ $prefWindow.Close() })
    (& $get 'SaveButton').Add_Click({
        $mode = if ((& $get 'ModeGui').IsChecked) { 'GUI' } elseif ((& $get 'ModeCli').IsChecked) { 'CLI' } else { 'Prompt' }
        $theme = if ((& $get 'ThemeClassic').IsChecked) { 'Classic' } else { 'Modern' }
        $prefRepository = Resolve-GuiUpdateRepository -Text (& $get 'UpdateRepository').Text -Current $prefCurrent.UpdateRepository
        if (-not $prefRepository) { (& $get 'UpdateRepository').Focus() | Out-Null; return }
        $changes = @{ PreferredMode = $mode; Theme = $theme; FluentStyle = [bool](& $get 'FluentStyle').IsChecked; AutoRefresh = [bool](& $get 'AutoRefresh').IsChecked; HideAddresses = [bool](& $get 'HideAddresses').IsChecked; UpdateRepository = $prefRepository }
        try { $script:FluentPreferencesRestart = Save-GuiPreferences -Changes $changes }
        catch { [void](Show-GuiMessage -Icon Error -Title 'Preferences' -Message "The preferences could not be saved: $($_.Exception.Message)"); return }
        $prefWindow.Close()
    })
    [void](Show-FluentWindowDialog -Window $prefWindow)
    return $script:FluentPreferencesRestart
}

function Show-FluentPrivacyDialog {
    $xaml = @'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="Privacy and data" Width="560" SizeToContent="Height" ResizeMode="NoResize"
        ShowInTaskbar="False" WindowStartupLocation="CenterOwner" ThemeMode="System" FontSize="14">
  <StackPanel Margin="24,20,24,24">
    <TextBlock Text="Privacy and data" FontSize="20" FontWeight="SemiBold" Margin="0,0,0,12"/>
    <CheckBox x:Name="LoggingCheck" Content="Keep a log (IP addresses are masked)"/>
    <TextBlock x:Name="Summary" Margin="0,12,0,0" TextWrapping="Wrap" FontSize="12" Foreground="{DynamicResource TextFillColorSecondaryBrush}"/>
    <TextBlock Text="Your data" FontWeight="SemiBold" Margin="0,18,0,8"/>
    <WrapPanel>
      <Button x:Name="OpenLog" Content="Open log" Margin="0,0,8,8"/>
      <Button x:Name="OpenFolder" Content="Open data folder" Margin="0,0,8,8"/>
      <Button x:Name="Export" Content="Export my data..." Margin="0,0,8,8"/>
    </WrapPanel>
    <WrapPanel>
      <Button x:Name="DeleteLogs" Content="Delete logs..." Margin="0,0,8,8"/>
      <Button x:Name="DeleteAll" Content="Delete all local data..." Margin="0,0,8,8"/>
    </WrapPanel>
    <Button x:Name="CloseButton" Content="Close" HorizontalAlignment="Right" MinWidth="96" Margin="0,12,0,0" IsDefault="True" IsCancel="True"/>
  </StackPanel>
</Window>
'@
    $privWindow = [System.Windows.Markup.XamlReader]::Parse($xaml)
    $privLogging = $privWindow.FindName('LoggingCheck')
    $privLogging.IsChecked = [bool]$script:LoggingConsent
    $privWindow.FindName('Summary').Text = Get-GuiPrivacySummary
    $privLogging.Add_Click({
        Set-LoggingConsent -Enabled ([bool]$privLogging.IsChecked)
        Set-GuiStatus -Message $(if ($privLogging.IsChecked) { 'Logging is on.' } else { 'Logging is off.' })
    })
    $privWindow.FindName('OpenLog').Add_Click({ Open-GuiLogFile })
    $privWindow.FindName('OpenFolder').Add_Click({ Open-GuiDataFolder })
    $privWindow.FindName('Export').Add_Click({ Invoke-GuiExportData })
    $privWindow.FindName('DeleteLogs').Add_Click({ if (Invoke-GuiDeleteLogs) { $privLogging.IsChecked = $false } })
    $privWindow.FindName('DeleteAll').Add_Click({ if (Invoke-GuiDeleteAllData) { $privLogging.IsChecked = $false } })
    $privWindow.FindName('CloseButton').Add_Click({ $privWindow.Close() })
    [void](Show-FluentWindowDialog -Window $privWindow)
}

function Show-FluentGUI {
    <#
    .SYNOPSIS
        Shows the Windows 11 style main window. Returns Closed, SwitchToCli or Restart, or $null
        (before showing anything) when the window cannot be built.
    #>
    $xaml = @"
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="Network Configuration" Width="1120" Height="740" MinWidth="480" MinHeight="420"
        WindowStartupLocation="CenterScreen" ThemeMode="System" FontSize="14">
  <Window.Resources>
    <FontFamily x:Key="IconFont">Segoe Fluent Icons, Segoe MDL2 Assets</FontFamily>
    <Style x:Key="Icon" TargetType="TextBlock">
      <Setter Property="FontFamily" Value="{StaticResource IconFont}"/>
      <Setter Property="FontSize" Value="14"/>
      <Setter Property="VerticalAlignment" Value="Center"/>
    </Style>
    <Style x:Key="MenuIcon" TargetType="TextBlock" BasedOn="{StaticResource Icon}"><Setter Property="FontSize" Value="16"/></Style>
    $(Get-FluentKindStyleXaml)
  </Window.Resources>
  <Grid>
    <Grid.RowDefinitions>
      <RowDefinition Height="Auto"/>
      <RowDefinition Height="Auto"/>
      <RowDefinition Height="*" MinHeight="160"/>
      <RowDefinition Height="Auto"/>
      <RowDefinition x:Name="ActivityRow" Height="190" MinHeight="70"/>
      <RowDefinition Height="Auto"/>
    </Grid.RowDefinitions>

    <Grid Grid.Row="0" Margin="24,16,24,12">
      <Grid.ColumnDefinitions><ColumnDefinition Width="*"/><ColumnDefinition Width="Auto"/></Grid.ColumnDefinitions>
      <StackPanel VerticalAlignment="Center">
        <TextBlock x:Name="TitleText" Text="Network adapters" FontSize="28" FontWeight="SemiBold"/>
        <TextBlock x:Name="SummaryText" Margin="0,2,0,0" Foreground="{DynamicResource TextFillColorSecondaryBrush}"/>
      </StackPanel>
      <ToggleButton x:Name="HideDownToggle" Grid.Column="1" VerticalAlignment="Center" ToolTip="Show only connected adapters">
        <StackPanel Orientation="Horizontal">
          <TextBlock Style="{StaticResource Icon}" Text="&#xE71C;" Margin="0,0,8,0"/>
          <TextBlock Text="Connected only"/>
        </StackPanel>
      </ToggleButton>
    </Grid>

    <Grid Grid.Row="1" Margin="24,0,24,12">
      <Grid.ColumnDefinitions><ColumnDefinition Width="*"/><ColumnDefinition Width="Auto"/></Grid.ColumnDefinitions>
      <WrapPanel x:Name="CommandPanel" Orientation="Horizontal">
        <Button x:Name="ConfigureButton" Style="{StaticResource AccentButtonStyle}" Margin="0,0,8,4" ToolTip="Change the IPv4 settings of the selected adapter (Ctrl+E)">
          <StackPanel Orientation="Horizontal"><TextBlock Style="{StaticResource Icon}" Text="&#xE713;" Margin="0,0,8,0"/><TextBlock Text="Configure IP"/></StackPanel>
        </Button>
        <Button x:Name="DhcpButton" Margin="0,0,8,4" ToolTip="Get IPv4 settings automatically from the network (Ctrl+D)">
          <StackPanel Orientation="Horizontal"><TextBlock Style="{StaticResource Icon}" Text="&#xE8AB;" Margin="0,0,8,0"/><TextBlock Text="Use DHCP"/></StackPanel>
        </Button>
        <Button x:Name="RenewButton" Margin="0,0,8,4" ToolTip="Ask the DHCP server for a new lease (Ctrl+R)">
          <StackPanel Orientation="Horizontal"><TextBlock Style="{StaticResource Icon}" Text="&#xE895;" Margin="0,0,8,0"/><TextBlock Text="Renew lease"/></StackPanel>
        </Button>
        <Button x:Name="TestButton" Margin="0,0,8,4" ToolTip="Test the gateway, DNS and internet connection (Ctrl+T)">
          <StackPanel Orientation="Horizontal"><TextBlock Style="{StaticResource Icon}" Text="&#xE9D9;" Margin="0,0,8,0"/><TextBlock Text="Test connection"/></StackPanel>
        </Button>
        <Button x:Name="RefreshButton" Margin="0,0,8,4" ToolTip="Refresh (F5)">
          <StackPanel Orientation="Horizontal"><TextBlock Style="{StaticResource Icon}" Text="&#xE72C;" Margin="0,0,8,0"/><TextBlock Text="Refresh"/></StackPanel>
        </Button>
      </WrapPanel>
      <StackPanel Grid.Column="1" Orientation="Horizontal" VerticalAlignment="Top">
        <Button x:Name="ToolsButton" Margin="0,0,8,0" ToolTip="Network tools (Ctrl+K)">
          <StackPanel Orientation="Horizontal"><TextBlock Style="{StaticResource Icon}" Text="&#xE90F;" Margin="0,0,8,0"/><TextBlock Text="Tools"/><TextBlock Style="{StaticResource Icon}" Text="&#xE70D;" FontSize="10" Margin="8,0,0,0"/></StackPanel>
          <Button.ContextMenu><ContextMenu x:Name="ToolsMenu"/></Button.ContextMenu>
        </Button>
        <Button x:Name="MoreButton" ToolTip="More options">
          <TextBlock Style="{StaticResource Icon}" Text="&#xE712;" Margin="2,3,2,3"/>
          <Button.ContextMenu>
            <ContextMenu>
              <MenuItem x:Name="MoreProfiles" Header="IP profiles..." InputGestureText="Ctrl+P">
                <MenuItem.Icon><TextBlock Style="{StaticResource MenuIcon}" Text="&#xE8F1;"/></MenuItem.Icon>
              </MenuItem>
              <MenuItem x:Name="MoreExport" Header="Export adapters..." InputGestureText="Ctrl+S">
                <MenuItem.Icon><TextBlock Style="{StaticResource MenuIcon}" Text="&#xEDE1;"/></MenuItem.Icon>
              </MenuItem>
              <MenuItem x:Name="MorePrivacy" Header="Privacy and data...">
                <MenuItem.Icon><TextBlock Style="{StaticResource MenuIcon}" Text="&#xE72E;"/></MenuItem.Icon>
              </MenuItem>
              <MenuItem x:Name="MorePreferences" Header="Preferences..." InputGestureText="Ctrl+,">
                <MenuItem.Icon><TextBlock Style="{StaticResource MenuIcon}" Text="&#xE713;"/></MenuItem.Icon>
              </MenuItem>
              <MenuItem x:Name="MoreHide" Header="Hide addresses" IsCheckable="True" InputGestureText="Ctrl+H">
                <MenuItem.Icon><TextBlock Style="{StaticResource MenuIcon}" Text="&#xED1A;"/></MenuItem.Icon>
              </MenuItem>
              <MenuItem x:Name="MoreShortcut" Header="Add desktop shortcut">
                <MenuItem.Icon><TextBlock Style="{StaticResource MenuIcon}" Text="&#xE8A7;"/></MenuItem.Icon>
              </MenuItem>
              <Separator/>
              <MenuItem x:Name="MoreDocs" Header="Documentation">
                <MenuItem.Icon><TextBlock Style="{StaticResource MenuIcon}" Text="&#xE897;"/></MenuItem.Icon>
              </MenuItem>
              <MenuItem x:Name="MoreShortcuts" Header="Keyboard shortcuts" InputGestureText="F1">
                <MenuItem.Icon><TextBlock Style="{StaticResource MenuIcon}" Text="&#xE765;"/></MenuItem.Icon>
              </MenuItem>
              <MenuItem x:Name="MoreUpdates" Header="Check for updates">
                <MenuItem.Icon><TextBlock Style="{StaticResource MenuIcon}" Text="&#xE896;"/></MenuItem.Icon>
              </MenuItem>
              <MenuItem x:Name="MoreAbout" Header="About">
                <MenuItem.Icon><TextBlock Style="{StaticResource MenuIcon}" Text="&#xE946;"/></MenuItem.Icon>
              </MenuItem>
              <Separator/>
              <MenuItem x:Name="MoreCli" Header="Switch to the console menu" InputGestureText="Ctrl+L">
                <MenuItem.Icon><TextBlock Style="{StaticResource MenuIcon}" Text="&#xE756;"/></MenuItem.Icon>
              </MenuItem>
            </ContextMenu>
          </Button.ContextMenu>
        </Button>
      </StackPanel>
    </Grid>

    <Grid x:Name="ContentGrid" Grid.Row="2" Margin="24,0,24,0">
      <Grid.ColumnDefinitions><ColumnDefinition Width="340" MinWidth="240"/><ColumnDefinition Width="12"/><ColumnDefinition Width="*" MinWidth="300"/></Grid.ColumnDefinitions>
      <Grid.RowDefinitions><RowDefinition Height="*"/><RowDefinition Height="0"/><RowDefinition Height="0"/></Grid.RowDefinitions>
      <Border x:Name="ListCard" CornerRadius="8" BorderThickness="1" Background="{DynamicResource CardBackgroundFillColorDefaultBrush}" BorderBrush="{DynamicResource CardStrokeColorDefaultBrush}">
        <Grid>
          <ListView x:Name="AdapterList" BorderThickness="0" Background="Transparent" Margin="4" SelectionMode="Single"
                    ScrollViewer.HorizontalScrollBarVisibility="Disabled">
            <ListView.ContextMenu>
              <ContextMenu x:Name="AdapterMenu">
                <MenuItem x:Name="CtxConfigure" Header="Configure IP..." InputGestureText="Ctrl+E">
                  <MenuItem.Icon><TextBlock Style="{StaticResource MenuIcon}" Text="&#xE713;"/></MenuItem.Icon>
                </MenuItem>
                <MenuItem x:Name="CtxIPv6" Header="IPv6 settings..." InputGestureText="Ctrl+6"/>
                <MenuItem x:Name="CtxDhcp" Header="Use DHCP" InputGestureText="Ctrl+D">
                  <MenuItem.Icon><TextBlock Style="{StaticResource MenuIcon}" Text="&#xE8AB;"/></MenuItem.Icon>
                </MenuItem>
                <MenuItem x:Name="CtxRenew" Header="Renew lease" InputGestureText="Ctrl+R">
                  <MenuItem.Icon><TextBlock Style="{StaticResource MenuIcon}" Text="&#xE895;"/></MenuItem.Icon>
                </MenuItem>
                <MenuItem x:Name="CtxTest" Header="Test connection" InputGestureText="Ctrl+T">
                  <MenuItem.Icon><TextBlock Style="{StaticResource MenuIcon}" Text="&#xE9D9;"/></MenuItem.Icon>
                </MenuItem>
                <MenuItem x:Name="CtxTraffic" Header="Traffic monitor" InputGestureText="Ctrl+M">
                  <MenuItem.Icon><TextBlock Style="{StaticResource MenuIcon}" Text="&#xE9D2;"/></MenuItem.Icon>
                </MenuItem>
                <Separator/>
                <MenuItem x:Name="CtxRename" Header="Rename..." InputGestureText="F2">
                  <MenuItem.Icon><TextBlock Style="{StaticResource MenuIcon}" Text="&#xE8AC;"/></MenuItem.Icon>
                </MenuItem>
                <Separator/>
                <MenuItem x:Name="CtxCopyIp" Header="Copy IPv4 address" InputGestureText="Ctrl+Shift+C">
                  <MenuItem.Icon><TextBlock Style="{StaticResource MenuIcon}" Text="&#xE8C8;"/></MenuItem.Icon>
                </MenuItem>
                <MenuItem x:Name="CtxCopyIPv6" Header="Copy IPv6 address"/>
                <MenuItem x:Name="CtxCopyMac" Header="Copy MAC address"/>
                <MenuItem x:Name="CtxCopyName" Header="Copy name"/>
                <Separator/>
                <MenuItem x:Name="CtxConnections" Header="Open Network Connections">
                  <MenuItem.Icon><TextBlock Style="{StaticResource MenuIcon}" Text="&#xE8A7;"/></MenuItem.Icon>
                </MenuItem>
              </ContextMenu>
            </ListView.ContextMenu>
            <ListView.ItemTemplate>
              <DataTemplate>
                <Grid Margin="2,6,2,6">
                  <Grid.ColumnDefinitions><ColumnDefinition Width="Auto"/><ColumnDefinition Width="*"/><ColumnDefinition Width="Auto"/></Grid.ColumnDefinitions>
                  <TextBlock FontFamily="Segoe Fluent Icons, Segoe MDL2 Assets" FontSize="20" VerticalAlignment="Center" Margin="2,0,12,0">
                    <TextBlock.Style>
                      <Style TargetType="TextBlock">
                        <Setter Property="Text" Value="&#xE839;"/>
                        <Setter Property="Foreground" Value="{DynamicResource TextFillColorDisabledBrush}"/>
                        <Style.Triggers>
                          <DataTrigger Binding="{Binding Kind}" Value="Wi-Fi"><Setter Property="Text" Value="&#xE701;"/></DataTrigger>
                          <DataTrigger Binding="{Binding Kind}" Value="Virtual"><Setter Property="Text" Value="&#xE977;"/></DataTrigger>
                          <DataTrigger Binding="{Binding Kind}" Value="Bluetooth"><Setter Property="Text" Value="&#xE702;"/></DataTrigger>
                          <DataTrigger Binding="{Binding Kind}" Value="Mobile broadband"><Setter Property="Text" Value="&#xEC05;"/></DataTrigger>
                          <DataTrigger Binding="{Binding Kind}" Value="USB tethering"><Setter Property="Text" Value="&#xE8EA;"/></DataTrigger>
                          <DataTrigger Binding="{Binding State}" Value="Up"><Setter Property="Foreground" Value="{DynamicResource SystemFillColorSuccessBrush}"/></DataTrigger>
                          <DataTrigger Binding="{Binding IsApipa}" Value="True"><Setter Property="Foreground" Value="{DynamicResource SystemFillColorCautionBrush}"/></DataTrigger>
                          <DataTrigger Binding="{Binding HasConflict}" Value="True"><Setter Property="Foreground" Value="{DynamicResource SystemFillColorCriticalBrush}"/></DataTrigger>
                        </Style.Triggers>
                      </Style>
                    </TextBlock.Style>
                  </TextBlock>
                  <StackPanel Grid.Column="1" VerticalAlignment="Center">
                    <TextBlock Text="{Binding Name}" FontWeight="SemiBold" TextTrimming="CharacterEllipsis"/>
                    <TextBlock Text="{Binding DisplaySummary}" FontSize="12" TextTrimming="CharacterEllipsis" Foreground="{DynamicResource TextFillColorSecondaryBrush}"/>
                  </StackPanel>
                  <Border Grid.Column="2" CornerRadius="4" Padding="6,1" Margin="8,0,0,0" VerticalAlignment="Center"
                          Background="{DynamicResource ControlFillColorSecondaryBrush}">
                    <Border.Style>
                      <Style TargetType="Border">
                        <Style.Triggers><DataTrigger Binding="{Binding ModeText}" Value=""><Setter Property="Visibility" Value="Collapsed"/></DataTrigger></Style.Triggers>
                      </Style>
                    </Border.Style>
                    <TextBlock Text="{Binding ModeText}" FontSize="12"/>
                  </Border>
                </Grid>
              </DataTemplate>
            </ListView.ItemTemplate>
          </ListView>
          <TextBlock x:Name="ListEmpty" HorizontalAlignment="Center" VerticalAlignment="Center" TextWrapping="Wrap" TextAlignment="Center" Margin="24"
                     Foreground="{DynamicResource TextFillColorSecondaryBrush}" Text="Reading the network adapters"/>
        </Grid>
      </Border>
      <GridSplitter x:Name="ContentSplitter" Grid.Column="1" Width="12" HorizontalAlignment="Stretch" VerticalAlignment="Stretch" Background="Transparent" ResizeBehavior="PreviousAndNext"/>
      <Border x:Name="DetailsCard" Grid.Column="2" CornerRadius="8" BorderThickness="1" Background="{DynamicResource CardBackgroundFillColorDefaultBrush}" BorderBrush="{DynamicResource CardStrokeColorDefaultBrush}">
        <Grid>
          <ScrollViewer x:Name="DetailsScroll" VerticalScrollBarVisibility="Auto" Padding="20,16,20,16">
            <ScrollViewer.ContextMenu>
              <ContextMenu>
                <MenuItem x:Name="DetailsCopyValue" Header="Copy value">
                  <MenuItem.Icon><TextBlock Style="{StaticResource MenuIcon}" Text="&#xE8C8;"/></MenuItem.Icon>
                </MenuItem>
                <MenuItem x:Name="DetailsCopyAll" Header="Copy all details"/>
              </ContextMenu>
            </ScrollViewer.ContextMenu>
            <StackPanel x:Name="DetailsPanel"/>
          </ScrollViewer>
          <Button x:Name="CopyDetailsButton" HorizontalAlignment="Right" VerticalAlignment="Top" Margin="0,12,12,0" ToolTip="Copy these details" Visibility="Collapsed">
            <TextBlock Style="{StaticResource Icon}" Text="&#xE8C8;" Margin="2"/>
          </Button>
        </Grid>
      </Border>
    </Grid>

    <GridSplitter Grid.Row="3" Height="12" HorizontalAlignment="Stretch" Background="Transparent" ResizeDirection="Rows" ResizeBehavior="PreviousAndNext"/>

    <Border Grid.Row="4" Margin="24,0,24,0" CornerRadius="8" BorderThickness="1"
            Background="{DynamicResource CardBackgroundFillColorDefaultBrush}" BorderBrush="{DynamicResource CardStrokeColorDefaultBrush}">
      <Grid>
        <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="*"/></Grid.RowDefinitions>
        <DockPanel Margin="16,8,8,0" LastChildFill="False">
          <TextBlock Text="Activity" FontWeight="SemiBold" VerticalAlignment="Center" DockPanel.Dock="Left"/>
          <Button x:Name="ClearActivityButton" Content="Clear" DockPanel.Dock="Right" Padding="10,2"/>
          <Button x:Name="CopyActivityButton" Content="Copy" DockPanel.Dock="Right" Padding="10,2" Margin="0,0,8,0"/>
        </DockPanel>
        <ListBox x:Name="ActivityList" Grid.Row="1" BorderThickness="0" Background="Transparent" Margin="4,2,4,4"
                 FontFamily="Cascadia Mono, Consolas" FontSize="12.5" SelectionMode="Extended" ScrollViewer.HorizontalScrollBarVisibility="Auto">
          <ListBox.ContextMenu>
            <ContextMenu>
              <MenuItem x:Name="ActivityCopy" Header="Copy" InputGestureText="Ctrl+C">
                <MenuItem.Icon><TextBlock Style="{StaticResource MenuIcon}" Text="&#xE8C8;"/></MenuItem.Icon>
              </MenuItem>
              <MenuItem x:Name="ActivityCopyAll" Header="Copy all"/>
              <Separator/>
              <MenuItem x:Name="ActivityClear" Header="Clear">
                <MenuItem.Icon><TextBlock Style="{StaticResource MenuIcon}" Text="&#xE894;"/></MenuItem.Icon>
              </MenuItem>
            </ContextMenu>
          </ListBox.ContextMenu>
          <ListBox.ItemContainerStyle>
            <Style TargetType="ListBoxItem" BasedOn="{StaticResource {x:Type ListBoxItem}}">
              <Setter Property="Padding" Value="8,1"/>
              <Setter Property="MinHeight" Value="0"/>
            </Style>
          </ListBox.ItemContainerStyle>
          <ListBox.ItemTemplate>
            <DataTemplate>
              <StackPanel Orientation="Horizontal">
                <TextBlock Text="{Binding Time}" Margin="0,0,12,0" Foreground="{DynamicResource TextFillColorTertiaryBrush}"/>
                <TextBlock Text="{Binding Text}" Style="{StaticResource KindText}" TextWrapping="NoWrap"/>
              </StackPanel>
            </DataTemplate>
          </ListBox.ItemTemplate>
        </ListBox>
      </Grid>
    </Border>

    <Grid Grid.Row="5" Margin="24,8,24,10">
      <Grid.ColumnDefinitions><ColumnDefinition Width="*"/><ColumnDefinition Width="Auto"/><ColumnDefinition Width="Auto"/></Grid.ColumnDefinitions>
      <TextBlock x:Name="StatusText" FontSize="12" VerticalAlignment="Center" TextTrimming="CharacterEllipsis" Foreground="{DynamicResource TextFillColorSecondaryBrush}"/>
      <ProgressBar x:Name="BusyBar" Grid.Column="1" IsIndeterminate="True" Width="120" Height="3" MinHeight="0" Margin="12,0" VerticalAlignment="Center" Visibility="Collapsed"/>
      <TextBlock x:Name="VersionText" Grid.Column="2" FontSize="12" VerticalAlignment="Center" Foreground="{DynamicResource TextFillColorTertiaryBrush}"/>
    </Grid>
  </Grid>
</Window>
"@
    try {
        Write-StartupStep -Text 'Building the window from XAML'
        $mainWindow = [System.Windows.Markup.XamlReader]::Parse($xaml)
        $mainUi = @{}
        foreach ($name in @('SummaryText', 'HideDownToggle', 'CommandPanel', 'ConfigureButton', 'DhcpButton', 'RenewButton', 'TestButton', 'RefreshButton',
                'ToolsButton', 'ToolsMenu', 'MoreButton', 'MoreProfiles', 'MoreExport', 'MorePrivacy', 'MorePreferences', 'MoreDocs', 'MoreShortcuts', 'MoreUpdates',
                'MoreAbout', 'MoreCli', 'MoreShortcut', 'MoreHide', 'AdapterMenu', 'CtxConfigure', 'CtxIPv6', 'CtxCopyIPv6', 'CtxDhcp', 'CtxRenew', 'CtxTest', 'CtxTraffic', 'CtxRename', 'CtxCopyIp',
                'CtxCopyMac', 'CtxCopyName', 'CtxConnections', 'DetailsScroll', 'DetailsCopyValue', 'DetailsCopyAll', 'ActivityCopy', 'ActivityCopyAll', 'ActivityClear', 'TitleText', 'ActivityRow', 'ContentGrid', 'ListCard', 'ContentSplitter', 'DetailsCard', 'AdapterList', 'ListEmpty', 'DetailsPanel', 'CopyDetailsButton', 'ClearActivityButton', 'CopyActivityButton',
                'ActivityList', 'StatusText', 'BusyBar', 'VersionText')) {
            $mainUi[$name] = $mainWindow.FindName($name)
            if ($null -eq $mainUi[$name]) { throw "Window element '$name' is missing." }
        }
    } catch {
        Write-LogMessage -Message "The Windows 11 style window could not be built: $($_.Exception.Message)" -Level "ERROR"
        return $null
    }

    $script:FluentMainWindow = $mainWindow
    $script:GuiExitResult = 'Closed'
    $mainPreferences = Get-NetworkPreferences
    $mainState = @{ Rows = $null; Selected = $null; Generation = 0; DetailGeneration = 0; DetailKey = ''; DetailText = ''; DetailCache = @{}; StatusSummary = 'Ready'; LoadError = '' }
    $mainUi.VersionText.Text = "v$script:ScriptVersion  |  PowerShell $($PSVersionTable.PSVersion.Major).$($PSVersionTable.PSVersion.Minor)"
    $script:GuiHideAddresses = [bool]$mainPreferences.HideAddresses
    $mainUi.MoreHide.IsChecked = $script:GuiHideAddresses

    # ---- Activity and status ------------------------------------------------------------
    $mainActivity = New-Object System.Collections.ObjectModel.ObservableCollection[object]
    $mainUi.ActivityList.ItemsSource = $mainActivity
    $script:GuiActivitySink = {
        param($Entries)
        foreach ($entry in $Entries) {
            if ($entry.PSObject.Properties['Raw']) { $entry.Text = Get-GuiDisplayText -Text $entry.Raw }
            $mainActivity.Add($entry)
        }
        while ($mainActivity.Count -gt 1000) { $mainActivity.RemoveAt(0) }
        if ($mainActivity.Count) { $mainUi.ActivityList.ScrollIntoView($mainActivity[$mainActivity.Count - 1]) }
    }
    $mainStatusTimer = New-Object System.Windows.Threading.DispatcherTimer
    $mainStatusTimer.Add_Tick({ $mainStatusTimer.Stop(); $mainUi.StatusText.Text = $mainState.StatusSummary })
    $script:GuiStatusSink = {
        param($Message, $DurationMs)
        $mainStatusTimer.Stop()
        $mainUi.StatusText.Text = $Message
        if ($DurationMs -gt 0) { $mainStatusTimer.Interval = [TimeSpan]::FromMilliseconds($DurationMs); $mainStatusTimer.Start() }
    }
    $mainUpdateCommands = {
        $row = $mainState.Selected
        $busy = Test-GuiBusy
        $usable = $row -and $row.State -ne 'Disabled'
        $mainUi.ConfigureButton.IsEnabled = -not $busy -and $usable
        $mainUi.DhcpButton.IsEnabled = -not $busy -and $usable -and $row.Mode -ne 'DHCP'
        $mainUi.RenewButton.IsEnabled = -not $busy -and $usable -and ($row.Mode -eq 'DHCP' -or $row.IPv6FromDhcp) -and $row.State -eq 'Up'
        $mainUi.TestButton.IsEnabled = -not $busy -and $row -and $row.State -eq 'Up'
        $mainUi.RefreshButton.IsEnabled = -not $busy
        $mainUi.ToolsButton.IsEnabled = -not $busy
    }
    $script:GuiBusyChanged = {
        param($Busy)
        $mainUi.BusyBar.Visibility = $(if ($Busy) { 'Visible' } else { 'Collapsed' })
        & $mainUpdateCommands
    }

    # ---- Adapter list and details -------------------------------------------------------
    $mainShowRows = {
        $rows = @($mainState.Rows | Where-Object { $_ })
        $visible = @(if ($mainUi.HideDownToggle.IsChecked) { $rows | Where-Object { $_.State -eq 'Up' -or ($mainState.Selected -and $_.Name -eq $mainState.Selected.Name) } } else { $rows })
        $selectedName = if ($mainState.Selected) { $mainState.Selected.Name } else { $null }
        $mainState.Rendering = $true
        try {
            foreach ($row in $visible) { $row | Add-Member -NotePropertyName DisplaySummary -NotePropertyValue (Get-GuiDisplayText -Text $row.Summary) -Force }
            $mainUi.AdapterList.ItemsSource = $visible
            $match = @($visible | Where-Object { $_.Name -eq $selectedName })
            if ($match.Count) { $mainUi.AdapterList.SelectedItem = $match[0] }
        } finally { $mainState.Rendering = $false }
        $empty = Get-GuiEmptyListText -Rows $mainState.Rows -VisibleCount $visible.Count -LoadError $mainState.LoadError
        if ($empty) { $mainUi.ListEmpty.Text = $empty.List }
        $mainUi.ListEmpty.Visibility = $(if ($empty) { 'Visible' } else { 'Collapsed' })
        $mainState.StatusSummary = if ($null -eq $mainState.Rows -and $mainState.LoadError) { 'Adapters not read' } else { Get-GuiAdapterSummary -Rows $rows }
        $mainUi.SummaryText.Text = $mainState.StatusSummary
        if (-not $mainStatusTimer.IsEnabled -and -not (Test-GuiBusy)) { $mainUi.StatusText.Text = $mainState.StatusSummary }
    }
    $addDetailText = {
        param($Panel, $Text, $Size, $Weight, $Brush, $Margin)
        $block = New-Object System.Windows.Controls.TextBlock
        $block.Text = $Text
        $block.TextWrapping = 'Wrap'
        if ($Size) { $block.FontSize = $Size }
        if ($Weight) { $block.FontWeight = $Weight }
        if ($Brush) { $block.SetResourceReference([System.Windows.Controls.TextBlock]::ForegroundProperty, $Brush) }
        if ($Margin) { $block.Margin = $Margin }
        [void]$Panel.Children.Add($block)
        return $block
    }
    $kindBrush = @{ Success = 'SystemFillColorSuccessBrush'; Warning = 'SystemFillColorCautionBrush'; Error = 'SystemFillColorCriticalBrush'; Muted = 'TextFillColorSecondaryBrush' }
    $mainRenderDetails = {
        param($Details, [string]$Message)
        $previous = $mainState.Details
        # The same adapter again (newer values): keep the scroll position.
        $offset = if ($Details -and $previous -and $previous.Row.Name -eq $Details.Row.Name) { $mainUi.DetailsScroll.VerticalOffset } else { 0 }
        $mainState.Details = $Details
        $panel = $mainUi.DetailsPanel
        $panel.Children.Clear()
        if (-not $Details) {
            [void](& $addDetailText $panel $(if ($Message) { $Message } else { 'Select an adapter to see its settings.' }) 0 $null 'TextFillColorSecondaryBrush' ([System.Windows.Thickness]::new(0, 8, 0, 0)))
            $mainUi.CopyDetailsButton.Visibility = 'Collapsed'
            $mainState.DetailText = ''
            return
        }
        $row = $Details.Row
        $copy = New-Object System.Text.StringBuilder
        [void](& $addDetailText $panel $row.Name 22 ([System.Windows.FontWeights]::SemiBold) $null $null)
        [void](& $addDetailText $panel $row.Description 0 $null 'TextFillColorSecondaryBrush' ([System.Windows.Thickness]::new(0, 2, 40, 0)))
        [void]$copy.AppendLine($row.Name).AppendLine($row.Description)
        foreach ($section in $Details.Sections) {
            [void](& $addDetailText $panel $section.Title 0 ([System.Windows.FontWeights]::SemiBold) $null ([System.Windows.Thickness]::new(0, 18, 0, 6)))
            [void]$copy.AppendLine().AppendLine($section.Title)
            $grid = New-Object System.Windows.Controls.Grid
            $labelColumn = New-Object System.Windows.Controls.ColumnDefinition
            $labelColumn.Width = [System.Windows.GridLength]::new(170)
            $grid.ColumnDefinitions.Add($labelColumn)
            $grid.ColumnDefinitions.Add((New-Object System.Windows.Controls.ColumnDefinition))
            $index = 0
            foreach ($item in $section.Rows) {
                $grid.RowDefinitions.Add((New-Object System.Windows.Controls.RowDefinition))
                $label = New-Object System.Windows.Controls.TextBlock
                $label.Text = $item.Label
                $label.Margin = [System.Windows.Thickness]::new(0, 3, 12, 3)
                $label.SetResourceReference([System.Windows.Controls.TextBlock]::ForegroundProperty, 'TextFillColorSecondaryBrush')
                $value = New-Object System.Windows.Controls.TextBlock
                # The full value stays in Tag, for Copy value.
                $value.Text = Get-GuiDisplayText -Text ([string]$item.Value)
                $value.Tag = [string]$item.Value
                $label.Tag = $value.Tag
                $value.TextWrapping = 'Wrap'
                $value.Margin = [System.Windows.Thickness]::new(0, 3, 0, 3)
                if ($kindBrush.ContainsKey($item.Kind)) { $value.SetResourceReference([System.Windows.Controls.TextBlock]::ForegroundProperty, $kindBrush[$item.Kind]) }
                [System.Windows.Controls.Grid]::SetRow($label, $index)
                [System.Windows.Controls.Grid]::SetRow($value, $index)
                [System.Windows.Controls.Grid]::SetColumn($value, 1)
                [void]$grid.Children.Add($label)
                [void]$grid.Children.Add($value)
                [void]$copy.AppendLine(('  {0}: {1}' -f $item.Label, $item.Value))
                $index++
            }
            [void]$panel.Children.Add($grid)
        }
        if ($Details.Pending) {
            [void](& $addDetailText $panel 'Reading the lease, network and traffic details' 12 $null 'TextFillColorTertiaryBrush' ([System.Windows.Thickness]::new(0, 14, 0, 0)))
        }
        $mainState.DetailText = $copy.ToString()
        $mainUi.CopyDetailsButton.Visibility = 'Visible'
        if ($offset -gt 0) { $mainUi.DetailsScroll.UpdateLayout(); $mainUi.DetailsScroll.ScrollToVerticalOffset($offset) }
        else { $mainUi.DetailsScroll.ScrollToTop() }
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
            $details = Invoke-GuiRunner -Background -Skip $stale -ArgumentList @($row.Name, $row) -ScriptBlock {
                param($Name, $Row) Get-GuiAdapterDetails -InterfaceName $Name -Row $Row } | Select-Object -Last 1
        } catch {
            if ($generation -ne $mainState.DetailGeneration) { return }
            $mainState.Details = $null
            $mainUi.DetailsPanel.Children.Clear()
            [void](& $addDetailText $mainUi.DetailsPanel $row.Name 22 ([System.Windows.FontWeights]::SemiBold) $null $null)
            [void](& $addDetailText $mainUi.DetailsPanel "The details could not be read: $($_.Exception.Message)" 0 $null 'SystemFillColorCriticalBrush' ([System.Windows.Thickness]::new(0, 8, 0, 0)))
            $mainState.DetailKey = ''
            return
        }
        if ($generation -ne $mainState.DetailGeneration -or -not $details) { return }
        $mainState.DetailCache[$row.Name] = @{ Key = $key; Details = $details }
        & $mainRenderDetails $details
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
            if ($null -eq $mainState.Rows) { & $mainShowRows; & $mainUpdateCommands; & $mainLoadDetails -Force }
            return
        } finally { $mainState.Refreshing = $false }
        # A newer refresh (after a change) started while this one waited: keep its result.
        if ($generation -ne $mainState.Generation) { return }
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
            $mainState.Selected = if ($match.Count) { $match[0] } else { @($rows | Where-Object { $_.State -eq 'Up' } | Select-Object -First 1) + @($rows[0]) | Select-Object -First 1 }
        }
        & $mainShowRows
        & $mainUpdateCommands
        & $mainLoadDetails -Force:$ForceDetails
    }
    $mainAfterChange = { & $mainRefresh -ForceDetails }

    $mainUi.AdapterList.Add_SelectionChanged({
        if ($mainState.Rendering) { return }
        $item = $mainUi.AdapterList.SelectedItem
        if (-not $item -and $mainState.Selected) {
            # Commands act on the current adapter, so keep it visibly selected.
            $current = @($mainUi.AdapterList.Items | Where-Object { $_.Name -eq $mainState.Selected.Name }) | Select-Object -First 1
            if ($current) { $mainUi.AdapterList.SelectedItem = $current }
            return
        }
        if (-not $item -or ($mainState.Selected -and $item.Name -eq $mainState.Selected.Name)) { return }
        $mainState.Selected = $item
        try { Save-SelectedInterface -InterfaceName $item.Name } catch { Write-LogMessage -Message "Could not remember the adapter: $($_.Exception.Message)" -Level "DEBUG" }
        & $mainUpdateCommands
        & $mainLoadDetails
    })
    $mainUi.HideDownToggle.IsChecked = $false
    $mainUi.HideDownToggle.Add_Click({ & $mainShowRows })

    # ---- Commands ---------------------------------------------------------------------------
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
        if ($script:GuiAdapterGone) { $script:GuiAdapterGone = $false; & $mainRefresh -ForceDetails }
        & $mainUpdateCommands
    }
    # An action on the selected adapter runs only while that adapter is still there.
    $mainAdapterAction = {
        param([scriptblock]$AdapterAction)
        # A name of its own: inside mainRunAction, $Action is the block below.
        $adapterWork = $AdapterAction
        & $mainRunAction { if (Test-GuiAdapterPresent -Row $mainState.Selected) { & $adapterWork } }
    }
    $configure = { & $mainAdapterAction { if ($mainState.Selected) { [void](Invoke-GuiConfigureAdapter -Row $mainState.Selected); & $mainAfterChange } } }
    $mainUi.ConfigureButton.Add_Click({ & $configure })
    $mainUi.DhcpButton.Add_Click({ & $mainAdapterAction { if ($mainState.Selected -and (Invoke-GuiEnableDhcp -Row $mainState.Selected)) { & $mainAfterChange } } })
    $mainUi.RenewButton.Add_Click({ & $mainAdapterAction { if ($mainState.Selected) { [void](Invoke-GuiRenewLease -Row $mainState.Selected); & $mainAfterChange } } })
    $mainUi.TestButton.Add_Click({ & $mainAdapterAction { if ($mainState.Selected) { [void](Invoke-GuiConnectivityTest -Row $mainState.Selected) } } })
    $mainUi.RefreshButton.Add_Click({ & $mainRunAction { & $mainRefresh -ForceDetails; Set-GuiStatus -Message 'Refreshed.' -DurationMs 2000 } })

    $trafficItem = New-Object System.Windows.Controls.MenuItem
    $trafficItem.Header = 'Traffic monitor'
    $trafficItem.InputGestureText = 'Ctrl+M'
    $mainShowTraffic = { & $mainRunAction { Show-GuiTrafficMonitor -Row $mainState.Selected } }
    $trafficItem.Add_Click($mainShowTraffic)
    [void]$mainUi.ToolsMenu.Items.Add($trafficItem)
    [void]$mainUi.ToolsMenu.Items.Add((New-Object System.Windows.Controls.Separator))
    foreach ($tool in @(Get-GuiToolDefinitions)) {
        $item = New-Object System.Windows.Controls.MenuItem
        $item.Header = Get-GuiToolMenuText -Tool $tool
        $item.Tag = $tool
        $item.Add_Click({ param($itemSender) $chosen = $itemSender.Tag; & $mainRunAction {
            if ($chosen.Direct) { Invoke-GuiDirectTool -Tool $chosen -Row $mainState.Selected } else { Show-FluentToolDialog -Tool $chosen -Row $mainState.Selected } } })
        [void]$mainUi.ToolsMenu.Items.Add($item)
    }
    $openMenu = { param($Button) $Button.ContextMenu.PlacementTarget = $Button; $Button.ContextMenu.Placement = 'Bottom'; $Button.ContextMenu.IsOpen = $true }
    $mainUi.ToolsButton.Add_Click({ & $openMenu $mainUi.ToolsButton })
    $mainUi.MoreButton.Add_Click({ & $openMenu $mainUi.MoreButton })
    $mainShowProfiles = { & $mainRunAction {
        if ($null -ne (Invoke-GuiProfiles -Rows $mainState.Rows -Selected $mainState.Selected)) { & $mainAfterChange }
    } }
    $mainUi.MoreProfiles.Add_Click($mainShowProfiles)
    $mainUi.MorePrivacy.Add_Click({ & $mainRunAction { Show-FluentPrivacyDialog } })
    $showPreferences = {
        & $mainRunAction {
            if (Show-FluentPreferencesDialog) {
                $answer = Show-GuiMessage -Title 'Restart the window?' -Icon Question -Buttons YesNo -YesText 'Restart now' -NoText 'Later' `
                    -Message 'The new look is used after the window restarts.'
                if ($answer -eq 'Yes') { $script:GuiExitResult = 'Restart'; $mainWindow.Close() }
            }
            $mainPreferences = Get-NetworkPreferences
            if ($mainPreferences.AutoRefresh) { $mainWatchTimer.Start() } else { $mainWatchTimer.Stop() }
            if ([bool]$mainPreferences.HideAddresses -ne [bool]$script:GuiHideAddresses) { & $mainToggleHide }
        }
    }
    $mainUi.MorePreferences.Add_Click($showPreferences)
    $mainUi.MoreDocs.Add_Click({ Show-GuiDocumentation })
    $mainUi.MoreShortcuts.Add_Click({ Show-FluentShortcuts })
    $mainUi.MoreUpdates.Add_Click({ & $mainRunAction { if ((Invoke-GuiCheckUpdates) -eq 'Restart') { $script:GuiExitResult = 'Restart'; $mainWindow.Close() } } })
    $mainUi.MoreAbout.Add_Click({ Show-GuiAbout })
    $mainExportAdapters = { & $mainRunAction { Invoke-GuiExportAdapters } }
    $mainUi.MoreExport.Add_Click($mainExportAdapters)
    $mainUi.MoreShortcut.Add_Click({ Set-GuiStatus -Message (Invoke-DesktopShortcutAction) -DurationMs 5000 })
    $mainUi.MoreButton.ContextMenu.Add_Opened({ $mainUi.MoreShortcut.Header = (Get-DesktopShortcutAction -State (Get-DesktopShortcutStatus)).Label })
    $switchToCli = { if (-not (Test-GuiBusy)) { $script:GuiExitResult = 'SwitchToCli'; $mainWindow.Close() } }
    $mainUi.MoreCli.Add_Click($switchToCli)
    $mainUi.CopyDetailsButton.Add_Click({ [void](Set-GuiClipboardText -What 'Details' -Text $mainState.DetailText) })
    $mainUi.ClearActivityButton.Add_Click({ $mainActivity.Clear() })
    $mainUi.ActivityClear.Add_Click({ $mainActivity.Clear() })
    $mainUi.ActivityCopyAll.Add_Click({ $mainUi.CopyActivityButton.RaiseEvent((New-Object System.Windows.RoutedEventArgs([System.Windows.Controls.Button]::ClickEvent))) })
    # One result, or a few: select lines, then Ctrl+C or right-click. Copy gives the full addresses.
    $mainCopyActivity = {
        $chosen = @($mainActivity | Where-Object { $mainUi.ActivityList.SelectedItems.Contains($_) })
        if ($chosen.Count) {
            [void](Set-GuiClipboardText -What $(if ($chosen.Count -eq 1) { 'Line' } else { 'Lines' }) -Text (@($chosen | ForEach-Object { "$($_.Time)  $($_.Raw)" }) -join [Environment]::NewLine))
        }
    }
    $mainUi.ActivityCopy.Add_Click({ & $mainCopyActivity })
    $mainUi.ActivityList.ContextMenu.Add_Opened({ $mainUi.ActivityCopy.IsEnabled = $mainUi.ActivityList.SelectedItems.Count -gt 0 })
    $mainUi.ActivityList.Add_PreviewKeyDown({
        $keyEvent = $args[1]
        if ($keyEvent.Key -eq 'C' -and ([System.Windows.Input.Keyboard]::Modifiers -band [System.Windows.Input.ModifierKeys]::Control)) { & $mainCopyActivity; $keyEvent.Handled = $true }
    })

    # Details: right-click a value to copy just that value.
    $mainState.DetailValue = $null
    $mainUi.DetailsScroll.Add_ContextMenuOpening({
        $source = $args[1].OriginalSource
        $mainState.DetailValue = if ($source -is [System.Windows.Controls.TextBlock] -and $null -ne $source.Tag) { [string]$source.Tag } else { $null }
        $mainUi.DetailsCopyValue.IsEnabled = $null -ne $mainState.DetailValue
        $mainUi.DetailsCopyAll.IsEnabled = [bool]$mainState.DetailText
    })
    $mainUi.DetailsCopyValue.Add_Click({ if ($null -ne $mainState.DetailValue) { [void](Set-GuiClipboardText -What 'Value' -Text $mainState.DetailValue) } })
    $mainUi.DetailsCopyAll.Add_Click({ [void](Set-GuiClipboardText -What 'Details' -Text $mainState.DetailText) })

    # Adapter list: the commands, rename and copy for the adapter that was right-clicked.
    $mainRename = { & $mainAdapterAction { if ($mainState.Selected -and (Invoke-GuiRenameAdapter -Row $mainState.Selected)) { $mainState.Selected = $null; & $mainAfterChange } } }
    $mainUi.AdapterMenu.Add_Opened({
        $row = $mainState.Selected
        $mainUi.CtxConfigure.IsEnabled = $mainUi.ConfigureButton.IsEnabled
        $mainUi.CtxIPv6.IsEnabled = $mainUi.ConfigureButton.IsEnabled
        $mainUi.CtxCopyIPv6.IsEnabled = $row -and @($row.IPv6Addresses).Count -gt 0
        $mainUi.CtxDhcp.IsEnabled = $mainUi.DhcpButton.IsEnabled
        $mainUi.CtxRenew.IsEnabled = $mainUi.RenewButton.IsEnabled
        $mainUi.CtxTest.IsEnabled = $mainUi.TestButton.IsEnabled
        $mainUi.CtxRename.IsEnabled = $row -and -not (Test-GuiBusy)
        $mainUi.CtxTraffic.IsEnabled = $row -and -not (Test-GuiBusy)
        $mainUi.CtxCopyIp.IsEnabled = $row -and @($row.Addresses).Count -gt 0
        $mainUi.CtxCopyMac.IsEnabled = $row -and [bool]$row.MacAddress
        $mainUi.CtxCopyName.IsEnabled = [bool]$row
    })
    $mainUi.CtxConfigure.Add_Click({ & $configure })
    $mainShowIPv6 = { & $mainAdapterAction { if ($mainState.Selected) { [void](Invoke-GuiIPv6Settings -Row $mainState.Selected); & $mainAfterChange } } }
    $mainUi.CtxIPv6.Add_Click($mainShowIPv6)
    $mainUi.CtxCopyIPv6.Add_Click({ if ($mainState.Selected) { [void](Set-GuiClipboardText -What 'IPv6 address' -Text (Get-GuiAdapterCopyText -Row $mainState.Selected -What IPv6)) } })
    $mainUi.CtxDhcp.Add_Click({ $mainUi.DhcpButton.RaiseEvent((New-Object System.Windows.RoutedEventArgs([System.Windows.Controls.Button]::ClickEvent))) })
    $mainUi.CtxRenew.Add_Click({ $mainUi.RenewButton.RaiseEvent((New-Object System.Windows.RoutedEventArgs([System.Windows.Controls.Button]::ClickEvent))) })
    $mainUi.CtxTest.Add_Click({ $mainUi.TestButton.RaiseEvent((New-Object System.Windows.RoutedEventArgs([System.Windows.Controls.Button]::ClickEvent))) })
    $mainUi.CtxRename.Add_Click({ & $mainRename })
    $mainUi.CtxTraffic.Add_Click($mainShowTraffic)
    $mainCopyIPv4 = { if ($mainState.Selected -and @($mainState.Selected.Addresses).Count) { [void](Set-GuiClipboardText -What 'IPv4 address' -Text (Get-GuiAdapterCopyText -Row $mainState.Selected -What IPv4)) } }
    $mainUi.CtxCopyIp.Add_Click($mainCopyIPv4)
    $mainUi.CtxCopyMac.Add_Click({ if ($mainState.Selected) { [void](Set-GuiClipboardText -What 'MAC address' -Text (Get-GuiAdapterCopyText -Row $mainState.Selected -What MAC)) } })
    $mainUi.CtxCopyName.Add_Click({ if ($mainState.Selected) { [void](Set-GuiClipboardText -What 'Name' -Text (Get-GuiAdapterCopyText -Row $mainState.Selected -What Name)) } })
    $mainUi.CtxConnections.Add_Click({ Open-GuiNetworkConnections })

    # Hide addresses: for screen sharing and screenshots. Copy still gives the full values.
    $mainToggleHide = {
        Set-GuiHideAddresses -Hidden (-not $script:GuiHideAddresses)
        $mainUi.MoreHide.IsChecked = $script:GuiHideAddresses
        foreach ($entry in $mainActivity) { if ($entry.PSObject.Properties['Raw']) { $entry.Text = Get-GuiDisplayText -Text $entry.Raw } }
        $mainUi.ActivityList.Items.Refresh()
        & $mainShowRows
        if ($mainState.Details) { & $mainRenderDetails $mainState.Details }
    }
    $mainUi.MoreHide.Add_Click({ & $mainToggleHide })
    $mainUi.CopyActivityButton.Add_Click({
        if ($mainActivity.Count) {
            [void](Set-GuiClipboardText -What 'Activity' -Text (@($mainActivity | ForEach-Object { "$($_.Time)  $($_.Text)" }) -join [Environment]::NewLine))
        }
    })

    $mainWindow.Add_PreviewKeyDown({
        $keyEvent = $args[1]
        $ctrl = ([System.Windows.Input.Keyboard]::Modifiers -band [System.Windows.Input.ModifierKeys]::Control) -ne 0
        $shift = ([System.Windows.Input.Keyboard]::Modifiers -band [System.Windows.Input.ModifierKeys]::Shift) -ne 0
        $key = $keyEvent.Key
        $handled = $true
        $mainPress = { param($Button) if ($Button.IsEnabled) { $Button.RaiseEvent((New-Object System.Windows.RoutedEventArgs([System.Windows.Controls.Button]::ClickEvent))) } }
        if ($ctrl -and $shift -and $key -eq 'C') { & $mainCopyIPv4 }
        elseif ($ctrl -and $shift) { $handled = $false }
        elseif ($ctrl -and $key -eq 'P') { if (-not (Test-GuiBusy)) { & $mainShowProfiles } }
        elseif ($ctrl -and $key -eq 'D') { & $mainPress $mainUi.DhcpButton }
        elseif ($ctrl -and $key -eq 'R') { & $mainPress $mainUi.RenewButton }
        elseif ($ctrl -and ($key -eq 'D6' -or $key -eq 'NumPad6')) { if ($mainUi.ConfigureButton.IsEnabled) { & $mainShowIPv6 } }
        elseif ($ctrl -and $key -eq 'M') { if (-not (Test-GuiBusy) -and $mainState.Selected) { & $mainShowTraffic } }
        elseif ($ctrl -and $key -eq 'K') { if ($mainUi.ToolsButton.IsEnabled) { & $openMenu $mainUi.ToolsButton } }
        elseif ($ctrl -and $key -eq 'S') { if (-not (Test-GuiBusy)) { & $mainExportAdapters } }
        elseif ($key -eq 'F5') { if ($mainUi.RefreshButton.IsEnabled) { $mainUi.RefreshButton.RaiseEvent((New-Object System.Windows.RoutedEventArgs([System.Windows.Controls.Button]::ClickEvent))) } }
        elseif ($key -eq 'F1') { Show-FluentShortcuts }
        elseif ($ctrl -and $key -eq 'E') { if ($mainUi.ConfigureButton.IsEnabled) { & $configure } }
        elseif ($ctrl -and $key -eq 'T') { if ($mainUi.TestButton.IsEnabled) { $mainUi.TestButton.RaiseEvent((New-Object System.Windows.RoutedEventArgs([System.Windows.Controls.Button]::ClickEvent))) } }
        elseif ($ctrl -and $key -eq 'L') { & $switchToCli }
        elseif ($ctrl -and $key -eq 'H') { & $mainToggleHide }
        elseif ($key -eq 'F2' -and -not $ctrl) { if ($mainState.Selected -and -not (Test-GuiBusy)) { & $mainRename } }
        elseif ($ctrl -and $key -eq 'OemComma') { & $showPreferences }
        else { $handled = $false }
        if ($handled) { $keyEvent.Handled = $true }
    })

    # ---- Watching for changes -----------------------------------------------------------
    $mainWatchTimer = New-Object System.Windows.Threading.DispatcherTimer
    $mainWatchTimer.Interval = [TimeSpan]::FromSeconds(5)
    $mainWatchTimer.Add_Tick({ if (-not (Test-GuiBusy) -and $mainWindow.IsVisible) { & $mainRefresh -Quiet } })

    $mainWindow.Add_Closing({
        $closingEvent = $args[1];
        # Closing during a change would stop it halfway; the backup restore needs it to finish.
        if (Test-GuiBusy) {
            $closingEvent.Cancel = $true
            $script:GuiExitResult = 'Closed'
            Set-GuiStatus -Message 'Wait until the current task finishes, then close the window.' -DurationMs 6000
            return
        }
        $mainWatchTimer.Stop()
    })
    $mainWindow.Add_ContentRendered({
        & $mainRenderDetails $null 'Reading the network adapters'
        Complete-StartupSplash
        [void](Set-GuiForeground -Handle (New-Object System.Windows.Interop.WindowInteropHelper($mainWindow)).Handle)
        Set-GuiStatus -Message 'Reading the network adapters' -DurationMs 0
        & $mainRefresh -ForceDetails
        Set-GuiStatus -Message $mainState.StatusSummary -DurationMs 1
        if ($mainPreferences.AutoRefresh) { $mainWatchTimer.Start() }
        Add-GuiActivity -Text "Network Configuration $script:ScriptVersion started. Logging is $(if ($script:LoggingConsent) { 'on' } else { 'off' })." -Kind 'Muted'
    })
    # ---- Smaller screens --------------------------------------------------------------------
    # Narrow: the command buttons show only their icon (the tooltip names them); narrower still,
    # the details move below the list. Low: the Activity pane gets smaller.
    $mainLayout = @{ Compact = $null; Stacked = $null; Short = $null }
    $mainUpdateLayout = {
        $width = $mainWindow.ActualWidth
        $height = $mainWindow.ActualHeight
        if ($width -le 0) { return }
        $compact = $width -lt 980
        if ($compact -ne $mainLayout.Compact) {
            $mainLayout.Compact = $compact
            foreach ($button in @($mainUi.ConfigureButton, $mainUi.DhcpButton, $mainUi.RenewButton, $mainUi.TestButton, $mainUi.RefreshButton, $mainUi.ToolsButton)) {
                $parts = $button.Content.Children
                $parts[0].Margin = $(if ($compact) { [System.Windows.Thickness]::new(0) } else { [System.Windows.Thickness]::new(0, 0, 8, 0) })
                $parts[1].Visibility = $(if ($compact) { 'Collapsed' } else { 'Visible' })
            }
            $mainUi.TitleText.FontSize = $(if ($compact) { 22 } else { 28 })
        }
        $stacked = $width -lt 760
        if ($stacked -ne $mainLayout.Stacked) {
            $mainLayout.Stacked = $stacked
            $columns = $mainUi.ContentGrid.ColumnDefinitions
            $rows = $mainUi.ContentGrid.RowDefinitions
            if ($stacked) {
                $columns[0].Width = [System.Windows.GridLength]::new(1, 'Star'); $columns[0].MinWidth = 0
                $columns[1].Width = [System.Windows.GridLength]::new(0); $columns[2].Width = [System.Windows.GridLength]::new(0); $columns[2].MinWidth = 0
                $rows[0].Height = [System.Windows.GridLength]::new(1, 'Star'); $rows[0].MinHeight = 80
                $rows[1].Height = [System.Windows.GridLength]::new(12)
                $rows[2].Height = [System.Windows.GridLength]::new(1.4, 'Star'); $rows[2].MinHeight = 80
            } else {
                $columns[0].Width = [System.Windows.GridLength]::new(340); $columns[0].MinWidth = 240
                $columns[1].Width = [System.Windows.GridLength]::new(12)
                $columns[2].Width = [System.Windows.GridLength]::new(1, 'Star'); $columns[2].MinWidth = 300
                $rows[0].Height = [System.Windows.GridLength]::new(1, 'Star'); $rows[0].MinHeight = 0
                $rows[1].Height = [System.Windows.GridLength]::new(0); $rows[2].Height = [System.Windows.GridLength]::new(0); $rows[2].MinHeight = 0
            }
            [System.Windows.Controls.Grid]::SetRow($mainUi.ContentSplitter, $(if ($stacked) { 1 } else { 0 }))
            [System.Windows.Controls.Grid]::SetColumn($mainUi.ContentSplitter, $(if ($stacked) { 0 } else { 1 }))
            [System.Windows.Controls.Grid]::SetRow($mainUi.DetailsCard, $(if ($stacked) { 2 } else { 0 }))
            [System.Windows.Controls.Grid]::SetColumn($mainUi.DetailsCard, $(if ($stacked) { 0 } else { 2 }))
            $mainUi.ContentSplitter.ResizeDirection = $(if ($stacked) { 'Rows' } else { 'Columns' })
            if ($stacked) { $mainUi.ContentSplitter.Width = [double]::NaN; $mainUi.ContentSplitter.Height = 12 }
            else { $mainUi.ContentSplitter.Height = [double]::NaN; $mainUi.ContentSplitter.Width = 12 }
        }
        $short = $height -lt 640
        if ($short -ne $mainLayout.Short) {
            $mainLayout.Short = $short
            $mainUi.ActivityRow.Height = [System.Windows.GridLength]::new($(if ($short) { 110 } else { 190 }))
        }
    }
    $mainWindow.Add_SizeChanged({ & $mainUpdateLayout })
    $mainWindow.Add_Loaded({ Set-FluentWindowFit -Window $mainWindow; Set-FluentDisabledLook -Root $mainWindow; & $mainUpdateLayout })

    Write-LogMessage -Message 'Entering window mode (Windows 11 style)' -Level "INFO"
    Write-StartupStep -Text 'Drawing the window'
    [void]$mainWindow.ShowDialog()
    $script:FluentMainWindow = $null
    $script:GuiActivitySink = $null
    $script:GuiStatusSink = $null
    $script:GuiBusyChanged = $null
    return $script:GuiExitResult
}

#endregion
