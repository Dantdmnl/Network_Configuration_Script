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

function Show-FluentWindowDialog {
    <# .SYNOPSIS
        Shows a dialog over the main window (or centered on screen before it exists).
    #>
    param ([Parameter(Mandatory=$true)][System.Windows.Window]$Window)
    $owner = $script:FluentMainWindow
    if ($owner -and $owner.IsLoaded -and $owner.IsVisible) { $Window.Owner = $owner }
    else { $Window.WindowStartupLocation = [System.Windows.WindowStartupLocation]::CenterScreen; $Window.ShowInTaskbar = $true }
    $Window.Add_Loaded({ param($windowSender) Set-FluentWindowFit -Window $windowSender })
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
    $panel = $dialog.FindName('ButtonPanel')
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
        [void]$panel.Children.Add($button)
    }
    $dialog.Add_ContentRendered({ $panel.Children[$defaultIndex].Focus() | Out-Null })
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
    <StackPanel x:Name="Groups"/>
    <Button x:Name="CloseButton" Content="Close" HorizontalAlignment="Right" MinWidth="96" Margin="0,20,0,0" IsDefault="True" IsCancel="True"/>
  </StackPanel>
</Window>
'@
    $window = [System.Windows.Markup.XamlReader]::Parse($xaml)
    $groups = Get-GuiShortcutList
    $panel = $window.FindName('Groups')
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
    $window.FindName('CloseButton').Add_Click({ $window.Close() })
    [void](Show-FluentWindowDialog -Window $window)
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

function Show-FluentIPDialog {
    <#
    .SYNOPSIS
        The Configure IP dialog. Returns Mode (DHCP or Static), Check (for static settings) and
        SaveProfile, or $null when cancelled.
    #>
    param ([Parameter(Mandatory=$true)]$Row, $Prefill, [object[]]$Profiles = @())
    $fieldXaml = @(
        '<UniformGrid Columns="2">',
        (New-FluentFieldXaml -Name 'IPAddress' -Label 'IPv4 address' -Hint 'For example 192.168.1.25'),
        (New-FluentFieldXaml -Name 'SubnetMask' -Label 'Subnet mask or prefix' -Hint 'For example 255.255.255.0 or 24'),
        (New-FluentFieldXaml -Name 'Gateway' -Label 'Default gateway (optional)' -Hint 'Usually your router'),
        '<Border/>',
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
      <StackPanel Orientation="Horizontal" HorizontalAlignment="Right">
        <Button x:Name="ApplyButton" Content="Apply" MinWidth="96" IsDefault="True" Style="{DynamicResource AccentButtonStyle}"/>
        <Button x:Name="CancelButton" Content="Cancel" MinWidth="96" Margin="8,0,0,0" IsCancel="True"/>
      </StackPanel>
    </Border>
  </Grid>
</Window>
"@
    $window = [System.Windows.Markup.XamlReader]::Parse($xaml)
    $ui = @{}
    foreach ($name in @('Heading', 'SubHeading', 'DhcpOption', 'StaticOption', 'StaticPanel', 'ProfileRow', 'ProfileBox', 'SaveProfileCheck', 'SavePanel',
            'Note', 'ApplyButton', 'CancelButton', 'IPAddressBox', 'SubnetMaskBox', 'GatewayBox', 'PrimaryDNSBox', 'SecondaryDNSBox',
            'IPAddressError', 'SubnetMaskError', 'GatewayError', 'PrimaryDNSError', 'SecondaryDNSError', 'ProfileNameBox', 'ProfileGroupBox', 'ProfileNameError')) {
        $ui[$name] = $window.FindName($name)
    }
    $ui.Heading.Text = "IP settings for $($Row.Name)"
    $ui.SubHeading.Text = "Now: $($Row.Mode), $($Row.AddressText)"
    $ui.Note.Text = "Applying replaces the adapter's IPv4 address, gateway and DNS servers. A backup is made first and restored if something fails." + (Get-GuiRemoteSessionWarning)

    $initial = Get-GuiIPDialogDefaults -Row $Row -Prefill $Prefill
    foreach ($field in @('IPAddress', 'SubnetMask', 'Gateway', 'PrimaryDNS', 'SecondaryDNS')) { $ui["${field}Box"].Text = [string]$initial[$field] }
    $ui.ProfileNameBox.Text = "$($Row.Name) $($initial.IPAddress)".Trim()
    if ($Prefill -or $Row.Mode -ne 'DHCP') { $ui.StaticOption.IsChecked = $true } else { $ui.DhcpOption.IsChecked = $true }

    if ($Profiles.Count) {
        [void]$ui.ProfileBox.Items.Add('Choose a profile...')
        foreach ($ipProfile in $Profiles) { [void]$ui.ProfileBox.Items.Add((Get-GuiProfileLabel -IPProfile $ipProfile)) }
        $ui.ProfileBox.SelectedIndex = 0
        $ui.ProfileBox.Add_SelectionChanged({
            $index = $ui.ProfileBox.SelectedIndex - 1
            if ($index -lt 0) { return }
            $ipProfile = $Profiles[$index]
            foreach ($field in @('IPAddress', 'SubnetMask', 'Gateway', 'PrimaryDNS', 'SecondaryDNS')) { $ui["${field}Box"].Text = [string]$ipProfile.$field }
            $ui.StaticOption.IsChecked = $true
        })
    } else {
        $ui.ProfileRow.Visibility = [System.Windows.Visibility]::Collapsed
    }
    $updateMode = {
        $static = [bool]$ui.StaticOption.IsChecked
        $ui.StaticPanel.IsEnabled = $static
        $ui.StaticPanel.Opacity = $(if ($static) { 1.0 } else { 0.5 })
    }
    $ui.DhcpOption.Add_Checked($updateMode)
    $ui.StaticOption.Add_Checked($updateMode)
    & $updateMode
    $ui.SaveProfileCheck.Add_Click({
        $ui.SavePanel.Visibility = $(if ($ui.SaveProfileCheck.IsChecked) { 'Visible' } else { 'Collapsed' })
    })

    $script:FluentIPDialogResult = $null
    $ui.CancelButton.Add_Click({ $window.Close() })
    $ui.ApplyButton.Add_Click({
        foreach ($field in @('IPAddress', 'SubnetMask', 'Gateway', 'PrimaryDNS', 'SecondaryDNS', 'ProfileName')) { $ui["${field}Error"].Visibility = 'Collapsed' }
        if ($ui.DhcpOption.IsChecked) {
            $script:FluentIPDialogResult = [pscustomobject]@{ Mode = 'DHCP'; Check = $null; SaveProfile = $null }
            $window.Close()
            return
        }
        $check = Test-GuiStaticInput -IPAddress $ui.IPAddressBox.Text -SubnetMask $ui.SubnetMaskBox.Text -Gateway $ui.GatewayBox.Text `
            -PrimaryDNS $ui.PrimaryDNSBox.Text -SecondaryDNS $ui.SecondaryDNSBox.Text
        $firstError = $null
        foreach ($field in $check.Errors.Keys) {
            $ui["${field}Error"].Text = $check.Errors[$field]
            $ui["${field}Error"].Visibility = 'Visible'
            if (-not $firstError) { $firstError = $ui["${field}Box"] }
        }
        $save = $null
        if ($ui.SaveProfileCheck.IsChecked) {
            if ([string]::IsNullOrWhiteSpace($ui.ProfileNameBox.Text)) {
                $ui.ProfileNameError.Text = 'Enter a name for the profile.'
                $ui.ProfileNameError.Visibility = 'Visible'
                if (-not $firstError) { $firstError = $ui.ProfileNameBox }
            } elseif ($check.IsValid) {
                $save = New-GuiProfileRequest -Name $ui.ProfileNameBox.Text -Environment $ui.ProfileGroupBox.Text -InterfaceName $Row.Name -Values $check.Values
            }
        }
        if ($firstError) { [void]$firstError.Focus(); $firstError.SelectAll(); return }
        $script:FluentIPDialogResult = [pscustomobject]@{ Mode = 'Static'; Check = $check; SaveProfile = $save }
        $window.Close()
    })
    $window.Add_ContentRendered({ if ($ui.StaticOption.IsChecked) { [void]$ui.IPAddressBox.Focus(); $ui.IPAddressBox.SelectAll() } })
    [void](Show-FluentWindowDialog -Window $window)
    return $script:FluentIPDialogResult
}

function Show-FluentToolDialog {
    <#
    .SYNOPSIS
        Shows one network tool: its inputs, a Run button and the output.
    #>
    param ([Parameter(Mandatory=$true)]$Tool, $Row)
    $xaml = @"
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="$(ConvertTo-XmlText $Tool.Title)" Width="720" Height="560" MinWidth="460" MinHeight="380"
        ShowInTaskbar="False" WindowStartupLocation="CenterOwner" ThemeMode="System" FontSize="14">
  <Window.Resources>$(Get-FluentKindStyleXaml)</Window.Resources>
  <Grid Margin="24,20,24,20">
    <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="*"/><RowDefinition Height="Auto"/></Grid.RowDefinitions>
    <TextBlock Text="$(ConvertTo-XmlText $Tool.Title)" FontSize="20" FontWeight="SemiBold"/>
    <TextBlock Grid.Row="1" Text="$(ConvertTo-XmlText $Tool.Description)" TextWrapping="Wrap" Margin="0,2,0,12" Foreground="{DynamicResource TextFillColorSecondaryBrush}"/>
    <WrapPanel x:Name="Inputs" Grid.Row="2" Orientation="Horizontal"/>
    <Border Grid.Row="3" Margin="0,8,0,0" CornerRadius="8" BorderThickness="1" Padding="4"
            Background="{DynamicResource CardBackgroundFillColorDefaultBrush}" BorderBrush="{DynamicResource CardStrokeColorDefaultBrush}">
      <Grid>
        <ListBox x:Name="Output" BorderThickness="0" Background="Transparent" FontFamily="Cascadia Mono, Consolas" FontSize="13"
                 ScrollViewer.HorizontalScrollBarVisibility="Auto">
          <ListBox.ItemTemplate><DataTemplate><TextBlock Text="{Binding Text}" Style="{StaticResource KindText}" TextWrapping="NoWrap"/></DataTemplate></ListBox.ItemTemplate>
        </ListBox>
        <TextBlock x:Name="Placeholder" Text="The result appears here." HorizontalAlignment="Center" VerticalAlignment="Center" Foreground="{DynamicResource TextFillColorTertiaryBrush}"/>
        <ProgressBar x:Name="Busy" IsIndeterminate="True" VerticalAlignment="Top" Height="3" MinHeight="0" Margin="6,0,6,0" Visibility="Collapsed"/>
      </Grid>
    </Border>
    <DockPanel Grid.Row="4" Margin="0,16,0,0" LastChildFill="False">
      <Button x:Name="CopyButton" Content="Copy result" DockPanel.Dock="Left" IsEnabled="False"/>
      <Button x:Name="CloseButton" Content="Close" MinWidth="96" Margin="8,0,0,0" DockPanel.Dock="Right" IsCancel="True"/>
      <Button x:Name="RunButton" MinWidth="96" DockPanel.Dock="Right" IsDefault="True" Style="{DynamicResource AccentButtonStyle}"/>
    </DockPanel>
  </Grid>
</Window>
"@
    $window = [System.Windows.Markup.XamlReader]::Parse($xaml)
    $inputs = $window.FindName('Inputs')
    $output = $window.FindName('Output')
    $placeholder = $window.FindName('Placeholder')
    $busy = $window.FindName('Busy')
    $runButton = $window.FindName('RunButton')
    $copyButton = $window.FindName('CopyButton')
    $runButton.Content = $Tool.RunText
    $controls = @{}
    $firstInput = $null
    foreach ($field in $Tool.Fields) {
        $default = Get-GuiToolDefault -Tool $Tool -Field $field -Row $Row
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
            } else {
                $box = New-Object System.Windows.Controls.TextBox
                $box.Width = 240
                $box.Text = [string]$default
                if ($field.Hint) { $box.ToolTip = $field.Hint }
                if (-not $firstInput) { $firstInput = $box }
            }
            [void]$panel.Children.Add($box)
        }
        $controls[$field.Name] = $box
        [void]$inputs.Children.Add($panel)
    }
    if (-not $Tool.Fields.Count) { $inputs.Visibility = 'Collapsed' }
    $lines = New-Object System.Collections.ObjectModel.ObservableCollection[object]
    $output.ItemsSource = $lines

    $runButton.Add_Click({
        if (Test-GuiBusy) { return }
        $values = @{}
        foreach ($field in $Tool.Fields) {
            $control = $controls[$field.Name]
            $values[$field.Name] = if ($field.Kind -eq 'Check') { [bool]$control.IsChecked } else { [string]$control.Text }
        }
        $lines.Clear()
        $placeholder.Visibility = 'Collapsed'
        $busy.Visibility = 'Visible'
        $runButton.IsEnabled = $false
        try {
            $interfaceName = if ($Row) { $Row.Name } else { '' }
            $result = Invoke-GuiRunner -CaptureHost -ArgumentList @($Tool.Id, $values, $interfaceName) -ScriptBlock {
                param($Id, $Values, $InterfaceName) Invoke-GuiTool -Id $Id -Values $Values -InterfaceName $InterfaceName }
            foreach ($line in $result.Lines) { $lines.Add($line) }
        } catch {
            $lines.Add([pscustomobject]@{ Text = "[ERROR] $($_.Exception.Message)"; Kind = 'Error' })
        } finally {
            $busy.Visibility = 'Collapsed'
            $runButton.IsEnabled = $true
        }
        if (-not $lines.Count) { $lines.Add([pscustomobject]@{ Text = 'No result.'; Kind = 'Muted' }) }
        $copyButton.IsEnabled = $true
        $output.ScrollIntoView($lines[$lines.Count - 1])
    })
    $copyButton.Add_Click({
        [void](Set-GuiClipboardText -What 'Result' -Text (@($lines | ForEach-Object { $_.Text }) -join [Environment]::NewLine))
    })
    $window.FindName('CloseButton').Add_Click({ $window.Close() })
    $window.Add_Closing({ $closingEvent = $args[1]; if (-not $runButton.IsEnabled) { $closingEvent.Cancel = $true } })
    $window.Add_ContentRendered({ if ($firstInput) { [void]$firstInput.Focus(); $firstInput.SelectAll() } else { [void]$runButton.Focus() } })
    [void](Show-FluentWindowDialog -Window $window)
}

function Show-FluentProfilesDialog {
    <#
    .SYNOPSIS
        Lists saved IP profiles. Returns the profile to apply, or $null.
    #>
    param ()
    $xaml = @"
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="IP profiles" Width="760" Height="480" MinWidth="520" MinHeight="320"
        ShowInTaskbar="False" WindowStartupLocation="CenterOwner" ThemeMode="System" FontSize="14">
  <Grid Margin="24,20,24,20">
    <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="*"/><RowDefinition Height="Auto"/></Grid.RowDefinitions>
    <TextBlock Text="IP profiles" FontSize="20" FontWeight="SemiBold"/>
    <TextBlock Grid.Row="1" Margin="0,2,0,12" TextWrapping="Wrap" Foreground="{DynamicResource TextFillColorSecondaryBrush}"
               Text="Saved static IPv4 settings. Apply one to the selected adapter, or save new ones from Configure IP."/>
    <Border Grid.Row="2" CornerRadius="8" BorderThickness="1" Padding="4"
            Background="{DynamicResource CardBackgroundFillColorDefaultBrush}" BorderBrush="{DynamicResource CardStrokeColorDefaultBrush}">
      <Grid>
        <ListView x:Name="ProfileList" BorderThickness="0" Background="Transparent" SelectionMode="Single">
          <ListView.View>
            <GridView>
              <GridViewColumn Header="Group" Width="110" DisplayMemberBinding="{Binding Environment}"/>
              <GridViewColumn Header="Name" Width="190" DisplayMemberBinding="{Binding Name}"/>
              <GridViewColumn Header="Address" Width="150" DisplayMemberBinding="{Binding AddressText}"/>
              <GridViewColumn Header="Gateway" Width="120" DisplayMemberBinding="{Binding Gateway}"/>
              <GridViewColumn Header="DNS" Width="140" DisplayMemberBinding="{Binding DnsText}"/>
            </GridView>
          </ListView.View>
        </ListView>
        <TextBlock x:Name="Empty" Text="No profiles yet. Save one from Configure IP." HorizontalAlignment="Center" VerticalAlignment="Center"
                   Foreground="{DynamicResource TextFillColorSecondaryBrush}" Visibility="Collapsed"/>
      </Grid>
    </Border>
    <DockPanel Grid.Row="3" Margin="0,16,0,0" LastChildFill="False">
      <Button x:Name="DeleteButton" Content="Delete" DockPanel.Dock="Left" IsEnabled="False"/>
      <Button x:Name="FolderButton" Content="Open folder" DockPanel.Dock="Left" Margin="8,0,0,0"/>
      <Button x:Name="CloseButton" Content="Close" MinWidth="96" Margin="8,0,0,0" DockPanel.Dock="Right" IsCancel="True"/>
      <Button x:Name="ApplyButton" Content="Apply to adapter..." DockPanel.Dock="Right" IsEnabled="False" IsDefault="True" Style="{DynamicResource AccentButtonStyle}"/>
    </DockPanel>
  </Grid>
</Window>
"@
    $window = [System.Windows.Markup.XamlReader]::Parse($xaml)
    $list = $window.FindName('ProfileList')
    $empty = $window.FindName('Empty')
    $apply = $window.FindName('ApplyButton')
    $delete = $window.FindName('DeleteButton')
    $reload = {
        $items = @(Get-IPProfiles | ForEach-Object { ConvertTo-GuiProfileRow -IPProfile $_ })
        $list.ItemsSource = $items
        $empty.Visibility = $(if ($items.Count) { 'Collapsed' } else { 'Visible' })
    }
    & $reload
    $list.Add_SelectionChanged({
        $has = $null -ne $list.SelectedItem
        $apply.IsEnabled = $has -and $null -ne $Row
        $delete.IsEnabled = $has
    })
    $script:FluentProfileChoice = $null
    $apply.Add_Click({ if ($list.SelectedItem) { $script:FluentProfileChoice = $list.SelectedItem.Profile; $window.Close() } })
    $list.Add_MouseDoubleClick({ if ($list.SelectedItem -and $Row) { $script:FluentProfileChoice = $list.SelectedItem.Profile; $window.Close() } })
    $delete.Add_Click({
        $item = $list.SelectedItem
        if (-not $item) { return }
        $answer = Show-GuiMessage -Title 'Delete profile' -Icon Warning -Buttons YesNo -DefaultButton Second -YesText 'Delete' -NoText 'Cancel' `
            -Message "Delete the profile '$($item.Name)' ($($item.Environment))?"
        if ($answer -ne 'Yes') { return }
        try { [void](Remove-IPProfile -Path $item.Path 6>$null) } catch { [void](Show-GuiMessage -Icon Error -Title 'Profile' -Message $_.Exception.Message) }
        & $reload
    })
    $window.FindName('FolderButton').Add_Click({ Start-Process -FilePath 'explorer.exe' -ArgumentList "`"$script:ProfilesPath`"" })
    $window.FindName('CloseButton').Add_Click({ $window.Close() })
    [void](Show-FluentWindowDialog -Window $window)
    return $script:FluentProfileChoice
}

function Show-FluentPreferencesDialog {
    <#
    .SYNOPSIS
        Preferences. Returns $true when a change needs a restart of the window.
    #>
    $preferences = Get-NetworkPreferences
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
    $window = [System.Windows.Markup.XamlReader]::Parse($xaml)
    $get = { param($Name) $window.FindName($Name) }
    (& $get "Mode$(if ($preferences.PreferredMode -eq 'GUI') { 'Gui' } elseif ($preferences.PreferredMode -eq 'CLI') { 'Cli' } else { 'Prompt' })").IsChecked = $true
    (& $get "Theme$($preferences.Theme)").IsChecked = $true
    (& $get 'FluentStyle').IsChecked = $preferences.FluentStyle
    (& $get 'FluentNote').Text = $fluent.Reason
    (& $get 'AutoRefresh').IsChecked = $preferences.AutoRefresh
    $syncFluent = { (& $get 'FluentStyle').IsEnabled = [bool](& $get 'ThemeModern').IsChecked }
    (& $get 'ThemeModern').Add_Checked($syncFluent)
    (& $get 'ThemeClassic').Add_Checked($syncFluent)
    & $syncFluent
    $script:FluentPreferencesRestart = $false
    (& $get 'CancelButton').Add_Click({ $window.Close() })
    (& $get 'SaveButton').Add_Click({
        $mode = if ((& $get 'ModeGui').IsChecked) { 'GUI' } elseif ((& $get 'ModeCli').IsChecked) { 'CLI' } else { 'Prompt' }
        $theme = if ((& $get 'ThemeClassic').IsChecked) { 'Classic' } else { 'Modern' }
        $changes = @{ PreferredMode = $mode; Theme = $theme; FluentStyle = [bool](& $get 'FluentStyle').IsChecked; AutoRefresh = [bool](& $get 'AutoRefresh').IsChecked }
        try { $script:FluentPreferencesRestart = Save-GuiPreferences -Changes $changes }
        catch { [void](Show-GuiMessage -Icon Error -Title 'Preferences' -Message "The preferences could not be saved: $($_.Exception.Message)"); return }
        $window.Close()
    })
    [void](Show-FluentWindowDialog -Window $window)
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
    $window = [System.Windows.Markup.XamlReader]::Parse($xaml)
    $logging = $window.FindName('LoggingCheck')
    $logging.IsChecked = [bool]$script:LoggingConsent
    $window.FindName('Summary').Text = Get-GuiPrivacySummary
    $logging.Add_Click({
        Set-LoggingConsent -Enabled ([bool]$logging.IsChecked)
        Set-GuiStatus -Message $(if ($logging.IsChecked) { 'Logging is on.' } else { 'Logging is off.' })
    })
    $window.FindName('OpenLog').Add_Click({ Open-GuiLogFile })
    $window.FindName('OpenFolder').Add_Click({ Open-GuiDataFolder })
    $window.FindName('Export').Add_Click({ Invoke-GuiExportData })
    $window.FindName('DeleteLogs').Add_Click({ if (Invoke-GuiDeleteLogs) { $logging.IsChecked = $false } })
    $window.FindName('DeleteAll').Add_Click({ if (Invoke-GuiDeleteAllData) { $logging.IsChecked = $false } })
    $window.FindName('CloseButton').Add_Click({ $window.Close() })
    [void](Show-FluentWindowDialog -Window $window)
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
        Title="Network Configuration" Width="1120" Height="740" MinWidth="760" MinHeight="520"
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
      <RowDefinition Height="*" MinHeight="200"/>
      <RowDefinition Height="Auto"/>
      <RowDefinition Height="190" MinHeight="80"/>
      <RowDefinition Height="Auto"/>
    </Grid.RowDefinitions>

    <Grid Grid.Row="0" Margin="24,16,24,12">
      <Grid.ColumnDefinitions><ColumnDefinition Width="*"/><ColumnDefinition Width="Auto"/></Grid.ColumnDefinitions>
      <StackPanel VerticalAlignment="Center">
        <TextBlock Text="Network adapters" FontSize="28" FontWeight="SemiBold"/>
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
        <Button x:Name="DhcpButton" Margin="0,0,8,4" ToolTip="Get IPv4 settings automatically from the network">
          <StackPanel Orientation="Horizontal"><TextBlock Style="{StaticResource Icon}" Text="&#xE8AB;" Margin="0,0,8,0"/><TextBlock Text="Use DHCP"/></StackPanel>
        </Button>
        <Button x:Name="RenewButton" Margin="0,0,8,4" ToolTip="Ask the DHCP server for a new lease">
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
        <Button x:Name="ToolsButton" Margin="0,0,8,0" ToolTip="Network tools">
          <StackPanel Orientation="Horizontal"><TextBlock Style="{StaticResource Icon}" Text="&#xE90F;" Margin="0,0,8,0"/><TextBlock Text="Tools"/><TextBlock Style="{StaticResource Icon}" Text="&#xE70D;" FontSize="10" Margin="8,0,0,0"/></StackPanel>
          <Button.ContextMenu><ContextMenu x:Name="ToolsMenu"/></Button.ContextMenu>
        </Button>
        <Button x:Name="MoreButton" ToolTip="More options">
          <TextBlock Style="{StaticResource Icon}" Text="&#xE712;" Margin="2,3,2,3"/>
          <Button.ContextMenu>
            <ContextMenu>
              <MenuItem x:Name="MoreProfiles" Header="IP profiles...">
                <MenuItem.Icon><TextBlock Style="{StaticResource MenuIcon}" Text="&#xE8F1;"/></MenuItem.Icon>
              </MenuItem>
              <MenuItem x:Name="MorePrivacy" Header="Privacy and data...">
                <MenuItem.Icon><TextBlock Style="{StaticResource MenuIcon}" Text="&#xE72E;"/></MenuItem.Icon>
              </MenuItem>
              <MenuItem x:Name="MorePreferences" Header="Preferences..." InputGestureText="Ctrl+,">
                <MenuItem.Icon><TextBlock Style="{StaticResource MenuIcon}" Text="&#xE713;"/></MenuItem.Icon>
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

    <Grid Grid.Row="2" Margin="24,0,24,0">
      <Grid.ColumnDefinitions><ColumnDefinition Width="340" MinWidth="240"/><ColumnDefinition Width="12"/><ColumnDefinition Width="*" MinWidth="300"/></Grid.ColumnDefinitions>
      <Border CornerRadius="8" BorderThickness="1" Background="{DynamicResource CardBackgroundFillColorDefaultBrush}" BorderBrush="{DynamicResource CardStrokeColorDefaultBrush}">
        <Grid>
          <ListView x:Name="AdapterList" BorderThickness="0" Background="Transparent" Margin="4" SelectionMode="Single"
                    ScrollViewer.HorizontalScrollBarVisibility="Disabled">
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
                          <DataTrigger Binding="{Binding State}" Value="Up"><Setter Property="Foreground" Value="{DynamicResource SystemFillColorSuccessBrush}"/></DataTrigger>
                          <DataTrigger Binding="{Binding IsApipa}" Value="True"><Setter Property="Foreground" Value="{DynamicResource SystemFillColorCautionBrush}"/></DataTrigger>
                        </Style.Triggers>
                      </Style>
                    </TextBlock.Style>
                  </TextBlock>
                  <StackPanel Grid.Column="1" VerticalAlignment="Center">
                    <TextBlock Text="{Binding Name}" FontWeight="SemiBold" TextTrimming="CharacterEllipsis"/>
                    <TextBlock Text="{Binding Summary}" FontSize="12" TextTrimming="CharacterEllipsis" Foreground="{DynamicResource TextFillColorSecondaryBrush}"/>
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
                     Foreground="{DynamicResource TextFillColorSecondaryBrush}" Visibility="Collapsed"/>
        </Grid>
      </Border>
      <GridSplitter Grid.Column="1" Width="12" HorizontalAlignment="Stretch" Background="Transparent" ResizeBehavior="PreviousAndNext"/>
      <Border Grid.Column="2" CornerRadius="8" BorderThickness="1" Background="{DynamicResource CardBackgroundFillColorDefaultBrush}" BorderBrush="{DynamicResource CardStrokeColorDefaultBrush}">
        <Grid>
          <ScrollViewer VerticalScrollBarVisibility="Auto" Padding="20,16,20,16">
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
                 FontFamily="Cascadia Mono, Consolas" FontSize="12.5" ScrollViewer.HorizontalScrollBarVisibility="Auto">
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
        $window = [System.Windows.Markup.XamlReader]::Parse($xaml)
        $ui = @{}
        foreach ($name in @('SummaryText', 'HideDownToggle', 'CommandPanel', 'ConfigureButton', 'DhcpButton', 'RenewButton', 'TestButton', 'RefreshButton',
                'ToolsButton', 'ToolsMenu', 'MoreButton', 'MoreProfiles', 'MorePrivacy', 'MorePreferences', 'MoreDocs', 'MoreShortcuts', 'MoreUpdates',
                'MoreAbout', 'MoreCli', 'AdapterList', 'ListEmpty', 'DetailsPanel', 'CopyDetailsButton', 'ClearActivityButton', 'CopyActivityButton',
                'ActivityList', 'StatusText', 'BusyBar', 'VersionText')) {
            $ui[$name] = $window.FindName($name)
            if ($null -eq $ui[$name]) { throw "Window element '$name' is missing." }
        }
    } catch {
        Write-LogMessage -Message "The Windows 11 style window could not be built: $($_.Exception.Message)" -Level "ERROR"
        return $null
    }

    $script:FluentMainWindow = $window
    $script:GuiExitResult = 'Closed'
    $preferences = Get-NetworkPreferences
    $state = @{ Rows = $null; Selected = $null; Generation = 0; DetailGeneration = 0; DetailKey = ''; DetailText = ''; StatusSummary = 'Ready' }
    $ui.VersionText.Text = "v$script:ScriptVersion  |  PowerShell $($PSVersionTable.PSVersion.Major).$($PSVersionTable.PSVersion.Minor)"

    # ---- Activity and status ------------------------------------------------------------
    $activity = New-Object System.Collections.ObjectModel.ObservableCollection[object]
    $ui.ActivityList.ItemsSource = $activity
    $script:GuiActivitySink = {
        param($Entries)
        foreach ($entry in $Entries) { $activity.Add($entry) }
        while ($activity.Count -gt 1000) { $activity.RemoveAt(0) }
        if ($activity.Count) { $ui.ActivityList.ScrollIntoView($activity[$activity.Count - 1]) }
    }
    $statusTimer = New-Object System.Windows.Threading.DispatcherTimer
    $statusTimer.Add_Tick({ $statusTimer.Stop(); $ui.StatusText.Text = $state.StatusSummary })
    $script:GuiStatusSink = {
        param($Message, $DurationMs)
        $statusTimer.Stop()
        $ui.StatusText.Text = $Message
        if ($DurationMs -gt 0) { $statusTimer.Interval = [TimeSpan]::FromMilliseconds($DurationMs); $statusTimer.Start() }
    }
    $updateCommands = {
        $row = $state.Selected
        $busy = Test-GuiBusy
        $usable = $row -and $row.State -ne 'Disabled'
        $ui.ConfigureButton.IsEnabled = -not $busy -and $usable
        $ui.DhcpButton.IsEnabled = -not $busy -and $usable -and $row.Mode -ne 'DHCP'
        $ui.RenewButton.IsEnabled = -not $busy -and $usable -and $row.Mode -eq 'DHCP' -and $row.State -eq 'Up'
        $ui.TestButton.IsEnabled = -not $busy -and $row -and $row.State -eq 'Up'
        $ui.RefreshButton.IsEnabled = -not $busy
        $ui.ToolsButton.IsEnabled = -not $busy
    }
    $script:GuiBusyChanged = {
        param($Busy)
        $ui.BusyBar.Visibility = $(if ($Busy) { 'Visible' } else { 'Collapsed' })
        & $updateCommands
    }

    # ---- Adapter list and details -------------------------------------------------------
    $showRows = {
        $rows = @($state.Rows)
        $visible = @(if ($ui.HideDownToggle.IsChecked) { $rows | Where-Object { $_.State -eq 'Up' -or ($state.Selected -and $_.Name -eq $state.Selected.Name) } } else { $rows })
        $selectedName = if ($state.Selected) { $state.Selected.Name } else { $null }
        $state.Rendering = $true
        try {
            $ui.AdapterList.ItemsSource = $visible
            $match = @($visible | Where-Object { $_.Name -eq $selectedName })
            if ($match.Count) { $ui.AdapterList.SelectedItem = $match[0] }
        } finally { $state.Rendering = $false }
        $ui.ListEmpty.Text = if (-not $rows.Count) { 'No network adapters found.' } else { 'No connected adapters. Turn off "Connected only" to see all.' }
        $ui.ListEmpty.Visibility = $(if ($visible.Count) { 'Collapsed' } else { 'Visible' })
        $state.StatusSummary = Get-GuiAdapterSummary -Rows $rows
        $ui.SummaryText.Text = $state.StatusSummary
        if (-not $statusTimer.IsEnabled -and -not (Test-GuiBusy)) { $ui.StatusText.Text = $state.StatusSummary }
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
    $renderDetails = {
        param($Details)
        $panel = $ui.DetailsPanel
        $panel.Children.Clear()
        if (-not $Details) {
            [void](& $addDetailText $panel 'Select an adapter to see its settings.' 0 $null 'TextFillColorSecondaryBrush' ([System.Windows.Thickness]::new(0, 8, 0, 0)))
            $ui.CopyDetailsButton.Visibility = 'Collapsed'
            $state.DetailText = ''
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
                $value.Text = $item.Value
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
        $state.DetailText = $copy.ToString()
        $ui.CopyDetailsButton.Visibility = 'Visible'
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
            $details = Invoke-GuiRunner -ArgumentList @($row.Name) -ScriptBlock { param($Name) Get-GuiAdapterDetails -InterfaceName $Name } | Select-Object -Last 1
        } catch {
            if ($generation -ne $state.DetailGeneration) { return }
            $ui.DetailsPanel.Children.Clear()
            [void](& $addDetailText $ui.DetailsPanel $row.Name 22 ([System.Windows.FontWeights]::SemiBold) $null $null)
            [void](& $addDetailText $ui.DetailsPanel "The details could not be read: $($_.Exception.Message)" 0 $null 'SystemFillColorCriticalBrush' ([System.Windows.Thickness]::new(0, 8, 0, 0)))
            $state.DetailKey = ''
            return
        }
        if ($generation -ne $state.DetailGeneration) { return }
        & $renderDetails $details
    }
    $refresh = {
        param([switch]$Quiet, [switch]$ForceDetails)
        $state.Generation++
        $generation = $state.Generation
        try {
            $rows = @(Invoke-GuiRunner -ScriptBlock { Get-GuiAdapterSnapshot })
        } catch {
            if (-not $Quiet) { Set-GuiStatus -Message "The adapters could not be read: $($_.Exception.Message)" -DurationMs 8000 }
            Write-LogMessage -Message "Adapter refresh failed: $($_.Exception.Message)" -Level "WARN"
            return
        }
        # A newer refresh (after a change) started while this one waited: keep its result.
        if ($generation -ne $state.Generation) { return }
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
            $state.Selected = if ($match.Count) { $match[0] } else { @($rows | Where-Object { $_.State -eq 'Up' } | Select-Object -First 1) + @($rows[0]) | Select-Object -First 1 }
        }
        & $showRows
        & $updateCommands
        & $loadDetails -Force:$ForceDetails
    }
    $afterChange = { & $refresh -ForceDetails }

    $ui.AdapterList.Add_SelectionChanged({
        if ($state.Rendering) { return }
        $item = $ui.AdapterList.SelectedItem
        if (-not $item -and $state.Selected) {
            # Commands act on the current adapter, so keep it visibly selected.
            $current = @($ui.AdapterList.Items | Where-Object { $_.Name -eq $state.Selected.Name }) | Select-Object -First 1
            if ($current) { $ui.AdapterList.SelectedItem = $current }
            return
        }
        if (-not $item -or ($state.Selected -and $item.Name -eq $state.Selected.Name)) { return }
        $state.Selected = $item
        try { Save-SelectedInterface -InterfaceName $item.Name } catch { Write-LogMessage -Message "Could not remember the adapter: $($_.Exception.Message)" -Level "DEBUG" }
        & $updateCommands
        & $loadDetails
    })
    $ui.HideDownToggle.IsChecked = $false
    $ui.HideDownToggle.Add_Click({ & $showRows })

    # ---- Commands ---------------------------------------------------------------------------
    $runAction = {
        param([scriptblock]$Action)
        if (Test-GuiBusy) { Set-GuiStatus -Message 'Wait until the current task finishes.'; return }
        try { & $Action }
        catch {
            Write-LogMessage -Message "Window action failed: $($_.Exception.Message)" -Level "ERROR"
            Add-GuiActivity -Text "[ERROR] $($_.Exception.Message)" -Kind 'Error'
            [void](Show-GuiMessage -Icon Error -Title 'Something went wrong' -Message $_.Exception.Message)
        }
        & $updateCommands
    }
    $configure = { & $runAction { if ($state.Selected) { [void](Invoke-GuiConfigureAdapter -Row $state.Selected); & $afterChange } } }
    $ui.ConfigureButton.Add_Click({ & $configure })
    $ui.DhcpButton.Add_Click({ & $runAction { if ($state.Selected -and (Invoke-GuiEnableDhcp -Row $state.Selected)) { & $afterChange } } })
    $ui.RenewButton.Add_Click({ & $runAction { if ($state.Selected) { [void](Invoke-GuiRenewLease -Row $state.Selected); & $afterChange } } })
    $ui.TestButton.Add_Click({ & $runAction { if ($state.Selected) { [void](Invoke-GuiConnectivityTest -Row $state.Selected) } } })
    $ui.RefreshButton.Add_Click({ & $runAction { & $refresh -ForceDetails; Set-GuiStatus -Message 'Refreshed.' -DurationMs 2000 } })

    foreach ($tool in @(Get-GuiToolDefinitions)) {
        $item = New-Object System.Windows.Controls.MenuItem
        $item.Header = $tool.Title + '...'
        $item.Tag = $tool
        $item.Add_Click({ param($itemSender) $chosen = $itemSender.Tag; & $runAction { Show-FluentToolDialog -Tool $chosen -Row $state.Selected } })
        [void]$ui.ToolsMenu.Items.Add($item)
    }
    $openMenu = { param($Button) $Button.ContextMenu.PlacementTarget = $Button; $Button.ContextMenu.Placement = 'Bottom'; $Button.ContextMenu.IsOpen = $true }
    $ui.ToolsButton.Add_Click({ & $openMenu $ui.ToolsButton })
    $ui.MoreButton.Add_Click({ & $openMenu $ui.MoreButton })
    $ui.MoreProfiles.Add_Click({ & $runAction {
        $ipProfile = Show-FluentProfilesDialog
        if ($ipProfile -and $state.Selected) { [void](Invoke-GuiConfigureAdapter -Row $state.Selected -Prefill $ipProfile); & $afterChange }
    } })
    $ui.MorePrivacy.Add_Click({ & $runAction { Show-FluentPrivacyDialog } })
    $showPreferences = {
        & $runAction {
            if (Show-FluentPreferencesDialog) {
                $answer = Show-GuiMessage -Title 'Restart the window?' -Icon Question -Buttons YesNo -YesText 'Restart now' -NoText 'Later' `
                    -Message 'The new look is used after the window restarts.'
                if ($answer -eq 'Yes') { $script:GuiExitResult = 'Restart'; $window.Close() }
            }
            $preferences = Get-NetworkPreferences
            if ($preferences.AutoRefresh) { $watchTimer.Start() } else { $watchTimer.Stop() }
        }
    }
    $ui.MorePreferences.Add_Click($showPreferences)
    $ui.MoreDocs.Add_Click({ Show-GuiDocumentation })
    $ui.MoreShortcuts.Add_Click({ Show-FluentShortcuts })
    $ui.MoreUpdates.Add_Click({ & $runAction { if ((Invoke-GuiCheckUpdates) -eq 'Restart') { $script:GuiExitResult = 'Restart'; $window.Close() } } })
    $ui.MoreAbout.Add_Click({ Show-GuiAbout })
    $switchToCli = { if (-not (Test-GuiBusy)) { $script:GuiExitResult = 'SwitchToCli'; $window.Close() } }
    $ui.MoreCli.Add_Click($switchToCli)
    $ui.CopyDetailsButton.Add_Click({ [void](Set-GuiClipboardText -What 'Details' -Text $state.DetailText) })
    $ui.ClearActivityButton.Add_Click({ $activity.Clear() })
    $ui.CopyActivityButton.Add_Click({
        if ($activity.Count) {
            [void](Set-GuiClipboardText -What 'Activity' -Text (@($activity | ForEach-Object { "$($_.Time)  $($_.Text)" }) -join [Environment]::NewLine))
        }
    })

    $window.Add_PreviewKeyDown({
        $keyEvent = $args[1]
        $ctrl = ([System.Windows.Input.Keyboard]::Modifiers -band [System.Windows.Input.ModifierKeys]::Control) -ne 0
        $key = $keyEvent.Key
        $handled = $true
        if ($key -eq 'F5') { if ($ui.RefreshButton.IsEnabled) { $ui.RefreshButton.RaiseEvent((New-Object System.Windows.RoutedEventArgs([System.Windows.Controls.Button]::ClickEvent))) } }
        elseif ($key -eq 'F1') { Show-FluentShortcuts }
        elseif ($ctrl -and $key -eq 'E') { if ($ui.ConfigureButton.IsEnabled) { & $configure } }
        elseif ($ctrl -and $key -eq 'T') { if ($ui.TestButton.IsEnabled) { $ui.TestButton.RaiseEvent((New-Object System.Windows.RoutedEventArgs([System.Windows.Controls.Button]::ClickEvent))) } }
        elseif ($ctrl -and $key -eq 'L') { & $switchToCli }
        elseif ($ctrl -and $key -eq 'OemComma') { & $showPreferences }
        else { $handled = $false }
        if ($handled) { $keyEvent.Handled = $true }
    })

    # ---- Watching for changes -----------------------------------------------------------
    $watchTimer = New-Object System.Windows.Threading.DispatcherTimer
    $watchTimer.Interval = [TimeSpan]::FromSeconds(5)
    $watchTimer.Add_Tick({ if (-not (Test-GuiBusy) -and $window.IsVisible) { & $refresh -Quiet } })

    $window.Add_Closing({
        $closingEvent = $args[1];
        # Closing during a change would stop it halfway; the backup restore needs it to finish.
        if (Test-GuiBusy) {
            $closingEvent.Cancel = $true
            $script:GuiExitResult = 'Closed'
            Set-GuiStatus -Message 'Wait until the current task finishes, then close the window.' -DurationMs 6000
            return
        }
        $watchTimer.Stop()
    })
    $window.Add_ContentRendered({
        & $renderDetails $null
        Set-GuiStatus -Message 'Reading adapters...' -DurationMs 0
        & $refresh -ForceDetails
        Set-GuiStatus -Message $state.StatusSummary -DurationMs 1
        if ($preferences.AutoRefresh) { $watchTimer.Start() }
        Add-GuiActivity -Text "Network Configuration $script:ScriptVersion started. Logging is $(if ($script:LoggingConsent) { 'on' } else { 'off' })." -Kind 'Muted'
    })
    $window.Add_Loaded({ Set-FluentWindowFit -Window $window })

    Write-LogMessage -Message 'Entering window mode (Windows 11 style)' -Level "INFO"
    [void]$window.ShowDialog()
    $script:FluentMainWindow = $null
    $script:GuiActivitySink = $null
    $script:GuiStatusSink = $null
    $script:GuiBusyChanged = $null
    return $script:GuiExitResult
}

#endregion
