# IP profiles

A profile is a saved set of static IPv4 settings with a name and a group, such as *Lab / Switch
management* or *Customer A / Office*, optionally with a static IPv6 address. Apply it to any
adapter in one step.

## Save a profile

**Window:** in **Configure IP**, fill in the settings and check **Also save these settings as a
profile**. Enter a name and a group.
**Window:** **...** > **IP profiles** > **New...**: enter a name, a group and the settings. They
start from the selected adapter's current settings.
**Console:** press `4` to save the current settings of the selected adapter. A static IPv6 address
the adapter has is saved too.

A profile with the same name and group is only replaced after you confirm. Names that would give
the same file name, such as `Lab Site` and `Lab-Site`, are refused: choose another name.

## Apply a profile

**Window:** **...** > **IP profiles** (`Ctrl+P`), select the profile, choose the adapter under **Apply to**
(the selected adapter at first) and choose **Apply...**, or double-click the profile. The settings
dialog opens with the profile filled in, so you can check or change it before applying. You can also
pick a profile at the top of **Configure IP**.
**Console:** press `5`, choose the profile, then the adapter: Enter for the selected adapter, or the
number of another one.

The profile remembers the adapter it was saved from, but you can apply it to any adapter.

Applying a profile is the same as entering the settings by hand: the same checks, backup and
recovery.

## IPv6 in a profile

The IPv6 part is optional: an IPv6 address with prefix length, gateway and DNS servers, checked as
in the [IPv6 settings](ip-settings.md#ipv6). A profile without an IPv6 address leaves the adapter's
IPv6 as it is.

When a profile has IPv6, applying it sets IPv4 first and then IPv6, each with its own backup. The
settings dialog says so at the bottom. When IPv4 fails, IPv6 is not changed.

## Edit a profile

**Window:** **...** > **IP profiles**, select it, choose **Edit...**. Change the name, group or
settings and choose **Save**. Saving changes only the profile, not an adapter.
**Console:** press `5`, then `E` and the profile number. Each value is asked again: press Enter to
keep it, or type `-` to clear an optional one (group, gateway, alternate DNS server, the IPv6
fields). Clearing the IPv6 address removes the IPv6 part of the profile.

The settings are checked as in **Configure IP**. When the new name and group belong to another
profile, it is only replaced after you confirm.

## Delete a profile

**Window:** **...** > **IP profiles**, select it, choose **Delete** (or press Delete).
**Console:** press `5` and choose delete.

## Where profiles are stored

Each profile is a JSON file in `%APPDATA%\Network_Configuration_Script\Profiles`. Profiles contain
full IP addresses, because they are needed to apply them. They are included in the data export and
removed by **Delete all local data**; see [Privacy and data](privacy.md).

Older versions stored one configuration in `IPConfiguration.xml`. The script still reads it when
no profiles exist.
