# IP profiles

A profile is a saved set of static IPv4 settings with a name and a group, such as *Lab / Switch
management* or *Customer A / Office*. Apply it to any adapter in one step.

## Save a profile

**Window:** in **Configure IP**, fill in the settings and check **Also save these settings as a
profile**. Enter a name and a group.
**Console:** press `4` to save the current settings of the selected adapter.

A profile with the same name and group is only replaced after you confirm. Names that would give
the same file name, such as `Lab Site` and `Lab-Site`, are refused: choose another name.

## Apply a profile

**Window:** **...** > **IP profiles**, select the profile, choose **Apply**. The settings dialog
opens with the profile filled in, so you can check or change it before applying. You can also pick
a profile at the top of **Configure IP**.
**Console:** press `5`, then choose the profile.

Applying a profile is the same as entering the settings by hand: the same checks, backup and
recovery.

## Delete a profile

**Window:** **...** > **IP profiles**, select it, choose **Delete**.
**Console:** press `5` and choose delete.

## Where profiles are stored

Each profile is a JSON file in `%APPDATA%\Network_Configuration_Script\Profiles`. Profiles contain
full IP addresses, because they are needed to apply them. They are included in the data export and
removed by **Delete all local data**; see [Privacy and data](privacy.md).

Older versions stored one configuration in `IPConfiguration.xml`. The script still reads it when
no profiles exist.
