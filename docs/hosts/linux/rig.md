# The rig on a Linux host

This page gives the Linux form of the host setup the
[rig guide](../../guides/rig.md) asks for.

## Device permission for picotool

picotool opens an RP board over USB without root once a udev rule grants
the operator access to the Raspberry Pi vendor id (`2e8a`):

```
# picotool needs to open the device without root.
echo 'SUBSYSTEM=="usb", ATTRS{idVendor}=="2e8a", MODE="0666", TAG+="uaccess"' \
  | sudo tee /etc/udev/rules.d/99-picotool.rules
sudo udevadm control --reload-rules && sudo udevadm trigger
```

## The operator's terminal

A backend that asks the operator by hand, like the `power-manual` example of
the [rig backend protocol](../../architecture/rig-backend-protocol.md),
reaches them on the controlling terminal of the shell that runs the rig:

```sh
export OPERATOR_TERMINAL=/dev/tty
```
