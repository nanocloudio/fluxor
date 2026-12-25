# linux_input_keyboard

The Linux host's keyboards as `KeyEvents`, all of them as one keyboard. The
`keyboard` platform stack
([stacks/keyboard.toml](../../../../stacks/keyboard.toml)) resolves to it on a
Linux host.

The build realises an instance as `fluxor-provider-evdev`
(`hosts/linux/evdev/`), which reads the devices; [manifest.toml](manifest.toml)
states the port, the params and the records.

## What it says of a key

| Field | Value |
|---|---|
| `scan_code` | the key's USB HID usage on the keyboard page, so left and right Shift are two keys |
| `key_code` | the key's code on a US layout, whatever layout the host uses |
| `modifiers` | Shift, Ctrl, Alt and Meta held on any of the keyboards |
| `KEY_REPEAT` | the kernel's autorepeat |

It sends no `MSG_LABEL`: the kernel does not know what a key prints. It sends
no text either. An application that is typed into takes keys and text from its
window (`linux_display`), which knows the layout.

## Which devices

With `path` empty, every device under `/dev/input` that has all the letters, so
a power button or a headset is not one. Name a keypad or a pedal by `path`.
Keyboards may come and go while the graph runs. The provider waits on the
devices and on the directory, and nothing is polled.

The node's account needs to read the event nodes (the `input` group on most
distributions). It then hears every key typed on the host, in whichever window
or console, unless `grab` is 1. With `grab: 1` nothing else on the host hears
those keyboards while the node runs.

## Nothing stays down

A key's up is sent when the last keyboard holding it lets go, when that
keyboard goes away, and when the kernel dropped the release itself and the
keyboard says the key is up. A down that is not a repeat is sent even for a key
already held: its release was missed.
