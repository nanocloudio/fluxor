# linux_input_gamepad

The Linux host's gamepads as `GamepadEvents`, in the standard layout. The
`gamepad` platform stack ([stacks/gamepad.toml](../../../../stacks/gamepad.toml))
resolves to it on a Linux host.

The build realises an instance as `fluxor-provider-evdev`
(`hosts/linux/evdev/`), which reads the devices; [manifest.toml](manifest.toml)
states the ports, the params and the records.

## Which devices

With `path` empty, every device under `/dev/input` that has a gamepad's or a
joystick's buttons and a stick or a hat. Pads may come and go while the graph
runs. The provider waits on the devices and on the directory, and nothing is
polled.

The node's account needs to read the event nodes (the `input` group on most
distributions), and to write them for rumble.

## Layout

A pad is put into the standard layout in one of two ways:

1. By its row in `src/platform/wasm/host/gamepads.txt`, found by vendor,
   product and version. The table is an altered extract of
   [SDL_GameControllerDB](https://github.com/mdqinc/SDL_GameControllerDB),
   whose licence is in its header. `tools/import_gamepads.py` makes it.
2. By the kernel's gamepad codes: `BTN_SOUTH` and the rest, the left stick on
   `ABS_X` and `ABS_Y`, the right on `ABS_RX` and `ABS_RY`, the triggers on
   `ABS_Z` and `ABS_RZ`, the D-pad on its buttons or the first hat. A pad with
   its right stick on `ABS_Z` and `ABS_RZ` has its triggers on `ABS_BRAKE` and
   `ABS_GAS`.

The kernel has one code for `BTN_NORTH` and `BTN_X` and one for `BTN_WEST` and
`BTN_Y`. Sony's and Nintendo's drivers mean the button's place by them, every
other driver its letter, and the pad's vendor decides which is read.

A joystick with neither a row nor those codes is reported in its own numbering
as `MAPPING_LEGACY`.

Sticks run from -32767 to 32767 and triggers from 0 to 32767 over the range the
device states. No dead zone is applied. A trigger counts as pressed past half
its travel, unless the pad has a button for it.

## Rumble

Wire `feedback` to drive the pads' motors with `CMD_RUMBLE`. An effect of
length 0 holds until the pad's next command. The kernel times no effect past
32767 ms, so a longer one ends there. Every motor stops when the input closes,
when its pad goes and when the provider ends.
