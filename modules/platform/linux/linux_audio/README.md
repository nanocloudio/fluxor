# linux_audio

Linux-only native audio sink. Consumes signed-16-bit little-endian
PCM (interleaved stereo by default) on its `audio` input and either
captures to a file, discards, or plays through the host audio device.

## A host provider

The sink runs out of the runtime's process: the build realises each instance as
`fluxor-provider-playback` (`hosts/linux/playback/`),
published beside `fluxor-linux` and found there. `fluxor-linux` holds no
audio code; the provider holds the sound device.

## Format records

The `audio` stream may carry format records (`audio_sample::format`)
beside its samples; each states the rate of the frames after it and is
never written as samples. A rate stated before the first sample becomes
the sink's: the WAV header, the device, the pacing and the clock take it,
and `traits` restates the format. A rate stated after the first sample is
resampled to the sink's rate. A rate outside 8000..=192000 is refused: the
samples after it are dropped until the stream states one the sink plays.

## Modes

| Mode       | Behaviour                                                                              |
|------------|----------------------------------------------------------------------------------------|
| `wav`      | append samples to a WAV file at `<path>`; header refreshed about once a second         |
| `raw`      | append little-endian PCM samples directly to `<path>` (no header)                      |
| `null`     | drain and discard at the stream's rate, as a device would                              |
| `playback` | stream samples to the host's default output device (ALSA on Linux)                     |

Every mode but `playback` is paced as `pace` says. Under `clock` (the
default) a stream plays once 100 ms of it is waiting (or its first sample
has waited 100 ms), as a device's buffer would let it, and then takes what
is due since the first stream started; between streams a file mode writes
silence for what is due, so `STREAM_TIME` counts frames at the format's
rate in every mode and a stream lands in the file whole, unless its
producer or the sink is held up for longer than that lead. Under `input`
every sample record is written whole as it arrives, with no lead, no
silence fill and no gap between streams: the file is a pure function of the
stream (a slow producer gives the same bytes on every run), the WAV header
is final at close, and `STREAM_TIME` counts the frames written. A producer
that paces itself on this sink's `STREAM_TIME` waits for frames only its
own writes advance, so under `input` it deadlocks: pace it on another clock
or leave the sink on `clock`. A stopped sink writes every sample it took
before it closes the file. In
`playback` the provider holds at most ~250 ms ahead of the device and holds
the producer back beyond that; if the device runs dry it plays silence and
logs a rate-limited underrun warning. A mode that cannot start (no output
device, a path that cannot be created) refuses the instance.

The sink serves the graph's `stream_clock` (the frames consumed, at the
configured rate) unless another module of the graph does, and states the
stream's format on its optional `traits` output for `linux_surface_traits`.

## Configuration

Configured via `[[params]]` in [manifest.toml](manifest.toml):

| Param         | Type | Default                          | Meaning                                                           |
|---------------|------|----------------------------------|-------------------------------------------------------------------|
| `mode`        | enum | `wav` (or stack default)         | `wav`, `raw`, `null`, or `playback`                               |
| `path`        | str  | `./target/host-audio/out.wav`    | output path (used in `wav`/`raw` modes)                           |
| `sample_rate` | u32  | 48000 (range 8000..=192000)      | sample rate until the stream states one (WAV header / device)     |
| `channels`    | u8   | 2 (range 1..=8)                  | channel count (WAV header / device config)                        |
| `pace`        | enum | `clock`                          | `clock` (real time, silence fill) or `input` (the samples alone)  |

```yaml
modules:
  - name: audio_out
    type: linux_audio
    mode: wav
    path: ./target/host-audio/out.wav
    sample_rate: 48000
    channels: 2
```

The parent directory of `path` is created on demand.

When wired through the `audio` platform stack
([stacks/audio.toml](../../../../stacks/audio.toml)) the module instance
is named `audio_out` and its params come from `platform.audio.*` in
the YAML.

## WAV file finalization

The WAV header carries total sample-data length. Since the graph runs
indefinitely, the header is written with placeholder lengths on first
write and the file is left in a state that most players accept: the header
lengths are updated in place every `flush_interval` writes (about one
second of audio). On graceful teardown the final lengths
are written; if the process dies abruptly, the file remains playable
up to the last flush boundary.
