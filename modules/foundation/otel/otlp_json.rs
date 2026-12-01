// Core: otlp_json — OTLP/JSON encoder for the metric signal.
//
// Layer: cores (reusable SDK implementation, `include!`d by consumers — NOT a
// wire contract). This is one exporter's encoder, not a native protocol
// surface, so it lives beside its one consumer, the `otel` module, rather
// than in the ABI.
//
// Produces OpenTelemetry Protocol JSON (`application/json`, the OTLP/HTTP JSON
// encoding) for metrics, built incrementally into a caller-owned byte buffer —
// `no_std`, allocation-free, division-free (PIC link-trap safe). A carrier
// posts the output as the body of an HTTP/1.1 request to `/v1/metrics`.
//
// Shape (flat — one resource, one scope, repeated metric entries; a collector
// merges same-name metrics):
//
//   {"resourceMetrics":[{
//     "resource":{"attributes":[{"key":"service.name",
//                                "value":{"stringValue":"<svc>"}}]},
//     "scopeMetrics":[{"scope":{"name":"fluxor"},"metrics":[ <metric>, … ]}]}]}
//
// Each metric carries the producing module index as a `fluxor.module.index` data-point
// attribute, so a collector keeps per-module series without the device grouping
// them. `timeUnixNano` is Unix-epoch nanos: the exporter adds a configured
// boot-epoch anchor (`epoch_sec`, REQUIRED for direct export) to the device's
// monotonic micros×1000. Without an anchor the exporter disables itself rather
// than emit non-epoch timestamps.

/// Explicit histogram bucket upper bounds (µs), matching the telemetry
/// histogram's log2 spacing: <64, <128, …, <4096, >=4096. Seven bounds delimit
/// eight buckets.
pub const HIST_BOUNDS_US: [u64; 7] = [64, 128, 256, 512, 1024, 2048, 4096];

/// Incremental writer over a fixed buffer: appends bytes, decimals and
/// JSON-escaped strings, latching `ok = false` on any overflow so a caller
/// detects truncation once at `finish` instead of checking every call. Backs
/// [`MetricDoc`].
struct JsonBuf<'a> {
    buf: &'a mut [u8],
    pos: usize,
    ok: bool,
}

impl<'a> JsonBuf<'a> {
    fn new(buf: &'a mut [u8]) -> Self {
        JsonBuf {
            buf,
            pos: 0,
            ok: true,
        }
    }

    fn put(&mut self, bytes: &[u8]) {
        if !self.ok {
            return;
        }
        if self.pos + bytes.len() > self.buf.len() {
            self.ok = false;
            return;
        }
        let mut i = 0;
        while i < bytes.len() {
            self.buf[self.pos] = bytes[i];
            self.pos += 1;
            i += 1;
        }
    }

    fn put_byte(&mut self, b: u8) {
        let one = [b];
        self.put(&one);
    }

    /// Datapoint attributes: the module index, plus — when nonzero — the raw
    /// composite dimension index as `fluxor.dim`. The id-table holds the key
    /// names and range factorisation; emitting the raw index keeps distinct
    /// series distinct on-device, where the table is absent — collapsing them
    /// would silently merge per-dimension cumulative streams into one lying
    /// series. A host collector resolves `fluxor.dim` into the declared keys.
    fn put_attrs(&mut self, module: u16, dim: u16) {
        // Canonical semconv key (crates/fluxor-contracts/src/observability.rs FLUXOR_MODULE_INDEX).
        self.put(b"\"attributes\":[{\"key\":\"fluxor.module.index\",\"value\":{\"intValue\":\"");
        self.put_u64(module as u64);
        self.put(b"\"}}");
        if dim != 0 {
            self.put(b",{\"key\":\"fluxor.dim\",\"value\":{\"intValue\":\"");
            self.put_u64(dim as u64);
            self.put(b"\"}}");
        }
        self.put(b"]");
    }

    /// Write a string with the JSON-significant bytes escaped. Instrument names
    /// are dotted-lowercase so escaping rarely fires, but `service.name` is
    /// user-supplied — keep the output well-formed regardless.
    fn put_json_str(&mut self, s: &[u8]) {
        let mut i = 0;
        while i < s.len() {
            let c = s[i];
            match c {
                b'"' => self.put(b"\\\""),
                b'\\' => self.put(b"\\\\"),
                b'\n' => self.put(b"\\n"),
                b'\r' => self.put(b"\\r"),
                b'\t' => self.put(b"\\t"),
                0x00..=0x1F => {
                    self.put(b"\\u00");
                    self.put_byte(fluxor_abi::wire::hex::digit((c >> 4) & 0xF));
                    self.put_byte(fluxor_abi::wire::hex::digit(c & 0xF));
                }
                _ => self.put_byte(c),
            }
            i += 1;
        }
    }

    /// u64 → ASCII decimal with **no division anywhere** — RP2350 (thumbv8m,
    /// Cortex-M33) has no cheap 64-bit divide, so even `n / 10` by a constant
    /// lowers to an `__aeabi_uldivmod` libcall the PIC module cannot link.
    /// Subtracts pre-computed powers of ten; `black_box` on the running
    /// remainder stops LLVM's loop-idiom pass from rewriting the subtraction
    /// back into that same division. Writes ≥1 digit.
    fn put_u64(&mut self, val: u64) {
        let mut n = val;
        let mut started = false;
        let mut i = 0;
        while i < POW10.len() {
            let pow = POW10[i];
            let mut digit = 0u8;
            while n >= pow {
                n = core::hint::black_box(n - pow);
                digit += 1;
            }
            if digit != 0 || started || i == POW10.len() - 1 {
                self.put_byte(b'0' + digit);
                started = true;
            }
            i += 1;
        }
    }
}

/// Incremental OTLP/JSON **metrics**-document writer. On any overflow `finish`
/// returns `None`, so a caller detects truncation without checking every call.
pub struct MetricDoc<'a> {
    j: JsonBuf<'a>,
    metric_count: u32,
}

impl<'a> MetricDoc<'a> {
    /// Begin a document with the given `service.name`. Writes everything up to
    /// (and including) the opening of the `metrics` array.
    pub fn begin(buf: &'a mut [u8], service_name: &[u8]) -> Self {
        let mut j = JsonBuf::new(buf);
        j.put(b"{\"resourceMetrics\":[{\"resource\":{\"attributes\":[{\"key\":\"service.name\",\"value\":{\"stringValue\":\"");
        j.put_json_str(service_name);
        j.put(b"\"}}]},\"scopeMetrics\":[{\"scope\":{\"name\":\"fluxor\"},\"metrics\":[");
        MetricDoc { j, metric_count: 0 }
    }

    /// Append a scalar metric (counter / up-down) as an OTLP `sum`, with a
    /// composite dimension index (`0` = undimensioned). `monotonic`
    /// distinguishes a counter (true) from an up-down (false).
    pub fn sum_dim(
        &mut self,
        name: &[u8],
        module: u16,
        dim: u16,
        t_nanos: u64,
        value: u64,
        monotonic: bool,
    ) {
        self.metric_sep();
        self.j.put(b"{\"name\":\"");
        self.j.put_json_str(name);
        self.j
            .put(b"\",\"sum\":{\"aggregationTemporality\":2,\"isMonotonic\":");
        self.j.put(if monotonic { b"true" } else { b"false" });
        self.j.put(b",\"dataPoints\":[{\"asInt\":\"");
        self.j.put_u64(value);
        self.j.put(b"\",\"timeUnixNano\":\"");
        self.j.put_u64(t_nanos);
        self.j.put(b"\",");
        self.j.put_attrs(module, dim);
        self.j.put(b"}]}}");
    }

    /// Append a histogram with caller-supplied explicit bounds (µs) and a
    /// composite dimension index. Bounds are per-instrument id-table
    /// metadata; `bounds.len()` must be `buckets.len() - 1`.
    pub fn histogram_bounded(
        &mut self,
        name: &[u8],
        module: u16,
        dim: u16,
        t_nanos: u64,
        buckets: &[u64],
        bounds: &[u64],
    ) {
        self.metric_sep();
        let mut count = 0u64;
        let mut i = 0;
        while i < buckets.len() {
            count = count.wrapping_add(buckets[i]);
            i += 1;
        }
        self.j.put(b"{\"name\":\"");
        self.j.put_json_str(name);
        self.j
            .put(b"\",\"histogram\":{\"aggregationTemporality\":2,\"dataPoints\":[{\"count\":\"");
        self.j.put_u64(count);
        self.j.put(b"\",\"timeUnixNano\":\"");
        self.j.put_u64(t_nanos);
        self.j.put(b"\",\"bucketCounts\":[");
        i = 0;
        while i < buckets.len() {
            if i > 0 {
                self.j.put(b",");
            }
            self.j.put(b"\"");
            self.j.put_u64(buckets[i]);
            self.j.put(b"\"");
            i += 1;
        }
        self.j.put(b"],\"explicitBounds\":[");
        i = 0;
        while i < bounds.len() {
            if i > 0 {
                self.j.put(b",");
            }
            self.j.put_u64(bounds[i]);
            i += 1;
        }
        self.j.put(b"],");
        self.j.put_attrs(module, dim);
        self.j.put(b"}]}}");
    }

    /// Close the document. Returns the total byte length, or `None` if any write
    /// overflowed the buffer (in which case the contents are unusable).
    pub fn finish(mut self) -> Option<usize> {
        self.j.put(b"]}]}]}");
        if self.j.ok {
            Some(self.j.pos)
        } else {
            None
        }
    }

    /// Number of metrics appended so far (a caller flushes an empty doc never).
    pub fn metric_count(&self) -> u32 {
        self.metric_count
    }

    fn metric_sep(&mut self) {
        if self.metric_count > 0 {
            self.j.put(b",");
        }
        self.metric_count += 1;
    }
}

const POW10: [u64; 20] = [
    10_000_000_000_000_000_000,
    1_000_000_000_000_000_000,
    100_000_000_000_000_000,
    10_000_000_000_000_000,
    1_000_000_000_000_000,
    100_000_000_000_000,
    10_000_000_000_000,
    1_000_000_000_000,
    100_000_000_000,
    10_000_000_000,
    1_000_000_000,
    100_000_000,
    10_000_000,
    1_000_000,
    100_000,
    10_000,
    1_000,
    100,
    10,
    1,
];
