//! Parameter schema reader and generic TLV packer.
//!
//! Reads schema from .fmod files and packs YAML config into TLV format.
//! No module-specific knowledge — everything is driven by the schema.

use std::collections::HashMap;

use serde_json::Value;

/// Route `handler` ids, from the SDK that the serving module also compiles
/// against. Deriving the byte here and switching on it there are two halves
/// of one wire value; reading both from `fluxor_abi` is what makes them
/// checkable rather than merely intended to agree.
use fluxor_abi::config::route_handler as handler_id;

use fluxor_contracts::params_tlv::{LIST_SEPARATOR, TLV_END, TLV_MAGIC, TLV_VERSION};

// ============================================================================
// Provisioned params
// ============================================================================
//
// A module param written `${provision:<key>}` (required) or
// `{provision: <key>, default: <value>}` takes its value on the node, at
// boot, from the node's provisioning record. It is packed as a reference
// (`provision::Ref`) under the reserved tag [`provision::REF_TAG`] — the
// param's tag, its kind, whether it has a default, its bounds, the key, and
// `<instance>.<param>` for the kernel's log — followed, with a default, by
// the default packed as any value of the param is; the kernel writes the
// record's value out as the param's entries while it merges the module's
// params (`provision::resolve`), or keeps the default. Only a node's own
// graph carries one: a workload is created with no provisioning record, and
// the kernel refuses an add whose params name the node's.

/// The provisioning record and its references.
pub use fluxor_contracts::provision;

/// A provisioned param as a graph writes it: `${provision:<key>}`, or
/// `{provision: <key>, default: <value>, allow: [<name>, ...]}` (`default`
/// and `allow` each optional).
struct ProvisionBinding {
    key: String,
    default: Option<Value>,
    /// An enum's names the record may give it; `None` takes every name.
    allow: Option<Vec<String>>,
}

/// Read a provisioned param. `Ok(None)` for any other value.
fn provision_binding(
    value: &Value,
    module_name: &str,
    param: &str,
) -> Result<Option<ProvisionBinding>, String> {
    if let Some(key) = value.as_str().and_then(provision::placeholder_key) {
        return Ok(Some(ProvisionBinding {
            key: key.into(),
            default: None,
            allow: None,
        }));
    }
    let Some(obj) = value.as_object().filter(|o| o.contains_key("provision")) else {
        return Ok(None);
    };
    let at = || format!("module '{module_name}': parameter '{param}'");
    if let Some(k) = obj
        .keys()
        .find(|k| !matches!(k.as_str(), "provision" | "default" | "allow"))
    {
        return Err(format!(
            "{}: a provisioned param takes `provision`, `default` and `allow`, not `{k}`",
            at()
        ));
    }
    let key = obj["provision"]
        .as_str()
        .ok_or_else(|| format!("{}: `provision` names a key", at()))?;
    let allow = match obj.get("allow") {
        None => None,
        Some(v) => Some(
            v.as_array()
                .filter(|a| !a.is_empty())
                .and_then(|a| {
                    a.iter()
                        .map(|n| n.as_str().map(String::from))
                        .collect::<Option<Vec<_>>>()
                })
                .ok_or_else(|| {
                    format!(
                        "{}: `allow` lists the enum's names the record may give it, at least \
                         one, as names: {v}",
                        at()
                    )
                })?,
        ),
    };
    Ok(Some(ProvisionBinding {
        key: key.into(),
        default: obj.get("default").cloned(),
        allow,
    }))
}

/// Pack `param`'s provisioning reference to `binding`'s key at `pos`; the
/// position after it. A binding with a default has it follow the reference.
fn pack_provision_ref(
    param: &SchemaParam,
    binding: &ProvisionBinding,
    label: &str,
    entry: &mut [u8],
    pos: usize,
    module_name: &str,
) -> Result<usize, String> {
    let key = binding.key.as_str();
    let has_default = binding.default.is_some();
    let allow = binding.allow.as_deref();
    let at = || format!("module '{module_name}': parameter '{}'", param.name);
    if ENV_BINDS.with(|binds| binds.borrow().is_some()) {
        return Err(format!(
            "{}: `${{provision:{key}}}` is resolved from a board's provisioning record, and a \
             workload image is created with none",
            at()
        ));
    }
    if !provision::valid_key(key.as_bytes()) {
        return Err(format!(
            "{}: `${{provision:{key}}}`: a key is 1..={} of [a-z0-9._-]",
            at(),
            provision::MAX_KEY
        ));
    }
    if param.tag >= provision::REF_TAG {
        return Err(format!(
            "{}: tag {:#04x} is reserved, so it cannot be provisioned",
            at(),
            param.tag
        ));
    }
    let choices = enum_choices(param, allow).map_err(|e| format!("{}: {e}", at()))?;
    let kind = match param.ptype {
        _ if !choices.is_empty() => provision::KIND_ENUM,
        ParamType::U8 => env_bind::KIND_U8,
        ParamType::U16 => env_bind::KIND_U16,
        ParamType::U32 => env_bind::KIND_U32,
        ParamType::Str => env_bind::KIND_STR,
        ParamType::StrChunked => env_bind::KIND_STR_CHUNKED,
        ParamType::U16Array => provision::KIND_U16_ARRAY,
        ParamType::Blob => provision::KIND_BLOB,
    };
    let rec = provision::Ref {
        target: param.tag,
        kind,
        has_default,
        min: if choices.is_empty() { param.min } else { 0 },
        max: if choices.is_empty() { param.max } else { 0 },
        key: key.as_bytes(),
        label: label.as_bytes(),
        choices: &choices,
    }
    .encode()
    .ok_or_else(|| {
        format!(
            "{}: `${{provision:{key}}}` is not a key, or it and the enum's names pass one \
             config entry",
            at()
        )
    })?;
    put_provision_ref(&rec, entry, pos).ok_or_else(|| {
        format!(
            "{}: its provisioning reference does not fit the module's config entry",
            at()
        )
    })
}

/// The choice table of an enum param's reference (`provision::Ref::choices`):
/// the names `allow` lists, in its order, or every name the schema declares,
/// by value. Empty for a param that is not an enum; `allow` on one is
/// refused, as is a name the enum does not declare or one listed twice.
fn enum_choices(param: &SchemaParam, allow: Option<&[String]>) -> Result<Vec<u8>, String> {
    if param.enums.is_empty() {
        return match allow {
            Some(_) => Err("`allow` lists an enum's names, and this param is not an enum".into()),
            None => Ok(Vec::new()),
        };
    }
    let names: Vec<(String, u8)> = match allow {
        Some(list) => {
            let mut out: Vec<(String, u8)> = Vec::new();
            for n in list {
                let v = *param.enums.get(n).ok_or_else(|| {
                    let mut known: Vec<&String> = param.enums.keys().collect();
                    known.sort();
                    format!("`allow` names `{n}`, which is not one of its values: {known:?}")
                })?;
                if out.iter().any(|(seen, _)| seen == n) {
                    return Err(format!("`allow` names `{n}` twice"));
                }
                out.push((n.clone(), v));
            }
            out
        }
        None => {
            let mut all: Vec<(String, u8)> =
                param.enums.iter().map(|(n, &v)| (n.clone(), v)).collect();
            all.sort_by(|a, b| a.1.cmp(&b.1).then_with(|| a.0.cmp(&b.0)));
            all
        }
    };
    let mut table = Vec::new();
    for (name, value) in names {
        let len =
            u8::try_from(name.len()).map_err(|_| format!("enum name `{name}` is too long"))?;
        table.push(value);
        table.push(len);
        table.extend_from_slice(name.as_bytes());
    }
    Ok(table)
}

/// Write one packed reference entry at `pos`: the position after it, or
/// `None` when `entry` has no room.
pub fn put_provision_ref(rec: &[u8], entry: &mut [u8], pos: usize) -> Option<usize> {
    let end = pos + 2 + rec.len();
    if end >= entry.len() {
        return None;
    }
    entry[pos] = provision::REF_TAG;
    entry[pos + 1] = u8::try_from(rec.len()).ok()?;
    entry[pos + 2..end].copy_from_slice(rec);
    Some(end)
}

// ============================================================================
// Env binds
// ============================================================================
//
// A workload module's param written `{env: NAME}` takes its value from the
// workload's environment when the node creates it: the `env`/`var`
// options of the workload `CREATE` (`abi::contracts::workload::env`). The
// param is packed as an env bind record — the param's tag, its kind, whether
// it is required, the name and any default — under the reserved tag
// [`env_bind::BIND_TAG`], and the node writes the record out as the param's
// entries before any module is instantiated.
//
//   port: {env: PORT}                    required: no PORT fails the CREATE
//   port: {env: PORT, default: 8080}     PORT, else 8080
//   label: {env: LABEL, required: false} LABEL, else the module's own default
//
// Only a workload image (`fluxor build --emit=workload`) carries one: no
// other graph is created with an environment, so anywhere else a binding is
// refused (see [`with_env_binds`]). `${NAME}` stays refused everywhere
// (`params::refuse_environment`): a graph is never read against the build
// host's environment, and a binding names the workload's, explicitly.

/// The env bind record.
pub use fluxor_contracts::graph::env_bind;

/// One env bind a workload's params carry: the module, the param, the name
/// and whether a CREATE must give it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnvBindInfo {
    pub module: String,
    pub param: String,
    pub name: String,
    pub required: bool,
}

thread_local! {
    /// The binds packed while [`with_env_binds`] runs; `None` outside it,
    /// where a binding is refused.
    static ENV_BINDS: std::cell::RefCell<Option<Vec<EnvBindInfo>>> =
        const { std::cell::RefCell::new(None) };
}

/// Run `f` (a workload image's packing) admitting env binds, and return
/// what it packed with every bind it packed, in packing order.
pub fn with_env_binds<R>(f: impl FnOnce() -> R) -> (R, Vec<EnvBindInfo>) {
    let outer = ENV_BINDS.with(|b| b.replace(Some(Vec::new())));
    let r = f();
    let binds = ENV_BINDS.with(|b| b.replace(outer)).unwrap_or_default();
    (r, binds)
}

/// A param value bound to the environment.
struct EnvBinding {
    name: String,
    default: Option<Value>,
    required: bool,
}

/// Whether the object `value` under entry key `key` is ONE param value
/// rather than a group of nested params: a blob param's inline
/// `{hex: …}` / `{bytes: […]}`, an env binding, or a provisioned param
/// (`{provision: <key>, default?}`). The packer keeps such a value whole
/// and the builder's unknown-key check looks it up by `key`; both ask here,
/// so a form that packs is never refused, at module level or under
/// `params:`.
pub fn is_whole_value(schema: &ParamSchema, key: &str, value: &Value) -> bool {
    let Some(obj) = value.as_object() else {
        return false;
    };
    schema.find(key).is_some_and(|p| p.ptype == ParamType::Blob)
        || is_env_binding(value)
        || obj.contains_key("provision")
}

/// Whether `value` is an env binding (`{env: NAME, default?, required?}`).
fn is_env_binding(value: &Value) -> bool {
    value.as_object().is_some_and(|o| o.contains_key("env"))
}

/// Read an env binding. `Ok(None)` for any other value.
fn env_binding(value: &Value, module_name: &str, key: &str) -> Result<Option<EnvBinding>, String> {
    let Some(obj) = value.as_object().filter(|o| o.contains_key("env")) else {
        return Ok(None);
    };
    let at = || format!("module '{module_name}': parameter '{key}'");
    if let Some(k) = obj
        .keys()
        .find(|k| !matches!(k.as_str(), "env" | "default" | "required"))
    {
        return Err(format!(
            "{}: an env binding takes `env`, `default` and `required`, not `{k}`",
            at()
        ));
    }
    let name = obj["env"].as_str().unwrap_or_default();
    if name.is_empty()
        || name.len() > env_bind::MAX_NAME
        || name.bytes().any(|b| b == b'=' || b == 0)
    {
        return Err(format!(
            "{}: `env` names a variable: 1..={} bytes, no `=`",
            at(),
            env_bind::MAX_NAME
        ));
    }
    let default = obj.get("default").cloned();
    let required = match obj.get("required") {
        None => default.is_none(),
        Some(Value::Bool(b)) => *b,
        Some(_) => return Err(format!("{}: `required` is true or false", at())),
    };
    if required && default.is_some() {
        return Err(format!(
            "{}: a required env binding has no default; drop one of them",
            at()
        ));
    }
    Ok(Some(EnvBinding {
        name: name.into(),
        default,
        required,
    }))
}

/// Pack `param`'s env bind record at `pos`; the position after it.
fn pack_env_bind(
    param: &SchemaParam,
    b: &EnvBinding,
    entry: &mut [u8],
    pos: usize,
    data_section: Option<&Value>,
    module_name: &str,
) -> Result<usize, String> {
    let at = || format!("module '{module_name}': parameter '{}'", param.name);
    if ENV_BINDS.with(|binds| binds.borrow().is_none()) {
        return Err(format!(
            "{}: `{{env: {}}}` binds it to the environment of a workload CREATE, and only a \
             workload image (`fluxor build --emit=workload`) is created with one",
            at(),
            b.name
        ));
    }
    if param.tag >= env_bind::BIND_TAG {
        return Err(format!(
            "{}: tag {:#04x} is reserved, so it cannot be bound to the environment",
            at(),
            param.tag
        ));
    }
    let kind = match param.ptype {
        ParamType::U8 => env_bind::KIND_U8,
        ParamType::U16 => env_bind::KIND_U16,
        ParamType::U32 => env_bind::KIND_U32,
        ParamType::Str => env_bind::KIND_STR,
        ParamType::StrChunked => env_bind::KIND_STR_CHUNKED,
        ParamType::U16Array | ParamType::Blob => {
            return Err(format!(
                "{}: a {:?} parameter cannot be bound to the environment",
                at(),
                param.ptype
            ))
        }
    };
    let default: Option<Vec<u8>> = b.default.as_ref().map(|v| match param.ptype {
        ParamType::U8 => vec![resolve_u8(v, param)],
        ParamType::U16 => resolve_u16(v, param).to_le_bytes().to_vec(),
        ParamType::U32 => resolve_u32(v, param).to_le_bytes().to_vec(),
        _ => match v {
            Value::String(s) => resolve_str_content(s, data_section).as_bytes().to_vec(),
            other => other.to_string().into_bytes(),
        },
    });
    let flags = if b.required {
        env_bind::FLAG_REQUIRED
    } else if default.is_some() {
        env_bind::FLAG_DEFAULT
    } else {
        0
    };
    if let Some(d) = &default {
        let n = if param.ptype.is_integer() {
            let mut w = [0u8; 4];
            w[..d.len()].copy_from_slice(d);
            u64::from(u32::from_le_bytes(w))
        } else {
            d.len() as u64
        };
        if n < u64::from(param.min) || n > u64::from(param.max) {
            return Err(format!(
                "{}: its env binding's default is {}, outside the param's {}",
                at(),
                if param.ptype.is_integer() {
                    n.to_string()
                } else {
                    format!("{n} bytes")
                },
                param.bounds_text()
            ));
        }
    }
    let mut rec = vec![param.tag, kind, flags, b.name.len() as u8];
    rec.extend_from_slice(&param.min.to_le_bytes());
    rec.extend_from_slice(&param.max.to_le_bytes());
    rec.extend_from_slice(b.name.as_bytes());
    rec.extend_from_slice(default.as_deref().unwrap_or_default());
    if rec.len() > MAX_TLV_VALUE_LEN {
        return Err(format!(
            "{}: its env binding of `{}` is {} bytes, over the {MAX_TLV_VALUE_LEN} one entry \
             carries — shorten the name or the default",
            at(),
            b.name,
            rec.len()
        ));
    }
    if pos + 2 + rec.len() >= entry.len() {
        return Err(format!(
            "{}: its env binding does not fit the module's config entry",
            at()
        ));
    }
    entry[pos] = env_bind::BIND_TAG;
    entry[pos + 1] = rec.len() as u8;
    entry[pos + 2..pos + 2 + rec.len()].copy_from_slice(&rec);
    let info = EnvBindInfo {
        module: module_name.into(),
        param: param.name.clone(),
        name: b.name.clone(),
        required: b.required,
    };
    ENV_BINDS.with(|binds| {
        if let Some(v) = binds.borrow_mut().as_mut() {
            // A packing retried in a larger buffer packs the same bind again.
            if !v.contains(&info) {
                v.push(info);
            }
        }
    });
    Ok(pos + 2 + rec.len())
}

/// One param of a schema as a test writes it by hand, bounded by its type's
/// ceiling, with no enum values; nothing checked, so a test can state a
/// schema `define_params!` would refuse.
#[cfg(any(test, feature = "test-support"))]
pub fn raw_param(tag: u8, ptype: u8, default: u32, name: &str) -> Vec<u8> {
    let mut b = vec![tag, ptype];
    b.extend_from_slice(&default.to_le_bytes());
    b.extend_from_slice(&0u32.to_le_bytes());
    b.extend_from_slice(&fluxor_abi::wire::param_schema::type_ceiling(ptype).to_le_bytes());
    b.push(name.len() as u8);
    b.extend_from_slice(name.as_bytes());
    b.push(0);
    b
}

/// Parameter types (must match module-side param_macro.rs)
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum ParamType {
    U8 = 0,
    U16 = 1,
    U32 = 2,
    Str = 3,
    U16Array = 4,
    Blob = 5,
    /// A string param whose module ACCUMULATES the chunks it is sent.
    ///
    /// The packer splits a value longer than one TLV entry into several
    /// entries under the same tag. That only produces the whole value
    /// when the module's handler appends; a handler that assigns keeps
    /// the LAST chunk and silently drops the rest, which is why plain
    /// [`Str`] is refused past one entry rather than chunked. A module
    /// declaring this type is asserting that its handler appends.
    StrChunked = 6,
}

impl ParamType {
    fn from_u8(v: u8) -> Option<Self> {
        use fluxor_abi::wire::param_schema::ty;
        match v {
            ty::U8 => Some(Self::U8),
            ty::U16 => Some(Self::U16),
            ty::U32 => Some(Self::U32),
            ty::STR => Some(Self::Str),
            ty::U16_ARRAY => Some(Self::U16Array),
            ty::BLOB => Some(Self::Blob),
            ty::STR_CHUNKED => Some(Self::StrChunked),
            _ => None,
        }
    }

    /// Whether the param is an integer, whose bounds are its value's.
    pub fn is_integer(self) -> bool {
        matches!(self, Self::U8 | Self::U16 | Self::U32)
    }
}

/// A single parameter definition from the schema.
#[derive(Debug, Clone)]
pub struct SchemaParam {
    pub tag: u8,
    pub ptype: ParamType,
    pub name: String,
    pub default: u32,
    /// Inclusive bounds (`fluxor_abi::wire::param_schema`): an integer's
    /// value, a `str`'s, `blob`'s or `str_chunked`'s bytes, a `u16_array`'s
    /// elements.
    pub min: u32,
    pub max: u32,
    /// Enum mappings: name → value (e.g., "sine" → 5)
    pub enums: HashMap<String, u8>,
}

impl SchemaParam {
    /// The param's bounds as an operator reads them.
    pub fn bounds_text(&self) -> String {
        let unit = match self.ptype {
            ParamType::U8 | ParamType::U16 | ParamType::U32 => "",
            ParamType::U16Array => " elements",
            _ => " bytes",
        };
        if self.min == 0 {
            format!("at most {}{unit}", self.max)
        } else {
            format!("{}..={}{unit}", self.min, self.max)
        }
    }
}

/// Parsed parameter schema for a module.
#[derive(Debug, Clone)]
pub struct ParamSchema {
    pub params: Vec<SchemaParam>,
    /// Lookup by param name (including dotted names for nested YAML)
    name_map: HashMap<String, usize>,
}

impl ParamSchema {
    /// The schema of a module that declares no params: every key a graph
    /// sets on it, besides the module entry's own, is unknown.
    pub fn empty() -> Self {
        ParamSchema {
            params: Vec::new(),
            name_map: HashMap::new(),
        }
    }

    /// A schema of `params`, as a test states one.
    #[cfg(any(test, feature = "test-support"))]
    pub fn from_params(params: Vec<SchemaParam>) -> Self {
        let name_map = params
            .iter()
            .enumerate()
            .map(|(i, q)| (q.name.clone(), i))
            .collect();
        ParamSchema { params, name_map }
    }

    /// Parse a schema (`fluxor_abi::wire::param_schema`) as a `.fmod`
    /// embeds it; `None` when it is malformed or names an unknown type.
    pub fn from_bytes(data: &[u8]) -> Option<Self> {
        use fluxor_abi::wire::param_schema;
        param_schema::schema_len(data)?;
        let mut params = Vec::new();
        let mut bad = false;
        param_schema::for_each_param(data, |p| {
            let Some(ptype) = ParamType::from_u8(p.ptype) else {
                bad = true;
                return;
            };
            let mut enums = HashMap::new();
            p.for_each_enum(|n, v| {
                enums.insert(String::from_utf8_lossy(n).into_owned(), v);
            });
            params.push(SchemaParam {
                tag: p.tag,
                ptype,
                name: String::from_utf8_lossy(p.name).into_owned(),
                default: p.default,
                min: p.min,
                max: p.max,
                enums,
            });
        });
        if bad {
            return None;
        }
        let name_map = params
            .iter()
            .enumerate()
            .map(|(i, p)| (p.name.clone(), i))
            .collect();
        Some(ParamSchema { params, name_map })
    }

    /// Build a schema from a host-provider module's `manifest.toml`
    /// `[[params]]` section. This lets the same TLV packer used for `.fmod` modules
    /// produce per-instance params for host-provider modules (which have no
    /// `.fmod` to embed schema bytes into). A manifest declaring no params
    /// gives the empty schema.
    pub fn from_manifest(m: &crate::manifest::Manifest) -> Self {
        let mut params = Vec::with_capacity(m.params.len());
        for mp in &m.params {
            let ptype = match mp.ptype {
                crate::manifest::ManifestParamType::U8 => ParamType::U8,
                crate::manifest::ManifestParamType::U16 => ParamType::U16,
                crate::manifest::ManifestParamType::U32 => ParamType::U32,
                crate::manifest::ManifestParamType::Str => ParamType::Str,
                // Enum maps to U8 on the wire — the manifest's value table
                // resolves YAML strings to indexed bytes before pack time.
                crate::manifest::ManifestParamType::Enum => ParamType::U8,
            };
            let mut enums = HashMap::new();
            for (name, val) in &mp.enum_values {
                enums.insert(name.clone(), *val);
            }
            let ceiling = fluxor_abi::wire::param_schema::type_ceiling(ptype as u8);
            let (min, max) = mp.range.unwrap_or((0, ceiling));
            params.push(SchemaParam {
                tag: mp.tag,
                ptype,
                name: mp.name.clone(),
                default: mp.default_num,
                min,
                max,
                enums,
            });
        }
        let mut name_map = HashMap::new();
        for (i, p) in params.iter().enumerate() {
            name_map.insert(p.name.clone(), i);
        }
        ParamSchema { params, name_map }
    }

    /// Two params on one tag: `(tag, first name, second name)`. The packer
    /// would put both under the tag and the module would read every entry
    /// as the first, so a schema with one is refused wherever it is read.
    pub fn duplicate_tag(&self) -> Option<(u8, &str, &str)> {
        self.params.iter().enumerate().find_map(|(i, a)| {
            self.params[..i]
                .iter()
                .find(|b| b.tag == a.tag)
                .map(|b| (a.tag, b.name.as_str(), a.name.as_str()))
        })
    }

    /// Look up a param by name.
    /// Supports dotted YAML names matching underscored schema names:
    /// e.g., "eq.low_freq" matches schema param "eq_low_freq".
    pub fn find(&self, name: &str) -> Option<&SchemaParam> {
        if let Some(&i) = self.name_map.get(name) {
            return Some(&self.params[i]);
        }
        // Try replacing dots with underscores (YAML nested → schema flat)
        if name.contains('.') {
            let underscored = name.replace('.', "_");
            if let Some(&i) = self.name_map.get(&underscored) {
                return Some(&self.params[i]);
            }
        }
        None
    }
}

/// YAML keys that are structural metadata, not module params.
/// Module-specific keys (pin, data_pin, etc.) are NOT listed here —
/// the schema itself determines which YAML keys are valid params.
/// Unknown keys are silently skipped by pack_param().
pub const SKIP_KEYS: &[&str] = &[
    "name",
    "type",
    // `[[variant]]` selection — resolution input, never a wire param.
    "variant",
    // Program blobs the module instance owns: packed into the image's
    // program section (`modules::collect_programs`), never a wire param.
    "program",
    "programs",
    // The params the build resolved an asset for
    // (`graph_assets::ASSET_PARAMS_KEY`): the composer's check, never a
    // wire param.
    "asset_params",
    // Those of them given a list asset
    // (`graph_assets::ASSET_LIST_PARAMS_KEY`), likewise.
    "asset_list_params",
    "wiring",
    "preset",
    "presets",
    "voices",
    "routes",
    "step_deadline_us",
    "fault_policy",
    "max_restarts",
    "restart_backoff_ms",
];

/// Grouping suffixes that YAML nesting may introduce in outer keys
/// but that don't appear in schema param names. When the outer key
/// ends with one of these, a stripped form is also inserted into the
/// key/value map so that e.g. `filter_envelope.attack_ms` matches
/// schema param `filter_attack_ms`.
pub const GROUPING_SUFFIXES: &[&str] = &["_envelope", "_config", "_settings", "_params"];

/// Pack YAML module config into TLV format using schema.
///
/// Returns the number of bytes written to `entry` starting at `base_offset`.
/// Returns Err if a preset reference cannot be resolved.
/// The value `param` takes for this module entry: what the YAML sets —
/// under the name directly or inside a `params:` wrapper — or the schema
/// default when unset. `None` when the schema has no such parameter.
///
/// Numeric parameters resolve to their number; an enum resolves to its
/// wire value, so a caller comparing against an enum NAME maps the name
/// through the schema first. This is the same resolution `pack_param`
/// applies, exposed for a compose-time check that has to know a value
/// before anything is packed.
pub fn effective_param_value(module: &Value, schema: &ParamSchema, param: &str) -> Option<u32> {
    let def = schema.find(param)?;
    let set = module
        .get(param)
        .or_else(|| module.get("params").and_then(|p| p.get(param)));
    Some(match set {
        Some(v) => match def.ptype {
            ParamType::U8 => u32::from(resolve_u8(v, def)),
            ParamType::U16 => u32::from(resolve_u16(v, def)),
            _ => resolve_u32(v, def),
        },
        None => def.default,
    })
}

/// Whether `param` on this module entry is one of `wanted` — enum names or
/// numbers as a `[[requires_when]]` writes them. `None` when the schema has
/// no such parameter or a wanted value names neither an enum value nor a
/// number.
pub fn param_is_one_of(
    module: &Value,
    schema: &ParamSchema,
    param: &str,
    wanted: &[String],
) -> Option<bool> {
    let def = schema.find(param)?;
    // A string parameter is compared as a string. Coercing one to a number
    // first — which is all this did — meant a `[[requires_when]]` could
    // never gate on a textual posture, and the clause read as "the schema
    // does not declare that value" when the schema declared the parameter
    // perfectly well. `trust = "system"` is the case that wants it.
    if matches!(def.ptype, ParamType::Str | ParamType::StrChunked) {
        let set = module
            .get(param)
            .or_else(|| module.get("params").and_then(|p| p.get(param)))
            .and_then(|v| v.as_str());
        // A string parameter with no value set is the empty string, which
        // is a value a clause may legitimately name.
        let actual = set.unwrap_or("");
        return Some(wanted.iter().any(|w| w == actual));
    }
    let value = effective_param_value(module, schema, param)?;
    let mut hit = false;
    for w in wanted {
        let target = match def
            .enums
            .get(w)
            .or_else(|| def.enums.get(&w.to_lowercase()))
        {
            Some(&v) => u32::from(v),
            None => w.parse::<u32>().ok()?,
        };
        hit |= value == target;
    }
    Some(hit)
}

/// Whether this module entry sets `param` to a non-empty value (YAML at the
/// entry or under `params:`); `None` when the schema has no such parameter.
pub fn param_is_set(module: &Value, schema: &ParamSchema, param: &str) -> Option<bool> {
    schema.find(param)?;
    let v = module
        .get(param)
        .or_else(|| module.get("params").and_then(|p| p.get(param)));
    Some(match v {
        None | Some(Value::Null) => false,
        Some(Value::String(s)) => !s.is_empty(),
        Some(Value::Array(a)) => !a.is_empty(),
        Some(Value::Object(o)) => !o.is_empty(),
        Some(_) => true,
    })
}

pub fn build_params_from_schema(
    module: &Value,
    schema: &ParamSchema,
    entry: &mut [u8],
    base_offset: usize,
    data_section: Option<&Value>,
    module_name: &str,
) -> Result<usize, String> {
    build_instance_params(
        module,
        schema,
        entry,
        base_offset,
        data_section,
        module_name,
        module_name,
    )
}

/// [`build_params_from_schema`] for the graph's instance `instance` of the
/// module type `module_name`: a `${provision:<key>}` reference names the
/// param it stands for as `<instance>.<param>`.
pub fn build_instance_params(
    module: &Value,
    schema: &ParamSchema,
    entry: &mut [u8],
    base_offset: usize,
    data_section: Option<&Value>,
    module_name: &str,
    instance: &str,
) -> Result<usize, String> {
    if let Some((tag, first, second)) = schema.duplicate_tag() {
        return Err(format!(
            "{module_name}: params `{first}` and `{second}` share tag {tag}, so a value for \
             either would be read as `{first}` — give each param its own tag"
        ));
    }
    let mut kv: HashMap<String, Value> = HashMap::new();
    let mut presets: Option<Vec<Value>> = None;
    let mut voices: Option<Vec<Value>> = None;

    // Expand `routes:` array into flat route_N_* keys before general flattening.
    if let Some(obj) = module.as_object() {
        if let Some(routes_val) = obj.get("routes") {
            if let Some(routes_arr) = routes_val.as_array() {
                expand_routes(routes_arr, &mut kv, data_section)?;
            }
        }
    }

    // Flatten YAML into a flat key/value map, preserving dotted and underscored forms.
    if let Some(obj) = module.as_object() {
        for (key, value) in obj {
            if key == "presets" {
                presets = value.as_array().map(|a| a.to_vec());
                continue;
            }
            if key == "preset" {
                // Singular form: treat as a single preset entry
                presets = Some(vec![value.clone()]);
                continue;
            }
            if key == "voices" {
                voices = value.as_array().map(|a| a.to_vec());
                continue;
            }

            if SKIP_KEYS.contains(&key.as_str()) {
                continue;
            }

            // A blob's inline bytes, an env binding or a provisioned param
            // is ONE value, not a group of params: kept whole, never
            // flattened.
            if is_whole_value(schema, key, value) {
                kv.insert(key.clone(), value.clone());
                continue;
            }
            if value.is_object() {
                if let Some(inner_obj) = value.as_object() {
                    // `params: { ... }` is a transparent wrapper — its
                    // inner keys map directly to schema params with no
                    // prefix. Idiomatic YAML grouping, used by several
                    // examples to separate config from wiring metadata.
                    let transparent = key == "params";
                    for (inner_key, inner_value) in inner_obj {
                        if transparent {
                            kv.insert(inner_key.clone(), inner_value.clone());
                            if inner_key.contains('.') {
                                kv.insert(inner_key.replace('.', "_"), inner_value.clone());
                            }
                            continue;
                        }
                        let dotted = format!("{key}.{inner_key}");
                        let underscored = dotted.replace('.', "_");
                        kv.insert(dotted, inner_value.clone());
                        kv.insert(underscored.clone(), inner_value.clone());
                        // Also insert suffix-stripped form so that e.g.
                        // filter_envelope.attack_ms → filter_attack_ms
                        for suffix in GROUPING_SUFFIXES {
                            if key.ends_with(suffix) {
                                let prefix = &key[..key.len() - suffix.len()];
                                let stripped = format!("{prefix}_{inner_key}");
                                kv.insert(stripped, inner_value.clone());
                            }
                        }
                    }
                }
                continue;
            }

            kv.insert(key.clone(), value.clone());
            if key.contains('.') {
                kv.insert(key.replace('.', "_"), value.clone());
            }
        }
    }

    let mut pos = base_offset;

    // TLV header
    entry[pos] = TLV_MAGIC;
    pos += 1;
    entry[pos] = TLV_VERSION;
    pos += 1;
    let len_pos = pos; // payload length placeholder
    pos += 2;

    let payload_start = pos;

    // Pack params in schema order to respect dependency constraints.
    for param in &schema.params {
        // A provisioned param: its reference, then its default, when it has
        // one, packed below as any value of the param is.
        if let Some(p) = kv
            .get(&param.name)
            .map(|v| provision_binding(v, module_name, &param.name))
            .transpose()?
            .flatten()
        {
            let label = format!("{instance}.{}", param.name);
            if let (Some(allow), Some(default)) = (&p.allow, &p.default) {
                let named = match default {
                    Value::String(n) => Some(n.clone()),
                    v => v.as_u64().and_then(|n| {
                        param
                            .enums
                            .iter()
                            .find(|&(_, &e)| u64::from(e) == n)
                            .map(|(name, _)| name.clone())
                    }),
                };
                if !named.is_some_and(|n| allow.contains(&n)) {
                    return Err(format!(
                        "module '{module_name}': parameter '{}': its default `{default}` is not \
                         one `allow` lists ({allow:?})",
                        param.name
                    ));
                }
            }
            pos = pack_provision_ref(param, &p, &label, entry, pos, module_name)?;
            match p.default {
                Some(default) => {
                    if param.ptype == ParamType::U16Array {
                        return Err(format!(
                            "module '{module_name}': parameter '{}': a u16_array takes its \
                             values from presets, so its provisioned value has no default",
                            param.name
                        ));
                    }
                    kv.insert(param.name.clone(), default);
                }
                None => continue,
            }
        }

        if param.ptype == ParamType::U16Array {
            if let Some(arr) = presets.as_ref() {
                for preset_ref in arr {
                    let values = resolve_preset_values(preset_ref, data_section)
                        .map_err(|e| format!("module '{module_name}': {e}"))?;
                    if !values.is_empty() {
                        let val_len = values.len() * 2;
                        if pos + 2 + val_len < entry.len() {
                            entry[pos] = param.tag;
                            pos += 1;
                            entry[pos] = val_len as u8;
                            pos += 1;
                            for v in &values {
                                let bytes = v.to_le_bytes();
                                entry[pos] = bytes[0];
                                pos += 1;
                                entry[pos] = bytes[1];
                                pos += 1;
                            }
                        }
                    }
                }
            }
            continue;
        }

        if let Some(b) = kv
            .get(&param.name)
            .map(|v| env_binding(v, module_name, &param.name))
            .transpose()?
            .flatten()
        {
            pos = pack_env_bind(param, &b, entry, pos, data_section, module_name)?;
            continue;
        }

        if param.ptype == ParamType::Blob {
            // A blob takes its value under its own name -- one source, or a
            // list of them -- and only failing that from the module's
            // `presets`, the shared list a module with several blob params
            // (a synth's patches) draws them all from.
            let named: Option<Vec<Value>> =
                kv.get(&param.name).map(|value| match value.as_array() {
                    Some(list) => list.clone(),
                    None => vec![value.clone()],
                });
            if let Some(arr) = named.as_ref().or(presets.as_ref()) {
                for preset_ref in arr.iter() {
                    let blob = resolve_preset_blob(preset_ref, data_section)
                        .map_err(|e| format!("module '{module_name}': {e}"))?;
                    if blob.is_empty() {
                        continue;
                    }
                    // Self-delimiting blob: first chunk carries 2-byte LE total
                    // length header. Module uses this to know when one blob ends
                    // and the next begins, without needing a separate boundary tag.
                    // A blob that cannot be carried whole is refused here: a
                    // module handed a prefix of one has no way to know it.
                    let Ok(total_len) = u16::try_from(blob.len()) else {
                        return Err(format!(
                            "module '{module_name}': blob for '{}' is {} bytes, over the 65535 a blob carries",
                            param.name,
                            blob.len()
                        ));
                    };
                    let header = total_len.to_le_bytes();
                    let mut off = 0;
                    let mut first = true;
                    while off < blob.len() {
                        let extra = if first { 2 } else { 0 };
                        let max_data = 255 - extra;
                        let chunk = std::cmp::min(max_data, blob.len() - off);
                        if pos + 2 + extra + chunk >= entry.len() {
                            return Err(format!(
                                "module '{module_name}': blob for '{}' ({} bytes) does not fit the module's config entry",
                                param.name,
                                blob.len()
                            ));
                        }
                        entry[pos] = param.tag;
                        pos += 1;
                        entry[pos] = (extra + chunk) as u8;
                        pos += 1;
                        if first {
                            entry[pos] = header[0];
                            pos += 1;
                            entry[pos] = header[1];
                            pos += 1;
                            first = false;
                        }
                        for i in 0..chunk {
                            entry[pos] = blob[off + i];
                            pos += 1;
                        }
                        off += chunk;
                    }
                }
            }
            continue;
        }

        if let Some(value) = kv.get(&param.name) {
            let joined = joined_list(param, value, module_name)?;
            let value = joined.as_ref().unwrap_or(value);
            check_param_value_len(param, &param.name, value, data_section, module_name)?;
            check_param_value_width(module_name, &param.name, value, param)?;
            check_param_value_dotted(module_name, &param.name, value, param)?;
            check_param_value_enum(module_name, &param.name, value, param)?;
            pos = pack_param(schema, &param.name, value, entry, pos, data_section);
        }
    }

    // Pack voice preset blobs (tag 0xFD, each containing a complete inner TLV blob)
    if let Some(voice_refs) = voices.as_ref() {
        for voice_ref in voice_refs {
            if let Some(voice_params) = resolve_voice_params(voice_ref, data_section, module_name) {
                let mut inner = [0u8; 256];
                let inner_len = pack_voice_inner(&voice_params, schema, &mut inner, module_name)?;
                if inner_len > 0 && pos + 2 + inner_len < entry.len() {
                    entry[pos] = 0xFD;
                    pos += 1;
                    entry[pos] = inner_len as u8;
                    pos += 1;
                    entry[pos..pos + inner_len].copy_from_slice(&inner[..inner_len]);
                    pos += inner_len;
                }
            }
        }
    }

    // End marker
    entry[pos] = TLV_END;
    pos += 1;
    entry[pos] = 0x00;
    pos += 1;

    // Patch payload length
    entry[len_pos..len_pos + 2].copy_from_slice(&tlv_payload_len_field(pos - payload_start));

    Ok(pos - base_offset)
}

/// The params TLV header's `u16` payload length for a payload of `n` bytes,
/// LE. The field is advisory: a params blob is bounded by its module entry's
/// `u32` length and its section ends at the `0xFF 0x00` terminator, which is
/// how every reader finds it. A payload past 65,535 bytes (params have no
/// ceiling) saturates at `0xFFFF` rather than wrapping to a small, wrong
/// figure.
pub fn tlv_payload_len_field(n: usize) -> [u8; 2] {
    u16::try_from(n).unwrap_or(u16::MAX).to_le_bytes()
}

/// Where a params TLV's basic section ends: the offset just past its
/// `0xFF 0x00` terminator, found by walking the entries from offset 4 — never
/// from the header's advisory length, which saturates past 64 KiB. `None`
/// when `params` is not a TLV or has no terminator inside it.
pub fn tlv_basic_end(params: &[u8]) -> Option<usize> {
    if params.len() < 4 || params[0] != TLV_MAGIC {
        return None;
    }
    fluxor_contracts::params_tlv::terminator_at(params, params.len()).map(|t| t + 2)
}

/// Refuse a packed params TLV (`params`) whose values the schema bounds
/// (`SchemaParam::min`/`max`) do not admit: an integer's value, a `str`'s
/// bytes, a `str_chunked`'s bytes across its chunks, each `blob`'s length,
/// a `u16_array`'s elements. Read from the packed bytes, so a value from
/// anywhere (YAML, a `${file:}` source, a default the composer injects) is
/// held to the same bounds. A param the instance does not set takes the
/// module's default and is not checked.
pub fn check_bounds(schema: &ParamSchema, params: &[u8], module_name: &str) -> Result<(), String> {
    if tlv_basic_end(params).is_none() {
        return Ok(());
    }
    let mut totals: HashMap<u8, u64> = HashMap::new();
    // A blob's bytes still to come in its later chunks, per tag.
    let mut blob_left: HashMap<u8, u64> = HashMap::new();
    for (tag, value) in fluxor_contracts::params_tlv::entries(params) {
        let Some(p) = schema.params.iter().find(|p| p.tag == tag) else {
            continue;
        };
        match p.ptype {
            ParamType::U8 | ParamType::U16 | ParamType::U32 => {
                let mut b = [0u8; 8];
                let w = value.len().min(8);
                b[..w].copy_from_slice(&value[..w]);
                refuse_out_of_bounds(p, u64::from_le_bytes(b), module_name)?;
            }
            ParamType::Str => refuse_out_of_bounds(p, value.len() as u64, module_name)?,
            ParamType::Blob => {
                let left = blob_left.entry(tag).or_default();
                if *left == 0 && value.len() >= 2 {
                    // A blob's first chunk opens with its `u16` length.
                    let n = u64::from(u16::from_le_bytes([value[0], value[1]]));
                    refuse_out_of_bounds(p, n, module_name)?;
                    *left = n.saturating_sub((value.len() - 2) as u64);
                } else {
                    *left = left.saturating_sub(value.len() as u64);
                }
            }
            ParamType::StrChunked => *totals.entry(tag).or_default() += value.len() as u64,
            ParamType::U16Array => *totals.entry(tag).or_default() += (value.len() / 2) as u64,
        }
    }
    for (tag, n) in totals {
        if let Some(p) = schema.params.iter().find(|p| p.tag == tag) {
            refuse_out_of_bounds(p, n, module_name)?;
        }
    }
    Ok(())
}

fn refuse_out_of_bounds(p: &SchemaParam, n: u64, module_name: &str) -> Result<(), String> {
    if n >= u64::from(p.min) && n <= u64::from(p.max) {
        return Ok(());
    }
    let what = match p.ptype {
        ParamType::U8 | ParamType::U16 | ParamType::U32 => n.to_string(),
        ParamType::U16Array => format!("{n} elements"),
        _ => format!("{n} bytes"),
    };
    Err(format!(
        "module '{module_name}': param '{}' is {what}, outside its bound ({}): the module \
         would refuse it or misread it",
        p.name,
        p.bounds_text()
    ))
}

/// Refuse an integer value its param's type cannot carry: the packer would
/// truncate it to the type's width.
fn check_param_value_width(
    module_name: &str,
    key: &str,
    value: &Value,
    param: &SchemaParam,
) -> Result<(), String> {
    if !param.ptype.is_integer() {
        return Ok(());
    }
    let ceiling = u64::from(fluxor_abi::wire::param_schema::type_ceiling(
        param.ptype as u8,
    ));
    let n: Option<i128> = if let Some(n) = value.as_u64() {
        Some(i128::from(n))
    } else if let Some(n) = value.as_i64() {
        Some(i128::from(n))
    } else if let Some(t) = value.as_str() {
        if param.enums.contains_key(t) {
            return Ok(());
        }
        let parsed = match t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
            Some(h) => i128::from_str_radix(h, 16).ok(),
            None => t.parse::<i128>().ok(),
        };
        // A `u32` takes a name the packer hashes (an FMP message type) or
        // an address; a narrower integer has no such reading, and the
        // packer would put the default in its place.
        if parsed.is_none() && param.ptype != ParamType::U32 && !t.is_empty() {
            return Err(format!(
                "module '{module_name}': parameter '{key}' = \"{t}\" is not a number{}",
                if param.enums.is_empty() {
                    String::new()
                } else {
                    let mut names: Vec<&str> = param.enums.keys().map(String::as_str).collect();
                    names.sort_unstable();
                    format!(" or one of {}", names.join(", "))
                }
            ));
        }
        parsed
    } else if value.is_f64() {
        return Err(format!(
            "module '{module_name}': parameter '{key}' = {value} is not an integer"
        ));
    } else {
        None
    };
    match n {
        Some(n) if n < 0 || n > i128::from(ceiling) => Err(format!(
            "module '{module_name}': parameter '{key}' = {n} does not fit its {:?} type \
             (0..={ceiling})",
            param.ptype
        )),
        _ => Ok(()),
    }
}

/// Pack a single param value into the TLV buffer.
/// Maximum bytes a single TLV entry's value can carry — the entry's
/// length is one byte (`[tag][len][value]`), so this is what fits.
pub const MAX_TLV_VALUE_LEN: usize = u8::MAX as usize;

/// Refuse a parameter value the module cannot receive intact.
///
/// A TLV entry's length is a single byte, so a longer value can only
/// travel as several entries under one tag. That reassembles if and only
/// if the module's handler APPENDS each chunk; a handler that assigns
/// keeps the last one and drops the rest, leaving the module holding a
/// truncated value with nothing to indicate it.
///
/// Such a truncation surfaces far from its cause — a fragment of a
/// source file reaching a compiler, which refuses it, which empties a
/// closure, which makes an isolate answer nothing, several modules from
/// the graph line that was too long.
///
/// A plain `str` is therefore refused here, where the module and the
/// field can still be named. A module whose handler does accumulate
/// declares the param `str_chunked` and keeps the split.
fn check_param_value_len(
    param: &SchemaParam,
    key: &str,
    value: &Value,
    data_section: Option<&Value>,
    module_name: &str,
) -> Result<(), String> {
    if param.ptype != ParamType::Str {
        return Ok(());
    }
    let Some(s) = value.as_str() else {
        return Ok(());
    };
    let len = resolve_str_content(s, data_section).len();
    if len <= MAX_TLV_VALUE_LEN {
        return Ok(());
    }
    Err(format!(
        "module '{module_name}': parameter '{key}' is {len} bytes, over the \
         {MAX_TLV_VALUE_LEN}-byte limit for a single parameter entry — the \
         module would receive only the tail of it. Shorten the value, move it \
         to a file the module opens at runtime, or (only if the module's \
         handler appends each chunk) declare the parameter `str_chunked`."
    ))
}

/// A `u32` parameter takes a number, a hex literal or an IPv4 literal. A
/// string with a dot that is not a dotted quad is a host name that landed
/// on an address parameter; `resolve_u32` would hash it and the module
/// would dial nonsense, so it is refused here, where the module and the
/// field can still be named. A dotless string is left to `resolve_u32`,
/// where an FMP message-type name is hashed by design.
/// A parameter that declares named values takes one of them, a number, or
/// a boolean word. Anything else is a name that means nothing here: the
/// resolver would fall back to the default (`u8`) or hash the string
/// (`u32`), and the module would run a policy the graph never asked for.
/// Refused where the module, the key and the valid names can all be said.
fn check_param_value_enum(
    module_name: &str,
    key: &str,
    value: &Value,
    param: &SchemaParam,
) -> Result<(), String> {
    if param.enums.is_empty() {
        return Ok(());
    }
    let Some(s) = value.as_str() else {
        return Ok(());
    };
    let lower = s.to_lowercase();
    if param.enums.contains_key(s)
        || param.enums.contains_key(&lower)
        || s.parse::<u64>().is_ok()
        || matches!(
            lower.as_str(),
            "true" | "on" | "yes" | "false" | "off" | "no"
        )
    {
        return Ok(());
    }
    let mut names: Vec<&str> = param.enums.keys().map(String::as_str).collect();
    names.sort_unstable();
    Err(format!(
        "module '{module_name}': parameter '{key}' is '{s}', which is not one of \
         its values: {}",
        names.join(", ")
    ))
}

fn check_param_value_dotted(
    module_name: &str,
    key: &str,
    value: &Value,
    param: &SchemaParam,
) -> Result<(), String> {
    if param.ptype != ParamType::U32 {
        return Ok(());
    }
    let Some(s) = value.as_str() else {
        return Ok(());
    };
    if !s.contains('.') || param.enums.contains_key(s) || parse_ipv4(s).is_some() {
        return Ok(());
    }
    Err(format!(
        "module '{module_name}': parameter '{key}' is '{s}', which contains a dot \
         but is not a dotted quad; a u32 parameter takes a number, a hex literal \
         or an IPv4 literal — a host name belongs in `authority`"
    ))
}

fn pack_param(
    schema: &ParamSchema,
    key: &str,
    value: &Value,
    entry: &mut [u8],
    mut pos: usize,
    data_section: Option<&Value>,
) -> usize {
    let param = match schema.find(key) {
        Some(p) => p,
        None => return pos, // unknown key, skip silently
    };

    match param.ptype {
        ParamType::U8 => {
            let val = resolve_u8(value, param);
            if pos + 3 < entry.len() {
                entry[pos] = param.tag;
                pos += 1;
                entry[pos] = 1;
                pos += 1;
                entry[pos] = val;
                pos += 1;
            }
        }
        ParamType::U16 => {
            let val = resolve_u16(value, param);
            if pos + 4 < entry.len() {
                entry[pos] = param.tag;
                pos += 1;
                entry[pos] = 2;
                pos += 1;
                let bytes = val.to_le_bytes();
                entry[pos] = bytes[0];
                pos += 1;
                entry[pos] = bytes[1];
                pos += 1;
            }
        }
        ParamType::U32 => {
            let val = resolve_u32(value, param);
            if pos + 6 < entry.len() {
                entry[pos] = param.tag;
                pos += 1;
                entry[pos] = 4;
                pos += 1;
                let bytes = val.to_le_bytes();
                entry[pos] = bytes[0];
                pos += 1;
                entry[pos] = bytes[1];
                pos += 1;
                entry[pos] = bytes[2];
                pos += 1;
                entry[pos] = bytes[3];
                pos += 1;
            }
        }
        ParamType::Str | ParamType::StrChunked => {
            if let Some(s) = value.as_str() {
                let resolved = resolve_str_content(s, data_section);
                let bytes = resolved.as_bytes();
                // A TLV entry carries its length in ONE byte. A longer
                // value is split across several entries under the same
                // tag, which reassembles only if the module's handler
                // appends — so only `str_chunked` is split. A plain
                // `str` is refused above, by `check_param_value_len`,
                // where the graph and field can still be named.
                let mut offset = 0;
                loop {
                    let remaining = bytes.len() - offset;
                    if remaining == 0 {
                        break;
                    }
                    let chunk_len = remaining.min(255);
                    if pos + 2 + chunk_len >= entry.len() {
                        break;
                    }
                    entry[pos] = param.tag;
                    pos += 1;
                    entry[pos] = chunk_len as u8;
                    pos += 1;
                    entry[pos..pos + chunk_len].copy_from_slice(&bytes[offset..offset + chunk_len]);
                    pos += chunk_len;
                    offset += chunk_len;
                }
            } else if let Some(arr) = value.as_array() {
                // A byte array: every item a `Value::Number` in
                // `0..=255`, concatenated and emitted as TLV-chunked
                // binary, same as the UTF-8 string path above. Used for
                // binary `body_file` payloads (`.wasm`, images, ...) so
                // the bytes never round-trip through a Rust `String`
                // (which would require valid UTF-8). A list of strings
                // arrives here already joined (`joined_list`).
                if is_byte_array(arr) {
                    let bytes: Vec<u8> = arr.iter().map(|v| v.as_u64().unwrap() as u8).collect();
                    let mut offset = 0;
                    loop {
                        let remaining = bytes.len() - offset;
                        if remaining == 0 {
                            break;
                        }
                        let chunk_len = remaining.min(255);
                        if pos + 2 + chunk_len >= entry.len() {
                            break;
                        }
                        entry[pos] = param.tag;
                        pos += 1;
                        entry[pos] = chunk_len as u8;
                        pos += 1;
                        entry[pos..pos + chunk_len]
                            .copy_from_slice(&bytes[offset..offset + chunk_len]);
                        pos += chunk_len;
                        offset += chunk_len;
                    }
                }
            }
        }
        ParamType::U16Array | ParamType::Blob => {
            // Handled separately via presets logic above
        }
    }

    pos
}

/// Resolve a value to u8, checking enum mappings first.
fn resolve_u8(value: &Value, param: &SchemaParam) -> u8 {
    // Check enum mapping (string → numeric)
    if let Some(s) = value.as_str() {
        if let Some(&v) = param.enums.get(s) {
            return v;
        }
        // Also try lowercase
        let lower = s.to_lowercase();
        if let Some(&v) = param.enums.get(&lower) {
            return v;
        }
        // Try parsing as number
        if let Ok(n) = s.parse::<u8>() {
            return n;
        }
        // Boolean strings
        return match s {
            "true" | "on" | "yes" => 1,
            "false" | "off" | "no" => 0,
            _ => param.default as u8,
        };
    }
    if let Some(n) = value.as_u64() {
        return n as u8;
    }
    if let Some(b) = value.as_bool() {
        return if b { 1 } else { 0 };
    }
    param.default as u8
}

/// Resolve a value to u16.
fn resolve_u16(value: &Value, param: &SchemaParam) -> u16 {
    if let Some(s) = value.as_str() {
        if let Some(&v) = param.enums.get(s) {
            return v as u16;
        }
        if let Ok(n) = s.parse::<u16>() {
            return n;
        }
        return param.default as u16;
    }
    if let Some(n) = value.as_u64() {
        return n as u16;
    }
    param.default as u16
}

/// Resolve a value to u32.
/// Unresolvable strings are hashed via FNV-1a, enabling FMP message type
/// names to be written as readable strings in YAML (e.g., `click: toggle`).
fn resolve_u32(value: &Value, param: &SchemaParam) -> u32 {
    if let Some(s) = value.as_str() {
        if let Some(&v) = param.enums.get(s) {
            return v as u32;
        }
        if let Ok(n) = s.parse::<u32>() {
            return n;
        }
        // Hex literal ("0xC0A8010A"); a number, never a name to hash.
        if let Some(h) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
            if let Ok(n) = u32::from_str_radix(h, 16) {
                return n;
            }
        }
        // Try dotted-decimal IPv4 (e.g. "192.168.1.1" → network byte order u32)
        if s.contains('.') {
            if let Some(ip) = parse_ipv4(s) {
                return ip;
            }
        }
        // Hash as FNV-1a — enables FMP message type names in config YAML
        return crate::hash::fnv1a_hash(s.as_bytes());
    }
    if let Some(n) = value.as_u64() {
        return n as u32;
    }
    param.default
}

/// Parse dotted-decimal IPv4 to u32 in network byte order.
/// Decode a base64-encoded body payload. Returns None on any
/// invalid input; callers fall back to an empty body. Standard
/// alphabet, accepts and ignores padding, rejects whitespace.
fn base64_decode(s: &str) -> Option<Vec<u8>> {
    fn lookup(c: u8) -> Option<u32> {
        match c {
            b'A'..=b'Z' => Some((c - b'A') as u32),
            b'a'..=b'z' => Some((c - b'a' + 26) as u32),
            b'0'..=b'9' => Some((c - b'0' + 52) as u32),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() * 3 / 4);
    let mut buf = 0u32;
    let mut bits = 0u32;
    for &c in bytes {
        if c == b'=' {
            break;
        }
        let v = lookup(c)?;
        buf = (buf << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xFF) as u8);
        }
    }
    Some(out)
}

fn parse_ipv4(s: &str) -> Option<u32> {
    let parts: Vec<&str> = s.split('.').collect();
    if parts.len() != 4 {
        return None;
    }
    let a = parts[0].parse::<u8>().ok()?;
    let b = parts[1].parse::<u8>().ok()?;
    let c = parts[2].parse::<u8>().ok()?;
    let d = parts[3].parse::<u8>().ok()?;
    Some(u32::from_be_bytes([a, b, c, d]))
}

/// Whether a list is a byte array — every item an integer in `0..=255` —
/// which a string param takes as its raw bytes, rather than a list of
/// strings.
fn is_byte_array(items: &[Value]) -> bool {
    !items.is_empty() && items.iter().all(|v| v.as_u64().is_some_and(|n| n <= 255))
}

/// A list a graph writes where a string param is expected, as the one
/// string the module receives: its elements joined with
/// [`LIST_SEPARATOR`], which the module splits in place
/// (`params_tlv::list_items`). `None` for any other value, a byte array
/// included. An element that is not a string or that carries the separator
/// is refused, and so is a joined string longer than the param's declared
/// maximum. An empty list is the empty string.
fn joined_list(
    param: &SchemaParam,
    value: &Value,
    module_name: &str,
) -> Result<Option<Value>, String> {
    if !matches!(param.ptype, ParamType::Str | ParamType::StrChunked) {
        return Ok(None);
    }
    let Some(items) = value.as_array().filter(|a| !is_byte_array(a)) else {
        return Ok(None);
    };
    let at = || format!("module '{module_name}': parameter '{}'", param.name);
    let mut joined = String::new();
    for (i, item) in items.iter().enumerate() {
        let Some(s) = item.as_str() else {
            return Err(format!(
                "{}: element {i} is {item}, and a list a string param takes holds strings",
                at()
            ));
        };
        if s.as_bytes().contains(&LIST_SEPARATOR) {
            return Err(format!(
                "{}: element {i} contains the list separator {LIST_SEPARATOR:#04x}, which \
                 parts the elements the module reads",
                at()
            ));
        }
        if i > 0 {
            joined.push(char::from(LIST_SEPARATOR));
        }
        joined.push_str(s);
    }
    if joined.len() as u64 > u64::from(param.max) {
        return Err(format!(
            "{}: the list joins to {} bytes, outside its bound ({})",
            at(),
            joined.len(),
            param.bounds_text()
        ));
    }
    Ok(Some(Value::String(joined)))
}

/// Resolve a str param value through the data section.
///
/// If `value` matches a key in `data_section` that has a `content` field,
/// returns the content string. Otherwise returns the original value.
fn resolve_str_content<'a>(value: &'a str, data_section: Option<&'a Value>) -> &'a str {
    if let Some(data) = data_section {
        if let Some(entry) = data.get(value) {
            if let Some(content) = entry.get("content") {
                if let Some(s) = content.as_str() {
                    return s;
                }
            }
        }
    }
    value
}

/// Built-in preset names resolved at compile time.
/// These are first-class features, not fallbacks — unknown names produce errors.
fn builtin_preset(name: &str) -> Option<Vec<u16>> {
    match name {
        "c_major" | "major" => Some(vec![262, 294, 330, 349, 392, 440, 494, 523]),
        "c_minor" | "minor" => Some(vec![262, 294, 311, 349, 392, 415, 466, 523]),
        "pentatonic" => Some(vec![262, 294, 330, 392, 440]),
        "blues" => Some(vec![262, 311, 349, 370, 392, 466]),
        "chromatic" => Some(vec![
            262, 277, 294, 311, 330, 349, 370, 392, 415, 440, 466, 494,
        ]),
        "bass" => Some(vec![65, 73, 82, 98, 110]),
        _ => None,
    }
}

/// Resolve preset values from a data section reference, built-in name, or inline array.
///
/// Returns Ok(values) on success, Err(message) if a string name cannot be resolved.
fn resolve_preset_values(
    preset_ref: &Value,
    data_section: Option<&Value>,
) -> Result<Vec<u16>, String> {
    // Direct array of numbers
    if let Some(arr) = preset_ref.as_array() {
        return Ok(arr
            .iter()
            .filter_map(|v| v.as_u64().map(|n| n as u16))
            .collect());
    }

    // String reference: try data section first, then built-in names
    if let Some(name) = preset_ref.as_str() {
        if let Some(data) = data_section {
            if let Some(entry) = data.get(name) {
                if let Some(values) = entry.get("values") {
                    if let Some(arr) = values.as_array() {
                        return Ok(arr
                            .iter()
                            .filter_map(|v| v.as_u64().map(|n| n as u16))
                            .collect());
                    }
                }
            }
        }

        if let Some(values) = builtin_preset(name) {
            return Ok(values);
        }

        return Err(format!(
            "preset '{name}' not found (not in data section or built-in presets: \
             c_major, c_minor, pentatonic, blues, chromatic, bass)"
        ));
    }

    Err("preset must be a string name or array of numbers".into())
}

/// Resolve a preset reference as raw binary bytes.
///
/// Supports:
/// - Inline array of byte values: `[0x42, 0x4D, ...]`
/// - String reference to data section entry with `hex:` field (hex string)
/// - String reference to data section entry with `bytes:` field (byte array)
/// - Inline mapping of the same shape: `{hex: "…"}` or `{bytes: […]}`
/// - A file: `${file:<path>}`
fn resolve_preset_blob(
    preset_ref: &Value,
    data_section: Option<&Value>,
) -> Result<Vec<u8>, String> {
    // Direct array of numbers (interpreted as bytes)
    if let Some(arr) = preset_ref.as_array() {
        return Ok(arr
            .iter()
            .filter_map(|v| v.as_u64().map(|n| n as u8))
            .collect());
    }

    // An inline entry, `{hex: "…"}` or `{bytes: […]}`: the same shape a
    // `data:` entry has, given where the blob is used rather than named —
    // so a param that is a program (a Chronicle decision, say) sits beside
    // the line saying where it came from.
    if preset_ref.is_object() {
        if preset_ref.get(crate::build_step::BUILD_KEY).is_some() {
            return Err(
                "a build step names a bound stack, `build: \"@<name>\"`, with the `from:` it \
                 builds from"
                    .into(),
            );
        }
        return blob_entry_bytes(preset_ref, "inline blob");
    }

    // A file, by the same `${file:<path>}` spec a trust anchor is named by:
    // its bytes are the blob, as they are, with nothing to decode.
    if let Some(path) = preset_ref
        .as_str()
        .and_then(crate::trust_anchors::file_source)
    {
        return std::fs::read(path).map_err(|e| format!("blob file '{path}': {e}"));
    }

    // String reference: look up in data section
    if let Some(name) = preset_ref.as_str() {
        if let Some(entry) = data_section.and_then(|data| data.get(name)) {
            return blob_entry_bytes(entry, &format!("blob '{name}' in data section"));
        }
        return Err(format!("blob '{name}' not found in data section"));
    }

    Err(
        "blob preset must be a string name, an array of byte values, a {hex}/{bytes} mapping or \
         a build step"
            .into(),
    )
}

/// The bytes of one blob entry — a `data:` entry or an inline mapping:
/// its `hex` string, or failing that its `bytes` array.
fn blob_entry_bytes(entry: &Value, what: &str) -> Result<Vec<u8>, String> {
    if let Some(hex_str) = entry.get("hex").and_then(|v| v.as_str()) {
        return decode_hex(hex_str).map_err(|e| format!("{what}: {e}"));
    }
    if let Some(bytes_arr) = entry.get("bytes").and_then(|v| v.as_array()) {
        return Ok(bytes_arr
            .iter()
            .filter_map(|v| v.as_u64().map(|n| n as u8))
            .collect());
    }
    Err(format!("{what} has no 'hex' or 'bytes' field"))
}

/// Decode a hex string (with optional spaces) into bytes.
fn decode_hex(s: &str) -> Result<Vec<u8>, String> {
    let hex: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    crate::hash::unhex(&hex).ok_or_else(|| "not an even number of hex digits".to_string())
}

/// Resolve voice params from a data section reference.
///
/// Looks up `voice_ref` (a string name) in `data_section`, then extracts
/// the sub-object for `module_name` (e.g., "synth" or "effects").
/// Falls back to the voice object itself if no module-specific sub-object.
fn resolve_voice_params(
    voice_ref: &Value,
    data_section: Option<&Value>,
    module_name: &str,
) -> Option<Value> {
    let name = voice_ref.as_str()?;
    let data = data_section?;
    let voice_entry = data.get(name)?;

    // Extract module-specific sub-object (e.g., data.acid_bass.synth)
    if let Some(module_params) = voice_entry.get(module_name) {
        if module_params.is_object() {
            return Some(module_params.clone());
        }
    }

    // Fallback: use the voice object itself (flat format, minus "type" key)
    if voice_entry.is_object() {
        return Some(voice_entry.clone());
    }

    None
}

/// Pack voice params into a complete inner TLV blob.
///
/// Produces `[0xFE, 0x01, len_lo, len_hi, ...tag-len-value entries..., 0xFF, 0x00]`.
/// This is stored inside the outer `0xFD` tag. When the module switches voices,
/// it copies this blob into `params` and calls `apply_params`.
fn pack_voice_inner(
    voice_params: &Value,
    schema: &ParamSchema,
    buf: &mut [u8; 256],
    module_name: &str,
) -> Result<usize, String> {
    let mut kv: HashMap<String, Value> = HashMap::new();

    // Flatten voice params into kv map (same logic as build_params_from_schema)
    if let Some(obj) = voice_params.as_object() {
        for (key, value) in obj {
            if SKIP_KEYS.contains(&key.as_str()) {
                continue;
            }

            if value.is_object() {
                if let Some(inner_obj) = value.as_object() {
                    for (inner_key, inner_value) in inner_obj {
                        let dotted = format!("{key}.{inner_key}");
                        let underscored = dotted.replace('.', "_");
                        kv.insert(dotted, inner_value.clone());
                        kv.insert(underscored.clone(), inner_value.clone());
                        for suffix in GROUPING_SUFFIXES {
                            if key.ends_with(suffix) {
                                let prefix = &key[..key.len() - suffix.len()];
                                let stripped = format!("{prefix}_{inner_key}");
                                kv.insert(stripped, inner_value.clone());
                            }
                        }
                    }
                }
                continue;
            }

            kv.insert(key.clone(), value.clone());
            if key.contains('.') {
                kv.insert(key.replace('.', "_"), value.clone());
            }
        }
    }

    // TLV header
    let mut pos = 0usize;
    buf[pos] = TLV_MAGIC;
    pos += 1;
    buf[pos] = TLV_VERSION;
    pos += 1;
    let len_pos = pos;
    pos += 2; // payload length placeholder

    let payload_start = pos;

    // Pack matching params in schema order
    for param in &schema.params {
        if param.ptype == ParamType::U16Array || param.ptype == ParamType::Blob {
            continue; // voices don't contain presets or blobs
        }
        if let Some(value) = kv.get(&param.name) {
            let joined = joined_list(param, value, module_name)?;
            let value = joined.as_ref().unwrap_or(value);
            check_param_value_dotted(module_name, &param.name, value, param)?;
            check_param_value_enum(module_name, &param.name, value, param)?;
            pos = pack_param(schema, &param.name, value, buf, pos, None);
        }
    }

    // End marker
    buf[pos] = TLV_END;
    pos += 1;
    buf[pos] = 0x00;
    pos += 1;

    // Patch payload length
    buf[len_pos..len_pos + 2].copy_from_slice(&tlv_payload_len_field(pos - payload_start));

    Ok(pos)
}

/// The param schema of a resolved module: a host-provider module's from its
/// manifest's `[[params]]`; a built PIC module's from its `.fmod`
/// ([`ParamSchema::empty`] when it declares none, so every key a graph sets
/// is checked either way); `None` for a PIC module with no build at hand
/// (`build --check` ahead of `fluxor modules build`), or one resolved with
/// no module ABI.
pub fn param_schema(
    a: &crate::module_resolver::ModuleArtifact,
) -> crate::error::Result<Option<ParamSchema>> {
    if a.is_host_provider() {
        return Ok(Some(ParamSchema::from_manifest(&a.manifest)));
    }
    if !a.is_built() {
        return Ok(None);
    }
    let Some(data) = a.schema_bytes()? else {
        return Ok(Some(ParamSchema::empty()));
    };
    ParamSchema::from_bytes(data).map(Some).ok_or_else(|| {
        crate::error::Error::Config(format!(
            "{}: the param schema in its artefact '{}' ({}) is malformed",
            a.label(),
            a.artifact,
            a.from()
        ))
    })
}

/// The param schema of the module a graph entry names, as `r` resolves it.
/// `None` for a module `r` finds nowhere (refused where the graph's modules
/// are resolved) and as [`param_schema`].
pub fn entry_schema(
    entry: &serde_json::Value,
    r: &crate::module_resolver::ModuleResolver,
) -> crate::error::Result<Option<ParamSchema>> {
    let Some((_, ty, variant)) = crate::module_resolver::entry_identity(entry) else {
        return Ok(None);
    };
    match r.resolve(ty, variant)? {
        Some(a) => param_schema(&a),
        None => Ok(None),
    }
}

/// The keys a route may carry. Any other is refused: a key nothing reads
/// would leave a route serving something other than what its author wrote.
const ROUTE_KEYS: &[&str] = &[
    "path",
    "body",
    "body_file",
    "content_type",
    "websocket",
    "websocket_fanout",
    "admit",
    "retain_replay",
    "grpc",
    "app",
    "proxy",
    "fs_path",
    "fs_list",
    "fs_filter",
    "source",
    "source_index",
    "stream",
];

/// Expand a `routes:` YAML array into flat `route_N_*` keys in the kv map.
///
/// Each route object may contain ([`ROUTE_KEYS`]), among others:
///   - `path`: URL prefix (string)
///   - `body`: inline body or data section reference (string)
///   - `source`: "files" for fat32 file serving
///   - `proxy`: "ip:port" for forward proxy
///
/// Handler type is auto-detected:
///   - `body` with `{{ }}` → template (1)
///   - `body` without → static (0)
///   - `source: files` → file (2)
///   - `proxy:` → proxy (3)
pub fn expand_routes<S: std::hash::BuildHasher>(
    routes: &[Value],
    kv: &mut HashMap<String, Value, S>,
    data_section: Option<&Value>,
) -> Result<(), String> {
    // The http module's TLV table (`define_params!`, host profile
    // `http::MAX_ROUTES` in `crates/fluxor-abi/src/config.rs`) carries 8 routes
    // (tags 10..89). A route past that has no TLV tag and would vanish
    // silently at runtime — so overflow is a compile error here, not
    // headroom. Raising the ceiling means extending the module-side TLV
    // table first; `tools/tests/http_route_tlv_coverage.rs` locks the pair.
    const TOOL_MAX_ROUTES: usize = 8;
    if routes.len() > TOOL_MAX_ROUTES {
        return Err(format!(
            "routes: {} declared, but the http module's TLV table carries {} — \
             routes {}.. would be silently dropped at runtime. Split the routes \
             across http module instances or extend the module-side table.",
            routes.len(),
            TOOL_MAX_ROUTES,
            TOOL_MAX_ROUTES
        ));
    }
    for (i, route) in routes.iter().enumerate() {
        let _base = i * 10 + 10; // tags: 10, 20, 30, 40
        let obj = match route.as_object() {
            Some(o) => o,
            None => {
                return Err(format!(
                    "routes[{i}]: a route is a map of keys, not `{route}`"
                ))
            }
        };
        if let Some(key) = obj.keys().find(|k| !ROUTE_KEYS.contains(&k.as_str())) {
            let path = obj
                .get("path")
                .and_then(|p| p.as_str())
                .unwrap_or("no path");
            return Err(format!(
                "routes[{i}] ({path}): unknown key `{key}`; a route takes {}",
                ROUTE_KEYS.join(", ")
            ));
        }

        // Path
        if let Some(path) = obj.get("path") {
            kv.insert(format!("route_{i}_path"), path.clone());
        }

        // Determine handler type and body.
        //
        // The handler id is DERIVED from the boolean route keys below and
        // never read from the yaml: a raw `handler: 11` is refused as an
        // unknown key. A graph naming a number directly would make every
        // renumbering a breaking config change, and would let a config
        // assert a handler the serving module does not have.
        let mut handler: u8 = handler_id::STATIC;

        if obj
            .get("websocket_fanout")
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
        {
            // WebSocket handler with external fan-out — accepts the
            // Upgrade then routes inbound frames to the http module's
            // ws_out port and reads outbound frames from ws_in.
            // `retain_replay: false` selects the session variant
            // (handler 9): same wiring, but a new connection never
            // receives retained envelopes from a previous session —
            // required for session protocols (e.g. the sector surface
            // auth gate), where replaying one connection's frames to
            // the next is a correctness/security failure.
            // `admit: true` hands the upgrade decision to the application:
            // the request is reported on `ws_admit_out` and the 101 is
            // composed only once `ws_admit_in` answers accept. It implies
            // session semantics — an admission-gated route is exactly the
            // place replaying a previous connection's frames to a fresh,
            // not-yet-admitted subscriber would be wrong — so it is checked
            // before `retain_replay` rather than combined with it.
            handler = if obj.get("admit").and_then(|v| v.as_bool()).unwrap_or(false) {
                handler_id::WS_FANOUT_ADMIT
            } else if obj
                .get("retain_replay")
                .and_then(|v| v.as_bool())
                .unwrap_or(true)
            {
                handler_id::WS_FANOUT_RETAIN
            } else {
                handler_id::WS_FANOUT
            };
        } else if obj
            .get("websocket")
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
        {
            // WebSocket handler — accepts the Upgrade and echoes frames.
            handler = handler_id::WEBSOCKET;
        } else if obj.get("grpc").and_then(|v| v.as_bool()).unwrap_or(false) {
            // gRPC unary handler (HANDLER_GRPC) — answers with a canned
            // length-prefixed message and a `grpc-status: 0` trailer.
            //
            // The route path should be the gRPC SERVICE prefix
            // (`/pkg.Service/`), because a method path is `/<service>/<Method>`
            // and http matches a trailing `/` as a prefix.
            handler = handler_id::GRPC;
        } else if obj.get("app").and_then(|v| v.as_bool()).unwrap_or(false) {
            // Application fan-out (HANDLER_APP) — the request goes out on the
            // http module's `request_out` port as exchange records and the
            // answer comes back on `response_in`, so a downstream graph node
            // decides what the request MEANS while http keeps owning HTTP.
            //
            // The route path is normally a prefix ending in `/`, since an API
            // mounted at `/v2/` must receive everything beneath it. A bare `/`
            // is also a prefix for this handler alone.
            handler = handler_id::APP;
        } else if let Some(proxy_val) = obj.get("proxy") {
            // Proxy handler
            handler = handler_id::PROXY;
            if let Some(proxy_str) = proxy_val.as_str() {
                if let Some((ip_str, port_str)) = proxy_str.rsplit_once(':') {
                    kv.insert(
                        format!("route_{i}_proxy_ip"),
                        Value::String(ip_str.to_string()),
                    );
                    kv.insert(
                        format!("route_{i}_proxy_port"),
                        Value::String(port_str.to_string()),
                    );
                } else {
                    // No port — use IP as-is, default port
                    kv.insert(format!("route_{i}_proxy_ip"), proxy_val.clone());
                }
            }
        } else if let Some(fs_path_val) = obj.get("fs_path") {
            // FS_CONTRACT-served file: `fs_path: "/web/INDEX.HTM"`.
            // The http module opens the file via `provider_call(-1,
            // FS_OPEN, ...)` against whichever module registered as
            // the FS provider (`fat32` on bare-metal, the host filesystem
            // on the host).
            handler = handler_id::FS_FILE;
            kv.insert(format!("route_{i}_fs_path"), fs_path_val.clone());
        } else if let Some(fs_list_val) = obj.get("fs_list") {
            // FS_CONTRACT-served directory listing as JSON. The http
            // module calls `FS_OPENDIR` + `FS_READDIR` against the
            // configured directory each request and emits
            // `{"items":["a","b",…]}`. Optional `fs_filter:` (case-
            // insensitive comma-separated extension list) narrows the
            // result. Used by the browser image_viewer / audio_player
            // launchers to enumerate the asset bank.
            handler = handler_id::FS_LIST;
            kv.insert(format!("route_{i}_fs_list"), fs_list_val.clone());
            if let Some(fs_filter_val) = obj.get("fs_filter") {
                kv.insert(format!("route_{i}_fs_filter"), fs_filter_val.clone());
            }
        } else if obj.get("source").is_some() {
            // The `source` value is informational (typically the
            // upstream port name); the actual wiring is declared in
            // the `wiring:` block.
            //
            //  - `source:` alone → HANDLER_FILE: URL-derived index
            //    (fat32-style `/file/<N>` picks the N-th file).
            //  - `source:` + `source_index:` → HANDLER_STATIC with
            //    `source_index >= 0`: a fixed-index fetch through
            //    `http.file_data` that caches as a static body. Used
            //    for indexed asset banks like `host_asset_index` where
            //    each route serves one specific asset.
            //  - `source:` + `source_index:` + `stream: true` →
            //    HANDLER_STREAM: same fixed-index fetch but the
            //    bytes pipe straight from `file_chan` into the
            //    socket without staging in `body_pool`. Use for
            //    multi-MiB payloads that exceed the body-pool cap
            //    (WASM bundles, large media).
            let stream = obj.get("stream").and_then(|v| v.as_bool()).unwrap_or(false);
            if let Some(idx_val) = obj.get("source_index") {
                if let Some(idx) = idx_val.as_u64() {
                    handler = if stream {
                        handler_id::STREAM
                    } else {
                        handler_id::STATIC
                    };
                    kv.insert(
                        format!("route_{i}_source"),
                        Value::Number(serde_json::Number::from(idx)),
                    );
                }
            } else {
                handler = handler_id::FILE;
            }
        } else if let Some(body_val) = obj.get("body") {
            // Static or template handler — resolve body through data section.
            //
            // Bodies starting with the `base64:` sentinel are binary
            // payloads inlined from a `body_file` whose bytes weren't
            // valid UTF-8 (e.g. `.wasm`, images). Decode to bytes and
            // store as `Value::Array` of `Value::Number(u8)` so the
            // bytes flow through `pack_param`'s `Str` arm without
            // ever passing through a Rust `String` — `String::from_utf8_unchecked`
            // on arbitrary binary is undefined behaviour. UTF-8 text
            // bodies stay as `Value::String`.
            let body_value: Value = if let Some(s) = body_val.as_str() {
                let resolved = resolve_str_content(s, data_section);
                if let Some(payload) = resolved.strip_prefix("base64:") {
                    match base64_decode(payload) {
                        Some(bytes) => Value::Array(
                            bytes.into_iter().map(|b| Value::Number(b.into())).collect(),
                        ),
                        None => {
                            // Decode failure is unrecoverable; emit
                            // empty so the build doesn't silently
                            // ship a corrupted payload, but don't
                            // halt the whole pipeline.
                            Value::String(String::new())
                        }
                    }
                } else {
                    Value::String(resolved.to_string())
                }
            } else {
                Value::String(String::new())
            };

            // Auto-detect template if body contains {{ }} (text bodies
            // only — binary byte arrays can't be templated).
            handler = match &body_value {
                Value::String(s) if s.contains("{{") => handler_id::TEMPLATE,
                _ => handler_id::STATIC,
            };

            kv.insert(format!("route_{i}_body"), body_value);
        }

        kv.insert(
            format!("route_{i}_handler"),
            Value::Number(serde_json::Number::from(handler)),
        );

        // Per-route Content-Type (optional). Common values: text/html
        // (default), application/wasm, application/json,
        // application/octet-stream. The http module clamps to
        // MAX_CONTENT_TYPE bytes; longer values are truncated.
        if let Some(ct_val) = obj.get("content_type").and_then(|v| v.as_str()) {
            kv.insert(
                format!("route_{i}_content_type"),
                Value::String(ct_val.to_string()),
            );
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A schema written by `define_params!`'s codec reads back whole: each
    /// param's tag, type, default, bounds, name and enum values.
    #[test]
    fn a_schema_round_trips_with_its_bounds() {
        use fluxor_abi::wire::param_schema::{encode_into, encoded_len, schema_len, ty, Entry};
        let entries = [
            Entry {
                tag: 1,
                ptype: ty::STR,
                default: 0,
                min: 0,
                max: 96,
                name: "root",
                enums: &[],
            },
            Entry {
                tag: 3,
                ptype: ty::U32,
                default: 512,
                min: 1,
                max: 1 << 30,
                name: "objects",
                enums: &[],
            },
            Entry {
                tag: 2,
                ptype: ty::U8,
                default: 1,
                min: 0,
                max: 1,
                name: "durable",
                enums: &[("off", 0), ("on", 1)],
            },
        ];
        let mut b = vec![0u8; encoded_len(&entries)];
        assert_eq!(encode_into(&entries, &mut b), b.len());
        assert_eq!(schema_len(&b), Some(b.len()), "exactly its own length");
        let s = ParamSchema::from_bytes(&b).expect("schema");
        let got: Vec<(u8, u32, u32, u32, &str)> = s
            .params
            .iter()
            .map(|p| (p.tag, p.default, p.min, p.max, p.name.as_str()))
            .collect();
        assert_eq!(
            got,
            vec![
                (1, 0, 0, 96, "root"),
                (3, 512, 1, 1 << 30, "objects"),
                (2, 1, 0, 1, "durable")
            ]
        );
        assert_eq!(s.params[2].enums.get("on"), Some(&1));
        assert_eq!(
            schema_len(&b[..b.len() - 1]),
            None,
            "a cut schema is no schema"
        );
    }

    /// A packed value outside its param's bounds is refused at build,
    /// naming the param: a 97-byte `root` past `max 96`, an integer below
    /// its `range`, a chunked string past its total.
    #[test]
    fn a_value_past_its_bound_is_refused_naming_the_param() {
        let p = |tag, ptype, name: &str, min, max| SchemaParam {
            tag,
            ptype,
            name: name.to_string(),
            default: 0,
            min,
            max,
            enums: HashMap::new(),
        };
        let schema = ParamSchema::from_params(vec![
            p(1, ParamType::Str, "root", 0, 96),
            p(3, ParamType::U32, "objects", 1, u32::MAX),
            p(4, ParamType::StrChunked, "bounds", 0, 300),
        ]);
        let check = |module: Value| {
            let mut entry = vec![0u8; 4096];
            let n = build_params_from_schema(&module, &schema, &mut entry, 0, None, "fs_namespace")
                .expect("pack");
            check_bounds(&schema, &entry[..n], "ns")
        };
        let root = |n: usize| format!("/{}", "r".repeat(n - 1));
        check(serde_json::json!({ "root": root(96), "objects": 1, "bounds": "a".repeat(300) }))
            .expect("at the bounds");
        let e = check(serde_json::json!({ "root": root(97) })).unwrap_err();
        assert!(
            e.contains("'root'") && e.contains("97 bytes") && e.contains("at most 96"),
            "{e}"
        );
        let e = check(serde_json::json!({ "objects": 0 })).unwrap_err();
        assert!(e.contains("'objects'") && e.contains("1..="), "{e}");
        let e = check(serde_json::json!({ "bounds": "a".repeat(301) })).unwrap_err();
        assert!(e.contains("'bounds'") && e.contains("301 bytes"), "{e}");
    }

    /// A schema with two params on one tag names both, and the packer
    /// refuses to pack an instance of it.
    #[test]
    fn two_params_on_one_tag_are_refused() {
        let mut bytes = vec![0x53, 0x50, 1, 2];
        for name in ["capacity", "step_budget_us"] {
            bytes.extend_from_slice(&raw_param(54, 2, 0, name));
        }
        let schema = ParamSchema::from_bytes(&bytes).expect("schema");
        assert_eq!(
            schema.duplicate_tag(),
            Some((54, "capacity", "step_budget_us"))
        );
        let mut entry = vec![0u8; 256];
        let e = build_params_from_schema(
            &serde_json::json!({ "step_budget_us": 5 }),
            &schema,
            &mut entry,
            0,
            None,
            "store_source",
        )
        .unwrap_err();
        assert!(
            e.contains("share tag 54") && e.contains("step_budget_us"),
            "{e}"
        );
    }

    fn env_schema() -> ParamSchema {
        let p = |tag, ptype, name: &str| SchemaParam {
            tag,
            ptype,
            name: name.into(),
            default: 0,
            min: 0,
            max: u32::MAX,
            enums: HashMap::new(),
        };
        let params = vec![
            p(10, ParamType::U16, "port"),
            p(11, ParamType::Str, "label"),
            p(12, ParamType::StrChunked, "body"),
            p(13, ParamType::U8, "verbose"),
        ];
        let name_map = params
            .iter()
            .enumerate()
            .map(|(i, q)| (q.name.clone(), i))
            .collect();
        ParamSchema { params, name_map }
    }

    /// The `(tag, value)` entries of a params TLV's basic section.
    fn tlv_entries(entry: &[u8]) -> Vec<(u8, Vec<u8>)> {
        let mut out = Vec::new();
        let mut pos = 4;
        while entry[pos] != TLV_END {
            let len = entry[pos + 1] as usize;
            out.push((entry[pos], entry[pos + 2..pos + 2 + len].to_vec()));
            pos += 2 + len;
        }
        out
    }

    /// The params a graph's instance `instance` packs.
    fn packed(module: &Value, instance: &str) -> Vec<u8> {
        let mut entry = vec![0u8; 1024];
        let end =
            build_instance_params(module, &env_schema(), &mut entry, 0, None, "svc", instance)
                .expect("packs");
        entry.truncate(end);
        entry
    }

    /// `${provision:<key>}` packs a reference in the param's place: its tag,
    /// its kind, its bounds, the key, and `<instance>.<param>`.
    #[test]
    fn a_provisioned_param_packs_a_reference() {
        let module = serde_json::json!({
            "port": "${provision:mqtt.port}",
            "label": "${provision:device.name}",
            "verbose": 1,
        });
        let p = packed(&module, "mqtt");
        let refs: Vec<_> = provision::refs(&p).map(|r| r.expect("decodes")).collect();
        assert_eq!(refs.len(), 2);
        assert_eq!(
            (refs[0].target, refs[0].kind, refs[0].key, refs[0].label),
            (10, env_bind::KIND_U16, &b"mqtt.port"[..], &b"mqtt.port"[..])
        );
        assert_eq!(
            (refs[1].target, refs[1].kind, refs[1].key, refs[1].label),
            (
                11,
                env_bind::KIND_STR,
                &b"device.name"[..],
                &b"mqtt.label"[..]
            )
        );
        assert!(
            tlv_entries(&p).contains(&(13, vec![1])),
            "a plain param packs as before"
        );
        // Not a key; not in a workload image.
        let bad = serde_json::json!({"label": "${provision:Device}"});
        let mut entry = vec![0u8; 256];
        let e =
            build_params_from_schema(&bad, &env_schema(), &mut entry, 0, None, "svc").unwrap_err();
        assert!(e.contains("a key is"), "{e}");
        let (r, _) = with_env_binds(|| {
            build_params_from_schema(&module, &env_schema(), &mut entry, 0, None, "svc")
        });
        assert!(r.unwrap_err().contains("workload image"));
    }

    /// `{provision: <key>, default: <value>}` packs a reference that has a
    /// default, and the default as the param's own entry: a record without
    /// the key keeps it, a record with the key replaces it.
    #[test]
    fn a_provisioned_param_with_a_default_packs_both() {
        let module = serde_json::json!({
            "port": {"provision": "mqtt.port", "default": 1883},
            "label": "${provision:device.name}",
        });
        let p = packed(&module, "mqtt");
        let refs: Vec<_> = provision::refs(&p).map(|r| r.expect("decodes")).collect();
        assert_eq!(refs.len(), 2);
        assert!(refs[0].has_default, "the port has a default");
        assert!(!refs[1].has_default, "the label is required");
        assert!(tlv_entries(&p).contains(&(10, 1883u16.to_le_bytes().to_vec())));
        let resolve = |rec: &[u8]| {
            let rec = provision::Record::decode(rec).unwrap();
            let mut out = vec![0u8; provision::resolved_bound(&p, Some(&rec))];
            let n = provision::resolve(&p, Some(&rec), &mut out).expect("resolves");
            out.truncate(n);
            tlv_entries(&out)
        };
        let without = provision::encode(&[(&b"device.name"[..], &b"s1"[..])]).unwrap();
        assert_eq!(
            resolve(&without),
            vec![(10, 1883u16.to_le_bytes().to_vec()), (11, b"s1".to_vec())]
        );
        let with = provision::encode(&[
            (&b"device.name"[..], &b"s1"[..]),
            (&b"mqtt.port"[..], &b"8883"[..]),
        ])
        .unwrap();
        assert_eq!(
            resolve(&with),
            vec![(10, 8883u16.to_le_bytes().to_vec()), (11, b"s1".to_vec())]
        );
        // Only `provision` and `default`.
        let bad = serde_json::json!({"port": {"provision": "mqtt.port", "required": true}});
        let mut entry = vec![0u8; 256];
        let e =
            build_params_from_schema(&bad, &env_schema(), &mut entry, 0, None, "svc").unwrap_err();
        assert!(e.contains("not `required`"), "{e}");
    }

    /// One record serves two graphs that place the same modules in different
    /// orders: the references name keys, and each module's params resolve
    /// the same wherever it sits.
    #[test]
    fn one_record_serves_two_graphs_with_different_module_orders() {
        let a = serde_json::json!({"label": "${provision:wifi.ssid}"});
        let b = serde_json::json!({"port": "${provision:mqtt.port}", "verbose": 2});
        let graph_1 = [packed(&a, "wifi"), packed(&b, "mqtt")];
        let graph_2 = [packed(&b, "mqtt"), packed(&a, "wifi")];
        let rec = provision::encode(&[
            (&b"mqtt.port"[..], &b"8883"[..]),
            (&b"wifi.ssid"[..], &b"Workshop"[..]),
        ])
        .unwrap();
        let rec = provision::Record::decode(&rec).unwrap();
        let resolve = |p: &[u8]| {
            let mut out = vec![0u8; provision::resolved_bound(p, Some(&rec))];
            let n = provision::resolve(p, Some(&rec), &mut out).expect("resolves");
            out.truncate(n);
            tlv_entries(&out)
        };
        let one: Vec<_> = graph_1.iter().map(|p| resolve(p)).collect();
        let two: Vec<_> = graph_2.iter().map(|p| resolve(p)).collect();
        assert_eq!(one[0], vec![(11, b"Workshop".to_vec())]);
        assert_eq!(
            one[1],
            vec![(10, 8883u16.to_le_bytes().to_vec()), (13, vec![2])]
        );
        assert_eq!((&one[0], &one[1]), (&two[1], &two[0]));
    }

    /// `{env: NAME}` packs an env bind record under the reserved tag, in the
    /// param's place: its tag, kind, flags, name and default, as the kernel
    /// reads them (`abi::contracts::workload::env`).
    #[test]
    fn an_env_binding_packs_a_bind_record_in_a_workload_image() {
        let module = serde_json::json!({
            "port": {"env": "PORT", "default": 8080},
            "label": {"env": "POD_NAME"},
            "body": {"env": "BODY", "required": false},
            "verbose": 1,
        });
        let mut entry = vec![0u8; 1024];
        let (end, binds) = with_env_binds(|| {
            build_params_from_schema(&module, &env_schema(), &mut entry, 0, None, "svc")
        });
        let end = end.expect("env bindings pack in a workload image");
        assert_eq!(entry[end - 2..end], [TLV_END, 0]);
        let entries = tlv_entries(&entry);
        // Each record carries its param's bounds, here the schema's 0..=u32::MAX.
        let bounds = [0, 0, 0, 0, 0xFF, 0xFF, 0xFF, 0xFF];
        let mut port = vec![10, env_bind::KIND_U16, env_bind::FLAG_DEFAULT, 4];
        port.extend_from_slice(&bounds);
        port.extend_from_slice(b"PORT");
        port.extend_from_slice(&8080u16.to_le_bytes());
        let mut label = vec![11, env_bind::KIND_STR, env_bind::FLAG_REQUIRED, 8];
        label.extend_from_slice(&bounds);
        label.extend_from_slice(b"POD_NAME");
        let mut body = vec![12, env_bind::KIND_STR_CHUNKED, 0, 4];
        body.extend_from_slice(&bounds);
        body.extend_from_slice(b"BODY");
        assert_eq!(
            entries,
            vec![
                (env_bind::BIND_TAG, port),
                (env_bind::BIND_TAG, label),
                (env_bind::BIND_TAG, body),
                (13, vec![1]),
            ],
            "each bound param is a record in schema order; the plain one packs as before"
        );
        let names: Vec<(&str, bool)> = binds
            .iter()
            .map(|b| (b.name.as_str(), b.required))
            .collect();
        assert_eq!(
            names,
            [("PORT", false), ("POD_NAME", true), ("BODY", false)]
        );
    }

    /// Outside a workload image nothing is created with an environment: a
    /// binding is refused, naming the param.
    #[test]
    fn an_env_binding_is_refused_outside_a_workload_image() {
        let module = serde_json::json!({ "port": {"env": "PORT"} });
        let mut entry = vec![0u8; 256];
        let err = build_params_from_schema(&module, &env_schema(), &mut entry, 0, None, "svc")
            .expect_err("no environment outside a workload image");
        assert!(
            err.contains("'port'") && err.contains("--emit=workload"),
            "{err}"
        );
    }

    /// A malformed binding is refused where it is written.
    #[test]
    fn a_malformed_env_binding_is_refused() {
        for (v, why) in [
            (
                serde_json::json!({"env": "A", "default": 1, "required": true}),
                "no default",
            ),
            (serde_json::json!({"env": "A=B"}), "no `=`"),
            (
                serde_json::json!({"env": "A", "fallback": 1}),
                "not `fallback`",
            ),
            (
                serde_json::json!({"env": "A", "required": "yes"}),
                "true or false",
            ),
        ] {
            let module = serde_json::json!({ "port": v });
            let mut entry = vec![0u8; 256];
            let (r, _) = with_env_binds(|| {
                build_params_from_schema(&module, &env_schema(), &mut entry, 0, None, "svc")
            });
            let err = r.expect_err(why);
            assert!(err.contains(why), "{err}");
        }
    }

    fn blob_schema() -> ParamSchema {
        let params = vec![SchemaParam {
            tag: 7,
            ptype: ParamType::Blob,
            name: "image".into(),
            default: 0,
            min: 0,
            max: u32::MAX,
            enums: HashMap::new(),
        }];
        let name_map = HashMap::from([("image".to_string(), 0usize)]);
        ParamSchema { params, name_map }
    }

    /// A blob named by its own parameter, from a `${file:}` source, arrives
    /// whole: chunks under its tag, the first led by the total length, and
    /// the bytes after the headers exactly the file's.
    #[test]
    fn a_blob_param_takes_a_file_under_its_own_name() {
        let dir = std::env::temp_dir().join(format!("fluxor-blob-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("image.bin");
        let bytes: Vec<u8> = (0..700u32).map(|i| (i * 7 % 251) as u8).collect();
        std::fs::write(&path, &bytes).unwrap();
        let module = serde_json::json!({ "image": format!("${{file:{}}}", path.display()) });
        let mut entry = vec![0u8; 4096];
        let end = build_params_from_schema(&module, &blob_schema(), &mut entry, 0, None, "isolate")
            .expect("a file-backed blob encodes");
        let _ = std::fs::remove_dir_all(&dir);

        let mut pos = 4; // the TLV header
        let mut carried = Vec::new();
        let mut first = true;
        while pos + 2 <= end && entry[pos] == 7 {
            let length = entry[pos + 1] as usize;
            let mut chunk = &entry[pos + 2..pos + 2 + length];
            if first {
                assert_eq!(u16::from_le_bytes([chunk[0], chunk[1]]), 700);
                chunk = &chunk[2..];
                first = false;
            }
            carried.extend_from_slice(chunk);
            pos += 2 + length;
        }
        assert_eq!(
            carried, bytes,
            "the module is handed the file's bytes, whole"
        );
    }

    /// The bytes a blob param carried, chunks joined and the length header
    /// checked.
    fn carried_blob(entry: &[u8], end: usize, tag: u8) -> Vec<u8> {
        let mut pos = 4; // the TLV header
        let mut carried = Vec::new();
        let mut total = None;
        while pos + 2 <= end && entry[pos] == tag {
            let length = entry[pos + 1] as usize;
            let mut chunk = &entry[pos + 2..pos + 2 + length];
            if total.is_none() {
                total = Some(u16::from_le_bytes([chunk[0], chunk[1]]) as usize);
                chunk = &chunk[2..];
            }
            carried.extend_from_slice(chunk);
            pos += 2 + length;
        }
        assert_eq!(
            total,
            Some(carried.len()),
            "the header states the whole length"
        );
        carried
    }

    /// An inline `{hex: …}` mapping — a data entry's shape, given in place —
    /// is decoded and carried whole, past one chunk; `{bytes: […]}` too.
    #[test]
    fn a_blob_param_takes_an_inline_hex_or_bytes_entry() {
        let bytes: Vec<u8> = (0..600u32).map(|i| (i * 13 % 256) as u8).collect();
        let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
        let module = serde_json::json!({ "image": { "hex": hex } });
        let mut entry = vec![0u8; 4096];
        let end = build_params_from_schema(&module, &blob_schema(), &mut entry, 0, None, "isolate")
            .expect("an inline hex blob encodes");
        assert_eq!(
            carried_blob(&entry, end, 7),
            bytes,
            "decoded, not carried as text"
        );

        let module = serde_json::json!({ "image": { "bytes": [1, 2, 3] } });
        let mut entry = vec![0u8; 256];
        let end = build_params_from_schema(&module, &blob_schema(), &mut entry, 0, None, "isolate")
            .expect("an inline bytes blob encodes");
        assert_eq!(carried_blob(&entry, end, 7), vec![1, 2, 3]);
    }

    /// An inline entry at the module's top level (not under `params:`) is the
    /// blob param's value — not flattened into `image.hex`, which no param
    /// is named.
    #[test]
    fn a_top_level_inline_blob_is_one_value() {
        let module = serde_json::json!({ "name": "m", "image": { "hex": "0a0b0c" } });
        let mut entry = vec![0u8; 256];
        let end = build_params_from_schema(&module, &blob_schema(), &mut entry, 0, None, "isolate")
            .expect("a top-level inline blob encodes");
        assert_eq!(carried_blob(&entry, end, 7), vec![0x0a, 0x0b, 0x0c]);
    }

    /// A bare hex STRING is not a blob: it names a data entry, and a graph
    /// that still carries a program as text fails its build rather than
    /// handing the module characters it would read as bytes.
    #[test]
    fn a_blob_param_refuses_a_bare_hex_string() {
        let module = serde_json::json!({ "image": "0a0b0c" });
        let mut entry = vec![0u8; 256];
        let refused =
            build_params_from_schema(&module, &blob_schema(), &mut entry, 0, None, "isolate");
        assert!(
            refused.is_err(),
            "a hex string for a blob param must not encode"
        );
    }

    /// A blob the entry cannot hold is refused at build, not cut short: a
    /// module handed a prefix has no way to know it.
    #[test]
    fn a_blob_that_does_not_fit_is_refused() {
        let module = serde_json::json!({ "image": [vec![1u8; 600]] });
        let mut entry = vec![0u8; 256];
        let refused =
            build_params_from_schema(&module, &blob_schema(), &mut entry, 0, None, "isolate");
        assert!(refused.is_err(), "a truncated blob must not encode");
    }

    /// Derive the handler byte a `routes:` entry compiles to.
    fn handler_of(route: serde_json::Value) -> Option<u64> {
        let mut kv: HashMap<String, Value> = HashMap::new();
        expand_routes(&[route], &mut kv, None).expect("within route ceiling");
        kv.get("route_0_handler").and_then(|v| v.as_u64())
    }

    /// Each boolean route key selects its handler.
    ///
    /// The ids come from `fluxor_abi::config::route_handler`, which
    /// the serving module compiles against too — so this asserts the mapping
    /// from route KEY to handler, not the numbers themselves. A silent
    /// disagreement about a number would be invisible in a config dump (the
    /// route simply serves the wrong thing), which is why there is one
    /// definition rather than two that are checked against each other.
    #[test]
    fn boolean_route_keys_select_their_handlers() {
        for (route, want) in [
            (
                serde_json::json!({"path": "/ws", "websocket": true}),
                handler_id::WEBSOCKET,
            ),
            (
                serde_json::json!({"path": "/pkg.Svc/", "grpc": true}),
                handler_id::GRPC,
            ),
            (
                serde_json::json!({"path": "/app/", "app": true}),
                handler_id::APP,
            ),
            (
                serde_json::json!({"path": "/sub", "websocket_fanout": true}),
                handler_id::WS_FANOUT_RETAIN,
            ),
            (
                serde_json::json!({"path": "/sub", "websocket_fanout": true, "retain_replay": false}),
                handler_id::WS_FANOUT,
            ),
            (
                serde_json::json!({"path": "/sub", "websocket_fanout": true, "admit": true}),
                handler_id::WS_FANOUT_ADMIT,
            ),
            (
                serde_json::json!({"path": "/p", "proxy": "10.0.0.1:80"}),
                handler_id::PROXY,
            ),
            (
                serde_json::json!({"path": "/t", "body": "hi {{name}}"}),
                handler_id::TEMPLATE,
            ),
            (
                serde_json::json!({"path": "/s", "body": "hi"}),
                handler_id::STATIC,
            ),
        ] {
            assert_eq!(
                handler_of(route.clone()),
                Some(u64::from(want)),
                "route {route} selected the wrong handler"
            );
        }
    }

    /// The websocket fan-out family: retention, session isolation, and
    /// admission are three different routes to three different handlers.
    ///
    /// `admit` is the one with a security consequence. A graph that meant to
    /// gate its upgrade and silently compiled to handler 5 would accept every
    /// connection and never report one on `ws_admit_out` — an unguarded
    /// control socket that looks exactly like a guarded one in a config dump.
    #[test]
    fn websocket_fanout_variants_select_their_handlers() {
        assert_eq!(
            handler_of(serde_json::json!({"path": "/ws", "websocket_fanout": true})),
            Some(5),
            "retention on by default"
        );
        assert_eq!(
            handler_of(serde_json::json!({
                "path": "/ws", "websocket_fanout": true, "retain_replay": false
            })),
            Some(9),
            "no replay across sessions"
        );
        assert_eq!(
            handler_of(serde_json::json!({
                "path": "/ws", "websocket_fanout": true, "admit": true
            })),
            Some(12),
            "the application grants the upgrade"
        );
        // Admission implies session semantics, so it wins over an explicit
        // `retain_replay` either way rather than combining into a fourth id.
        assert_eq!(
            handler_of(serde_json::json!({
                "path": "/ws", "websocket_fanout": true, "admit": true, "retain_replay": true
            })),
            Some(12)
        );
        // And it is opt-in: absent or false leaves the ungated handler.
        assert_eq!(
            handler_of(serde_json::json!({
                "path": "/ws", "websocket_fanout": true, "admit": false
            })),
            Some(5)
        );
    }

    /// What refuses `route`, second in its list.
    fn route_refusal(route: serde_json::Value) -> String {
        let mut kv: HashMap<String, Value> = HashMap::new();
        let first = serde_json::json!({"path": "/", "body": "hi"});
        expand_routes(&[first, route], &mut kv, None).expect_err("refused")
    }

    /// The handler is derived from the boolean keys and never read from the
    /// yaml: a raw number is refused, not dropped, since the route without it
    /// answers `200 OK` with an empty body and reads as a working server.
    #[test]
    fn a_raw_handler_number_is_refused() {
        let e = route_refusal(serde_json::json!({"path": "/app/", "handler": 11}));
        assert!(
            e.contains("routes[1] (/app/): unknown key `handler`"),
            "{e}"
        );
    }

    /// A route key nothing reads is refused with its name, the route it is on
    /// and the keys a route takes, a misspelt one and one of another era
    /// alike; so is a route that is no map.
    #[test]
    fn an_unknown_route_key_is_refused_by_name() {
        for key in ["template", "websockets", "Path", "content-type", ""] {
            let e = route_refusal(serde_json::json!({"path": "/x", "body": "b", key: true}));
            assert!(e.contains(&format!("unknown key `{key}`")), "{e}");
            assert!(e.contains("(/x)"), "{e}");
            for known in ROUTE_KEYS {
                assert!(e.contains(known), "{known} is not offered: {e}");
            }
        }
        assert!(route_refusal(serde_json::json!({"nothing": 1})).contains("(no path)"));
        assert!(route_refusal(serde_json::json!("/x")).contains("routes[1]"));
    }

    /// Every key a route may carry is taken, whatever it is beside.
    #[test]
    fn every_known_route_key_is_taken() {
        for key in ROUTE_KEYS {
            let mut kv: HashMap<String, Value> = HashMap::new();
            let route = serde_json::json!({ *key: "x" });
            assert!(expand_routes(&[route], &mut kv, None).is_ok(), "{key}");
        }
    }

    /// A route with none of the boolean keys is a static body route.
    #[test]
    fn a_plain_route_is_static() {
        assert_eq!(
            handler_of(serde_json::json!({"path": "/", "body": "hi"})),
            Some(0)
        );
    }

    /// A list where a string param is expected packs as one string, its
    /// elements joined with the list separator, and splits back in place
    /// as a module splits it. A chunked string's list is reassembled from
    /// its chunks first, as its handler appends them.
    #[test]
    fn a_list_on_a_string_param_joins_and_splits_back() {
        let peers = ["10.0.0.1:4433", "10.0.0.2:4433", "peer-c.example:4433"];
        let entry = packed(&serde_json::json!({ "label": peers, "body": peers }), "svc");
        let entries = tlv_entries(&entry);
        let label: Vec<u8> = entries
            .iter()
            .filter(|(t, _)| *t == 11)
            .flat_map(|(_, v)| v.clone())
            .collect();
        let body: Vec<u8> = entries
            .iter()
            .filter(|(t, _)| *t == 12)
            .flat_map(|(_, v)| v.clone())
            .collect();
        for joined in [&label, &body] {
            let items: Vec<&[u8]> = fluxor_contracts::params_tlv::list_items(joined).collect();
            let want: Vec<&[u8]> = peers.iter().map(|p| p.as_bytes()).collect();
            assert_eq!(items, want);
        }
        assert_eq!(
            entries.iter().filter(|(t, _)| *t == 11).count(),
            1,
            "one entry, not one per element"
        );
        let empty = packed(&serde_json::json!({ "label": [] }), "svc");
        assert!(
            tlv_entries(&empty).iter().all(|(t, _)| *t != 11),
            "an empty list is the empty string, which packs nothing"
        );
    }

    #[test]
    fn a_list_element_carrying_the_separator_or_past_the_bound_is_refused() {
        let pack = |module: Value| {
            let mut entry = vec![0u8; 1024];
            build_instance_params(&module, &env_schema(), &mut entry, 0, None, "svc", "svc")
        };
        let e = pack(serde_json::json!({ "label": ["a", "b\u{1f}c"] })).unwrap_err();
        assert!(
            e.contains("'label'") && e.contains("element 1") && e.contains("0x1f"),
            "{e}"
        );
        let e = pack(serde_json::json!({ "label": ["a", 7] })).unwrap_err();
        assert!(e.contains("holds strings"), "{e}");
        let bounded = ParamSchema::from_params(vec![SchemaParam {
            tag: 1,
            ptype: ParamType::StrChunked,
            name: "peers".into(),
            default: 0,
            min: 0,
            max: 8,
            enums: HashMap::new(),
        }]);
        let mut entry = vec![0u8; 256];
        build_params_from_schema(
            &serde_json::json!({ "peers": ["abc", "defg"] }),
            &bounded,
            &mut entry,
            0,
            None,
            "m",
        )
        .expect("8 bytes joined, at the bound");
        let e = build_params_from_schema(
            &serde_json::json!({ "peers": ["abc", "defgh"] }),
            &bounded,
            &mut entry,
            0,
            None,
            "m",
        )
        .unwrap_err();
        assert!(
            e.contains("joins to 9 bytes") && e.contains("at most 8"),
            "{e}"
        );
    }

    /// A byte array stays the param's raw bytes, never a list.
    #[test]
    fn a_byte_array_on_a_string_param_is_its_bytes() {
        let entry = packed(&serde_json::json!({ "body": [0, 1, 31, 255] }), "svc");
        assert_eq!(
            tlv_entries(&entry)
                .into_iter()
                .find(|(t, _)| *t == 12)
                .map(|(_, v)| v),
            Some(vec![0, 1, 31, 255])
        );
    }
}

#[cfg(test)]
mod requires_when_resolution {
    use super::*;
    use crate::manifest::{Manifest, ManifestParam, ManifestParamType};

    /// A schema shaped like tls's: `clock_policy` enum, `require = 0` default.
    fn clock_schema() -> ParamSchema {
        let m = Manifest {
            params: vec![ManifestParam {
                tag: 12,
                name: "clock_policy".into(),
                ptype: ManifestParamType::Enum,
                default_num: 0,
                default_str: "require".into(),
                enum_values: vec![("require".into(), 0), ("unchecked".into(), 1)],
                range: None,
                required: false,
            }],
            ..Manifest::default()
        };
        ParamSchema::from_manifest(&m)
    }

    fn yaml(s: &str) -> Value {
        serde_yaml::from_str(s).expect("yaml")
    }

    fn one_of(m: &Value, s: &ParamSchema, p: &str, w: &[&str]) -> Option<bool> {
        let w: Vec<String> = w.iter().map(|x| x.to_string()).collect();
        param_is_one_of(m, s, p, &w)
    }

    #[test]
    fn unset_resolves_to_the_schema_default() {
        let s = clock_schema();
        let m = yaml("type: tls\n");
        assert_eq!(effective_param_value(&m, &s, "clock_policy"), Some(0));
        assert_eq!(one_of(&m, &s, "clock_policy", &["require"]), Some(true));
        assert_eq!(one_of(&m, &s, "clock_policy", &["unchecked"]), Some(false));
        assert_eq!(
            one_of(&m, &s, "clock_policy", &["unchecked", "require"]),
            Some(true)
        );
    }

    #[test]
    fn set_by_name_number_or_under_params_resolves_alike() {
        let s = clock_schema();
        for m in [
            yaml("type: tls\nclock_policy: unchecked\n"),
            yaml("type: tls\nparams:\n  clock_policy: unchecked\n"),
            yaml("type: tls\nclock_policy: 1\n"),
        ] {
            assert_eq!(one_of(&m, &s, "clock_policy", &["unchecked"]), Some(true));
            assert_eq!(one_of(&m, &s, "clock_policy", &["0"]), Some(false));
        }
    }

    #[test]
    fn undeclared_parameter_or_value_is_none() {
        let s = clock_schema();
        let m = yaml("type: tls\n");
        assert_eq!(one_of(&m, &s, "no_such", &["require"]), None);
        assert_eq!(one_of(&m, &s, "clock_policy", &["sometimes"]), None);
        assert_eq!(
            one_of(&m, &s, "clock_policy", &["require", "sometimes"]),
            None
        );
    }
}

#[cfg(test)]
mod resolve_u32_forms {
    use super::*;

    fn param() -> SchemaParam {
        SchemaParam {
            tag: 0,
            ptype: ParamType::U32,
            name: String::from("dst_ip"),
            default: 0,
            min: 0,
            max: u32::MAX,
            enums: HashMap::new(),
        }
    }

    /// A hex literal is a number, not a name to hash.
    #[test]
    fn hex_is_parsed_not_hashed() {
        let v = serde_json::json!("0xC0A8010A");
        assert_eq!(resolve_u32(&v, &param()), 0xC0A8_010A);
    }

    /// Dotted quad and decimal remain the readable forms.
    #[test]
    fn dotted_quad_and_decimal_agree() {
        let p = param();
        let a = resolve_u32(&serde_json::json!("192.168.1.10"), &p);
        let b = resolve_u32(&serde_json::json!("3232235786"), &p);
        let c = resolve_u32(&serde_json::json!(3232235786u64), &p);
        assert_eq!(a, 0xC0A8_010A);
        assert_eq!(a, b);
        assert_eq!(a, c);
    }
}
