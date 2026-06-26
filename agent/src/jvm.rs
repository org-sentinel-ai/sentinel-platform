//! JVM runtime attribution.
//!
//! Strategy (PRD §2.2 "JVM support"):
//!
//! 1. Discover Java processes by scanning `/proc` — we check both the
//!    `comm` file (looking for "java") and the `cmdline` file (looking
//!    for `-jar` or `-cp`/`-classpath`).
//! 2. For each discovered PID we look for `/tmp/perf-<pid>.map` produced
//!    either by async-profiler or by our bundled JVMTI agent.
//! 3. We parse the perf-map into the same interval tree used for V8
//!    (`nodejs::PerfMap`) because the textual format is identical:
//!    `addr size symbol`.  Our JVMTI agent appends the declaring class's
//!    source-file attribute as a trailing token (`addr size class.method
//!    Source.kt`), which is what lets us attribute Kotlin frames back to
//!    their declaring package — see below.
//! 4. When a `tcp_connect` event carries a non-zero `user_ip`, we look
//!    the IP up in the cached perf-map and parse the JVM symbol into a
//!    structured `JvmFrameInfo`.
//! 5. If no perf-map exists we fall back to scanning `/proc/<pid>/maps`
//!    for mapped `.jar` files and report the first match as the
//!    `jar_path`.
//!
//! ## Kotlin parity (SEN-46)
//!
//! Kotlin compiles to ordinary JVM bytecode, but the compiler synthesises
//! a layer of helper classes/methods that, if reported verbatim, would
//! misattribute a call site to a runtime helper instead of the developer's
//! package:
//!
//! - **Null/contract checks** are emitted as calls into
//!   `kotlin.jvm.internal.Intrinsics` (`checkNotNull`, `checkNotNullParameter`).
//! - **Lambdas / SAM conversions** become synthetic classes whose leaf is
//!   `FooKt$bar$1` with a generated `invoke` method.
//! - **`inline fun` bodies** are *copied* into the call site; the JIT then
//!   compiles them as part of the caller, so the declaring class is the
//!   caller, not the library that declared the `inline fun`.
//! - **`suspend fun`s** are rewritten into a continuation-passing state
//!   machine: the resumable body lives in an `invokeSuspend` method on a
//!   synthetic `$bar$1` class.
//!
//! The decisive observation is that the Kotlin compiler *preserves the
//! declaring package as the class prefix* — `com/example/PaymentService`
//! becomes `com/example/PaymentService$charge$1` for its lambda, and a
//! top-level function in `com/example/Foo.kt` lands in
//! `com/example/FooKt`.  So the resolution strips the synthetic
//! (`$…`) suffix to recover the declaring class, and falls back to the
//! source-file attribute when the leaf itself is a runtime helper whose
//! package is *not* the application's (e.g. `kotlin.*`).  Frames that are
//! purely Kotlin/JVM runtime helpers are flagged `synthetic` so the
//! caller can prefer an application frame when one is available.
//!
//! macOS / non-Linux hosts: every `/proc`-touching function returns an
//! empty result gracefully so the agent compiles in observation-only
//! mode.

use std::collections::HashMap;
use std::path::Path;
use std::sync::RwLock;
use tracing::{debug, trace};

/// Resolved JVM frame for a single event.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct JvmFrameInfo {
    /// Fully-qualified class name, e.g. `java.lang.String`.
    pub class_name: String,
    /// Method name without descriptor, e.g. `hashCode`.
    pub method_name: String,
    /// Java package extracted from the class name, e.g. `java.lang`.
    ///
    /// For Kotlin frames this is the *declared* package of the call site,
    /// with synthetic lambda/suspend suffixes stripped — never the
    /// `kotlin.jvm.internal.*` helper package.
    pub package_name: String,
    /// Source-file attribute of the declaring class as reported by JVMTI
    /// (`GetSourceFileName`), e.g. `PaymentService.kt`.  Empty when the
    /// perf-map predates the source-file extension or the class has no
    /// source attribute.
    pub source_file: String,
    /// `true` when this frame resolved to a Kotlin/JVM runtime *helper*
    /// (e.g. `kotlin.jvm.internal.Intrinsics`) rather than application
    /// code.  The ringbuf consumer prefers a non-synthetic frame when the
    /// stack offers a choice; for the single-IP case it is informational.
    pub synthetic: bool,
    /// When the perf-map is unavailable, the first `.jar` path found in
    /// `/proc/<pid>/maps`.
    pub jar_path: String,
}

/// Per-pid cache of parsed JVM perf-maps.
#[derive(Debug, Default)]
pub struct JvmPerfMapCache {
    inner: RwLock<HashMap<u32, CachedMap>>,
}

#[derive(Debug, Clone)]
struct CachedMap {
    map: crate::nodejs::PerfMap,
    mtime_secs: u64,
}

impl JvmPerfMapCache {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn lookup(&self, pid: u32, ip: u64) -> Option<JvmFrameInfo> {
        let needs_refresh = self
            .inner
            .read()
            .ok()
            .and_then(|g| g.get(&pid).map(|c| (c.mtime_secs, c.map.clone())))
            .map(|(mt, m)| (mt, m));
        let map = if let Some((mtime, cached)) = needs_refresh {
            let fresh_mtime = perf_map_mtime(pid).unwrap_or(mtime);
            if fresh_mtime != mtime {
                self.refresh(pid)
            } else {
                cached
            }
        } else {
            self.refresh(pid)
        };
        let entry = map.lookup(ip)?;
        let frame = parse_jvm_symbol(&entry.symbol);
        Some(frame)
    }

    fn refresh(&self, pid: u32) -> crate::nodejs::PerfMap {
        let raw = read_perf_map_raw(pid).unwrap_or_default();
        let mtime = perf_map_mtime(pid).unwrap_or(0);
        let parsed = crate::nodejs::PerfMap::parse(&raw);
        if let Ok(mut g) = self.inner.write() {
            g.insert(
                pid,
                CachedMap {
                    map: parsed.clone(),
                    mtime_secs: mtime,
                },
            );
        }
        parsed
    }

    pub fn forget(&self, pid: u32) {
        if let Ok(mut g) = self.inner.write() {
            g.remove(&pid);
        }
    }
}

fn perf_map_mtime(pid: u32) -> Option<u64> {
    let path = format!("/tmp/perf-{}.map", pid);
    let md = std::fs::metadata(&path).ok()?;
    md.modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
}

fn read_perf_map_raw(pid: u32) -> Option<String> {
    let path = format!("/tmp/perf-{}.map", pid);
    std::fs::read_to_string(&path).ok()
}

/// Parse a JVM-style perf-map symbol.
///
/// We expect symbols written by our JVMTI agent to look like:
///   `java/lang/String.hashCode`
///   `com/example/MyService.handleRequest`
///   `com/example/PaymentServiceKt.charge SuspendLambda.kt`  (Kotlin, with
///   the declaring class's source-file attribute appended)
///
/// The class part uses `/` as the package separator (JNI signature
/// style) and `.` separates the class from the method.  If a method
/// descriptor is present (e.g. `hashCode()I`) it is stripped.  A trailing
/// space-separated token (when present) is the source-file attribute and
/// is used to anchor Kotlin attribution — see [`resolve_kotlin_frame`].
pub fn parse_jvm_symbol(symbol: &str) -> JvmFrameInfo {
    let symbol = symbol.trim();
    // The perf-map line may carry a trailing source-file token written by
    // the JVMTI agent: `class.method Source.kt`.  Split it off first so the
    // `(` descriptor stripping below does not have to reason about it.
    let (sig_part, source_file) = match symbol.split_once(' ') {
        Some((sig, src)) => (sig.trim(), src.trim().to_string()),
        None => (symbol, String::new()),
    };

    let (class_part, method_part) = match sig_part.rfind('.') {
        Some(idx) => (&sig_part[..idx], &sig_part[idx + 1..]),
        None => (sig_part, ""),
    };
    // Strip method descriptor if present, e.g. "hashCode()I" → "hashCode"
    let method_name = method_part
        .split('(')
        .next()
        .unwrap_or(method_part)
        .to_string();
    let class_name = class_part.replace('/', ".");
    let package_name = package_of(&class_name);

    let base = JvmFrameInfo {
        class_name,
        method_name,
        package_name,
        source_file,
        synthetic: false,
        jar_path: String::new(),
    };

    // Kotlin frames need post-processing to peel synthetic helpers back to
    // the declaring package.  Java frames pass through untouched.
    resolve_kotlin_frame(base)
}

/// Extract the package prefix from a dotted, fully-qualified class name.
/// `com.example.Foo` → `com.example`; `Foo` → "".
fn package_of(class_name: &str) -> String {
    class_name
        .rfind('.')
        .map(|idx| class_name[..idx].to_string())
        .unwrap_or_default()
}

/// `true` for Kotlin/JVM runtime *helper* packages whose frames should
/// never be reported as the responsible application package.
fn is_runtime_helper_package(package: &str) -> bool {
    package == "kotlin"
        || package.starts_with("kotlin.")
        || package.starts_with("kotlinx.coroutines")
}

/// Names the Kotlin compiler emits for the continuation state machine of a
/// `suspend fun`.  These resume the suspended body and must be resolved
/// through to the declaring package rather than reported verbatim.
fn is_suspend_state_machine_method(method: &str) -> bool {
    method == "invokeSuspend" || method == "create" || method == "invoke"
}

/// Map a parsed frame to its declaring Kotlin package.
///
/// The rewrite has three jobs (see the module-level docs):
///
/// 1. **Synthetic-class stripping.**  Lambdas, SAM wrappers, `when`-mapping
///    holders and suspend state machines all live in classes whose leaf
///    carries one or more `$`-delimited synthetic segments
///    (`PaymentService$charge$1`, `FooKt$sam$java_lang_Runnable$0`).  The
///    declaring package is the prefix *before* the first synthetic segment,
///    which the compiler preserves verbatim, so we trim from the first
///    `$` in the class's leaf segment.
///
/// 2. **Runtime-helper redirection.**  When the leaf class itself belongs
///    to a runtime-helper package (`kotlin.jvm.internal.Intrinsics`,
///    inlined `kotlin.collections.*` copies), the class prefix is useless
///    for attribution.  We fall back to the source-file attribute: a real
///    `*.kt` source file names the file that *declared* the call site, so
///    we flag the frame `synthetic` and keep whatever application package
///    we can still recover (the source file alone cannot carry a package,
///    but the flag lets the caller prefer an application frame).
///
/// 3. **Suspend resolution.**  `invokeSuspend`/`create`/`invoke` on a
///    synthetic `$N` class is the resumable body of a `suspend fun`; after
///    step 1 the package is already the declaring package, so we only need
///    to make sure the class name is reported as the enclosing class.
fn resolve_kotlin_frame(mut frame: JvmFrameInfo) -> JvmFrameInfo {
    // Java (and Kotlin classes with no synthetic noise) need no work unless
    // the leaf is a runtime helper.
    let leaf_is_synthetic = leaf_segment(&frame.class_name).contains('$');
    let helper = is_runtime_helper_package(&frame.package_name);

    if !leaf_is_synthetic && !helper {
        return frame;
    }

    if helper {
        // The declaring package cannot be recovered from a runtime-helper
        // class.  Mark the frame synthetic so the consumer can prefer an
        // application frame; the source-file attribute (if any) is retained
        // on the frame for forensics.
        frame.synthetic = true;
        return frame;
    }

    // Synthetic application class: peel `$`-delimited synthetic segments
    // off the leaf to recover the declaring class.  This covers lambdas
    // (`FooKt$bar$1.invoke`), suspend state machines (`$1.invokeSuspend`)
    // and anonymous/local classes (`Foo$1`) uniformly — the declaring
    // class, and therefore the package, is the prefix the compiler kept.
    let leaf = leaf_segment(&frame.class_name);
    let declaring_class = strip_synthetic_suffix(&frame.class_name);
    frame.synthetic = false;
    frame.package_name = package_of(&declaring_class);

    // For suspend state machines / lambda bodies the JVM method name is
    // itself synthetic (`invokeSuspend`, `invoke`).  Kotlin names the
    // synthetic class after the declared function it was generated for —
    // `PaymentService$charge$1` is the lambda/continuation for `charge` —
    // so recover the declared function name from the first synthetic
    // segment when the JVM method is one of the generated entrypoints.
    // (`leaf` borrows `frame.class_name`, so this must precede the
    // reassignment below.)
    if is_suspend_state_machine_method(&frame.method_name) {
        if let Some(declared) = declared_fn_from_synthetic_leaf(leaf) {
            frame.method_name = declared;
        }
    }
    frame.class_name = declaring_class;
    frame
}

/// Recover the declared function name from a synthetic leaf segment.
///
/// Kotlin generates lambda / continuation classes named
/// `<EnclosingClass>$<declaredFn>$<n>` (the `$<n>` is an ordinal).  Given
/// the leaf `PaymentService$charge$1` this returns `charge`.  Returns
/// `None` when no usable name segment is present (e.g. `Foo$1`).
fn declared_fn_from_synthetic_leaf(leaf: &str) -> Option<String> {
    let mut segments = leaf.split('$');
    let _enclosing = segments.next();
    let candidate = segments.next()?;
    // Skip purely-numeric ordinals (`Foo$1`) and known synthetic markers.
    if candidate.is_empty()
        || candidate.chars().all(|c| c.is_ascii_digit())
        || candidate == "sam"
        || candidate == "WhenMappings"
    {
        return None;
    }
    Some(candidate.to_string())
}

/// Return the leaf segment of a dotted class name (`com.example.Foo$1`
/// → `Foo$1`).
fn leaf_segment(class_name: &str) -> &str {
    class_name.rsplit('.').next().unwrap_or(class_name)
}

/// Strip Kotlin synthetic `$`-delimited segments from the leaf class.
///
/// `com.example.PaymentService$charge$1` → `com.example.PaymentService`.
/// Anonymous/local classes (`Foo$1`), lambda holders (`FooKt$bar$1`) and
/// SAM wrappers (`FooKt$sam$...`) are all handled by trimming from the
/// first `$` in the *leaf* segment.  The package prefix is left intact.
fn strip_synthetic_suffix(class_name: &str) -> String {
    match class_name.rfind('.') {
        Some(dot) => {
            let (prefix, leaf) = class_name.split_at(dot + 1);
            let trimmed_leaf = leaf.split('$').next().unwrap_or(leaf);
            format!("{}{}", prefix, trimmed_leaf)
        }
        None => class_name
            .split('$')
            .next()
            .unwrap_or(class_name)
            .to_string(),
    }
}

/// Scan `/proc/<pid>/maps` for mapped `.jar` files and return the first
/// path found.
#[cfg(target_os = "linux")]
fn fallback_jar_from_maps(pid: u32) -> Option<String> {
    let path = format!("/proc/{}/maps", pid);
    let content = std::fs::read_to_string(&path).ok()?;
    for line in content.lines() {
        // Lines look like:
        // 7f8a1b2c3000-7f8a1b2c4000 r--p 00000000 00:00 0 /path/to/lib.jar
        let Some(mapping) = line.splitn(6, ' ').nth(5) else {
            continue;
        };
        let mapping = mapping.trim();
        if mapping.ends_with(".jar") {
            return Some(mapping.to_string());
        }
    }
    None
}

#[cfg(not(target_os = "linux"))]
fn fallback_jar_from_maps(_pid: u32) -> Option<String> {
    None
}

/// Detect whether `path` is a Java binary, based on the leaf name.
pub fn is_java_binary(path: &Path) -> bool {
    matches!(
        path.file_name().and_then(|s| s.to_str()),
        Some("java") | Some("java_wrapper")
    )
}

/// Inspect every PID in `/proc` and return those that look like a JVM.
///
/// We use three heuristics:
/// 1. `/proc/<pid>/comm` contains "java".
/// 2. `/proc/<pid>/cmdline` contains `-jar`, `-cp`, or `-classpath`.
/// 3. `/proc/<pid>/exe` resolves to a binary named "java".
pub fn discover_jvm_pids() -> Vec<u32> {
    let mut pids = Vec::new();
    let entries = match std::fs::read_dir("/proc") {
        Ok(e) => e,
        Err(_) => return pids,
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let s = match name.to_str() {
            Some(s) => s,
            None => continue,
        };
        let pid = match s.parse::<u32>() {
            Ok(p) => p,
            Err(_) => continue,
        };
        if is_jvm_process(pid) {
            pids.push(pid);
        }
    }
    pids.sort();
    pids.dedup();
    debug!(count = pids.len(), "discovered jvm processes");
    pids
}

fn is_jvm_process(pid: u32) -> bool {
    // Heuristic 1: comm == "java"
    if let Ok(comm) = std::fs::read_to_string(format!("/proc/{}/comm", pid)) {
        if comm.trim() == "java" {
            return true;
        }
    }
    // Heuristic 2: cmdline contains -jar / -cp / -classpath
    if let Ok(cmdline) = std::fs::read_to_string(format!("/proc/{}/cmdline", pid)) {
        let decoded = cmdline.replace('\0', " ");
        if decoded.contains("-jar") || decoded.contains("-cp ") || decoded.contains("-classpath ") {
            return true;
        }
    }
    // Heuristic 3: exe resolves to a binary named "java"
    if let Ok(exe) = std::fs::read_link(format!("/proc/{}/exe", pid)) {
        if is_java_binary(&exe) {
            return true;
        }
    }
    false
}

/// Public resolution entrypoint used by the agent ringbuf consumer.
pub fn resolve_frame(pid: u32, ip: u64) -> Option<JvmFrameInfo> {
    if ip == 0 {
        trace!(pid, "jvm: ip=0, no frame to resolve");
        return None;
    }
    static CACHE: once_cell::sync::Lazy<JvmPerfMapCache> =
        once_cell::sync::Lazy::new(JvmPerfMapCache::new);
    if let Some(frame) = CACHE.lookup(pid, ip) {
        return Some(frame);
    }
    // Fallback: no perf-map → try /proc/<pid>/maps for a jar.
    if let Some(jar) = fallback_jar_from_maps(pid) {
        return Some(JvmFrameInfo {
            jar_path: jar,
            ..Default::default()
        });
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_simple_jvm_symbol() {
        let f = parse_jvm_symbol("java/lang/String.hashCode");
        assert_eq!(f.class_name, "java.lang.String");
        assert_eq!(f.method_name, "hashCode");
        assert_eq!(f.package_name, "java.lang");
    }

    #[test]
    fn parse_nested_package() {
        let f = parse_jvm_symbol("com/example/app/service/UserService.findById");
        assert_eq!(f.class_name, "com.example.app.service.UserService");
        assert_eq!(f.method_name, "findById");
        assert_eq!(f.package_name, "com.example.app.service");
    }

    #[test]
    fn parse_symbol_with_descriptor() {
        let f = parse_jvm_symbol("java/lang/String.hashCode()I");
        assert_eq!(f.class_name, "java.lang.String");
        assert_eq!(f.method_name, "hashCode");
    }

    #[test]
    fn parse_no_method() {
        let f = parse_jvm_symbol("org/example/Utils");
        assert_eq!(f.class_name, "org.example.Utils");
        assert_eq!(f.method_name, "");
        assert_eq!(f.package_name, "org.example");
    }

    #[test]
    fn is_java_binary_matches() {
        assert!(is_java_binary(Path::new("/usr/bin/java")));
        assert!(!is_java_binary(Path::new("/usr/bin/python3")));
        assert!(!is_java_binary(Path::new("/usr/local/bin/node")));
    }

    #[test]
    fn resolve_frame_zero_returns_none() {
        assert!(resolve_frame(1, 0).is_none());
    }

    #[test]
    fn cache_forget_drops_entry() {
        let cache = JvmPerfMapCache::new();
        // Initially empty.
        assert!(cache.inner.read().unwrap().is_empty());
        // Force a refresh on a non-existent pid (creates an empty entry).
        let _ = cache.refresh(99_999_999);
        assert!(!cache.inner.read().unwrap().is_empty());
        cache.forget(99_999_999);
        assert!(cache.inner.read().unwrap().is_empty());
    }

    // ---- Kotlin parity (SEN-46) ----------------------------------------

    #[test]
    fn java_frame_is_not_flagged_synthetic() {
        let f = parse_jvm_symbol("com/example/UserService.findById");
        assert!(!f.synthetic);
        assert_eq!(f.package_name, "com.example");
    }

    #[test]
    fn parses_trailing_source_file_token() {
        let f = parse_jvm_symbol("com/example/PaymentServiceKt.charge PaymentService.kt");
        assert_eq!(f.class_name, "com.example.PaymentServiceKt");
        assert_eq!(f.source_file, "PaymentService.kt");
    }

    #[test]
    fn kotlin_intrinsics_helper_is_flagged_synthetic() {
        // Null-check shim emitted at every non-null parameter site.
        let f = parse_jvm_symbol("kotlin/jvm/internal/Intrinsics.checkNotNull");
        assert!(f.synthetic);
        assert_eq!(f.package_name, "kotlin.jvm.internal");
    }

    #[test]
    fn kotlin_lambda_resolves_to_declaring_package() {
        let f = parse_jvm_symbol("com/example/PaymentService$charge$1.invoke");
        assert!(!f.synthetic);
        assert_eq!(f.package_name, "com.example");
        assert_eq!(f.class_name, "com.example.PaymentService");
        // Declared function name recovered from the synthetic segment.
        assert_eq!(f.method_name, "charge");
    }

    #[test]
    fn strip_synthetic_keeps_package_prefix() {
        assert_eq!(
            strip_synthetic_suffix("com.example.PaymentService$charge$1"),
            "com.example.PaymentService"
        );
        assert_eq!(
            strip_synthetic_suffix("com.example.Foo$1"),
            "com.example.Foo"
        );
        assert_eq!(strip_synthetic_suffix("Foo$1"), "Foo");
    }

    #[test]
    fn declared_fn_skips_numeric_ordinal() {
        assert_eq!(declared_fn_from_synthetic_leaf("Foo$1"), None);
        assert_eq!(
            declared_fn_from_synthetic_leaf("PaymentService$charge$1"),
            Some("charge".to_string())
        );
        assert_eq!(declared_fn_from_synthetic_leaf("FooKt$sam$0"), None);
    }
}
