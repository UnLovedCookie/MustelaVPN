//! Builds AWS-LC's libssl with prefixed symbol names, for Proton Stealth's
//! Chrome-shaped TLS (see `src/control_http/chrome_tls.rs`).
//!
//! `aws-lc-sys` builds AWS-LC's libcrypto with every symbol prefixed by its
//! version (`aws_lc_0_48_0_...`), but its own libssl (feature "ssl") keeps
//! OpenSSL's names: `SSL_new`, `SSL_CTX_new` and the rest, which could collide
//! with any other libssl in the process. So this compiles libssl from the same
//! AWS-LC sources itself, with a prefix header that names libssl's public
//! functions too, so every symbol it defines carries the prefix and nothing
//! can bind to it by accident. It links against `aws-lc-sys`'s libcrypto, and
//! the build fails if any unprefixed C symbol is left.
//!
//! OpenVPN 3 (CMake builds it) uses the same AWS-LC: when CMake sets
//! `MUSTELA_AWSLC_FLAGS`, this writes a compiler response file there with the
//! include directories and the prefix, so the whole service has one TLS library.
use std::{env, fs, path::{Path, PathBuf}, process::Command};

/// Links OpenVPN 3 into the core's own tests, for the ignored one in `auto/openvpn_speed.rs`.
/// The file is the one CMake writes for the service (see service/build.rs).
fn link_openvpn3_test() {
    println!("cargo::rustc-check-cfg=cfg(openvpn3)");
    println!("cargo:rerun-if-env-changed=MUSTELA_OPENVPN3_TEST_LINK");
    let Ok(file) = env::var("MUSTELA_OPENVPN3_TEST_LINK") else { return };
    for argument in fs::read_to_string(&file).unwrap_or_else(|error| panic!("{file}: {error}")).lines().map(str::trim).filter(|line| !line.is_empty()) {
        println!("cargo:rustc-link-arg={argument}");
    }
    println!("cargo:rustc-cfg=openvpn3");
}

pub fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-env-changed=MUSTELA_AWSLC_FLAGS");
    link_openvpn3_test();
    // aws-lc-sys (links = "aws_lc_<version>") exports its headers' directory.
    let (key, include) = env::vars().find(|(key, _)| key.starts_with("DEP_AWS_LC_") && key.ends_with("_INCLUDE"))
        .expect("aws-lc-sys exported no include directory");
    println!("cargo:rerun-if-env-changed={key}");
    let prefix = key.trim_start_matches("DEP_").trim_end_matches("_INCLUDE").to_ascii_lowercase();
    println!("cargo:rustc-env=MUSTELA_AWS_LC_PREFIX={prefix}_");
    let include = PathBuf::from(include);
    let version = prefix.trim_start_matches("aws_lc_").replace('_', ".");
    let source = aws_lc_source(&version);
    let ssl = source.join("ssl");
    println!("cargo:rerun-if-changed={}", ssl.display());

    // The prefix header: aws-lc-sys's libcrypto names, plus libssl's.
    let out = PathBuf::from(env::var("OUT_DIR").unwrap());
    let prefixed = out.join("prefix-include");
    fs::create_dir_all(prefixed.join("openssl")).unwrap();
    let crypto_header = fs::read_to_string(include.join("openssl/boringssl_prefix_symbols.h"))
        .expect("aws-lc-sys has no prefix header");
    let names = ssl_symbols(&source.join("include/openssl"));
    let extra: String = names.iter().map(|name| format!("#define {name} BORINGSSL_ADD_PREFIX(BORINGSSL_PREFIX, {name})\n")).collect();
    let end = crypto_header.rfind("#endif").expect("unexpected prefix header");
    fs::write(prefixed.join("openssl/boringssl_prefix_symbols.h"),
        format!("{}// libssl, added by Mustela VPN's build.rs\n{extra}\n{}", &crypto_header[..end], &crypto_header[end..])).unwrap();

    let mut cpp = Vec::new();
    let mut c = Vec::new();
    for entry in fs::read_dir(&ssl).unwrap() {
        let path = entry.unwrap().path();
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        if name.contains("test") { continue; }
        match path.extension().and_then(|e| e.to_str()) {
            Some("cc") => cpp.push(path),
            Some("c") => c.push(path),
            _ => {}
        }
    }
    cpp.sort();
    c.sort();
    let msvc = env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc");
    let windows = env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows");
    let configure = |build: &mut cc::Build| {
        build.include(&prefixed).include(&include).include(source.join("include"))
            .define("BORINGSSL_IMPLEMENTATION", None).define("BORINGSSL_PREFIX", prefix.as_str())
            .warnings(false);
        // windows.h's wincrypt.h otherwise defines X509_NAME and friends.
        if windows { build.define("WIN32_LEAN_AND_MEAN", None).define("NOMINMAX", None); }
        if msvc { build.define("_HAS_EXCEPTIONS", "0"); }
    };
    let mut build = cc::Build::new();
    configure(&mut build);
    build.cpp(true).std("c++17").files(&cpp);
    if !msvc { build.flag("-fno-exceptions").flag("-fno-rtti"); }
    build.compile("mustela_awslc_ssl");
    let mut build = cc::Build::new();
    configure(&mut build);
    build.std("c11").files(&c).compile("mustela_awslc_ssl_c");

    if let Some(file) = env::var_os("MUSTELA_AWSLC_FLAGS") {
        let (dir, define) = if msvc { ("/I", "/D") } else { ("-isystem ", "-D") };
        fs::write(file, format!("{dir}\"{}\" {dir}\"{}\" {define}BORINGSSL_PREFIX={prefix}\n",
            prefixed.display(), include.display())).unwrap();
    }
    for library in ["mustela_awslc_ssl", "mustela_awslc_ssl_c"] {
        let archive = out.join(if msvc { format!("{library}.lib") } else { format!("lib{library}.a") });
        let left = unprefixed(&archive, &prefix);
        assert!(left.is_empty(), "AWS-LC libssl still defines unprefixed symbols: {left:?}");
    }
}

/// AWS-LC's source tree inside the aws-lc-sys package: in Cargo's registry
/// when it is there, otherwise wherever `cargo metadata` says the package is.
fn aws_lc_source(version: &str) -> PathBuf {
    let home = env::var_os("CARGO_HOME").map(PathBuf::from)
        .or_else(|| env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" }).map(|home| PathBuf::from(home).join(".cargo")));
    let registry = home.map(|home| home.join("registry").join("src"));
    let found = registry.and_then(|registry| fs::read_dir(registry).ok()).into_iter().flatten().flatten()
        .map(|index| index.path().join(format!("aws-lc-sys-{version}")).join("aws-lc"))
        .find(|source| source.join("ssl").is_dir());
    if let Some(source) = found { return source; }
    // `--offline` would need every dev-dependency downloaded, which a plain
    // build doesn't do; this path is only for vendored or git sources.
    let cargo = env::var("CARGO").unwrap_or_else(|_| "cargo".into());
    let manifest = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap()).join("Cargo.toml");
    let output = Command::new(cargo).args(["metadata", "--format-version", "1", "--manifest-path"])
        .arg(&manifest).output().expect("could not run cargo metadata");
    assert!(output.status.success(), "cargo metadata failed: {}", String::from_utf8_lossy(&output.stderr));
    let metadata: serde_json::Value = serde_json::from_slice(&output.stdout).expect("invalid cargo metadata");
    let package = metadata["packages"].as_array().unwrap().iter()
        .find(|package| package["name"] == "aws-lc-sys" && package["version"] == version).expect("aws-lc-sys is not a dependency");
    let source = Path::new(package["manifest_path"].as_str().unwrap()).parent().unwrap().join("aws-lc");
    assert!(source.join("ssl").is_dir(), "no AWS-LC sources at {}", source.display());
    source
}

/// libssl's public C functions: every name declared `OPENSSL_EXPORT` in the
/// headers libssl implements, and the PEM session helpers a macro declares.
fn ssl_symbols(headers: &Path) -> Vec<String> {
    let mut names = std::collections::BTreeSet::new();
    for header in ["ssl.h", "dtls1.h", "ssl3.h", "tls1.h"] {
        let Ok(text) = fs::read_to_string(headers.join(header)) else { continue };
        // `STACK_OF(X) *f(` would otherwise stop at STACK_OF's own '('.
        let text = strip_stack_of(&text);
        // Declarations can span lines: take each OPENSSL_EXPORT up to its
        // first '(' and keep the last identifier before it.
        for piece in text.split("OPENSSL_EXPORT").skip(1) {
            let Some(paren) = piece.find('(') else { continue };
            let head = &piece[..paren];
            if head.contains(';') || head.contains('{') { continue; }
            // A function returning a function pointer is declared as
            // `int (*NAME(args))(...)`: its name follows the '*'.
            let name = if let Some(rest) = piece[paren + 1..].trim_start().strip_prefix('*') {
                rest.trim_start().chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '_').collect::<String>()
            } else {
                let tail: Vec<char> = head.trim_end().chars().rev().take_while(|c| c.is_ascii_alphanumeric() || *c == '_').collect();
                tail.into_iter().rev().collect()
            };
            if is_symbol(&name) { names.insert(name); }
        }
    }
    for name in ["PEM_read_SSL_SESSION", "PEM_read_bio_SSL_SESSION", "PEM_write_SSL_SESSION", "PEM_write_bio_SSL_SESSION"] {
        names.insert(name.to_owned());
    }
    names.into_iter().collect()
}

fn strip_stack_of(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find("STACK_OF(") {
        out.push_str(&rest[..at]);
        out.push_str("STACK ");
        rest = rest[at..].split_once(')').map_or("", |(_, after)| after);
    }
    out.push_str(rest);
    out
}

/// A name libssl exports: not a C keyword or type left over from parsing.
fn is_symbol(name: &str) -> bool {
    const NOT: [&str; 20] = ["int", "void", "char", "unsigned", "signed", "long", "short", "const", "struct", "enum",
        "size_t", "uint8_t", "uint16_t", "uint32_t", "uint64_t", "int64_t", "bool", "double", "float", "OPENSSL_INLINE"];
    name.chars().next().is_some_and(|c| c.is_ascii_alphabetic() || c == '_') && !NOT.contains(&name)
}

/// The C symbols `archive` defines without `prefix`. C++ ones live in the
/// `bssl` namespace; header `inline` helpers (stack accessors, ERR_GET_LIB)
/// are weak COMDAT copies, which never override OpenSSL's, so neither counts.
fn unprefixed(archive: &Path, prefix: &str) -> Vec<String> {
    use object::{Object, ObjectComdat, ObjectSymbol};
    let data = fs::read(archive).unwrap_or_else(|error| panic!("{}: {error}", archive.display()));
    let archive = object::read::archive::ArchiveFile::parse(&*data).expect("not an archive");
    let mut names = Vec::new();
    for member in archive.members() {
        let member = member.expect("unreadable archive member");
        let bytes = member.data(&*data).expect("unreadable archive member");
        let Ok(file) = object::File::parse(bytes) else { continue };
        let shared: std::collections::HashSet<_> = file.comdats().map(|comdat| comdat.symbol()).collect();
        for symbol in file.symbols() {
            if !symbol.is_definition() || !symbol.is_global() || symbol.is_weak() || shared.contains(&symbol.index()) { continue; }
            let Ok(name) = symbol.name() else { continue };
            let name = name.strip_prefix('_').filter(|_| file.format() == object::BinaryFormat::Coff && name.starts_with("_SSL")).unwrap_or(name);
            // MSVC C++ names start with '?', Itanium ones with "_Z".
            if name.starts_with(prefix) || name.starts_with("_Z") || name.starts_with('?') || name.starts_with('.') || name.starts_with("__") { continue; }
            names.push(name.to_owned());
        }
    }
    names
}
