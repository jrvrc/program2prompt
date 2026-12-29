use std::collections::BTreeSet;

/// Stable import categories emitted in `graph.json`, `plan.json`, and prompts.
pub const IMPORT_CATEGORIES: &[&str] = &[
    "filesystem",
    "io",
    "process",
    "network",
    "memory",
    "strings",
    "env",
    "crypto",
    "signals",
    "concurrency",
    "runtime",
    "other",
];

/// Normalize common import-name decorations without changing ordinary names.
///
/// Handles leading Windows import-pointer prefixes (`__imp_`, `_imp__`),
/// ``@plt` suffixes, ELF symbol versions (`foo@GLIBC_2.2.5`), and MSVC stdcall
/// decorations (`_CreateFileA@28`).
pub fn normalize_import_name(name: &str) -> &str {
    let mut normalized = name.trim();
    if let Some(rest) = normalized.strip_prefix("__imp_") {
        normalized = rest;
    } else if let Some(rest) = normalized.strip_prefix("_imp__") {
        normalized = rest;
    }
    if let Some((base, suffix)) = normalized.split_once('@') {
        if !suffix.is_empty() && suffix.chars().all(|ch| ch.is_ascii_digit()) {
            normalized = base.strip_prefix('_').unwrap_or(base);
        } else {
            normalized = base;
        }
    }
    normalized
}

/// Classify an imported symbol deterministically using exact names and tight
/// prefixes. Unknown symbols fall back to `other`.
pub fn classify_import(name: &str) -> &'static str {
    let normalized = normalize_import_name(name).to_ascii_lowercase();
    let mut pending = vec![normalized];
    let mut seen = BTreeSet::new();
    while let Some(candidate) = pending.pop() {
        if !seen.insert(candidate.clone()) {
            continue;
        }
        if let Some(category) = classify_base(&candidate) {
            return category;
        }
        // glibc exposes getdelim as __getdelim in link tables; keep the
        // normalized capability classification identical to the base name.
        if candidate == "__getdelim" {
            return "io";
        }
        if let Some(rest) = candidate
            .strip_prefix("__isoc99_")
            .or_else(|| candidate.strip_prefix("__isoc23_"))
        {
            pending.push(rest.to_string());
        }
        if let Some(inner) = candidate
            .strip_prefix("__")
            .and_then(|rest| rest.strip_suffix("_chk"))
        {
            pending.push(inner.to_string());
        }
        if let Some(inner) = candidate.strip_suffix("_unlocked") {
            pending.push(inner.to_string());
        }
    }
    "other"
}

fn classify_base(base: &str) -> Option<&'static str> {
    if FILESYSTEM_EXACT.contains(&base) || FILESYSTEM_PREFIXES.iter().any(|p| base.starts_with(p)) {
        return Some("filesystem");
    }
    if IO_EXACT.contains(&base) || IO_PREFIXES.iter().any(|p| base.starts_with(p)) {
        return Some("io");
    }
    if PROCESS_EXACT.contains(&base) || PROCESS_PREFIXES.iter().any(|p| base.starts_with(p)) {
        return Some("process");
    }
    if NETWORK_EXACT.contains(&base) || NETWORK_PREFIXES.iter().any(|p| base.starts_with(p)) {
        return Some("network");
    }
    if MEMORY_EXACT.contains(&base) || MEMORY_PREFIXES.iter().any(|p| base.starts_with(p)) {
        return Some("memory");
    }
    if STRINGS_EXACT.contains(&base) || STRINGS_PREFIXES.iter().any(|p| base.starts_with(p)) {
        return Some("strings");
    }
    if ENV_EXACT.contains(&base) || ENV_PREFIXES.iter().any(|p| base.starts_with(p)) {
        return Some("env");
    }
    if CRYPTO_EXACT.contains(&base) || CRYPTO_PREFIXES.iter().any(|p| base.starts_with(p)) {
        return Some("crypto");
    }
    if SIGNALS_EXACT.contains(&base) || SIGNALS_PREFIXES.iter().any(|p| base.starts_with(p)) {
        return Some("signals");
    }
    if CONCURRENCY_EXACT.contains(&base) || CONCURRENCY_PREFIXES.iter().any(|p| base.starts_with(p))
    {
        return Some("concurrency");
    }
    if RUNTIME_EXACT.contains(&base) || RUNTIME_PREFIXES.iter().any(|p| base.starts_with(p)) {
        return Some("runtime");
    }
    None
}

const FILESYSTEM_EXACT: &[&str] = &[
    "access",
    "chdir",
    "chmod",
    "chown",
    "chroot",
    "close",
    "closedir",
    "creat",
    "dirfd",
    "dup",
    "dup2",
    "dup3",
    "faccessat",
    "fchdir",
    "fchmod",
    "fchown",
    "fchownat",
    "fcntl",
    "fdopendir",
    "flock",
    "fstat",
    "fstatfs",
    "fstatat",
    "fsync",
    "fdatasync",
    "ftruncate",
    "getcwd",
    "lchown",
    "link",
    "linkat",
    "lseek",
    "lseek64",
    "lstat",
    "mkdir",
    "mkdirat",
    "mkfifo",
    "mknod",
    "mknodat",
    "open",
    "openat",
    "opendir",
    "readdir",
    "readlink",
    "readlinkat",
    "realpath",
    "remove",
    "rename",
    "renameat",
    "rmdir",
    "scandir",
    "stat",
    "statfs",
    "statx",
    "symlink",
    "symlinkat",
    "sync",
    "syncfs",
    "truncate",
    "umask",
    "unlink",
    "unlinkat",
    "utimensat",
    "utime",
    "utimes",
    "createfilea",
    "createfilew",
    "createfile2",
    "deletefilea",
    "deletefilew",
    "movefilea",
    "movefilew",
    "copyfilea",
    "copyfilew",
    "createdirectorya",
    "createdirectoryw",
    "removedirectorya",
    "removedirectoryw",
    "getfileattributesa",
    "getfileattributesw",
    "setfileattributesa",
    "setfileattributesw",
    "findfirstfilea",
    "findfirstfilew",
    "findnextfilea",
    "findnextfilew",
    "findclose",
    "getfullpathnamea",
    "getfullpathnamew",
    "getcurrentdirectorya",
    "getcurrentdirectoryw",
    "setcurrentdirectorya",
    "setcurrentdirectoryw",
    "gettemppatha",
    "gettemppathw",
    "gettempfilenamea",
    "gettempfilenamew",
];

const FILESYSTEM_PREFIXES: &[&str] = &["__fxstat", "__lxstat", "__open_2", "__xstat"];

const IO_EXACT: &[&str] = &[
    "__fpending",
    "__overflow",
    "clearerr",
    "feof",
    "ferror",
    "fflush",
    "fclose",
    "fgetc",
    "fgetpos",
    "fgets",
    "fileno",
    "fopen",
    "fprintf",
    "fputc",
    "fputs",
    "fread",
    "freopen",
    "fscanf",
    "fseek",
    "fsetpos",
    "ftell",
    "fwrite",
    "getc",
    "getchar",
    "getdelim",
    "getline",
    "gets",
    "isatty",
    "perror",
    "pipe",
    "pipe2",
    "pread",
    "printf",
    "putc",
    "putchar",
    "puts",
    "pwrite",
    "read",
    "readv",
    "rewind",
    "scanf",
    "snprintf",
    "splice",
    "sprintf",
    "sscanf",
    "tcgetattr",
    "tcsetattr",
    "ttyname",
    "ungetc",
    "vfprintf",
    "vprintf",
    "vsnprintf",
    "vsprintf",
    "write",
    "writev",
    "readfile",
    "writefile",
    "flushfilebuffers",
    "setfilepointer",
    "setfilepointerex",
    "getfilesize",
    "getfilesizeex",
];

const IO_PREFIXES: &[&str] = &[];

const PROCESS_EXACT: &[&str] = &[
    "_exit",
    "abort",
    "daemon",
    "execle",
    "execl",
    "execlp",
    "execv",
    "execve",
    "execvp",
    "execvpe",
    "exit",
    "fork",
    "getegid",
    "geteuid",
    "getgid",
    "getpid",
    "getppid",
    "getuid",
    "pclose",
    "popen",
    "posix_spawn",
    "posix_spawnp",
    "prctl",
    "setegid",
    "seteuid",
    "setgid",
    "setsid",
    "setuid",
    "system",
    "vfork",
    "wait",
    "wait3",
    "wait4",
    "waitpid",
    "createprocessa",
    "createprocessw",
    "exitprocess",
    "terminateprocess",
    "getcurrentprocess",
    "getcurrentprocessid",
];

const PROCESS_PREFIXES: &[&str] = &["posix_spawn"];

const NETWORK_EXACT: &[&str] = &[
    "accept",
    "accept4",
    "bind",
    "connect",
    "freeaddrinfo",
    "getaddrinfo",
    "gethostbyaddr",
    "gethostbyname",
    "getnameinfo",
    "getsockname",
    "getsockopt",
    "htonl",
    "htons",
    "inet_ntop",
    "inet_pton",
    "listen",
    "ntohl",
    "ntohs",
    "recv",
    "recvfrom",
    "recvmsg",
    "send",
    "sendmsg",
    "sendto",
    "setsockopt",
    "shutdown",
    "socket",
    "socketpair",
];

const NETWORK_PREFIXES: &[&str] = &["inet_", "wsa"];

const MEMORY_EXACT: &[&str] = &[
    "alloca",
    "aligned_alloc",
    "bzero",
    "brk",
    "calloc",
    "explicit_bzero",
    "free",
    "getpagesize",
    "madvise",
    "malloc",
    "memalign",
    "memchr",
    "memcmp",
    "memcpy",
    "memmove",
    "mempcpy",
    "memrchr",
    "memset",
    "mincore",
    "mlock",
    "mmap",
    "mmap64",
    "mprotect",
    "mremap",
    "munlock",
    "munmap",
    "posix_memalign",
    "pvalloc",
    "realloc",
    "reallocarray",
    "sbrk",
    "valloc",
    "globalalloc",
    "globalfree",
    "heapalloc",
    "heapfree",
    "heaprealloc",
    "localalloc",
    "localfree",
    "virtualalloc",
    "virtualfree",
    "virtualprotect",
];

const MEMORY_PREFIXES: &[&str] = &["malloc_"];

const STRINGS_EXACT: &[&str] = &[
    "atof",
    "atoi",
    "atol",
    "atoll",
    "basename",
    "c32rtomb",
    "dirname",
    "fnmatch",
    "isalnum",
    "isalpha",
    "isblank",
    "iscntrl",
    "isdigit",
    "isgraph",
    "islower",
    "isprint",
    "ispunct",
    "isspace",
    "isupper",
    "iswalnum",
    "iswprint",
    "iswspace",
    "isxdigit",
    "mbrtoc32",
    "mbrtowc",
    "mbsinit",
    "mbsrtowcs",
    "rawmemchr",
    "re_compile_pattern",
    "re_match",
    "re_search",
    "re_set_syntax",
    "regcomp",
    "regexec",
    "regfree",
    "stpcpy",
    "stpncpy",
    "strcasecmp",
    "strcasestr",
    "strcat",
    "strchr",
    "strchrnul",
    "strcmp",
    "strcoll",
    "strcpy",
    "strcspn",
    "strdup",
    "strerror",
    "strerror_r",
    "strlen",
    "strncasecmp",
    "strncat",
    "strncmp",
    "strncpy",
    "strndup",
    "strnlen",
    "strpbrk",
    "strrchr",
    "strsignal",
    "strspn",
    "strstr",
    "strtod",
    "strtof",
    "strtoimax",
    "strtok",
    "strtok_r",
    "strtol",
    "strtold",
    "strtoll",
    "strtoul",
    "strtoull",
    "strtoumax",
    "strxfrm",
    "tolower",
    "toupper",
    "towlower",
    "towupper",
    "wcrtomb",
    "wcscat",
    "wcschr",
    "wcscmp",
    "wcscpy",
    "wcslen",
    "wcsncmp",
    "wcsncpy",
    "wcsrchr",
    "wcsstr",
    "wctob",
    "wctomb",
];

const STRINGS_PREFIXES: &[&str] = &["pcre2_"];

const ENV_EXACT: &[&str] = &[
    "bindtextdomain",
    "clearenv",
    "dcgettext",
    "dgettext",
    "getenv",
    "getopt",
    "getopt_long",
    "getopt_long_only",
    "gettext",
    "nl_langinfo",
    "ngettext",
    "putenv",
    "secure_getenv",
    "setenv",
    "setlocale",
    "textdomain",
    "tzset",
    "unsetenv",
    "expandenvironmentstringsa",
    "expandenvironmentstringsw",
    "getenvironmentvariablea",
    "getenvironmentvariablew",
    "setenvironmentvariablea",
    "setenvironmentvariablew",
];

const ENV_PREFIXES: &[&str] = &[];

const CRYPTO_EXACT: &[&str] = &[
    "arc4random",
    "arc4random_buf",
    "arc4random_uniform",
    "crypt",
    "crypt_r",
    "getentropy",
    "getrandom",
    "rand_bytes",
    "random",
    "srand",
    "bcryptgenrandom",
    "cryptgenrandom",
];

const CRYPTO_PREFIXES: &[&str] = &[
    "aes_", "evp_", "hmac_", "md5_", "sha1_", "sha256_", "sha512_",
];

const SIGNALS_EXACT: &[&str] = &[
    "alarm",
    "getitimer",
    "kill",
    "pause",
    "psignal",
    "raise",
    "setitimer",
    "sigaction",
    "sigaddset",
    "sigaltstack",
    "sigdelset",
    "sigemptyset",
    "sigfillset",
    "sigismember",
    "siglongjmp",
    "signal",
    "sigpause",
    "sigpending",
    "sigprocmask",
    "sigsetjmp",
    "sigsuspend",
    "sigtimedwait",
    "sigwait",
    "sigwaitinfo",
];

const SIGNALS_PREFIXES: &[&str] = &[];

const CONCURRENCY_EXACT: &[&str] = &[
    "call_once",
    "createthread",
    "createeventa",
    "createeventw",
    "createmutexa",
    "createmutexw",
    "createsemaphorea",
    "createsemaphorew",
    "deletecriticalsection",
    "entercriticalsection",
    "exitthread",
    "initializeconditionvariable",
    "initializecriticalsection",
    "interlockedcompareexchange",
    "interlockeddecrement",
    "interlockedexchange",
    "interlockedincrement",
    "leavecriticalsection",
    "openmutexa",
    "openmutexw",
    "releasemutex",
    "releasesemaphore",
    "resetevent",
    "setevent",
    "waitforsingleobject",
    "waitformultipleobjects",
    "wakeconditionvariable",
    "wakeallconditionvariable",
];

const CONCURRENCY_PREFIXES: &[&str] = &[
    "cnd_",
    "futex",
    "interlocked",
    "mtx_",
    "pthread_",
    "sched_",
    "sem_",
    "thrd_",
    "tss_",
];

const RUNTIME_EXACT: &[&str] = &[
    "__assert_fail",
    "__cxa_atexit",
    "__cxa_finalize",
    "__errno_location",
    "__gmon_start__",
    "__libc_start_main",
    "__stack_chk_fail",
    "__tls_get_addr",
    "atexit",
    "bsearch",
    "dladdr",
    "dlclose",
    "dlerror",
    "dlinfo",
    "dlopen",
    "dlsym",
    "dlvsym",
    "dl_iterate_phdr",
    "err",
    "error",
    "error_at_line",
    "freelibrary",
    "getmodulehandlea",
    "getmodulehandlew",
    "getprocaddress",
    "loadlibrarya",
    "loadlibraryw",
    "qsort",
    "sysconf",
    "uname",
    "warn",
];

const RUNTIME_PREFIXES: &[&str] = &[
    "__cxa_",
    "__ctype_",
    "__gmon_",
    "__gxx_",
    "__libc_",
    "__stack_chk_",
    "__tls_",
    "_dl_",
    "_itm_",
    "_unwind_",
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn representative_imports_cover_every_category() {
        for (name, expected) in [
            ("fopen", "io"),
            ("openat", "filesystem"),
            ("fork", "process"),
            ("socket", "network"),
            ("memcpy", "memory"),
            ("strlen", "strings"),
            ("getenv", "env"),
            ("getrandom", "crypto"),
            ("sigaction", "signals"),
            ("pthread_create", "concurrency"),
            ("__libc_start_main", "runtime"),
            ("CreateFileW", "filesystem"),
            ("HeapAlloc", "memory"),
            ("WSASocketW", "network"),
            ("wsastartup", "network"),
            ("CreateThread", "concurrency"),
        ] {
            assert_eq!(classify_import(name), expected, "import {name}");
        }
    }

    #[test]
    fn versioned_and_decorated_names_are_normalized() {
        assert_eq!(normalize_import_name("printf@GLIBC_2.2.5"), "printf");
        assert_eq!(normalize_import_name("memcpy@@GLIBC_2.14"), "memcpy");
        assert_eq!(normalize_import_name("__imp_CreateFileW"), "CreateFileW");
        assert_eq!(normalize_import_name("_CreateFileA@28"), "CreateFileA");

        assert_eq!(classify_import("printf@GLIBC_2.2.5"), "io");
        assert_eq!(classify_import("__fprintf_chk@GLIBC_2.3.4"), "io");
        assert_eq!(classify_import("__isoc23_strtoimax@GLIBC_2.38"), "strings");
        assert_eq!(classify_import("__memcpy_chk@@GLIBC_2.3.4"), "memory");
        assert_eq!(classify_import("pthread_create@GLIBC_2.34"), "concurrency");
        assert_eq!(classify_import("_ITM_deregisterTMCloneTable"), "runtime");
        assert_eq!(classify_import("fread_unlocked"), "io");
        assert_eq!(classify_import("__getdelim"), "io");
        assert_eq!(classify_import("getdelim"), "io");
    }

    #[test]
    fn loose_substrings_and_unknown_names_stay_other() {
        for name in [
            "openoffice_helper",
            "sendmail_relay",
            "island_parser",
            "close_lookup",
            "structure_init",
            "memory_lane",
            "pthreadish",
            "signal_processing_custom",
            "mystery_symbol",
            "vendor_api_v2",
        ] {
            assert_eq!(classify_import(name), "other", "import {name}");
        }
    }

    #[test]
    fn all_categories_are_known_and_unique() {
        let unique: BTreeSet<&str> = IMPORT_CATEGORIES.iter().copied().collect();
        assert_eq!(unique.len(), IMPORT_CATEGORIES.len());
        for name in ["printf", "open", "mystery_symbol"] {
            assert!(IMPORT_CATEGORIES.contains(&classify_import(name)));
        }
    }
}
