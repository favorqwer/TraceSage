"""POSIX/Linux 操作系统语义本体唯一真源。

全系统所有模块（extraction / rules / adjudication / refinement）共享本文件中的：
1. POSIX/FHS 路径与目录语义前缀；
2. Linux 常见系统程序功能分类词表（基集派生子集，杜绝多处重复维护）；
3. 系统调用动作分类集合；
4. 通用文件变更、共享库、进程实例 ID 提取等基础谓词。
"""
from __future__ import annotations

from functools import lru_cache
import os
import re
from typing import Any, Mapping

# ==== 1. POSIX / FHS 路径与目录语义常量 ====

SENSITIVE_AUTH_PATHS: frozenset[str] = frozenset({
    "/etc/shadow", "/etc/passwd", "/etc/sudoers", "/etc/group", "/etc/gshadow",
    "/etc/subuid", "/etc/subgid", "/etc/security/opasswd",
    "/etc/pam.d/common-auth", "/etc/pam.d/sshd",
})

AUTH_OR_CONFIG: frozenset[str] = SENSITIVE_AUTH_PATHS | frozenset({
    "/etc/nshadow", "/etc/shadow+", "/etc/passwd+",
})

AUTH_MARKERS: tuple[str, ...] = (
    "/etc/passwd", "/etc/shadow", "/etc/gshadow", "/etc/group", "/etc/sudoers",
    "authorized_keys", "/.ssh/", "/etc/ssh/", "id_rsa", "id_ed25519",
)

PERSISTENCE_PREFIXES: tuple[str, ...] = (
    "/etc/systemd/system/", "/lib/systemd/system/", "/etc/init.d/",
    "/etc/cron", "/var/spool/cron", "/etc/rc.local",
)

PERSIST_MARKERS: tuple[str, ...] = (
    "/etc/cron", "/var/spool/cron", "/etc/systemd/system/", "/lib/systemd/system/",
    "/etc/init.d/", "/etc/rc", "/etc/profile", ".bashrc", ".bash_profile", ".profile",
    "/etc/ld.so.preload",
)

TEMP_PREFIXES: tuple[str, ...] = ("/tmp/", "/var/tmp/", "/dev/shm/", "/run/shm/")

HIGH_PRIORITY_DIR_PREFIXES: tuple[str, ...] = (
    "/tmp", "/var/tmp", "/dev/shm", "/run/shm",
    "/srv", "/var/www", "/home", "/root", "/opt",
    "/etc/ssh", "/etc/cron", "/var/spool/cron",
    "/etc/systemd/system", "/lib/systemd/system", "/etc/init.d", "/etc/sudoers.d",
)

WEB_APP_USER_PREFIXES: tuple[str, ...] = ("/var/www/", "/srv/", "/opt/", "/home/", "/root/")
WEB_APP_DIR_MARKERS: tuple[str, ...] = ("/webapps/", "/htdocs/", "/public_html/", "/wwwroot/")

SYS_BIN_PREFIXES: tuple[str, ...] = (
    "/usr/bin/", "/usr/sbin/", "/bin/", "/sbin/", "/usr/lib/", "/lib/", "/lib64/",
)
PASSIVE_STARTUP_CFG_PREFIXES: tuple[str, ...] = (
    "/etc/ld.so.", "/etc/localtime", "/etc/nsswitch.conf",
)
DEV_PROC_PREFIXES: tuple[str, ...] = ("/dev/", "/proc/", "/sys/")
STATELESS_DEV_PREFIXES: tuple[str, ...] = (
    "/dev/null", "/dev/zero", "/dev/urandom", "/dev/random", "/dev/full", "/dev/tty", "/dev/pts/",
)

BROADCAST_BUS_HUBS: frozenset[str] = frozenset({
    "/run/dbus/system_bus_socket", "/var/run/dbus/system_bus_socket",
    "/run/systemd/journal/socket", "/var/run/systemd/journal/socket",
    "/run/systemd/journal/stdout", "/var/run/systemd/journal/stdout",
    "/run/systemd/journal/dev-log", "/var/run/systemd/journal/dev-log",
})

STATELESS_HUBS: frozenset[str] = BROADCAST_BUS_HUBS | frozenset({
    "/dev/null", "/dev/zero", "/dev/urandom", "/dev/random", "/dev/full",
})

CGROUP_KERNEL_PREFIXES: tuple[str, ...] = (
    "/sys/fs/cgroup/", "/sys/devices/", "/sys/kernel/", "/proc/sys/",
)

LOGIN_MACHINERY_PREFIXES: tuple[str, ...] = (
    "/etc/update-motd.d", "/usr/lib/update-notifier", "/usr/lib/ubuntu-release-upgrader",
    "/snap/snapd-desktop-integration", "/etc/profile.d", "/etc/default", "/var/run/motd",
)

PSEUDO_PREFIXES: tuple[str, ...] = ("/sys/", "/proc/", "pipe:", "memfd:", "tmpfile:", "socket:", "unix:", "anon:")

SYS_STATIC_DOC_PREFIXES: tuple[str, ...] = (
    "/usr/share/doc/", "/usr/share/man/", "/usr/share/locale/", "/usr/share/info/",
    "/usr/share/icons/", "/usr/share/themes/", "/usr/share/mime/", "/usr/share/zoneinfo/",
    "/usr/share/terminfo/", "/usr/include/", "/usr/lib/locale/", "/etc/bash_completion.d/",
    "/etc/fonts/", "/usr/share/fonts/",
)

SHLIB_STRICT_RE = re.compile(r"\.so(?:\.\d+)*$")
SHLIB_OR_PYC_RE = re.compile(r"(\.so(?:\.\d+)*$|\.pyc$)")

SYS_CACHE_CATALOG_MARKERS: tuple[str, ...] = (
    "/var/cache/man/", "/var/cache/apparmor/", "/var/cache/dnf/", "/var/cache/yum/", "/var/cache/apk/",
    "/var/lib/swcatalog/", "/var/lib/app-info/", "/var/lib/apt/lists/",
)
PKG_CATALOG_SINKS: tuple[str, ...] = (
    "/var/lib/apt/lists/", "/var/lib/swcatalog/", "/var/lib/app-info/", "/var/cache/apparmor/",
)
PKG_INTERNAL_SUFFIXES: tuple[str, ...] = (".dpkg-new", ".dpkg-tmp", ".triggers")
PKG_DEBRIS_SINKS: tuple[str, ...] = (
    PKG_INTERNAL_SUFFIXES
    + ("/var/cache/apt/", "/var/lib/dpkg/")
    + SYS_STATIC_DOC_PREFIXES
    + SYS_CACHE_CATALOG_MARKERS
)
PKG_MANAGER_PATH_TOKENS: tuple[str, ...] = (
    "/usr/lib/apt/", "/usr/bin/apt", "/usr/bin/dpkg", "/snap/",
    "unattended-upgrade", "update-alternatives", "apt-config", "update-motd",
)
BG_PKG_DAEMON_TOKENS: tuple[str, ...] = (
    "unattended-upgrade", "update-alternatives", "apt-config", "update-motd",
)
SHELL_EXEC_PATHS: frozenset[str] = frozenset({
    "/bin/sh", "/bin/bash", "/usr/bin/sh", "/usr/bin/bash", "/bin/dash",
})
USER_XDG_CACHE_MARKERS: tuple[str, ...] = ("/.cache/", "/cache2/entries/")
BROWSER_XDG_CACHE_MARKERS: tuple[str, ...] = USER_XDG_CACHE_MARKERS + SYS_CACHE_CATALOG_MARKERS

LOG_RUN_CACHE_PREFIXES: tuple[str, ...] = (
    "/var/log/", "/var/cache/", "/var/lib/apt/", "/var/lib/dpkg/", "/run/", "/var/run/",
)

NON_CARRIER_PREFIXES: tuple[str, ...] = ("unix:", "pipe:", "/dev/", "/proc/", "/sys/")


# ==== 2. 通用操作系统程序功能词表（基集派生子集） ====

SHELL_BINS: frozenset[str] = frozenset({
    "sh", "bash", "dash", "zsh", "ash", "ksh", "csh",
    "python", "python2", "python2.7", "python3", "perl", "ruby",
    "php", "php-fpm", "node", "lua", "awk",
})

# 阶段 5 进程树 2 跳级联扩张允许的交互/脚本/提权解释器（由 SHELL_BINS 派生）
CASCADE_SHELL_BINS: frozenset[str] = (
    SHELL_BINS - frozenset({"python2.7", "csh", "lua", "awk"})
) | frozenset({"sudo", "su", "nohup", "setsid"})

NET_CLI_BINS: frozenset[str] = frozenset({
    "curl", "wget", "ssh", "scp", "sftp", "ftp", "nc", "ncat", "netcat", "telnet",
    "dig", "nslookup", "host", "ping", "nmap", "rsync", "git", "socat",
})

NET_SRV_BINS: frozenset[str] = frozenset({
    "nginx", "apache2", "httpd", "java", "tomcat", "mysqld", "mariadbd", "postgres",
    "redis-server", "mongod", "vsftpd", "proftpd", "sshd", "smbd", "named", "haproxy",
})

OS_INFRA_DAEMONS: frozenset[str] = frozenset({
    "systemd-journald", "systemd-udevd", "systemd-logind", "systemd-resolved",
    "systemd-timesyncd", "systemd-networkd", "systemd-xdg-autostart-generator",
    "dbus-daemon", "rsyslogd", "polkitd", "logrotate", "snapd", "pulseaudio",
    "apparmor_parser", "update-motd-updates-available", "release-upgrade-motd",
    "apt-check", "apt-config", "mandb", "ldconfig", "ldconfig.real",
    "unattended-upgrade", "update-alternatives", "dpkg-query", "dpkg-maintscript-helper",
})

# 阶段 5 因果级联中禁止作为扩散源的系统监督、登录横幅与包管理维护程序（由 OS_INFRA_DAEMONS 派生）
NON_PROPAGATING_BINS: frozenset[str] = OS_INFRA_DAEMONS | frozenset({
    "systemd", "init", "systemd-tmpfiles", "snap", "desktop-launch",
    "run-parts", "lesspipe", "update-motd-fsck-at-reboot",
    "apt-key", "dpkg-divert", "deb-systemd-helper",
})

INFRA_DAEMON_PATHS: frozenset[str] = frozenset({
    "/lib/systemd/systemd", "/usr/lib/systemd/systemd", "/sbin/init",
    "/lib/systemd/systemd-journald", "/usr/lib/systemd/systemd-journald",
    "/lib/systemd/systemd-logind", "/usr/lib/systemd/systemd-logind",
    "/lib/systemd/systemd-resolved", "/usr/lib/systemd/systemd-resolved",
    "/lib/systemd/systemd-udevd", "/usr/lib/systemd/systemd-udevd",
    "/lib/systemd/systemd-timesyncd", "/usr/lib/systemd/systemd-timesyncd",
    "/lib/systemd/systemd-networkd", "/usr/lib/systemd/systemd-networkd",
    "/usr/bin/dbus-daemon",
})

PKG_UNPACK_BINS: frozenset[str] = frozenset({
    "dpkg", "dpkg-deb", "dpkg-split", "dpkg-preconfigure", "mandb",
    "ldconfig", "ldconfig.real", "apt-extracttemplates", "update-alternatives",
    "rpm", "dnf", "yum", "apk", "zypper", "pacman",
})

PKG_DEBRIS_MANAGERS: frozenset[str] = PKG_UNPACK_BINS | frozenset({
    "apt-check", "apt-config", "unattended-upgrade",
})

PKG_ADMIN_ALL: frozenset[str] = (
    OS_INFRA_DAEMONS
    | PKG_UNPACK_BINS
    | frozenset({"systemd", "cron", "crond", "run-parts", "apt", "apt-get", "apt-cache"})
)

DATA_IMPACT_BINS: frozenset[str] = frozenset({"openssl", "shred", "dd", "tar", "gzip", "zip"})


# ==== 3. 系统调用分类唯一真源 ====

PURE_META_PROBE_SYSCALLS: frozenset[str] = frozenset({
    "ioctl", "stat", "lstat", "fstat", "access", "faccessat", "readlink",
})
DIR_ENUM_SYSCALLS: frozenset[str] = frozenset({"getdents", "getdents64"})
PROBE_SYSCALLS: frozenset[str] = PURE_META_PROBE_SYSCALLS | DIR_ENUM_SYSCALLS

MUTATION_SYSCALLS: frozenset[str] = frozenset({
    "write", "writev", "pwrite", "pwrite64", "creat", "create", "truncate", "ftruncate",
    "rename", "renameat", "renameat2", "unlink", "unlinkat", "rmdir",
    "chmod", "fchmod", "fchmodat", "chown", "fchown", "lchown",
    "link", "symlink", "symlinkat", "mkdir",
})
EXEC_SPAWN_SYSCALLS: frozenset[str] = frozenset({"execve", "execveat", "clone", "fork", "vfork"})
READ_OPEN_SYSCALLS: frozenset[str] = frozenset({
    "read", "readv", "pread", "pread64",
    "open", "openat", "openat2", "close", "close_range", "mmap",
})


# ==== 4. 通用基础谓词唯一真源 ====

@lru_cache(maxsize=65536)
def _base_bin_str(raw: str) -> str:
    p = raw.strip()
    if not p:
        return ""
    if " " in p:
        p = p.split(" ", 1)[0]
    b = os.path.basename(p).lower()
    if b.startswith("php-fpm"):
        return "php-fpm"
    if b.startswith("python3"):
        return "python3"
    if b.startswith("python2"):
        return "python2"
    return b


def base_bin(path: str) -> str:
    """提取可执行程序基名，并归一化常见解释器版本号后缀。"""
    if not path:
        return ""
    return _base_bin_str(path if type(path) is str else str(path))


_MOUNT_VIEW_PREFIX = "/run/systemd/unit-root"


def normalize_mount_view_path(path: str) -> str:
    """剥离 Linux systemd 挂载命名空间视图前缀（/run/systemd/unit-root），还原真实 POSIX 路径。"""
    if not path:
        return ""
    if path == _MOUNT_VIEW_PREFIX:
        return "/"
    if path.startswith(_MOUNT_VIEW_PREFIX + "/"):
        return path[len(_MOUNT_VIEW_PREFIX):]
    return path


def is_infra_daemon(path: str) -> bool:
    """判定是否为通用系统监督或基础运行守护进程（systemd 家族与 dbus）。"""
    return (
        path in INFRA_DAEMON_PATHS
        or "/systemd/systemd-" in path
        or path.endswith("/systemd")
        or path.endswith("/sbin/init")
    )


def is_postinst_script(src: str, dst: str) -> bool:
    sl = str(src or "").lower()
    dl = str(dst or "").lower()
    return any(tok in sl or tok in dl for tok in ("postinst", "prerm", "postrm"))


def is_stateless_sink_path(path: str) -> bool:
    """判定路径是否属于无状态伪设备或系统广播总线（写入不构成持久化文件污染）。"""
    low = str(path or "").lower()
    return low in BROADCAST_BUS_HUBS or low.startswith(DEV_PROC_PREFIXES)


def is_ldconfig_cache_update(edge: Mapping[str, Any]) -> bool:
    """判断是否为系统动态链接器 ldconfig 例行重建 /etc/ld.so.cache*（绝不豁免 ld.so.preload 或非 ldconfig 进程）。"""
    sb = base_bin(str(edge.get("src") or ""))
    if sb not in ("ldconfig", "ldconfig.real"):
        return False
    return str(edge.get("dst") or "").lower().startswith("/etc/ld.so.cache")


def is_p2f_open(edge: Mapping[str, Any]) -> bool:
    """判断是否为生产者方向（Process -> File）的 open/openat 创建或写模式打开。"""
    sc = str(edge.get("syscall") or "")
    if sc not in ("open", "openat", "openat2"):
        return False
    sl = str(edge.get("src_label") or "")
    dl = str(edge.get("dst_label") or "")
    if dl:
        return sl == "Process" and dl == "File"
    rels = set(edge.get("rels") or ())
    return "p2f" in rels and "f2p" not in rels


def is_file_mutation_target(edge: Mapping[str, Any]) -> bool:
    """判断修改类系统调用的目标端点是否为 File（排除 File -> Process 的 rename 源端边）。"""
    dl = str(edge.get("dst_label") or "")
    if dl:
        return dl == "File"
    sl = str(edge.get("src_label") or "")
    if sl == "File":
        return False
    rels = set(edge.get("rels") or ())
    if rels and "f2p" in rels and "p2f" not in rels:
        return False
    return True


def edge_file_endpoints(edge: Mapping[str, Any]) -> tuple[str, ...]:
    """提取候选边上的 File 类型端点路径（绝不将 Process 端点拿去与 written_files 碰撞）。"""
    s = str(edge.get("src") or "")
    d = str(edge.get("dst") or "")
    sl = str(edge.get("src_label") or "")
    dl = str(edge.get("dst_label") or "")
    out: list[str] = []
    if sl or dl:
        if sl == "File" and s:
            out.append(s)
        if dl == "File" and d:
            out.append(d)
        return tuple(out)
    rels = set(edge.get("rels") or ())
    if rels:
        if "f2p" in rels and s:
            out.append(s)
        if "p2f" in rels and d:
            out.append(d)
        return tuple(out)
    if s.startswith("/"):
        out.append(s)
    if d.startswith("/"):
        out.append(d)
    return tuple(out)


def mutated_file_target(edge: Mapping[str, Any]) -> str:
    """若候选边表示对持久化文件系统的写/改/删操作（含 p2f open），返回被修改文件路径；否则返回空串。"""
    sc = str(edge.get("syscall") or "")
    if sc not in MUTATION_SYSCALLS and not is_p2f_open(edge):
        return ""
    if not is_file_mutation_target(edge):
        return ""
    d = str(edge.get("dst") or "")
    if not d.startswith("/") or is_stateless_sink_path(d) or is_ldconfig_cache_update(edge):
        return ""
    return d


def edge_process_ids(
    edge: Mapping[str, Any],
    side: str = "any",
    *,
    include_members: bool = False,
) -> set[str]:
    """提取候选边涉及的物理进程实例 ID 集合。"""
    pids: set[str] = set()
    if side in ("any", "src"):
        for item in edge.get("src_identities") or ():
            if isinstance(item, (list, tuple)) and len(item) >= 2 and str(item[0]) == "Process" and item[1]:
                pids.add(str(item[1]))
    if side in ("any", "dst"):
        for item in edge.get("dst_identities") or ():
            if isinstance(item, (list, tuple)) and len(item) >= 2 and str(item[0]) == "Process" and item[1]:
                pids.add(str(item[1]))
    if include_members or (not pids and side == "any"):
        for m in edge.get("member_processes") or ():
            if m:
                pids.add(str(m))
        p_id = edge.get("process_id")
        if p_id:
            pids.add(str(p_id))
    return pids


@lru_cache(maxsize=65536)
def _is_dynamic_library_str(p: str) -> bool:
    return bool(SHLIB_STRICT_RE.search(p))


def is_dynamic_library(path: Any) -> bool:
    """是否为标准动态共享库路径（严格后缀匹配，排除路径前缀或中间子串误判）。"""
    return _is_dynamic_library_str(path if type(path) is str else str(path))


def is_forward_carrier(path: Any) -> bool:
    """是否为可能承载跨进程内容交付的常规磁盘文件路径（排除套接字、管道与内核伪文件）。"""
    p = path if type(path) is str else str(path)
    return not p.startswith(NON_CARRIER_PREFIXES)
