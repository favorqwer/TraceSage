"""四道结构闸门（不需要数据库、不需要模型）。

闸门只限制「整束无关」的删边权限：空拆不重判、拆分产生的单条边子束不判、同类里已有相关时
同类判无关要降级、判无关必须过结构凭证。
"""

from __future__ import annotations

import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2]))

from bundle_judge import judge as guards  # noqa: E402


def item(bid, size, *, dirs=("/etc",), programs=("/bin/bash",), parent=True, vacuous=False, level=0):
    entry = {"id": bid, "size": size, "all_dirs": list(dirs), "programs": list(programs),
             "level": level,
             "members": [(f"m{bid}{i}", "read", "/etc/x") for i in range(size)]}
    if parent:
        entry["parent"] = {"bid": "B0001", "size": size + 3, "bytes": 1, "objects_n": 1,
                           "t0": 0, "t1": 1, "programs": ["/bin/bash"], "rels": ["f2p"],
                           "syscall": "read", "verdict": "mixed", "reason": "r"}
    if vacuous:
        entry["vacuous"] = True
    return entry


class GuardTest(unittest.TestCase):
    def test_vacuous_and_fanout(self) -> None:
        # 1) 小扇出（同一父束裂出 <= fanout_max 条单边）全部放行，不误跳普通单边
        items = [item("B0002", 1, vacuous=True), item("B0003", 1), item("B0004", 5)]
        vacuous = guards.vacuous_ids(items)
        self.assertEqual(vacuous, {"B0002"})
        ask, skipped_excl, skipped_kept, edges = guards.fanout_split(items, vacuous, 1, fanout_max=24)
        self.assertEqual(skipped_excl, set())
        self.assertEqual(skipped_kept, set())
        self.assertEqual(edges, 0)
        self.assertEqual([it["id"] for it in ask], ["B0003", "B0004"])

        # 2) 大扇出（同一父束裂出 > fanout_max 条单边）按背景/活跃分流，且非最深层全部放行
        burst = [item(f"F{i:02d}", 1) for i in range(5)]
        ask_l2, se_l2, sk_l2, _ = guards.fanout_split(burst, set(), 1, fanout_max=2, last_level=False)
        self.assertEqual(len(ask_l2), 5, "第 2 层对象细分不触发单边扇出截断")
        self.assertEqual(se_l2, set())
        self.assertEqual(sk_l2, set())

        ask_l3, se_l3, sk_l3, e_l3 = guards.fanout_split(burst, set(), 1, fanout_max=2, last_level=True)
        self.assertEqual(ask_l3, [])
        self.assertEqual(len(se_l3), 5)
        self.assertEqual(sk_l3, set())
        self.assertEqual(e_l3, 5)

    def test_hot_guard_downgrades_specific_classes_and_ignores_generic_dirs(self) -> None:
        # 1) 高特异性目录（如 /tmp、/srv/www、非回环外网主机对）正常联动降级
        items = [
            item("B0002", 3, dirs=("/tmp",)),
            item("B0003", 2, dirs=("/srv/www",)),
            item("B0004", 2, dirs=("/tmp",)),
            item("B0005", 2, dirs=("主机对 10.0.0.1|198.51.100.9",)),
            item("B0006", 2, dirs=("主机对 10.0.0.1|198.51.100.9",)),
        ]
        verdicts = {
            "B0002": {"verdict": "all"},
            "B0003": {"verdict": "none"},
            "B0004": {"verdict": "none"},
            "B0005": {"verdict": "all"},
            "B0006": {"verdict": "none"},
        }
        downgraded = guards.hot_guard(items, verdicts)
        self.assertEqual(downgraded, 2)
        self.assertEqual(verdicts["B0003"]["verdict"], "none", "不同类不受影响")
        self.assertEqual(verdicts["B0004"]["verdict"], "mixed")
        self.assertEqual(verdicts["B0006"]["verdict"], "mixed")
        self.assertIn("hot:", verdicts["B0004"]["_guard"])

        # 2) 泛化共享类（(进程)、(非路径)、/etc、/usr/bin、回环主机对）不得跨束传染降级
        generic_items = [
            item("G0001", 3, dirs=("(进程)", "/etc", "/usr/bin", "主机对 127.0.0.1|127.0.0.53")),
            item("G0002", 2, dirs=("(进程)",)),
            item("G0003", 2, dirs=("/etc",)),
            item("G0004", 2, dirs=("主机对 127.0.0.1|127.0.0.53",)),
        ]
        g_verdicts = {
            "G0001": {"verdict": "all"},
            "G0002": {"verdict": "none"},
            "G0003": {"verdict": "none"},
            "G0004": {"verdict": "none"},
        }
        self.assertEqual(guards.hot_guard(generic_items, g_verdicts), 0)
        self.assertEqual(g_verdicts["G0002"]["verdict"], "none")
        self.assertEqual(g_verdicts["G0003"]["verdict"], "none")
        self.assertEqual(g_verdicts["G0004"]["verdict"], "none")

        # 3) 单条边与最深层（last_level=True）已由模型逐条审阅，hot_guard 不再强行推翻 none
        single_items = [item("S0001", 2, dirs=("/tmp",)), item("S0002", 1, dirs=("/tmp",))]
        s_verdicts = {"S0001": {"verdict": "all"}, "S0002": {"verdict": "none"}}
        self.assertEqual(guards.hot_guard(single_items, s_verdicts), 0)
        self.assertEqual(s_verdicts["S0002"]["verdict"], "none")

        last_verdicts = {"B0002": {"verdict": "all"}, "B0004": {"verdict": "none"}}
        self.assertEqual(guards.hot_guard([items[0], items[2]], last_verdicts, last_level=True), 0)
        self.assertEqual(last_verdicts["B0004"]["verdict"], "none")

    def test_warrant_guard_requires_credential_and_skips_single_edge_or_last_level(self) -> None:
        # deriv 仅对未全量展示且规模可控的束（samples < size <= fanout_max）生效；
        # 已全量展示的小束（<= samples）、单边与超大后台派生束（> fanout_max）不强行推翻 none
        items = [
            item("B0002", 12),   # 8 < 12 <= 24 → deriv 触发
            item("B0003", 12),   # 无凭证 → 保持 none
            item("B0004", 1),    # 单边 → 保持 none
            item("B0005", 4),    # <= 8 已全量展示 → 不因 deriv 推翻 none
            item("B0006", 50),   # > 24 超大后台派生束 → 不因 deriv 推翻 none
        ]
        verdicts = {it["id"]: {"verdict": "none"} for it in items}
        facts = {
            "B0002": {"only_derivation": True},
            "B0003": {"only_reader": True},
            "B0004": {"only_derivation": True},
            "B0005": {"only_derivation": True},
            "B0006": {"only_derivation": True},
        }
        downgraded, recorded = guards.warrant_guard(
            items, verdicts, lambda it: facts[it["id"]], {"deriv", "proc"}, samples=8, fanout_max=24,
        )
        self.assertEqual(downgraded, 1)
        self.assertEqual(verdicts["B0002"]["verdict"], "mixed", "未全量展示且可控的派生束 → 降级复核")
        self.assertEqual(verdicts["B0003"]["verdict"], "none", "没命中凭证 → 保持删边")
        self.assertEqual(verdicts["B0004"]["verdict"], "none", "单条边已由模型逐条审阅 → 不强行推翻 none")
        self.assertEqual(verdicts["B0005"]["verdict"], "none", "已全量展示的小派生束 → 不强行推翻 none")
        self.assertEqual(verdicts["B0006"]["verdict"], "none", "超大后台派生束 → 不因裸 deriv 强行展开")
        self.assertEqual(set(recorded), {"B0002", "B0003", "B0005", "B0006"})

        # BundleState.facts 不再把 exit/kill 误判为 only_derivation
        st = guards.BundleState()
        t_exit = ("/bin/sh", "exit", "/usr/bin/date")
        t_exec = ("/bin/sh", "execve", "/usr/bin/id")
        recs_p2p = {
            t_exit: {"rels": ["p2p"], "syscall": "exit", "member_processes": ["p1"]},
            t_exec: {"rels": ["p2p"], "syscall": "execve", "member_processes": ["p2"]},
        }
        self.assertFalse(st.facts({"members": [t_exit]}, recs_p2p)["only_derivation"])
        self.assertTrue(st.facts({"members": [t_exec]}, recs_p2p)["only_derivation"])

        # 最深层（last_level=True）一律不再降级
        verdicts_last = {"B0002": {"verdict": "none"}}
        d_last, _ = guards.warrant_guard([item("B0002", 12)], verdicts_last, lambda it: facts[it["id"]],
                                         {"deriv", "proc"}, last_level=True)
        self.assertEqual(d_last, 0)
        self.assertEqual(verdicts_last["B0002"]["verdict"], "none")

    def test_warrant_guard_proc_rule(self) -> None:
        items = [item("B0002", 3)]
        verdicts = {"B0002": {"verdict": "none"}}
        facts = {"B0002": {"proc_confirmed": True}}
        downgraded, _recorded = guards.warrant_guard(items, verdicts, lambda it: facts[it["id"]],
                                                     {"proc"})
        self.assertEqual(downgraded, 1, "同一进程已确认 → 命中误杀模式 → 降级")
        self.assertEqual(verdicts["B0002"]["verdict"], "mixed")

    def test_leaf_rule(self) -> None:
        single = item("B0002", 1)
        self.assertTrue(guards.is_leaf(single, "mixed", last_level=False, fanout_min=1))
        self.assertFalse(guards.is_leaf(single, "mixed", last_level=True, fanout_min=1))
        self.assertFalse(guards.is_leaf(item("B0003", 2), "mixed", last_level=False, fanout_min=1))
        self.assertFalse(guards.is_leaf(item("B0004", 1, parent=False), "unknown",
                                        last_level=False, fanout_min=1))

    def test_unified_structural_guards_and_resolve_item_verdict(self) -> None:
        from bundle_judge.judge import _resolve_item_verdict

        # 1) 移除冗余抽样未覆盖拦截后，_resolve_item_verdict 直接尊重未被三项统一守卫改判的 none 结论
        sampled_bundle = {
            "id": "B0010", "size": 19, "sample": [("a", "r", "b")] * 8,
            "dirs": ["/run/systemd/inhibit"],
            "all_dirs": ["/run/systemd/inhibit", "/etc/cron.d"],
        }
        r1 = _resolve_item_verdict(sampled_bundle, {"verdict": "none", "reason": "例行维护"},
                                   set(), set(), set(), last_level=False, fanout_min=1)
        self.assertEqual(r1["verdict"], "none")

        # 2) run_structural_guards 统一串联同层热点守卫与派生/已确认进程连续性守卫
        items = [
            item("B0001", 2, dirs=["/tmp"]),
            item("B0002", 2, dirs=["/tmp"]),
            item("B0003", 12, dirs=["/var/log"]),
        ]
        verdicts = {
            "B0001": {"id": "B0001", "verdict": "all", "reason": "ok"},
            "B0002": {"id": "B0002", "verdict": "none", "reason": "bg"},
            "B0003": {"id": "B0003", "verdict": "none", "reason": "bg"},
        }
        hot_cnt, warrant_cnt, _facts = guards.run_structural_guards(
            items,
            verdicts,
            facts_of=lambda it: {"only_derivation": it["id"] == "B0003", "proc_confirmed": False},
            enable_hot=True,
            enable_warrant=True,
            warrant_rules={"deriv", "proc"},
            last_level=False,
        )
        self.assertEqual(hot_cnt, 1)
        self.assertEqual(warrant_cnt, 1)
        self.assertEqual(verdicts["B0002"]["verdict"], "mixed")
        self.assertEqual(verdicts["B0003"]["verdict"], "mixed")

    def test_pkg_dead_unpack_and_fanout_critical_passthrough(self) -> None:
        from models import TopologyFacts, classify_physical_benign

        edges = [
            {"src": "/usr/bin/dpkg", "syscall": "rename", "dst": "/usr/share/nmap/scripts/foo.nse",
             "src_label": "Process", "dst_label": "File", "rels": ["p2f"]},
            {"src": "/usr/bin/dpkg", "syscall": "rename", "dst": "/usr/bin/nmap",
             "src_label": "Process", "dst_label": "File", "rels": ["p2f"]},
            {"src": "/bin/bash", "syscall": "execve", "dst": "/usr/bin/nmap",
             "src_label": "Process", "dst_label": "Process", "rels": ["p2p"]},
            {"src": "/usr/bin/dpkg", "syscall": "open", "dst": "/var/cache/apt/archives/nmap.deb",
             "src_label": "Process", "dst_label": "File", "rels": ["p2f"]},
        ]
        tf = TopologyFacts(edges)
        self.assertIn("/usr/bin/nmap", tf.consumed_files)
        self.assertNotIn("/usr/share/nmap/scripts/foo.nse", tf.consumed_files)
        # 无下游消费的包解包静态文件被剪除
        hit = classify_physical_benign(edges[0], tf.written_files, set(), consumed_files=tf.consumed_files)
        self.assertIsNotNone(hit)
        self.assertEqual(hit[0], "B5_PKG_DEAD_UNPACK")
        # 后续被执行的二进制与安装包归档必须保留
        self.assertIsNone(classify_physical_benign(edges[1], tf.written_files, set(), consumed_files=tf.consumed_files))
        self.assertIsNone(classify_physical_benign(edges[3], tf.written_files, set(), consumed_files=tf.consumed_files))

        # 大扇出（N=5 > fanout_max=3）内：仅有 2 条少数高信号边（<=3）抽出精审，
        # 同质背景只读排除，高活性批量写入/外联分流至 skipped_kept 交模块二/四裁决
        t_auth = ("/etc/group", "read", "/usr/bin/id")
        t_mut = ("/usr/bin/cat", "write", "/usr/local/bin/agent")
        t_net = ("/usr/sbin/sshd", "accept", "10.0.0.1:22->198.51.100.9:50000")
        t_bg1 = ("/etc/mime.types", "read", "/usr/bin/tool")
        t_bg2 = ("/etc/services", "read", "/usr/bin/tool")
        recs = {
            t_auth: {"src": t_auth[0], "syscall": t_auth[1], "dst": t_auth[2], "src_label": "File", "dst_label": "Process"},
            t_mut: {"src": t_mut[0], "syscall": t_mut[1], "dst": t_mut[2], "src_label": "Process", "dst_label": "File"},
            t_net: {"src": t_net[0], "syscall": t_net[1], "dst": t_net[2], "src_label": "Process", "dst_label": "Network"},
            t_bg1: {"src": t_bg1[0], "syscall": t_bg1[1], "dst": t_bg1[2], "src_label": "File", "dst_label": "Process"},
            t_bg2: {"src": t_bg2[0], "syscall": t_bg2[1], "dst": t_bg2[2], "src_label": "File", "dst_label": "Process"},
        }
        single_items = [
            {**item("S1", 1), "members": [t_auth]},
            {**item("S2", 1), "members": [t_mut]},
            {**item("S3", 1), "members": [t_net]},
            {**item("S4", 1), "members": [t_bg1]},
            {**item("S5", 1), "members": [t_bg2]},
        ]
        ask, skipped_excl, skipped_kept, _ = guards.fanout_split(
            single_items, set(), 1, records=recs, fanout_max=3, last_level=True,
            consumed_files={"/usr/local/bin/agent"},
        )
        self.assertEqual([x["id"] for x in ask], ["S1", "S2"])
        self.assertEqual(skipped_excl, {"S4", "S5"})
        self.assertEqual(skipped_kept, {"S3"})

        # 同质批量全命中（4 条全命中规则证据 > fanout_max=3）不拆单边，全部交 skipped_kept
        ask_all, se_all, sk_all, _ = guards.fanout_split(
            single_items[:4], set(), 1, records=recs, fanout_max=3, last_level=True,
            evidence_fn=lambda _tr, _r: True,
        )
        self.assertEqual(ask_all, [])
        self.assertEqual(se_all, set())
        self.assertEqual(sk_all, {"S1", "S2", "S3", "S4"})

    def test_fused_os_infra_and_cache_invariants_and_safety_boundaries(self) -> None:
        from models import TopologyFacts, classify_physical_benign

        edges = [
            # 正向命中：系统缓存元数据、守护进程本地非执行、包管理器内部管道、标准解析端口、未污染登录横幅、死端字节码缓存
            {"src": "/var/lib/apt/lists/archive_InRelease", "syscall": "read", "dst": "/usr/bin/apt-get",
             "src_label": "File", "dst_label": "Process", "rels": ["f2p"]},
            {"src": "/usr/bin/dbus-daemon", "syscall": "sendto", "dst": "/run/user/1000/bus",
             "src_label": "Process", "dst_label": "File", "rels": ["p2f"]},
            {"src": "/usr/bin/dpkg", "syscall": "write", "dst": "pipe:[201313]",
             "src_label": "Process", "dst_label": "File", "rels": ["p2f"]},
            {"src": "/usr/lib/systemd/systemd-resolved", "syscall": "sendto",
             "dst": "192.168.122.129:50644->192.168.122.2:53",
             "src_label": "Process", "dst_label": "Network", "rels": ["p2n"]},
            {"src": "/etc/update-motd.d/00-header", "syscall": "execve", "dst": "/etc/update-motd.d/00-header",
             "src_label": "Process", "dst_label": "Process", "rels": ["p2p"]},
            {"src": "/usr/bin/python3", "syscall": "write", "dst": "/app/__pycache__/mod.cpython-312.pyc.123",
             "src_label": "Process", "dst_label": "File", "rels": ["p2f"]},
            # 安全红线：systemd 启动服务（持久化执行）、被篡改的登录横幅脚本、写入并被消费的缓存脚本、安装包归档绝不剪除
            {"src": "/usr/lib/systemd/systemd", "syscall": "execve", "dst": "/usr/local/bin/backdoor",
             "src_label": "Process", "dst_label": "Process", "rels": ["p2p"]},
            {"src": "/bin/bash", "syscall": "write", "dst": "/etc/update-motd.d/99-evil",
             "src_label": "Process", "dst_label": "File", "rels": ["p2f"]},
            {"src": "/bin/bash", "syscall": "write", "dst": "/home/u/.cache/payload.sh",
             "src_label": "Process", "dst_label": "File", "rels": ["p2f"]},
            {"src": "/home/u/.cache/payload.sh", "syscall": "read", "dst": "/bin/bash",
             "src_label": "File", "dst_label": "Process", "rels": ["f2p"]},
        ]
        tf = TopologyFacts(edges)
        hit = lambda e: classify_physical_benign(e, tf.written_files, set(), consumed_files=tf.consumed_files)

        self.assertEqual(hit(edges[0])[0], "B4_SYS_CACHE_CATALOG")
        self.assertEqual(hit(edges[1])[0], "B9_INFRA_DAEMON_LOCAL")
        self.assertEqual(hit(edges[2])[0], "B5_PKG_INTERNAL_IPC")
        self.assertEqual(hit(edges[3])[0], "B3_INFRA_DNS_NTP")
        self.assertEqual(hit(edges[4])[0], "B9_UNTAINTED_MOTD")
        self.assertEqual(hit(edges[5])[0], "B4_DEAD_CACHE_OBJ")

        # 全部安全红线必须返回 None（严禁误剪）
        self.assertIsNone(hit(edges[6]))
        self.assertIsNone(hit(edges[7]))
        self.assertIsNone(hit(edges[8]))
        self.assertIsNone(hit(edges[9]))

    def test_pipe_peer_grouping_fanout_and_pid_timestamp_stripping(self) -> None:
        from bundle_judge.clustering import LevelKey, build_items, build_levels, build_pipe_peers
        from bundle_judge.prompt import render

        t_self_w = ("/usr/sbin/sshd", "write", "pipe:[100]")
        t_self_r = ("pipe:[100]", "read", "/usr/sbin/sshd")
        t_cross_w = ("/usr/sbin/sshd", "write", "pipe:[200]")
        t_cross_r = ("pipe:[200]", "read", "/usr/bin/bash")
        t_dang_w = ("/usr/sbin/sshd", "write", "pipe:[300]")
        recs = {
            t_self_w: {"src": "/usr/sbin/sshd", "syscall": "write", "dst": "pipe:[100]",
                       "src_label": "Process", "dst_label": "File", "rels": ["p2f"],
                       "member_processes": ["2_SSH_Spray|host|100|1791633051608006584"],
                       "instances": 1, "bytes": 8, "t0": 100, "dist": 1, "via": ""},
            t_self_r: {"src": "pipe:[100]", "syscall": "read", "dst": "/usr/sbin/sshd",
                       "src_label": "File", "dst_label": "Process", "rels": ["f2p"],
                       "member_processes": ["2_SSH_Spray|host|100|1791633051609999999"],
                       "instances": 1, "bytes": 8, "t0": 101, "dist": 1, "via": ""},
            t_cross_w: {"src": "/usr/sbin/sshd", "syscall": "write", "dst": "pipe:[200]",
                        "src_label": "Process", "dst_label": "File", "rels": ["p2f"],
                        "member_processes": ["2_SSH_Spray|host|200|1791633051608006584"],
                        "instances": 1, "bytes": 16, "t0": 102, "dist": 1, "via": ""},
            t_cross_r: {"src": "pipe:[200]", "syscall": "read", "dst": "/usr/bin/bash",
                        "src_label": "File", "dst_label": "Process", "rels": ["f2p"],
                        "member_processes": ["2_SSH_Spray|host|300|1791633051608006584"],
                        "instances": 1, "bytes": 16, "t0": 103, "dist": 1, "via": ""},
            t_dang_w: {"src": "/usr/sbin/sshd", "syscall": "write", "dst": "pipe:[300]",
                       "src_label": "Process", "dst_label": "File", "rels": ["p2f"],
                       "member_processes": ["2_SSH_Spray|host|200|1791633051608006584"],
                       "instances": 1, "bytes": 4, "t0": 104, "dist": 1, "via": ""},
        }
        peers = build_pipe_peers(recs)
        prog_map = {
            "2_SSH_Spray|host|100|1791633051608006584": "/usr/sbin/sshd",
            "2_SSH_Spray|host|100|1791633051609999999": "/usr/sbin/sshd",
            "2_SSH_Spray|host|200|1791633051608006584": "/usr/sbin/sshd",
            "2_SSH_Spray|host|300|1791633051608006584": "/usr/bin/bash",
        }
        keyer = LevelKey(prog_map, pipe_peers=peers)
        levels = build_levels([t_self_w, t_cross_w, t_dang_w], recs, keyer)
        self.assertEqual(len(levels[0]), 1)
        self.assertEqual(len(levels[1]), 3)

        seq = 0
        def _nid() -> str:
            nonlocal seq
            seq += 1
            return f"B{seq:04d}"
        l0_items = build_items(
            list(levels[0]), 0, levels, recs,
            {k: {"owner": v} for k, v in prog_map.items()},
            samples=8, next_id=_nid, pipe_peers=peers,
        )
        self.assertEqual(
            set(l0_items[0]["all_dirs"]),
            {"自管道 /usr/sbin/sshd", "管道对端 /usr/bin/bash", "悬空管道"},
        )
        # 大扇出（N=3 > fanout_max=2）：跨程序管道抽出精审，自管道与悬空管道即使在 consumed_files 中也一律排除
        c_items = [
            {**item("C1", 1), "members": [t_cross_w]},
            {**item("C2", 1), "members": [t_self_w]},
            {**item("C3", 1), "members": [t_dang_w]},
        ]
        ask, skipped_excl, skipped_kept, _ = guards.fanout_split(
            c_items, set(), 1, records=recs, fanout_max=2, last_level=True,
            consumed_files={"pipe:[100]", "pipe:[200]", "pipe:[300]"},
            pipe_peers=peers,
        )
        self.assertEqual([x["id"] for x in ask], ["C1"])
        self.assertEqual(skipped_excl, {"C2", "C3"})
        self.assertEqual(skipped_kept, set())

        # 进程标识剥离场景名与 19 位时间戳（唯一 PID 保留 host|200，复用 PID 追加 #1/#2）
        txt = render(
            l0_items, recs, 100, level_name="L1", decorate=True,
            parent_map={"2_SSH_Spray|host|200|1791633051608006584": "/usr/sbin/sshd [2_SSH_Spray|host|100|1791633051609999999]"},
        )
        self.assertNotIn("2_SSH_Spray|", txt)
        self.assertNotIn("1791633051608006584", txt)
        self.assertIn("host|200", txt)
        self.assertIn("host|100#1", txt)
        self.assertIn("host|100#2", txt)

if __name__ == "__main__":
    unittest.main()
