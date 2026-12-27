"""公理推断与因果纯化阶段针对多进程隔离与缓存目录写入的单元测试。"""
import pathlib
import sys
import unittest
from typing import Any, Dict

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

from causal.heal import heal_and_purify_causal_closure
from causal.heal import run_causal_heal as run_s5_causal_heal


class TestAxiomsAndCausalHeal(unittest.TestCase):
    def test_confirmed_package_manager_derivation_survives_purification(self):
        key = ("/usr/local/lib/update.sh", "execve", "/usr/bin/apt-get")
        edge = dict(zip(("src", "syscall", "dst"), key), rels=["p2p"], origin="confirmed")

        confirmed, pending = heal_and_purify_causal_closure(
            initial_confirmed={key: edge},
            clean_unexcluded=[],
            excluded_edges=[],
            anchor_keys=set(),
        )

        self.assertIn(key, confirmed)
        self.assertEqual(pending, [])

    def test_server_process_network_instance_isolation(self):
        """测试服务进程入站网络公理：只绑定发生突变调用的特定进程实例及其套接字，隔离同程序的其他良性 Worker。"""
        # 初始确诊集合：Nginx Worker 1024 发生了变异（执行了 write 篡改文件）
        mutating_edge: Dict[str, Any] = {
            "src": "/usr/sbin/nginx",
            "syscall": "write",
            "dst": "/var/www/html/shell.php",
            "process_id": "test_host|nginx|1024|1000000000",
            "member_processes": ["test_host|nginx|1024|1000000000"],
            "rels": ["p2f"],
        }
        initial_confirmed = {
            (mutating_edge["src"], mutating_edge["syscall"], mutating_edge["dst"]): mutating_edge
        }

        # 候选未排除集合：
        # 1. 攻击流：Worker 1024 在外部套接字 1.2.3.4:1234->10.0.0.1:80 上的网络读取
        attacker_net_read: Dict[str, Any] = {
            "src": "1.2.3.4:1234->10.0.0.1:80",
            "syscall": "read",
            "dst": "/usr/sbin/nginx",
            "process_id": "test_host|nginx|1024|1000000000",
            "member_processes": ["test_host|nginx|1024|1000000000"],
            "rels": ["n2p"],
        }
        # 2. 攻击流连接建立：Master 进程 PID 1 对该套接字的 accept
        attacker_net_accept: Dict[str, Any] = {
            "src": "1.2.3.4:1234->10.0.0.1:80",
            "syscall": "accept",
            "dst": "/usr/sbin/nginx",
            "process_id": "test_host|nginx|1|0",
            "member_processes": ["test_host|nginx|1|0"],
            "rels": ["n2p"],
        }
        # 3. 良性业务流：未失陷的 Worker 1025 在另一外部套接字 5.6.7.8:5678->10.0.0.1:80 上的正常读取
        benign_net_read: Dict[str, Any] = {
            "src": "5.6.7.8:5678->10.0.0.1:80",
            "syscall": "read",
            "dst": "/usr/sbin/nginx",
            "process_id": "test_host|nginx|1025|1000000000",
            "member_processes": ["test_host|nginx|1025|1000000000"],
            "rels": ["n2p"],
        }
        # 4. 良性业务连接建立：Master 进程 PID 1 对良性套接字的 accept
        benign_net_accept: Dict[str, Any] = {
            "src": "5.6.7.8:5678->10.0.0.1:80",
            "syscall": "accept",
            "dst": "/usr/sbin/nginx",
            "process_id": "test_host|nginx|1|0",
            "member_processes": ["test_host|nginx|1|0"],
            "rels": ["n2p"],
        }

        clean_unexcluded = [
            attacker_net_read,
            attacker_net_accept,
            benign_net_read,
            benign_net_accept,
        ]

        purified, unpromoted = heal_and_purify_causal_closure(
            initial_confirmed=initial_confirmed,
            clean_unexcluded=clean_unexcluded,
            excluded_edges=[],
            anchor_keys=set(),
        )

        purified_keys = set(purified.keys())

        # 验证：攻击者连接的读取和 accept 边被精准提拔
        self.assertIn(
            (attacker_net_read["src"], attacker_net_read["syscall"], attacker_net_read["dst"]),
            purified_keys,
        )
        self.assertIn(
            (attacker_net_accept["src"], attacker_net_accept["syscall"], attacker_net_accept["dst"]),
            purified_keys,
        )

        # 验证：同为 /usr/sbin/nginx 的良性 Worker 1025 会话严格隔离，禁止提拔
        self.assertNotIn(
            (benign_net_read["src"], benign_net_read["syscall"], benign_net_read["dst"]),
            purified_keys,
        )
        self.assertNotIn(
            (benign_net_accept["src"], benign_net_accept["syscall"], benign_net_accept["dst"]),
            purified_keys,
        )

    def test_xdg_cache_write_mutation_preserved(self):
        """测试 XDG 缓存统一口径：主规则库过滤未污染只读缓存，阶段 5 保留已确认缓存写入载荷。"""
        from rule_engine.axioms import classify_universal_benign
        from rule_engine.semantics import extract_graph_semantics

        # 攻击载荷写操作：向 ~/.cache/evil.sh 写入内容
        evil_cache_write: Dict[str, Any] = {
            "src": "/bin/bash",
            "syscall": "write",
            "dst": "/home/user/.cache/evil.sh",
            "src_label": "Process",
            "dst_label": "File",
            "process_id": "host|bash|2000|1",
            "member_processes": ["host|bash|2000|1"],
            "rels": ["p2f"],
            "reason": "攻击脚本写入缓存目录",
        }
        # 攻击载荷读操作：随后执行/读取 ~/.cache/evil.sh
        evil_cache_read: Dict[str, Any] = {
            "src": "/home/user/.cache/evil.sh",
            "syscall": "read",
            "dst": "/bin/bash",
            "src_label": "File",
            "dst_label": "Process",
            "process_id": "host|bash|2001|2",
            "member_processes": ["host|bash|2001|2"],
            "rels": ["f2p"],
            "reason": "执行缓存目录载荷",
        }
        # 系统良性只读缓存访问：某进程读取未被写入过的 ~/.cache/gstreamer.bin
        benign_cache_read: Dict[str, Any] = {
            "src": "/home/user/.cache/gstreamer.bin",
            "syscall": "read",
            "dst": "/usr/bin/app",
            "src_label": "File",
            "dst_label": "Process",
            "process_id": "host|app|3000|1",
            "member_processes": ["host|app|3000|1"],
            "rels": ["f2p"],
            "reason": "良性应用读取缓存",
        }

        sem = extract_graph_semantics([evil_cache_write, evil_cache_read, benign_cache_read])
        # 验证：通用物理良性不变式绝不误删用户缓存目录中写入/读取的恶意脚本，亦不硬编码桌面缓存特例
        self.assertIsNone(classify_universal_benign(benign_cache_read, sem, set()))
        self.assertIsNone(classify_universal_benign(evil_cache_write, sem, set()))
        self.assertIsNone(classify_universal_benign(evil_cache_read, sem, set()))

        purified, _ = run_s5_causal_heal(
            llm_confirmed=[evil_cache_write, evil_cache_read],
            final_confirmed={},
            clean_unexcluded=[],
            excluded_edges=[],
            anchor_keys=set(),
        )
        purified_nodes = {e.get("dst") for e in purified.values()} | {e.get("src") for e in purified.values()}
        self.assertIn("/home/user/.cache/evil.sh", purified_nodes)

    def test_stage5_instance_key_consistency_benign_guard_scope_and_f2p_rename(self):
        """验证 5 元组实例键不重复覆盖 llm_all、良性防扩散守卫不回退阶段 4 已确认边、F2P rename 不污染写入集。"""
        from causal.heal import collect_written_paths

        ck_llm = ("/bin/bash", "write", "/tmp/stage.sh", "Process:h:p1", "File:h:/tmp/stage.sh")
        llm_edge: Dict[str, Any] = {
            "src": "/bin/bash", "syscall": "write", "dst": "/tmp/stage.sh",
            "src_label": "Process", "dst_label": "File",
            "process_id": "p1", "member_processes": ["p1"],
            "src_identities": [["Process", "p1"]], "dst_identities": [["File", "/tmp/stage.sh"]],
            "rels": ["p2f"], "candidate_key": ck_llm,
            "decision_source": "llm_all", "reason": "模型确认载荷写入",
        }
        ck_heal_benign = ("/bin/bash", "execve", "/usr/bin/apt-config", "Process:h:p1", "Process:h:p2")
        heal_candidate_benign: Dict[str, Any] = {
            "src": "/bin/bash", "syscall": "execve", "dst": "/usr/bin/apt-config",
            "src_label": "Process", "dst_label": "Process",
            "process_id": "p2", "member_processes": ["p2"],
            "src_identities": [["Process", "p1"]], "dst_identities": [["Process", "p2"]],
            "rels": ["p2p"], "candidate_key": ck_heal_benign,
        }
        # 即便外部良性守卫把某条阶段 4 已确认边误判为良性，也不应回退阶段 4 确认边；仅阻断阶段 5 新补全
        blocked_keys = []

        def _fake_block(edge: Dict[str, Any]) -> bool:
            blocked_keys.append(edge.get("candidate_key"))
            return True

        purified, _unpromoted = heal_and_purify_causal_closure(
            initial_confirmed={ck_llm: llm_edge},
            clean_unexcluded=[llm_edge, heal_candidate_benign],
            excluded_edges=[],
            anchor_keys=set(),
            benign_block_fn=_fake_block,
        )
        self.assertIn(ck_llm, purified)
        self.assertEqual(purified[ck_llm]["decision_source"], "llm_all", "5 元组已确认边不得被阶段 5 重复提拔覆盖来源")
        self.assertNotIn(ck_heal_benign, purified, "阶段 5 新补全边应受良性防扩散守卫拦截")
        self.assertEqual(blocked_keys, [ck_heal_benign])

        # File -> Process 的 rename 不得将进程路径记入 collect_written_paths
        written = collect_written_paths([
            {"src": "/tmp/a", "syscall": "rename", "dst": "/usr/bin/mv", "src_label": "File", "dst_label": "Process", "rels": ["f2p"]},
            {"src": "/usr/bin/mv", "syscall": "rename", "dst": "/tmp/b", "src_label": "Process", "dst_label": "File", "rels": ["p2f"]},
        ])
        self.assertEqual(written, {"/tmp/b"})

    def test_stage5_blocks_supervisor_and_motd_propagation_by_pid_exe_map(self):
        """验证阶段 5 通过 pid->exe 映射准确阻断 PID 1 systemd 与 update-motd 级联扩散，但保留落盘非系统程序自启。"""
        # 场景：systemd PID 1 既启动了常规系统服务，又启动了图内新写入的 /usr/local/bin/evil-agent
        systemd_pid = "s4|host|1|100"
        runparts_pid = "s4|host|500|200"
        motd_pid = "s4|host|501|210"
        bash_pid = "s4|host|900|300"

        write_agent = {
            "src": "/bin/bash", "syscall": "write", "dst": "/usr/local/bin/evil-agent",
            "src_label": "Process", "dst_label": "File", "rels": ["p2f"], "t0": 100, "t1": 101,
            "process_id": bash_pid, "member_processes": [bash_pid],
            "src_identities": [["Process", bash_pid]], "dst_identities": [["File", "/usr/local/bin/evil-agent"]],
        }
        systemd_read_svc = {
            "src": "/etc/systemd/system/evil.service", "syscall": "read", "dst": "/usr/lib/systemd/systemd",
            "src_label": "File", "dst_label": "Process", "rels": ["f2p"], "t0": 110, "t1": 111,
            "process_id": systemd_pid, "member_processes": [systemd_pid],
            "src_identities": [["File", "/etc/systemd/system/evil.service"]], "dst_identities": [["Process", systemd_pid]],
        }
        systemd_spawn_agent = {
            "src": "/usr/lib/systemd/systemd", "syscall": "execve", "dst": "/usr/local/bin/evil-agent",
            "src_label": "Process", "dst_label": "Process", "rels": ["p2p"], "t0": 120, "t1": 121,
            "process_id": "s4|host|950|120", "member_processes": ["s4|host|950|120"],
            "src_identities": [["Process", systemd_pid]], "dst_identities": [["Process", "s4|host|950|120"]],
        }
        systemd_spawn_noise = {
            "src": "/usr/lib/systemd/systemd", "syscall": "execve", "dst": "/usr/bin/dpkg",
            "src_label": "Process", "dst_label": "Process", "rels": ["p2p"], "t0": 125, "t1": 126,
            "process_id": "s4|host|951|125", "member_processes": ["s4|host|951|125"],
            "src_identities": [["Process", systemd_pid]], "dst_identities": [["Process", "s4|host|951|125"]],
        }
        motd_spawn = {
            "src": "/usr/bin/run-parts", "syscall": "execve", "dst": "/etc/update-motd.d/00-header",
            "src_label": "Process", "dst_label": "Process", "rels": ["p2p"], "t0": 200, "t1": 201,
            "process_id": motd_pid, "member_processes": [motd_pid],
            "src_identities": [["Process", runparts_pid]], "dst_identities": [["Process", motd_pid]],
        }
        init_conf = {
            (write_agent["src"], write_agent["syscall"], write_agent["dst"]): write_agent,
            (systemd_read_svc["src"], systemd_read_svc["syscall"], systemd_read_svc["dst"]): systemd_read_svc,
        }
        purified, _ = heal_and_purify_causal_closure(
            initial_confirmed=init_conf,
            clean_unexcluded=[write_agent, systemd_read_svc, systemd_spawn_agent, systemd_spawn_noise, motd_spawn],
            excluded_edges=[],
            anchor_keys=set(),
        )
        self.assertIn(("/usr/lib/systemd/systemd", "execve", "/usr/local/bin/evil-agent"), purified)
        self.assertNotIn(("/usr/lib/systemd/systemd", "execve", "/usr/bin/dpkg"), purified)
        self.assertNotIn(("/usr/bin/run-parts", "execve", "/etc/update-motd.d/00-header"), purified)

    def test_stage5_raw_enforces_direction_and_temporal_order(self):
        """验证阶段 5 RAW 公理严格要求 File->Process 且读结束时间不早于写开始时间，且排除包管理目录。"""
        write_payload = {
            "src": "/usr/bin/curl", "syscall": "write", "dst": "/tmp/payload.sh",
            "src_label": "Process", "dst_label": "File", "rels": ["p2f"], "t0": 500, "t1": 505,
            "process_id": "p_curl", "member_processes": ["p_curl"],
            "src_identities": [["Process", "p_curl"]], "dst_identities": [["File", "/tmp/payload.sh"]],
        }
        read_after = {
            "src": "/tmp/payload.sh", "syscall": "read", "dst": "/bin/bash",
            "src_label": "File", "dst_label": "Process", "rels": ["f2p"], "t0": 510, "t1": 512,
            "process_id": "p_sh", "member_processes": ["p_sh"],
            "src_identities": [["File", "/tmp/payload.sh"]], "dst_identities": [["Process", "p_sh"]],
        }
        read_before = {
            "src": "/tmp/payload.sh", "syscall": "read", "dst": "/usr/bin/cat",
            "src_label": "File", "dst_label": "Process", "rels": ["f2p"], "t0": 100, "t1": 105,
            "process_id": "p_old", "member_processes": ["p_old"],
            "src_identities": [["File", "/tmp/payload.sh"]], "dst_identities": [["Process", "p_old"]],
        }
        wrong_dir = {
            "src": "/tmp/payload.sh", "syscall": "open", "dst": "/dev/null",
            "src_label": "Process", "dst_label": "File", "rels": ["p2f"], "t0": 520, "t1": 521,
            "process_id": "p_x", "member_processes": ["p_x"],
        }
        init_conf = {(write_payload["src"], write_payload["syscall"], write_payload["dst"]): write_payload}
        purified, _ = heal_and_purify_causal_closure(
            initial_confirmed=init_conf,
            clean_unexcluded=[write_payload, read_after, read_before, wrong_dir],
            excluded_edges=[],
            anchor_keys=set(),
        )
        self.assertIn(("/tmp/payload.sh", "read", "/bin/bash"), purified)
        self.assertNotIn(("/tmp/payload.sh", "read", "/usr/bin/cat"), purified)
        self.assertNotIn(("/tmp/payload.sh", "open", "/dev/null"), purified)

    def test_stage5_pipe_respects_llm_none_and_blocks_helper_tools(self):
        """验证阶段 5 管道回传公理不复活大模型已判 none 的边，也不自动提拔 date/uname 等格式化辅助小工具。"""
        p_sh = "h|bash|100|1"
        p_date = "h|date|101|2"
        p_gzip = "h|gzip|102|3"
        sh_net = {
            "src": "/bin/bash", "syscall": "sendto", "dst": "10.0.0.1:1234->8.8.8.8:443",
            "src_label": "Process", "dst_label": "Network", "rels": ["p2n"], "t0": 300, "t1": 301,
            "process_id": p_sh, "member_processes": [p_sh],
            "src_identities": [["Process", p_sh]],
        }
        date_pipe_write = {
            "src": "/usr/bin/date", "syscall": "write", "dst": "pipe:[111]",
            "src_label": "Process", "dst_label": "File", "rels": ["p2f"], "t0": 100, "t1": 101,
            "process_id": p_date, "member_processes": [p_date],
            "src_identities": [["Process", p_date]],
        }
        sh_read_date = {
            "src": "pipe:[111]", "syscall": "read", "dst": "/bin/bash",
            "src_label": "File", "dst_label": "Process", "rels": ["f2p"], "t0": 102, "t1": 103,
            "process_id": p_sh, "member_processes": [p_sh],
            "dst_identities": [["Process", p_sh]],
        }
        gzip_exec = {
            "src": "/bin/bash", "syscall": "execve", "dst": "/usr/bin/gzip",
            "src_label": "Process", "dst_label": "Process", "rels": ["p2p"], "t0": 200, "t1": 201,
            "process_id": p_gzip, "member_processes": [p_gzip],
            "src_identities": [["Process", p_sh]], "dst_identities": [["Process", p_gzip]],
        }
        gzip_pipe_write = {
            "src": "/usr/bin/gzip", "syscall": "write", "dst": "pipe:[222]",
            "src_label": "Process", "dst_label": "File", "rels": ["p2f"], "t0": 210, "t1": 211,
            "process_id": p_gzip, "member_processes": [p_gzip],
            "src_identities": [["Process", p_gzip]],
        }
        sh_read_gzip = {
            "src": "pipe:[222]", "syscall": "read", "dst": "/bin/bash",
            "src_label": "File", "dst_label": "Process", "rels": ["f2p"], "t0": 212, "t1": 213,
            "process_id": p_sh, "member_processes": [p_sh],
            "dst_identities": [["Process", p_sh]],
        }
        init_conf = {
            (sh_net["src"], sh_net["syscall"], sh_net["dst"]): sh_net,
            (gzip_exec["src"], gzip_exec["syscall"], gzip_exec["dst"]): gzip_exec,
        }
        # 情况 1：gzip 未被模型判 none -> 正常闭环；date 属辅助工具且被判 none -> 绝不提拔
        purified, _ = heal_and_purify_causal_closure(
            initial_confirmed=init_conf,
            clean_unexcluded=[sh_net, date_pipe_write, sh_read_date, gzip_exec, gzip_pipe_write, sh_read_gzip],
            excluded_edges=[dict(date_pipe_write, verdict="none", prune_stage="s4_llm_none")],
            anchor_keys=set(),
        )
        self.assertIn(("/usr/bin/gzip", "write", "pipe:[222]"), purified)
        self.assertNotIn(("/usr/bin/date", "write", "pipe:[111]"), purified)

        # 情况 2：即使 gzip 若在阶段 4 被大模型明确判 none，阶段 5 也不得越权复活
        purified2, _ = heal_and_purify_causal_closure(
            initial_confirmed=init_conf,
            clean_unexcluded=[sh_net, gzip_exec, gzip_pipe_write, sh_read_gzip],
            excluded_edges=[dict(gzip_pipe_write, verdict="none", prune_stage="s4_llm_none")],
            anchor_keys=set(),
        )
        self.assertNotIn(("/usr/bin/gzip", "write", "pipe:[222]"), purified2)

    def test_stage5_dual_confirmed_process_bridge_closes_without_unilateral_expansion(self):
        """验证纯双端已确诊进程实例桥接闭合（如 sshd->sshd->bash），且绝不拉回未确诊无关子进程。"""
        p_sshd0 = "h|sshd|10|1"
        p_sshd1 = "h|sshd|11|2"
        p_bash = "h|bash|12|3"
        p_other = "h|other|13|4"

        sshd_net = {
            "src": "1.2.3.4:1234->10.0.0.1:22", "syscall": "read", "dst": "/usr/sbin/sshd",
            "src_label": "Network", "dst_label": "Process", "rels": ["n2p"],
            "process_id": p_sshd0, "member_processes": [p_sshd0], "dst_identities": [["Process", p_sshd0]],
        }
        sshd_clone = {
            "src": "/usr/sbin/sshd", "syscall": "clone", "dst": "/usr/sbin/sshd",
            "src_label": "Process", "dst_label": "Process", "rels": ["p2p"],
            "process_id": p_sshd1, "member_processes": [p_sshd1],
            "src_identities": [["Process", p_sshd0]], "dst_identities": [["Process", p_sshd1]],
        }
        sshd_exec_bash = {
            "src": "/usr/sbin/sshd", "syscall": "execve", "dst": "/bin/bash",
            "src_label": "Process", "dst_label": "Process", "rels": ["p2p"],
            "process_id": p_bash, "member_processes": [p_bash],
            "src_identities": [["Process", p_sshd1]], "dst_identities": [["Process", p_bash]],
        }
        bash_attack = {
            "src": "/bin/bash", "syscall": "write", "dst": "/srv/web/defaced.html",
            "src_label": "Process", "dst_label": "File", "rels": ["p2f"],
            "process_id": p_bash, "member_processes": [p_bash], "src_identities": [["Process", p_bash]],
        }
        unconfirmed_spawn = {
            "src": "/usr/sbin/sshd", "syscall": "execve", "dst": "/usr/bin/unrelated",
            "src_label": "Process", "dst_label": "Process", "rels": ["p2p"],
            "process_id": p_other, "member_processes": [p_other],
            "src_identities": [["Process", p_sshd1]], "dst_identities": [["Process", p_other]],
        }
        init_conf = {
            (sshd_net["src"], sshd_net["syscall"], sshd_net["dst"]): sshd_net,
            (bash_attack["src"], bash_attack["syscall"], bash_attack["dst"]): bash_attack,
        }
        purified, _ = heal_and_purify_causal_closure(
            initial_confirmed=init_conf,
            clean_unexcluded=[sshd_net, sshd_clone, sshd_exec_bash, bash_attack, unconfirmed_spawn],
            excluded_edges=[dict(sshd_exec_bash, verdict="none", prune_stage="s4_llm_none")],
            anchor_keys=set(),
        )
        self.assertIn(("/usr/sbin/sshd", "execve", "/bin/bash"), purified)
        self.assertNotIn(("/usr/sbin/sshd", "execve", "/usr/bin/unrelated"), purified)

    def test_debris_prune_exact_shell_match_no_sh_substring_leak(self):
        """验证 DebrisPrune 仅按程序名识别 Shell，不将 /etc/shadow 或含 sh 子串的进程误判为交互 Shell。"""
        from causal.debris import DebrisPrune

        dead_auth = {
            "src": "/etc/shadow", "syscall": "read", "dst": "/usr/sbin/adduser",
            "src_label": "File", "dst_label": "Process", "rels": ["f2p"],
            "process_id": "h|adduser|99|1", "member_processes": ["h|adduser|99|1"],
        }
        shell_auth = {
            "src": "/etc/passwd", "syscall": "read", "dst": "/bin/bash",
            "src_label": "File", "dst_label": "Process", "rels": ["f2p"],
            "process_id": "h|bash|100|1", "member_processes": ["h|bash|100|1"],
        }
        dp = DebrisPrune([])
        conf = {
            (dead_auth["src"], dead_auth["syscall"], dead_auth["dst"]): dead_auth,
            (shell_auth["src"], shell_auth["syscall"], shell_auth["dst"]): shell_auth,
        }
        kept, moved = dp.apply(conf, candidate_pool=[dead_auth, shell_auth])
        self.assertNotIn(("/etc/shadow", "read", "/usr/sbin/adduser"), kept)
        self.assertIn(("/etc/passwd", "read", "/bin/bash"), kept)
        self.assertEqual(moved[0]["origin"], "excluded")

    def test_stage5_pipe_heal_blocks_self_pipe_and_fanout_skip_but_heals_cross_pipe(self):
        """验证模块四管道补全不复活同程序自管道与扇出排除边，但仍正常闭合跨程序攻击管道。"""
        p_sshd = "s2|host|100|1"
        p_curl = "s2|host|200|2"
        p_bash = "s2|host|300|3"

        sshd_conf = {
            "src": "/usr/sbin/sshd", "syscall": "execve", "dst": "/bin/bash",
            "src_label": "Process", "dst_label": "Process", "rels": ["p2p"],
            "process_id": p_sshd, "member_processes": [p_sshd],
            "src_identities": [["Process", p_sshd]], "dst_identities": [["Process", p_bash]],
        }
        curl_conf = {
            "src": "/usr/bin/curl", "syscall": "connect", "dst": "10.0.0.1:40000->198.51.100.9:80",
            "src_label": "Process", "dst_label": "Network", "rels": ["p2n"],
            "process_id": p_curl, "member_processes": [p_curl],
            "src_identities": [["Process", p_curl]], "dst_identities": [["Network", "10.0.0.1:40000->198.51.100.9:80"]],
        }
        bash_conf = {
            "src": "/bin/bash", "syscall": "write", "dst": "/tmp/out.txt",
            "src_label": "Process", "dst_label": "File", "rels": ["p2f"],
            "process_id": p_bash, "member_processes": [p_bash],
            "src_identities": [["Process", p_bash]], "dst_identities": [["File", "/tmp/out.txt"]],
        }
        self_pipe_w = {
            "src": "/usr/sbin/sshd", "syscall": "write", "dst": "pipe:[10]",
            "src_label": "Process", "dst_label": "File", "rels": ["p2f"],
            "process_id": p_sshd, "member_processes": [p_sshd],
            "src_identities": [["Process", p_sshd]], "dst_identities": [["File", "pipe:[10]"]],
        }
        self_pipe_r = {
            "src": "pipe:[10]", "syscall": "read", "dst": "/usr/sbin/sshd",
            "src_label": "File", "dst_label": "Process", "rels": ["f2p"],
            "process_id": p_sshd, "member_processes": [p_sshd],
            "src_identities": [["File", "pipe:[10]"]], "dst_identities": [["Process", p_sshd]],
        }
        cross_pipe_w = {
            "src": "/usr/bin/curl", "syscall": "write", "dst": "pipe:[20]",
            "src_label": "Process", "dst_label": "File", "rels": ["p2f"],
            "process_id": p_curl, "member_processes": [p_curl],
            "src_identities": [["Process", p_curl]], "dst_identities": [["File", "pipe:[20]"]],
        }
        cross_pipe_r = {
            "src": "pipe:[20]", "syscall": "read", "dst": "/bin/bash",
            "src_label": "File", "dst_label": "Process", "rels": ["f2p"],
            "process_id": p_bash, "member_processes": [p_bash],
            "src_identities": [["File", "pipe:[20]"]], "dst_identities": [["Process", p_bash]],
        }
        skipped_cross_w = {
            "src": "/usr/bin/curl", "syscall": "write", "dst": "pipe:[30]",
            "src_label": "Process", "dst_label": "File", "rels": ["p2f"],
            "process_id": p_curl, "member_processes": [p_curl],
            "src_identities": [["Process", p_curl]], "dst_identities": [["File", "pipe:[30]"]],
        }
        skipped_cross_r = {
            "src": "pipe:[30]", "syscall": "read", "dst": "/bin/bash",
            "src_label": "File", "dst_label": "Process", "rels": ["f2p"],
            "process_id": p_bash, "member_processes": [p_bash],
            "src_identities": [["File", "pipe:[30]"]], "dst_identities": [["Process", p_bash]],
        }
        init_conf = {
            (sshd_conf["src"], sshd_conf["syscall"], sshd_conf["dst"]): sshd_conf,
            (curl_conf["src"], curl_conf["syscall"], curl_conf["dst"]): curl_conf,
            (bash_conf["src"], bash_conf["syscall"], bash_conf["dst"]): bash_conf,
        }
        pool = [
            sshd_conf, curl_conf, bash_conf,
            self_pipe_w, self_pipe_r, cross_pipe_w, cross_pipe_r,
            skipped_cross_w, skipped_cross_r,
        ]
        purified, _ = heal_and_purify_causal_closure(
            initial_confirmed=init_conf,
            clean_unexcluded=pool,
            excluded_edges=[dict(skipped_cross_w, verdict="skipped", prune_stage="s4_fanout_skip")],
            anchor_keys=set(),
        )
        self.assertNotIn(("/usr/sbin/sshd", "write", "pipe:[10]"), purified, "同程序自管道不得被阶段 5 复活")
        self.assertNotIn(("/usr/bin/curl", "write", "pipe:[30]"), purified, "扇出排除边不得被阶段 5 复活")
        self.assertIn(("/usr/bin/curl", "write", "pipe:[20]"), purified, "未排除的跨程序攻击管道应正常补全")

    def test_stage5_high_cardinality_preserves_cross_pipe_exfil_reader(self):
        """验证高基数读取束（>=10 对象）中通过跨程序匿名管道交付数据的进程不被误降级。"""
        p_tar = "s2|host|500|1"
        p_ssh = "s2|host|501|2"
        tar_reads = [
            {
                "src": f"/srv/customers/c{i:02d}.csv", "syscall": "read", "dst": "/usr/bin/tar",
                "src_label": "File", "dst_label": "Process", "rels": ["f2p"],
                "process_id": p_tar, "member_processes": [p_tar],
                "llm_bundle_id": "L0:B0010", "decision_source": "llm_all",
            }
            for i in range(12)
        ]
        tar_pipe_w = {
            "src": "/usr/bin/tar", "syscall": "write", "dst": "pipe:[99]",
            "src_label": "Process", "dst_label": "File", "rels": ["p2f"],
            "process_id": p_tar, "member_processes": [p_tar],
        }
        ssh_pipe_r = {
            "src": "pipe:[99]", "syscall": "read", "dst": "/usr/bin/ssh",
            "src_label": "File", "dst_label": "Process", "rels": ["f2p"],
            "process_id": p_ssh, "member_processes": [p_ssh],
        }
        purified, _ = run_s5_causal_heal(
            llm_confirmed=tar_reads,
            final_confirmed={},
            clean_unexcluded=tar_reads + [tar_pipe_w, ssh_pipe_r],
            excluded_edges=[],
            anchor_keys=set(),
        )
        kept_csv = [k for k in purified if str(k[0]).startswith("/srv/customers/")]
        self.assertEqual(len(kept_csv), 12)


if __name__ == "__main__":
    unittest.main()
