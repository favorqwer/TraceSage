"""双向神经符号规则引擎（attack_graph/rule_engine/）完整单元测试。

覆盖：
1. 11 类通用 POSIX 动作原语归一化与跨数据集实体语义角色
2. 7 类带进程实例与时间先后约束的通用攻击因果公理（A1-A7）
3. 2 类通用 POSIX 物理良性不变量（无载荷/无状态操作与未污染只读系统静态资源，不含软件特例名单）
4. 统一单文件知识库（无留一折）：full/universal 模式、同源告警、时序/进程实例连续性、高扇出进程枢纽防爆炸
5. 4 个在线控制点（前置良性快通道与碎片过滤不复活、分组结构参考与事件关系、全层级整组复核、因果补全防扩散与残余未决边裁决）
6. --no-rules 完整关闭隔离
"""
from __future__ import annotations

import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from bundle_judge import prompt as rag_render  # noqa: E402
from models import PipelineConfig, PipelineContext  # noqa: E402
from causal import debris, heal  # noqa: E402
from models import CandidatePool  # noqa: E402
from rule_engine import (  # noqa: E402
    NeuroSymbolicRuleController,
    SCHEMA_VERSION,
    UnifiedRuleKB,
    canonical_action,
    classify_universal_benign,
    edge_signature_1hop,
    evaluate_attack_axioms,
    extract_graph_semantics,
)


def _edge(
    src: str,
    syscall: str,
    dst: str,
    src_label: str = "Process",
    dst_label: str = "File",
    *,
    t0: int = 100,
    t1: int = 100,
    pid: str = "h|host|10|100",
    rels=None,
    decision_source: str = "",
    cls: str = "",
) -> dict:
    src_ids = [[src_label, pid if src_label == "Process" else src]]
    dst_ids = [[dst_label, pid if dst_label == "Process" else dst]]
    rec = {
        "src": src,
        "syscall": syscall,
        "dst": dst,
        "src_label": src_label,
        "dst_label": dst_label,
        "t0": t0,
        "t1": t1,
        "instances": 1,
        "bytes": 64,
        "rels": list(rels or ["p2f"]),
        "event_ids": [1],
        "process_id": pid,
        "member_processes": [pid],
        "src_identities": src_ids,
        "dst_identities": dst_ids,
    }
    if decision_source:
        rec["decision_source"] = decision_source
    if cls:
        rec["class"] = cls
    return rec


class TaxonomyAndAxiomTests(unittest.TestCase):
    def test_canonical_action_unifies_cross_collector_syscalls(self) -> None:
        self.assertEqual(canonical_action("read", "Network", "Process", "1.2.3.4:80->10.0.0.1:5000", "/usr/sbin/apache2"), "NET_IN")
        self.assertEqual(canonical_action("read", "Process", "Network", "/usr/sbin/apache2", "1.2.3.4:80->10.0.0.1:5000"), "NET_IN")
        self.assertEqual(canonical_action("recvfrom", "Network", "Process", "1.2.3.4:80->10.0.0.1:5000", "/usr/bin/firefox"), "NET_IN")
        self.assertEqual(canonical_action("write", "Process", "Network", "/usr/bin/curl", "10.0.0.1:5000->1.2.3.4:80"), "NET_OUT")
        self.assertEqual(canonical_action("sendfile", "Process", "Network", "/usr/sbin/nginx", "10.0.0.1:80->1.2.3.4:5000"), "NET_OUT")
        self.assertEqual(canonical_action("write", "Network", "Process", "10.0.0.1:5000->1.2.3.4:80", "/usr/bin/curl"), "NET_OUT")
        self.assertEqual(canonical_action("sendto", "Process", "Network", "/usr/bin/ssh", "10.0.0.1:5000->1.2.3.4:22"), "NET_OUT")
        self.assertEqual(canonical_action("creat", "Process", "File", "/bin/sh", "/tmp/a"), "WRITE")
        self.assertEqual(canonical_action("create", "Process", "File", "/bin/sh", "/tmp/a"), "WRITE")
        self.assertEqual(canonical_action("execve", "Process", "Process", "/bin/sh", "/tmp/a"), "EXEC")
        self.assertEqual(canonical_action("clone", "Process", "Process", "/usr/sbin/sshd", "/bin/bash"), "SPAWN")

    def test_universal_attack_axioms_cover_core_kill_chain(self) -> None:
        e_net = _edge("10.0.0.2:4444->10.0.0.1:80", "recvfrom", "/usr/sbin/nginx", "Network", "Process", t0=100, t1=100, pid="p_web", rels=["n2p"])
        e_spawn = _edge("/usr/sbin/nginx", "execve", "/bin/bash", "Process", "Process", t0=110, t1=110, pid="p_web", rels=["p2p"])
        e_spawn_other_pid = _edge("/usr/sbin/nginx", "execve", "/bin/bash", "Process", "Process", t0=120, t1=120, pid="p_other", rels=["p2p"])
        e_drop = _edge("/bin/bash", "write", "/tmp/payload", "Process", "File", t0=130, t1=130, pid="p_sh", rels=["p2f"])
        e_exec = _edge("/bin/bash", "execve", "/tmp/payload", "Process", "Process", t0=140, t1=140, pid="p_sh", rels=["p2p"])
        e_exec_before = _edge("/bin/bash", "execve", "/tmp/other_bin", "Process", "Process", t0=50, t1=50, pid="p_sh", rels=["p2p"])
        e_write_late = _edge("/bin/bash", "write", "/tmp/other_bin", "Process", "File", t0=200, t1=200, pid="p_sh", rels=["p2f"])
        e_persist = _edge("/bin/bash", "write", "/etc/systemd/system/backdoor.service", "Process", "File", t0=150, t1=150, pid="p_sh", rels=["p2f"])
        e_cred = _edge("/etc/shadow", "read", "/bin/bash", "File", "Process", t0=160, t1=160, pid="p_sh", rels=["f2p"])
        e_impact = _edge("/usr/bin/openssl", "write", "/srv/data/a.locked", "Process", "File", t0=170, t1=170, pid="p_enc", rels=["p2f"])
        e_exfil = _edge("/usr/bin/curl", "sendto", "10.0.0.1:51234->8.8.8.8:443", "Process", "Network", t0=180, t1=180, pid="p_curl", rels=["p2n"])

        edges = [e_net, e_spawn, e_spawn_other_pid, e_drop, e_exec, e_exec_before, e_write_late, e_persist, e_cred, e_impact, e_exfil]
        sem = extract_graph_semantics(edges)

        self.assertIn("A2_NET_SPAWN", [h.axiom_id for h in evaluate_attack_axioms(e_spawn, sem)])
        # 进程实例隔离：未发生外联的另一 nginx 实例不得误触发 A2_NET_SPAWN
        self.assertNotIn("A2_NET_SPAWN", [h.axiom_id for h in evaluate_attack_axioms(e_spawn_other_pid, sem)])
        self.assertIn("A1_DROP_EXEC", [h.axiom_id for h in evaluate_attack_axioms(e_drop, sem)])
        self.assertIn("A5_TMP_STAGE", [h.axiom_id for h in evaluate_attack_axioms(e_drop, sem)])
        self.assertIn("A1_DROP_EXEC", [h.axiom_id for h in evaluate_attack_axioms(e_exec, sem)])
        self.assertIn("A5_TMP_EXEC", [h.axiom_id for h in evaluate_attack_axioms(e_exec, sem)])
        # 严格时序约束：先执行后写入不得触发 A1_DROP_EXEC
        self.assertNotIn("A1_DROP_EXEC", [h.axiom_id for h in evaluate_attack_axioms(e_exec_before, sem)])
        self.assertNotIn("A1_DROP_EXEC", [h.axiom_id for h in evaluate_attack_axioms(e_write_late, sem)])
        self.assertIn("A3_PERSIST_MUT", [h.axiom_id for h in evaluate_attack_axioms(e_persist, sem)])
        self.assertIn("A4_CRED_ACCESS", [h.axiom_id for h in evaluate_attack_axioms(e_cred, sem)])
        self.assertIn("A7_DATA_STAGE_IMPACT", [h.axiom_id for h in evaluate_attack_axioms(e_impact, sem)])
        self.assertIn("A6_ACTIVE_C2_EXFIL", [h.axiom_id for h in evaluate_attack_axioms(e_exfil, sem)])

    def test_universal_benign_safety_regressions_zero_false_kills(self) -> None:
        # 回归 1: Process 路径位于 /usr/lib/（如 apt/methods/http、sftp-server）绝不能被误判为只读静态文件
        e_apt_net = _edge("10.0.0.1:42784->10.0.0.9:80", "read", "/usr/lib/apt/methods/http", "Network", "Process", rels=["n2p"])
        e_sftp_pipe = _edge("pipe:[78870]", "read", "/usr/lib/openssh/sftp-server", "File", "Process", rels=["f2p"])
        # 回归 2: 用户业务目录 /srv/ 的 getdents64 绝不能被当作纯元数据探针剪除
        e_tar_enum = _edge("/srv/business/customers", "getdents64", "/usr/bin/tar", "File", "Process", rels=["f2p"])
        # 回归 3: 图内曾被写入的 .so 或配置文件绝不能被当作未污染只读库剪除
        e_write_so = _edge("/bin/bash", "write", "/usr/lib/x86_64-linux-gnu/libevil.so", "Process", "File")
        e_read_so = _edge("/usr/lib/x86_64-linux-gnu/libevil.so", "read", "/usr/sbin/sshd", "File", "Process")
        # 回归 4: 外部 53 端口 DNS 通信绝不再被任意字节上限静默放行（防范低速 DNS 隧道绕过）
        e_ext_dns = _edge("/usr/bin/firefox", "sendto", "10.0.0.1:51234->8.8.8.8:53", "Process", "Network", rels=["p2n"])
        # 回归 5: 真正的 2 类物理安全良性边必须准确命中
        e_clean_so = _edge("/lib/x86_64-linux-gnu/libc.so.6", "read", "/usr/bin/ls", "File", "Process")
        e_loop_dns = _edge("/usr/bin/curl", "sendto", "127.0.0.1:51234->127.0.0.53:53", "Process", "Network", rels=["p2n"])
        e_na_net = _edge("/usr/bin/firefox", "connect", "128.55.12.110:443->NA", "Process", "Network")
        e_probe = _edge("/etc/passwd", "stat", "/usr/bin/ls", "File", "Process", rels=["f2p"])
        e_anchor = _edge("/lib/x86_64-linux-gnu/libc.so.6", "read", "/usr/bin/ls", "File", "Process", cls="anchor")

        all_edges = [e_apt_net, e_sftp_pipe, e_tar_enum, e_write_so, e_read_so,
                     e_ext_dns, e_clean_so, e_loop_dns, e_na_net, e_probe]
        sem = extract_graph_semantics(all_edges)

        self.assertIsNone(classify_universal_benign(e_apt_net, sem, set()))
        self.assertIsNone(classify_universal_benign(e_sftp_pipe, sem, set()))
        self.assertIsNone(classify_universal_benign(e_tar_enum, sem, set()))
        self.assertIsNone(classify_universal_benign(e_read_so, sem, set()))
        self.assertIsNone(classify_universal_benign(e_ext_dns, sem, set()))
        self.assertIsNone(classify_universal_benign(e_anchor, sem, set()))

        self.assertEqual(classify_universal_benign(e_clean_so, sem, set()).rule_id, "B7_UNTAINTED_SHLIB")
        self.assertEqual(classify_universal_benign(e_loop_dns, sem, set()).rule_id, "B2_LOOPBACK_DNS")
        self.assertIsNone(classify_universal_benign(e_na_net, sem, set()))
        self.assertEqual(classify_universal_benign(e_probe, sem, set()).rule_id, "B6_PURE_PROBE")

    def test_rename_f2p_broadcast_bus_xdg_cache_and_proc_family_regressions(self) -> None:
        from models import semantic_object_family

        # 1) File -> Process 的 rename 绝不能把执行改名的程序路径误写进 written_files
        e_ren_src = _edge("/var/tmp/old.txt", "rename", "/usr/bin/mv", "File", "Process", rels=["f2p"])
        e_ren_dst = _edge("/usr/bin/mv", "rename", "/var/tmp/new.txt", "Process", "File", rels=["p2f"])
        e_mv_exec = _edge("/bin/bash", "execve", "/usr/bin/mv", "Process", "Process", rels=["p2p"])
        e_mv_so = _edge("/lib/x86_64-linux-gnu/libc.so.6", "read", "/usr/bin/mv", "File", "Process", rels=["f2p"])

        # 2) 系统广播总线写入不污染 written_files，B8_STATELESS_SINK 与 B7_BROADCAST_BUS 均正常生效
        e_bus_w = _edge("/usr/bin/app", "write", "/run/systemd/journal/stdout", "Process", "File", rels=["p2f"])
        e_bus_r = _edge("/run/systemd/journal/stdout", "read", "/usr/bin/app", "File", "Process", rels=["f2p"])

        # 3) 用户缓存目录 /.cache/ 中由 Shell 写入并读取的脚本绝不能被 B4 误剪，且应触发 A1_DROP_SOURCE
        e_cache_w = _edge("/bin/bash", "write", "/home/user/.cache/evil.sh", "Process", "File", rels=["p2f"])
        e_cache_r = _edge("/home/user/.cache/evil.sh", "read", "/bin/bash", "File", "Process", rels=["f2p"])
        e_cache_clean_r = _edge("/home/user/.cache/gstreamer.bin", "read", "/usr/bin/app", "File", "Process", rels=["f2p"])

        sem = extract_graph_semantics([
            e_ren_src, e_ren_dst, e_mv_exec, e_mv_so,
            e_bus_w, e_bus_r,
            e_cache_w, e_cache_r, e_cache_clean_r,
        ])

        self.assertNotIn("/usr/bin/mv", sem.written_files)
        self.assertIn("/var/tmp/new.txt", sem.written_files)
        self.assertNotIn("A1_DROP_EXEC", [h.axiom_id for h in evaluate_attack_axioms(e_ren_src, sem)])
        self.assertNotIn("A1_DROP_EXEC", [h.axiom_id for h in evaluate_attack_axioms(e_mv_exec, sem)])
        self.assertEqual(classify_universal_benign(e_mv_so, sem, set()).rule_id, "B7_UNTAINTED_SHLIB")

        self.assertNotIn("/run/systemd/journal/stdout", sem.written_files)
        self.assertEqual(classify_universal_benign(e_bus_w, sem, set()).rule_id, "B8_STATELESS_SINK")
        self.assertEqual(classify_universal_benign(e_bus_r, sem, set()).rule_id, "B8_STATELESS_SINK")

        self.assertIsNone(classify_universal_benign(e_cache_w, sem, set()))
        self.assertIsNone(classify_universal_benign(e_cache_r, sem, set()))
        self.assertIn("A1_DROP_SOURCE", [h.axiom_id for h in evaluate_attack_axioms(e_cache_r, sem)])
        # 不再硬编码特定桌面/用户缓存目录黑名单
        self.assertIsNone(classify_universal_benign(e_cache_clean_r, sem, set()))

        # 4) Process -> Process 边在 semantic_object_family 中优先归类为 P:proc，不被目录前缀误归噪音文件
        e_p2p_run = _edge("/usr/bin/systemd", "execve", "/run/custom/helper", "Process", "Process", rels=["p2p"])
        e_p2p_dpkg = _edge("/bin/sh", "execve", "/var/lib/dpkg/info/demo.postinst", "Process", "Process", rels=["p2p"])
        self.assertEqual(semantic_object_family(e_p2p_run), "P:proc")
        self.assertEqual(semantic_object_family(e_p2p_dpkg), "P:proc")

        # 5) A5_TMP_EXEC 覆盖 File -> Process 的临时脚本执行；缺失端点和含 NA 的合法主机名均不直接判良性
        e_tmp_script_exec = _edge("/tmp/stage.sh", "execve", "/bin/bash", "File", "Process", rels=["f2p"])
        self.assertIn("A5_TMP_EXEC", [h.axiom_id for h in evaluate_attack_axioms(e_tmp_script_exec, sem)])
        e_china_host = _edge("/usr/bin/curl", "connect", "10.0.0.1:5000->CHINA.example.com:443", "Process", "Network", rels=["p2n"])
        self.assertIsNone(classify_universal_benign(e_china_host, sem, set()))
        e_real_na = _edge("/usr/bin/curl", "connect", "10.0.0.1:5000->NA", "Process", "Network", rels=["p2n"])
        self.assertIsNone(classify_universal_benign(e_real_na, sem, set()))


class UnifiedKBAndControlPlaneTests(unittest.TestCase):
    def _write_temp_kb(self, folder: str) -> Path:
        kb_path = Path(folder) / "knowledge_base.json"
        payload = {
            "schema_version": SCHEMA_VERSION,
            "leave_one_out": False,
            "source_scenarios": ["train_scene_1", "train_scene_2"],
            "attack_motifs_2hop": [
                {
                    "motif_id": "M2_net_write",
                    "direction": "F2",
                    "hop1": ["N:ext", "NET_IN", "P:net_proc:mut"],
                    "hop2": ["P:net_proc:mut", "WRITE", "F:app_usr:W"],
                    "attack_hits": 20,
                    "background_hits": 2,
                    "precision": 0.909,
                    "llr": 4.2,
                    "support_scenarios": 2,
                },
                {
                    "motif_id": "M2_self_loop_ignored",
                    "direction": "F2",
                    "hop1": ["N:ext", "NET_IN", "P:net_proc:mut"],
                    "hop2": ["P:net_proc:mut", "NET_OUT", "N:ext"],
                    "attack_hits": 50,
                    "background_hits": 1,
                    "precision": 0.98,
                    "llr": 5.0,
                    "support_scenarios": 3,
                },
            ],
            "benign_patterns_1hop": [
                {
                    "rule_id": "BEN_log_read",
                    "sig1": ["F:log_cache:R", "READ", "P:tool:ro"],
                    "attack_hits": 0,
                    "background_hits": 500,
                    "support_scenarios": 5,
                }
            ],
            "prior_stats_1hop": [
                {
                    "sig1": ["F:etc_cfg:R", "READ", "P:tool:ro"],
                    "attack_hits": 0,
                    "background_hits": 300,
                    "support_bg_scenarios": 5,
                }
            ],
        }
        kb_path.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
        return kb_path

    def test_full_mode_rejects_an_empty_experience_library(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = self._write_temp_kb(tmp)
            payload = json.loads(path.read_text(encoding="utf-8"))
            payload["attack_motifs_2hop"] = []
            payload["benign_patterns_1hop"] = []
            path.write_text(json.dumps(payload), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "未加载任何有效"):
                UnifiedRuleKB(kb_path=path, kb_mode="full")

    def test_full_mode_requires_a_knowledge_base_path(self) -> None:
        with self.assertRaisesRegex(ValueError, "必须提供知识库路径"):
            UnifiedRuleKB(kb_path=None, kb_mode="full")

    def test_2hop_temporal_pid_and_high_fanout_hub_guard(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            kb = UnifiedRuleKB(kb_path=self._write_temp_kb(tmp), kb_mode="full")
            # 纯 NET_IN <-> NET_OUT 自环在加载时即被剔除
            self.assertEqual(len(kb.attack_motifs_2hop), 1)

            # 1) 同进程实例且 t0 <= t1 应准确命中
            e1 = _edge("1.2.3.4:80->10.0.0.1:4444", "recvfrom", "/usr/sbin/httpd", "Network", "Process", t0=100, t1=105, pid="p1")
            e2 = _edge("/usr/sbin/httpd", "write", "/var/www/shell.php", "Process", "File", t0=110, t1=120, pid="p1")
            # 不同进程实例 p2 或时间倒挂的 e3 不得错误拼接
            e3_diff_pid = _edge("5.6.7.8:80->10.0.0.1:5555", "recvfrom", "/usr/sbin/httpd", "Network", "Process", t0=100, t1=105, pid="p2")
            e4_late = _edge("9.9.9.9:80->10.0.0.1:6666", "recvfrom", "/usr/sbin/httpd", "Network", "Process", t0=200, t1=205, pid="p1")

            edges = [e1, e2, e3_diff_pid, e4_late]
            sem = extract_graph_semantics(edges)
            by_k = {(e["src"], e["syscall"], e["dst"]): e for e in edges}
            sig1_map = {k: edge_signature_1hop(e, sem) for k, e in by_k.items()}
            hits = kb.match_2hop_attack_motifs(by_k, sig1_map, sem)

            self.assertIn((e1["src"], e1["syscall"], e1["dst"]), hits)
            self.assertNotIn((e3_diff_pid["src"], e3_diff_pid["syscall"], e3_diff_pid["dst"]), hits)
            self.assertNotIn((e4_late["src"], e4_late["syscall"], e4_late["dst"]), hits)

            # 2) 高扇出进程枢纽防爆炸（>=50 个外网端点时，不把 1 条写边广播给全部 55 条外网边）
            hub_edges = [
                _edge(f"198.51.100.{i}:443->10.0.0.1:{10000+i}", "recvfrom", "/usr/bin/firefox", "Network", "Process", t0=10, t1=20, pid="ff1")
                for i in range(55)
            ]
            hub_edges.append(_edge("/usr/bin/firefox", "write", "/home/u/file.dat", "Process", "File", t0=30, t1=35, pid="ff1"))
            sem_h = extract_graph_semantics(hub_edges)
            by_kh = {(e["src"], e["syscall"], e["dst"]): e for e in hub_edges}
            sig1_h = {k: edge_signature_1hop(e, sem_h) for k, e in by_kh.items()}
            hits_h = kb.match_2hop_attack_motifs(by_kh, sig1_h, sem_h)
            self.assertEqual(len(hits_h), 0)

            # 3) 类型化节点隔离：("Process", "/usr/bin/openssl") 与 ("File", "/usr/bin/openssl") 绝不串跳错拼
            kb_typed_path = Path(tmp) / "typed_kb.json"
            kb_typed_path.write_text(json.dumps({
                "schema_version": SCHEMA_VERSION,
                "leave_one_out": False,
                "source_scenarios": ["s1", "s2"],
                "attack_motifs_2hop": [{
                    "motif_id": "M2_collision_guard",
                    "direction": "F2",
                    "hop1": ["F:app_usr:R", "READ", "P:tool:ro"],
                    "hop2": ["F:sys_bin_ro:R", "EXEC", "P:tool:ro"],
                    "attack_hits": 10, "background_hits": 0, "precision": 1.0, "llr": 5.0, "support_scenarios": 2,
                }],
                "benign_patterns_1hop": [],
                "prior_stats_1hop": [],
            }), encoding="utf-8")
            kb_typed = UnifiedRuleKB(kb_path=kb_typed_path, kb_mode="full")
            ec1 = _edge("/srv/data/a.csv", "read", "/usr/bin/openssl", "File", "Process", t0=10, t1=10, pid="p9")
            ec2 = _edge("/usr/bin/openssl", "execve", "/usr/bin/openssl", "File", "Process", t0=10, t1=10, pid="p9")
            sem_c = extract_graph_semantics([ec1, ec2])
            by_kc = {(e["src"], e["syscall"], e["dst"]): e for e in (ec1, ec2)}
            sig1_c = {k: edge_signature_1hop(e, sem_c) for k, e in by_kc.items()}
            self.assertEqual(len(kb_typed.match_2hop_attack_motifs(by_kc, sig1_c, sem_c)), 0)

    def test_all_four_control_points_and_no_rules_isolation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            kb_path = self._write_temp_kb(tmp)
            ctrl = NeuroSymbolicRuleController(enabled=True, kb_path=kb_path, kb_mode="full", scenario="unseen_test")

            e_benign_univ = _edge("/lib/x86_64-linux-gnu/libc.so.6", "read", "/usr/bin/cat", "File", "Process")
            e_benign_kb = _edge("/var/log/syslog", "read", "/usr/bin/cat", "File", "Process")
            e_persist = _edge("/bin/bash", "write", "/etc/systemd/system/evil.service", "Process", "File")
            e_prior_cfg = _edge("/etc/hosts.allow", "read", "/usr/bin/cat", "File", "Process")
            e_pipe1 = _edge("pipe:[1]", "read", "/usr/sbin/sshd", "File", "Process")
            e_pipe2 = _edge("pipe:[2]", "read", "/usr/sbin/sshd", "File", "Process")
            e_net1 = _edge("1.2.3.4:1111->10.0.0.1:22", "read", "/usr/sbin/sshd", "Network", "Process", rels=["n2p"])
            e_net2 = _edge("1.2.3.4:2222->10.0.0.1:22", "read", "/usr/sbin/sshd", "Network", "Process", rels=["n2p"])
            e_resid_bg = _edge("/etc/random.conf", "read", "/usr/bin/cat", "File", "Process", decision_source="unexcluded_kept")
            e_resid_tp = _edge("/etc/passwd", "read", "/usr/sbin/vsftpd", "File", "Process", decision_source="unexcluded_kept")

            pool_edges = [
                e_benign_univ, e_benign_kb, e_persist, e_prior_cfg,
                e_pipe1, e_pipe2, e_net1, e_net2, e_resid_bg, e_resid_tp,
            ]
            ctrl.analyze_pool(pool_edges, set())

            # 控制点 1：边级前置良性快通道
            rem, fast_pruned = ctrl.filter_benign_fastpath(pool_edges)
            pruned_keys = {(e["src"], e["syscall"], e["dst"]) for e in fast_pruned}
            self.assertIn((e_benign_univ["src"], "read", e_benign_univ["dst"]), pruned_keys)
            self.assertIn((e_benign_kb["src"], "read", e_benign_kb["dst"]), pruned_keys)
            self.assertNotIn((e_persist["src"], "write", e_persist["dst"]), pruned_keys)

            # 控制点 2 & 3：分组结构参考与事件关系 + 全层级整组复核
            records = {(e["src"], e["syscall"], e["dst"]): e for e in pool_edges}
            item_atk = {
                "id": "B0001", "level": 0, "size": 2,
                "members": [
                    (e_persist["src"], "write", e_persist["dst"]),
                    (e_prior_cfg["src"], "read", e_prior_cfg["dst"]),
                ],
            }
            item_atk_single = {
                "id": "B0004", "level": 0, "size": 1,
                "members": [(e_persist["src"], "write", e_persist["dst"])],
            }
            item_hetero = {
                "id": "B0002", "level": 0, "size": 4,
                "members": [
                    (e_net1["src"], "read", e_net1["dst"]),
                    (e_net2["src"], "read", e_net2["dst"]),
                    (e_pipe1["src"], "read", e_pipe1["dst"]),
                    (e_pipe2["src"], "read", e_pipe2["dst"]),
                ],
            }
            item_prior = {"id": "B0003", "level": 0, "size": 1, "members": [(e_prior_cfg["src"], "read", e_prior_cfg["dst"])]}

            atk_lines = "\n".join(ctrl.render_bundle_evidence(item_atk, records))
            hetero_lines = "\n".join(ctrl.render_bundle_evidence(item_hetero, records))
            prior_lines = "\n".join(ctrl.render_bundle_evidence(item_prior, records))
            self.assertIn("A3_PERSIST_MUT", atk_lines)
            self.assertIn("语义混杂提示", hetero_lines)
            self.assertIn("良性基线对比", prior_lines)
            # 校验通用公理仅输出客观符号字段，不再伪造 precision/lr/weighted_lr 数值
            self.assertEqual(item_atk["_rag_rules"][0]["motif_id"], "A3_PERSIST_MUT")
            self.assertEqual(item_atk["_rag_rules"][0]["source"], "universal_axiom")
            self.assertNotIn("weighted_lr", item_atk["_rag_rules"][0])
            self.assertNotIn("precision", item_atk["_rag_rules"][0])

            verdicts = {
                "B0001": {"id": "B0001", "verdict": "none", "reason": "wrongly dropped"},
                "B0002": {"id": "B0002", "verdict": "all", "reason": "coarse all over net+pipe"},
                "B0004": {"id": "B0004", "verdict": "none", "reason": "single-edge explicit none"},
            }
            gstats = ctrl.verify_batch_verdicts([item_atk, item_hetero, item_atk_single], verdicts, records=records)
            self.assertEqual(gstats["recall_downgraded"], 1)
            self.assertEqual(gstats["precision_downgraded"], 1)
            self.assertEqual(verdicts["B0001"]["verdict"], "mixed")
            self.assertEqual(verdicts["B0002"]["verdict"], "mixed")
            self.assertEqual(verdicts["B0004"]["verdict"], "mixed")
            self.assertEqual(gstats["recheck_none"], 1)

            # 最深层跳过粗粒度守卫，仍核对强证据。
            verdicts_last = {"B0001": {"id": "B0001", "verdict": "none", "reason": "deepest none"}}
            gstats_last = ctrl.verify_batch_verdicts([item_atk], verdicts_last, records=records, last_level=True)
            self.assertEqual(gstats_last["recall_downgraded"], 0)
            self.assertEqual(verdicts_last["B0001"]["verdict"], "mixed")
            self.assertEqual(gstats_last["recheck_none"], 1)

            # 模块二只读证据索引：安全良性边进入 safe_benign_keys，攻击持久化边不进入；碎片过滤 不复活前置排除边
            self.assertIn((e_benign_univ["src"], "read", e_benign_univ["dst"]), ctrl.evidence_index.safe_benign_keys)
            self.assertNotIn((e_persist["src"], "write", e_persist["dst"]), ctrl.evidence_index.safe_benign_keys)

            ctx = PipelineContext(scenario="unseen_test", out_path="", config=PipelineConfig(rules_enabled=True))
            ctx.rule_controller = ctrl
            pool = CandidatePool(pool_edges)
            confirmed_map = {(e_persist["src"], "write", e_persist["dst"]): e_persist}
            _fc, _dp, final_unexcl, final_excl = debris.run_post_pruning(
                ctx, confirmed_map, pool, [], [], [e_resid_bg, e_resid_tp], [],
                rule_fastpath_excluded=fast_pruned,
            )
            unexcl_keys = {(e["src"], e["syscall"], e["dst"]) for e in final_unexcl}
            excl_keys = {(e["src"], e["syscall"], e["dst"]) for e in final_excl}
            # 前置排除边绝不从 pool.raw 复活
            self.assertNotIn((e_benign_kb["src"], "read", e_benign_kb["dst"]), unexcl_keys)
            self.assertIn((e_benign_kb["src"], "read", e_benign_kb["dst"]), excl_keys)
            # 残余裁决保留 /etc/passwd 读取，剔除无关 /etc/random.conf
            self.assertIn((e_resid_tp["src"], "read", e_resid_tp["dst"]), unexcl_keys)
            self.assertNotIn((e_resid_bg["src"], "read", e_resid_bg["dst"]), unexcl_keys)

            # --no-rules 隔离检查：关闭规则引擎时，4 个控制点全部完全静默
            off_ctrl = NeuroSymbolicRuleController(enabled=False, kb_path=kb_path, kb_mode="full", scenario="unseen_test")
            off_ctrl.analyze_pool(pool_edges, set())
            rem_off, pruned_off = off_ctrl.filter_benign_fastpath(pool_edges)
            self.assertEqual(len(pruned_off), 0)
            self.assertEqual(len(rem_off), len(pool_edges))
            self.assertEqual(off_ctrl.render_bundle_evidence(dict(item_atk), records), [])
            off_v = {"B0001": {"id": "B0001", "verdict": "none", "reason": "unchanged"}}
            off_ctrl.verify_batch_verdicts([item_atk], off_v, records=records)
            self.assertEqual(off_v["B0001"]["verdict"], "none")
            self.assertEqual(off_ctrl.evidence_index.safe_benign_keys, frozenset())
            kept_off, resid_off = off_ctrl.adjudicate_residual_unconfirmed([e_resid_bg], confirmed_map)
            self.assertEqual(len(resid_off), 0)
            self.assertEqual(len(kept_off), 1)

    def test_file_only_taint_guard_and_stateless_invariants(self) -> None:
        """验证仅基于 2 类物理不变式（无状态内核伪对象 + 未污染只读静态资源）的正反边界。"""
        edges = [
            _edge("/usr/bin/dpkg", "rename", "/usr/bin/nmap", "Process", "File"),
            _edge("/sbin/ldconfig.real", "rename", "/etc/ld.so.cache", "Process", "File"),
            _edge("/bin/bash", "write", "/tmp/evil.so", "Process", "File"),
            _edge("/usr/lib/systemd/systemd", "write", "/sys/fs/cgroup/user.slice/memory.min", "Process", "File"),
            _edge("/usr/lib/systemd/systemd-journald", "sendto", "/run/systemd/journal/dev-log", "Process", "File"),
            _edge("/bin/bash", "write", "/lib/systemd/system/evil.service", "Process", "File"),
        ]
        sem = extract_graph_semantics(edges)
        self.assertIn("/usr/bin/nmap", sem.written_files)
        self.assertNotIn("/etc/ld.so.cache", sem.written_files)

        # 1. File 端污染守卫：未污染 libc.so.6 命中 B7；被篡改的 /tmp/evil.so 绝不拦
        hit_libc = classify_universal_benign(
            _edge("/lib/x86_64-linux-gnu/libc.so.6", "mmap", "/usr/bin/nmap", "File", "Process"), sem, set()
        )
        self.assertIsNotNone(hit_libc)
        self.assertEqual(hit_libc.rule_id, "B7_UNTAINTED_SHLIB")
        self.assertIsNone(classify_universal_benign(
            _edge("/tmp/evil.so", "mmap", "/usr/bin/nmap", "File", "Process"), sem, set()
        ))

        # 2. 静态只读系统字体/配置资源命中 B7_UNTAINTED_OS_ASSET
        hit_font = classify_universal_benign(
            _edge("/etc/fonts/conf.d/10-hinting.conf", "read", "/usr/bin/firefox", "File", "Process"), sem, set()
        )
        self.assertIsNotNone(hit_font)
        self.assertEqual(hit_font.rule_id, "B7_UNTAINTED_OS_ASSET")

        # 3. 无状态内核伪文件系统（/sys/）与广播日志总线命中 B8_STATELESS_SINK；持久化目录受 A3 保护
        self.assertEqual(classify_universal_benign(edges[3], sem, set()).rule_id, "B8_STATELESS_SINK")
        self.assertEqual(classify_universal_benign(edges[4], sem, set()).rule_id, "B8_STATELESS_SINK")
        self.assertIsNone(classify_universal_benign(edges[5], sem, set()))
        self.assertTrue(any(h.axiom_id == "A3_PERSIST_MUT" for h in evaluate_attack_axioms(edges[5], sem)))

    def test_2hop_linear_index_equivalence_against_bruteforce(self) -> None:
        from os_ontology import edge_process_ids

        with tempfile.TemporaryDirectory() as tmp:
            kb_path = Path(tmp) / "equiv_kb.json"
            kb_path.write_text(json.dumps({
                "schema_version": SCHEMA_VERSION,
                "leave_one_out": False,
                "source_scenarios": ["s1", "s2"],
                "attack_motifs_2hop": [
                    {
                        "motif_id": "M_F2_net_write",
                        "direction": "F2",
                        "hop1": ["N:ext", "NET_IN", "P:net_proc:mut"],
                        "hop2": ["P:net_proc:mut", "WRITE", "F:app_usr:W"],
                        "attack_hits": 10, "background_hits": 0, "precision": 1.0, "llr": 5.0, "support_scenarios": 2,
                    },
                    {
                        "motif_id": "M_B2_net_write",
                        "direction": "B2",
                        "hop1": ["N:ext", "NET_IN", "P:net_proc:mut"],
                        "hop2": ["P:net_proc:mut", "WRITE", "F:app_usr:W"],
                        "attack_hits": 10, "background_hits": 0, "precision": 1.0, "llr": 5.0, "support_scenarios": 2,
                    },
                ],
                "benign_patterns_1hop": [],
                "prior_stats_1hop": [],
            }), encoding="utf-8")
            kb = UnifiedRuleKB(kb_path=kb_path, kb_mode="full")

            edges = []
            for i in range(40):
                pid = "" if i % 10 == 0 else f"p{i % 7}"
                t0 = 0 if i % 9 == 0 else (i * 10)
                t1 = t0 + (5 if t0 > 0 else 0)
                edges.append(_edge(
                    f"198.51.100.{i}:443->10.0.0.1:{2000+i}", "recvfrom", "/usr/sbin/httpd",
                    "Network", "Process", t0=t0, t1=t1, pid=pid,
                ))
            for j in range(40):
                pid = "" if j % 11 == 0 else f"p{(j + 2) % 7}"
                t0 = 0 if j % 8 == 0 else (j * 10 + 3)
                t1 = t0 + (4 if t0 > 0 else 0)
                edges.append(_edge(
                    "/usr/sbin/httpd", "write", f"/var/www/file_{j}.php",
                    "Process", "File", t0=t0, t1=t1, pid=pid,
                ))
            sem = extract_graph_semantics(edges)
            by_k = {(e["src"], e["syscall"], e["dst"]): e for e in edges}
            sig1_map = {k: edge_signature_1hop(e, sem) for k, e in by_k.items()}

            actual = {k: {h.motif_id for h in hs} for k, hs in kb.match_2hop_attack_motifs(by_k, sig1_map, sem).items()}

            expected = {}
            for k, e in by_k.items():
                s1 = sig1_map[k]
                u, v = e["src"], e["dst"]
                sl, dl = e["src_label"], e["dst_label"]
                t0, t1 = int(e.get("t0") or 0), int(e.get("t1") or 0)
                my_dst_pids = edge_process_ids(e, "dst") or edge_process_ids(e, "any")
                my_src_pids = edge_process_ids(e, "src") or edge_process_ids(e, "any")
                mids = set()
                for (direction, h1, h2), rec in kb.attack_motifs_2hop.items():
                    if direction == "F2" and s1 == h1:
                        is_pb = (dl == "Process") and (s1[1] not in ("EXEC", "SPAWN"))
                        for pk, pe in by_k.items():
                            if pk == k or sig1_map[pk] != h2:
                                continue
                            if (pe["src_label"], pe["src"]) != (dl, v):
                                continue
                            pt1 = int(pe.get("t1") or 0)
                            if t0 > 0 and pt1 > 0 and t0 > pt1:
                                continue
                            ppids = edge_process_ids(pe, "src") or edge_process_ids(pe, "any")
                            if is_pb and my_dst_pids and ppids and not (my_dst_pids & ppids):
                                continue
                            mids.add(rec["motif_id"])
                            break
                    elif direction == "B2" and s1 == h2:
                        is_pb = (sl == "Process")
                        need_pid = is_pb and (h1[1] not in ("EXEC", "SPAWN"))
                        for pk, pe in by_k.items():
                            if pk == k or sig1_map[pk] != h1:
                                continue
                            if (pe["dst_label"], pe["dst"]) != (sl, u):
                                continue
                            pt0 = int(pe.get("t0") or 0)
                            if pt0 > 0 and t1 > 0 and pt0 > t1:
                                continue
                            ppids = edge_process_ids(pe, "dst") or edge_process_ids(pe, "any")
                            if need_pid and my_src_pids and ppids and not (my_src_pids & ppids):
                                continue
                            mids.add(rec["motif_id"])
                            break
                if mids:
                    expected[k] = mids

            self.assertEqual(actual, expected)
            self.assertGreater(len(actual), 0)

    def test_residual_preserves_confirmed_proc_local_service_network(self) -> None:
        """已确认攻击进程的非 DNS 本地服务连接（如 127.0.0.1:5432）不得被残余裁决误杀。"""
        with tempfile.TemporaryDirectory() as tmp:
            kb_path = self._write_temp_kb(tmp)
            ctrl = NeuroSymbolicRuleController(enabled=True, kb_path=kb_path, kb_mode="universal", scenario="s2")
            e_psql_pipe = _edge(
                "/usr/lib/postgresql/14/bin/psql", "write", "pipe:[10]",
                "Process", "File", decision_source="llm_all",
            )
            e_psql_conn = _edge(
                "/usr/lib/postgresql/14/bin/psql", "connect", "127.0.0.1:41000->127.0.0.1:5432",
                "Process", "Network", rels=["p2n"], decision_source="unexcluded_kept",
            )
            e_psql_recv = _edge(
                "127.0.0.1:5432->127.0.0.1:41000", "recvfrom", "/usr/lib/postgresql/14/bin/psql",
                "Network", "Process", rels=["n2p"], decision_source="unexcluded_kept",
            )
            e_psql_dns = _edge(
                "/usr/lib/postgresql/14/bin/psql", "sendto", "127.0.0.1:42000->127.0.0.53:53",
                "Process", "Network", rels=["p2n"], decision_source="unexcluded_kept",
            )
            e_other_loop = _edge(
                "/usr/sbin/other-daemon", "connect", "127.0.0.1:43000->127.0.0.1:5432",
                "Process", "Network", rels=["p2n"], decision_source="unexcluded_kept",
            )
            pool = [e_psql_pipe, e_psql_conn, e_psql_recv, e_psql_dns, e_other_loop]
            ctrl.analyze_pool(pool, set())
            confirmed = {(e_psql_pipe["src"], e_psql_pipe["syscall"], e_psql_pipe["dst"]): e_psql_pipe}
            kept, pruned = ctrl.adjudicate_residual_unconfirmed(
                [e_psql_conn, e_psql_recv, e_psql_dns, e_other_loop], confirmed,
            )
            kept_keys = {(e["src"], e["syscall"], e["dst"]) for e in kept}
            pruned_keys = {(e["src"], e["syscall"], e["dst"]) for e in pruned}
            self.assertIn((e_psql_conn["src"], "connect", e_psql_conn["dst"]), kept_keys)
            self.assertIn((e_psql_recv["src"], "recvfrom", e_psql_recv["dst"]), kept_keys)
            self.assertIn((e_psql_dns["src"], "sendto", e_psql_dns["dst"]), pruned_keys)
            self.assertIn((e_other_loop["src"], "connect", e_other_loop["dst"]), pruned_keys)

    def test_residual_excludes_confirmed_proc_self_pipe_and_keeps_cross_pipe(self) -> None:
        """模块二残余裁决与模块三匿名管道语义对齐：保留跨程序管道，排除同程序自管道。"""
        with tempfile.TemporaryDirectory() as tmp:
            kb_path = self._write_temp_kb(tmp)
            ctrl = NeuroSymbolicRuleController(enabled=True, kb_path=kb_path, kb_mode="universal", scenario="s2")
            e_sshd_conf = _edge(
                "/usr/sbin/sshd", "execve", "/bin/bash",
                "Process", "Process", rels=["p2p"], decision_source="llm_all",
            )
            e_self_w = _edge(
                "/usr/sbin/sshd", "write", "pipe:[100]",
                "Process", "File", rels=["p2f"], decision_source="unexcluded_kept",
            )
            e_self_r = _edge(
                "pipe:[100]", "read", "/usr/sbin/sshd",
                "File", "Process", rels=["f2p"], decision_source="unexcluded_kept",
            )
            e_cross_w = _edge(
                "/usr/sbin/sshd", "write", "pipe:[200]",
                "Process", "File", rels=["p2f"], decision_source="unexcluded_kept",
            )
            e_cross_r = _edge(
                "pipe:[200]", "read", "/bin/bash",
                "File", "Process", rels=["f2p"], decision_source="unexcluded_kept",
            )
            pool = [e_sshd_conf, e_self_w, e_self_r, e_cross_w, e_cross_r]
            ctrl.analyze_pool(pool, set())
            confirmed = {(e_sshd_conf["src"], e_sshd_conf["syscall"], e_sshd_conf["dst"]): e_sshd_conf}
            kept, pruned = ctrl.adjudicate_residual_unconfirmed([e_self_w, e_cross_w], confirmed)
            kept_keys = {(e["src"], e["syscall"], e["dst"]) for e in kept}
            pruned_keys = {(e["src"], e["syscall"], e["dst"]) for e in pruned}
            self.assertIn((e_cross_w["src"], "write", e_cross_w["dst"]), kept_keys)
            self.assertIn((e_self_w["src"], "write", e_self_w["dst"]), pruned_keys)

    def test_residual_keeps_bind_listen_when_same_endpoint_has_retained_session(self) -> None:
        """同监听端点已有保留会话连接时保留 bind/listen；无会话端点仍按残余边排除。"""
        with tempfile.TemporaryDirectory() as tmp:
            kb_path = self._write_temp_kb(tmp)
            ctrl = NeuroSymbolicRuleController(enabled=True, kb_path=kb_path, kb_mode="universal", scenario="s8")
            e_accept = _edge(
                "100.74.213.15:58874->100.86.108.4:30055", "accept", "/usr/sbin/vsftpd",
                "Network", "Process", rels=["n2p"], decision_source="llm_all",
            )
            e_bind = _edge(
                "/usr/sbin/vsftpd", "bind", "::ffff:100.86.108.4:30055",
                "Process", "Network", rels=["p2n"], decision_source="unexcluded_kept",
            )
            e_listen = _edge(
                "/usr/sbin/vsftpd", "listen", "::ffff:100.86.108.4:30055",
                "Process", "Network", rels=["p2n"], decision_source="unexcluded_kept",
            )
            e_other = _edge(
                "/usr/sbin/vsftpd", "bind", "::ffff:100.86.108.4:40000",
                "Process", "Network", rels=["p2n"], decision_source="unexcluded_kept",
            )
            pool = [e_accept, e_bind, e_listen, e_other]
            ctrl.analyze_pool(pool, set())
            confirmed = {(e_accept["src"], e_accept["syscall"], e_accept["dst"]): e_accept}
            kept, pruned = ctrl.adjudicate_residual_unconfirmed([e_bind, e_listen, e_other], confirmed)
            kept_keys = {(e["src"], e["syscall"], e["dst"]) for e in kept}
            pruned_keys = {(e["src"], e["syscall"], e["dst"]) for e in pruned}
            self.assertIn((e_bind["src"], "bind", e_bind["dst"]), kept_keys)
            self.assertIn((e_listen["src"], "listen", e_listen["dst"]), kept_keys)
            self.assertIn((e_other["src"], "bind", e_other["dst"]), pruned_keys)

    def test_mount_view_prefix_a2_self_clone_and_residual_net_causal_binding(self) -> None:
        """验证挂载视图前缀剥离、公理 A2 排除同程序自派生、M1/M2 良性一致及残余外联因果绑定。"""
        from causal.ruling import object_ruling
        from models import classify_physical_benign

        # 1) 挂载视图前缀：/run/systemd/unit-root/proc/... 命中 B8，而 .../etc/shadow 绝不剪除
        e_ur_proc = _edge("/run/systemd/unit-root/proc/28680/stat", "read", "/usr/bin/pidof", "File", "Process")
        e_ur_so = _edge("/run/systemd/unit-root/usr/lib/x86_64-linux-gnu/libc.so.6", "read", "/usr/bin/app", "File", "Process")
        e_ur_auth = _edge("/run/systemd/unit-root/etc/shadow", "read", "/usr/bin/cat", "File", "Process")
        self.assertEqual(classify_physical_benign(e_ur_proc, frozenset(), set())[0], "B8_STATELESS_SINK")
        self.assertEqual(classify_physical_benign(e_ur_so, frozenset(), set())[0], "B7_UNTAINTED_SHLIB")
        self.assertIsNone(classify_physical_benign(e_ur_auth, frozenset(), set()))

        # 2) 公理 A2：排除浏览器同程序自克隆及预装工具，保留外联派生 Shell 与落盘执行
        e_ff_net = _edge("128.55.12.10:443->128.55.12.110:50000", "recvfrom", "/home/admin/Downloads/firefox/firefox",
                         "Network", "Process", t0=100, t1=100, pid="p_ff", rels=["n2p"])
        e_ff_self = _edge("/home/admin/Downloads/firefox/firefox", "clone", "/home/admin/Downloads/firefox/firefox",
                          "Process", "Process", t0=110, t1=110, pid="p_ff", rels=["p2p"])
        e_ff_help = _edge("/home/admin/Downloads/firefox/firefox", "execve", "/home/admin/Downloads/firefox/crashreporter",
                          "Process", "Process", t0=115, t1=115, pid="p_ff", rels=["p2p"])
        e_ff_drop = _edge("/home/admin/Downloads/firefox/firefox", "write", "/home/admin/drop.bin",
                          "Process", "File", t0=120, t1=120, pid="p_ff", rels=["p2f"])
        e_ff_exec = _edge("/home/admin/Downloads/firefox/firefox", "execve", "/home/admin/drop.bin",
                          "Process", "Process", t0=130, t1=130, pid="p_ff", rels=["p2p"])
        sem = extract_graph_semantics([e_ff_net, e_ff_self, e_ff_help, e_ff_drop, e_ff_exec])
        self.assertNotIn("A2_NET_SPAWN", [h.axiom_id for h in evaluate_attack_axioms(e_ff_self, sem)])
        self.assertNotIn("A2_NET_SPAWN", [h.axiom_id for h in evaluate_attack_axioms(e_ff_help, sem)])
        self.assertIn("A2_NET_SPAWN", [h.axiom_id for h in evaluate_attack_axioms(e_ff_exec, sem)])

        # 3) 残余外联因果绑定：放行已确认进程外联与锚点同主机对外联，排除陌生后台进程外联
        with tempfile.TemporaryDirectory() as tmp:
            kb_path = self._write_temp_kb(tmp)
            ctrl = NeuroSymbolicRuleController(enabled=True, kb_path=kb_path, kb_mode="universal", scenario="darpa")
            e_anchor = _edge("/usr/sbin/sshd", "write", "10.0.0.1:22->198.51.100.9:50000",
                             "Process", "Network", rels=["p2n"], decision_source="anchor", cls="anchor")
            e_same_pair = _edge("/usr/bin/helper", "connect", "10.0.0.1:41111->198.51.100.9:80",
                                "Process", "Network", rels=["p2n"], decision_source="unexcluded_kept")
            e_stranger = _edge("/usr/bin/tcexec", "connect", "10.0.0.1:42222->128.55.12.67:80",
                               "Process", "Network", rels=["p2n"], decision_source="unexcluded_kept")
            ctrl.analyze_pool([e_anchor, e_same_pair, e_stranger], set())
            confirmed = {(e_anchor["src"], e_anchor["syscall"], e_anchor["dst"]): e_anchor}
            kept, pruned = ctrl.adjudicate_residual_unconfirmed([e_same_pair, e_stranger], confirmed)
            self.assertEqual({e["src"] for e in kept}, {"/usr/bin/helper"})
            self.assertEqual({e["src"] for e in pruned}, {"/usr/bin/tcexec"})

        # 4) /run/shm/ 内存盘放行展开（不被 /run/ 阻断）
        self.assertNotIn("no_expand", object_ruling("/run/shm/stage.bin").effects)


if __name__ == "__main__":
    unittest.main()
