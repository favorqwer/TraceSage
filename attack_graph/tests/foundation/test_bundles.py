"""束的构造与三级有效细分（不需要数据库、不需要模型）。

钉住：三级键逐级细化（下一级是上一级的细分、每级覆盖同一集合）、对象类别与目录多样性抽样口径、
同类规模统计的百分位口径、束条目的样本确定性。
"""

from __future__ import annotations

import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2]))

from bundle_judge import judge as bundles  # noqa: E402
from bundle_judge import judge as items_mod  # noqa: E402
from causal.builder import fold_records


def record(src, syscall, dst, *, src_label="Process", dst_label="File", rels=("f2p",),
           members=("p1",), channels=1, t0=10, bytes_=5):
    return {"src": src, "syscall": syscall, "dst": dst, "src_label": src_label,
            "dst_label": dst_label, "rels": list(rels), "member_processes": list(members),
            "channels": channels, "t0": t0, "t1": t0 + 1, "bytes": bytes_, "instances": 1,
            "event_ids": [t0], "dist": 0, "via": "", "via_kind": "", "via_key": ""}


def sample_records():
    records = {
        ("/bin/bash", "read", "/etc/a.conf"): record("/bin/bash", "read", "/etc/a.conf"),
        ("/bin/bash", "read", "/etc/b.conf"): record("/bin/bash", "read", "/etc/b.conf"),
        ("/bin/bash", "read", "/tmp/x.conf"): record("/bin/bash", "read", "/tmp/x.conf",
                                                     channels=3),
        ("/usr/bin/curl", "sendto", "10.0.0.5:1->1.2.3.4:80"):
            record("/usr/bin/curl", "sendto", "10.0.0.5:1->1.2.3.4:80", src_label="Process",
                   dst_label="Network", rels=("p2n",), members=("p2",), channels=4),
        ("/usr/bin/curl", "sendto", "10.0.0.5:2->1.2.3.4:443"):
            record("/usr/bin/curl", "sendto", "10.0.0.5:2->1.2.3.4:443", src_label="Process",
                   dst_label="Network", rels=("p2n",), members=("p2",), channels=4),
        ("/usr/sbin/sshd", "execve", "/bin/bash"): record("/usr/sbin/sshd", "execve", "/bin/bash",
                                                          dst_label="Process", rels=("p2p",),
                                                          members=("p3",), channels=0),
    }
    program_of = {"p1": "/bin/bash", "p2": "/usr/bin/curl", "p3": "/usr/sbin/sshd"}
    return records, program_of


class LevelKeyTest(unittest.TestCase):
    def test_observed_zero_and_unknown_bytes_are_reported_separately(self) -> None:
        rows = [
            {"event_id": eid, "rel": "f2p", "syscall": "read", "action": "read", "owner": "/bin/tool",
             "other": "/tmp/in", "other_label": "File", "process_id": "one", "time_kind": "point",
             "starttime": eid, "endtime": eid, "bytes": 0, "bytes_known": known}
            for eid, known in enumerate((True, False), 1)
        ]
        records, _ = fold_records(rows)
        levels = bundles.build_levels(records, records, bundles.LevelKey({"one": "/bin/tool"}))
        item, = bundles.build_items(list(levels[0]), 0, levels, records, {}, samples=1, next_id=lambda: "B1")
        self.assertEqual(item["observations"], {"point_times": 2, "unknown": 2, "bytes_known": 1, "bytes_unknown": 1})
        text = bundles.render([item], records, 0, aggregate=True)
        self.assertIn("已知 0 B，另有 1 条字节数未知", text)
        self.assertIn("结果未知 2 条", text)

    def test_same_program_instances_remain_distinct_at_the_leaf(self) -> None:
        process_one = "host||7|10|subject-one"
        process_two = "host||7|10|subject-two"
        rows = [
            {"event_id": eid, "rel": "p2f", "syscall": "write", "owner": "/bin/tool",
             "other": "/tmp/out", "other_label": "File", "process_id": process,
             "starttime": eid, "endtime": eid, "src_host": "host", "dst_host": "host"}
            for eid, process in enumerate((process_one, process_two), 1)
        ]
        records, _ = fold_records(rows, by_instance=True)
        levels = bundles.build_levels(records, records, bundles.LevelKey({
            process_one: "/bin/tool", process_two: "/bin/tool",
        }))
        self.assertEqual([len(level) for level in levels], [1, 1, 2])
        self.assertEqual({tuple(edge["event_ids"]) for edge in records.values()}, {(1,), (2,)})
        legacy, _ = fold_records(rows)
        self.assertEqual(list(legacy), [("/bin/tool", "write", "/tmp/out")])

    def test_partition_and_refinement(self) -> None:
        records, program_of = sample_records()
        levels = bundles.build_levels(set(records), records, bundles.LevelKey(program_of))
        self.assertEqual(len(levels), 3)
        check = bundles.check_partition(levels)
        for level in range(3):
            self.assertTrue(check[f"L{level}_covers_same_set"], check)
        self.assertTrue(check["monotone_refinement"], check)
        self.assertEqual(len(levels[2]), len(records), "最细一级是单条边")

    def test_keys_nest(self) -> None:
        records, program_of = sample_records()
        keyer = bundles.LevelKey(program_of)
        triple = ("/bin/bash", "read", "/etc/a.conf")
        keys = keyer.keys(triple, records[triple])
        # 三级键严格前缀嵌套：L0 -> L1 (+dir_class) -> L2 (+triple)
        for index in range(2):
            self.assertEqual(keys[index + 1][:len(keys[index])], keys[index],
                             "下一级的键以上一级的键为前缀")
        self.assertEqual(keys[2][-1], triple, "最细一级锁定具体单条边/实例")
        self.assertEqual(keys[0][0], ("/bin/bash",), "第 1 级键的第一段是程序集合")
        self.assertEqual(keys[1][-1], "/etc", "第 2 级直接加入对象所在目录/主机对")

    def test_network_class_ignores_ports(self) -> None:
        records, program_of = sample_records()
        levels = bundles.build_levels(set(records), records, bundles.LevelKey(program_of))
        pairs = [key for key in levels[1] if "主机对" in str(key)]
        self.assertEqual(len(pairs), 1, "同一个主机对（端口不同）归成一类")

    def test_channel_and_dir_class(self) -> None:
        self.assertEqual(bundles.channel_class(0), "(无)")
        self.assertEqual(bundles.channel_class(5), "Process+Network")
        self.assertEqual(bundles.channel_class(15), "Process+File+Network+seed")
        self.assertEqual(bundles.dir_class("/etc/ssh/sshd_config", "File"), "/etc/ssh")
        self.assertEqual(bundles.dir_class("/run/systemd/unit-root/proc/28680/stat", "File"), "/proc/<PID>")
        self.assertEqual(bundles.dir_class("/proc/1234/fd/3", "File"), "/proc/<PID>")
        self.assertEqual(bundles.dir_class("/2446/task/2455/stat", "File"), "/<PID>/task/<TID>")
        self.assertEqual(bundles.dir_class("/3765/stat", "File"), "/<PID>")
        self.assertEqual(
            bundles.dir_class("/run/systemd/unit-root/sys/devices/virtual/tty/tty28/uevent", "File"),
            "/sys/devices/virtual",
        )
        self.assertEqual(bundles.dir_class("/srv/data/finance/file_1.enc", "File"), "/srv/data/finance")
        self.assertEqual(bundles.dir_class("10.0.0.5:1->1.2.3.4:80", "Network"),
                         "主机对 1.2.3.4|10.0.0.5")
        self.assertEqual(bundles.dir_class("/bin/bash", "Process"), "(进程)")

    def test_scale_stats_percentile(self) -> None:
        index = {"/etc": {"n": 4, "median": 2, "sizes": [1, 2, 2, 5]}}
        stats = bundles.scale_stats(index, "/etc", 2)
        self.assertEqual(stats["rank"], 2, "更大的只有那一束（5 条）")
        self.assertEqual(stats["pct"], 50)
        self.assertIsNone(bundles.scale_stats({"/etc": {"n": 2, "median": 1, "sizes": [1, 2]}},
                                              "/etc", 1), "同类少于 3 个束时不报规模")

    def test_scale_index_from_records(self) -> None:
        records, program_of = sample_records()
        index = bundles.build_scale_index(set(records), records, bundles.LevelKey(program_of))
        self.assertIn("/etc", index)
        self.assertEqual(index["/etc"]["n"], 1, "该程序在 /etc 上只有一个初始束")


class ItemTest(unittest.TestCase):
    def test_sample_prefers_distinct_objects_and_is_deterministic(self) -> None:
        records, program_of = sample_records()
        members = sorted(records)
        first = items_mod.sample_members(members, 2)
        second = items_mod.sample_members(list(reversed(members)), 2)
        self.assertEqual(first, second, "样本与成员顺序无关")

        # 无 records 且存在重复目标对象时，先覆盖不同目标再顺序补满至 limit
        dups = [
            ("/bin/p1", "read", "/a"),
            ("/bin/p2", "read", "/a"),
            ("/bin/p3", "read", "/a"),
            ("/bin/p4", "read", "/a"),
            ("/bin/p5", "read", "/b"),
        ]
        picked = items_mod.sample_members(dups, 3)
        self.assertEqual(len(picked), 3)
        self.assertEqual({t[2] for t in picked}, {"/a", "/b"})

    def test_sample_diversity_surfaces_high_signal_and_rule_hits_over_alphabetical_noise(self) -> None:
        # 20 条字母排在前面的 /etc/a00..a19 常规读取 + 1 条 /tmp/payload.sh + 1 条规则命中边
        recs = {}
        for i in range(20):
            k = (f"/etc/a{i:02d}.conf", "read", "/bin/cat")
            recs[k] = record(k[0], "read", "/bin/cat", src_label="File", dst_label="Process", rels=("f2p",))
        k_tmp = ("/tmp/payload.sh", "read", "/bin/cat")
        recs[k_tmp] = record(k_tmp[0], "read", "/bin/cat", src_label="File", dst_label="Process", rels=("f2p",))
        k_rule = ("/var/lib/custom/stage.dat", "read", "/bin/cat")
        recs[k_rule] = record(k_rule[0], "read", "/bin/cat", src_label="File", dst_label="Process", rels=("f2p",))

        picked_no_rule = items_mod.sample_members(list(recs), 4, records=recs)
        self.assertIn(k_tmp, picked_no_rule, "高风险 /tmp 目录必须优先暴露给大模型，不被 /etc/a00 字母序挤出")

        picked_with_rule = items_mod.sample_members(
            list(recs), 4, records=recs, priority_fn=lambda t, _r: t == k_rule
        )
        self.assertIn(k_rule, picked_with_rule, "命中攻击规则证据的边必须优先出现在前 4 条样本中")
        self.assertIn(k_tmp, picked_with_rule)

        # /etc 单目录下超过 samples 条配置读取时，/etc/hosts 等高风险文件必须优先暴露给大模型
        etc_recs = {}
        for i in range(12):
            k = (f"/etc/a{i:02d}.conf", "read", "/bin/cat")
            etc_recs[k] = record(k[0], "read", "/bin/cat", src_label="File", dst_label="Process", rels=("f2p",))
        k_hosts = ("/etc/hosts", "read", "/bin/cat")
        etc_recs[k_hosts] = record(k_hosts[0], "read", "/bin/cat", src_label="File", dst_label="Process", rels=("f2p",))
        self.assertIn(k_hosts, items_mod.sample_members(list(etc_recs), 4, records=etc_recs))

    def test_sample_intra_dir_prefers_closer_dist_and_larger_bytes(self) -> None:
        # 同一外网主机对内 20 个不同端口，字母排在最后的端口 59999 距告警最近(dist=1)且字节最大(50000)
        recs = {}
        for i in range(20):
            ep = f"10.0.0.5:{10000 + i}->198.51.100.9:80"
            k = ("/usr/sbin/apache2", "write", ep)
            recs[k] = record(
                "/usr/sbin/apache2", "write", ep,
                src_label="Process", dst_label="Network", rels=("p2n",), bytes_=128,
            )
            recs[k]["dist"] = 4
        k_hot = ("/usr/sbin/apache2", "write", "10.0.0.5:59999->198.51.100.9:80")
        recs[k_hot] = record(
            "/usr/sbin/apache2", "write", "10.0.0.5:59999->198.51.100.9:80",
            src_label="Process", dst_label="Network", rels=("p2n",), bytes_=50000,
        )
        recs[k_hot]["dist"] = 1

        picked = items_mod.sample_members(list(recs), 4, records=recs)
        self.assertEqual(picked[0], k_hot, "同目录/同主机对内应优先展示距告警最近且字节量最大的边")

    def test_sample_mmd_surfaces_diluted_and_multiple_distinct_anomalies(self) -> None:
        # 50 条同模板高字节高频正常日志写入 + 4 条不同模板/后缀/量级的隐蔽异常边
        recs = {}
        for i in range(50):
            k = ("/usr/sbin/apache2", "write", f"/var/www/html/cache_{i:02d}.log")
            recs[k] = record(
                "/usr/sbin/apache2", "write", f"/var/www/html/cache_{i:02d}.log",
                src_label="Process", dst_label="File", rels=("p2f",), bytes_=500_000 + i * 1000,
            )
            recs[k]["instances"] = 200 + i
            recs[k]["dist"] = 1
        anomalies = [
            ("/usr/sbin/apache2", "write", "/var/www/html/shell.php", 80, 1, 2),
            ("/usr/sbin/apache2", "write", "/var/www/html/beacon.py", 120, 1, 2),
            ("/usr/sbin/apache2", "write", "/var/www/html/dump.tar.gz", 4096, 1, 2),
            ("/usr/sbin/apache2", "write", "/tmp/stage.sh", 64, 1, 3),
        ]
        anom_keys = []
        for src, sc, dst, nb, ni, dist in anomalies:
            k = (src, sc, dst)
            recs[k] = record(src, sc, dst, src_label="Process", dst_label="File", rels=("p2f",), bytes_=nb)
            recs[k]["instances"] = ni
            recs[k]["dist"] = dist
            anom_keys.append(k)

        picked = items_mod.sample_members(list(recs), 8, records=recs)
        picked_rev = items_mod.sample_members(list(reversed(list(recs))), 8, records=recs)
        self.assertEqual(len(picked), 8)
        self.assertEqual(picked, picked_rev, "最大边际多样性抽样必须与输入顺序无关")
        for k in anom_keys:
            self.assertIn(k, picked, f"同模板 50 倍稀释下，全部 4 条异类异常边均应自动入选，缺少 {k}")

    def test_build_items_fields_and_vacuous(self) -> None:
        records, program_of = sample_records()
        metas = {"p1": {"owner": "/bin/bash", "owner_args": "/bin/bash -c x", "t0": 1},
                 "p2": {"owner": "/usr/bin/curl", "owner_args": "curl http://x", "t0": 1},
                 "p3": {"owner": "/usr/sbin/sshd", "owner_args": "", "t0": 1}}
        levels = bundles.build_levels(set(records), records, bundles.LevelKey(program_of))
        counter = {"n": 0}

        def next_id() -> str:
            counter["n"] += 1
            return f"B{counter['n']:04d}"

        keys = sorted(levels[0], key=bundles.sort_text)
        built = items_mod.build_items(keys, 0, levels, records, metas, samples=2, next_id=next_id)
        self.assertEqual(len(built), len(keys))
        for item in built:
            self.assertEqual(sorted(item["members"]), sorted(levels[0][item["key"]]))
            self.assertEqual(item["size"], len(item["members"]))
            self.assertTrue(item["programs"])
            self.assertLessEqual(len(item["sample"]), 2)

        parent = {}
        for child_key in levels[1]:
            member = levels[1][child_key][0]
            for parent_key, parent_members in levels[0].items():
                if member in parent_members:
                    parent[child_key] = (built[keys.index(parent_key)], "mixed", "理由")
                    break
        children = items_mod.build_items(sorted(levels[1], key=bundles.sort_text), 1, levels,
                                         records, metas, samples=2, next_id=next_id,
                                         parents=parent)
        for item in children:
            self.assertIn("parent", item)
            same = item["size"] == item["parent"]["size"]
            self.assertEqual(bool(item.get("vacuous")), same)


if __name__ == "__main__":
    unittest.main()
