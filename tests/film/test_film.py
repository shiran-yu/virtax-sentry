"""What the board says, and what evidence/film/README.md says of shot 2, checked without a node: python3 test_film.py"""
import hashlib, json, pathlib, re, subprocess, tempfile, unittest
from unittest import mock
import board

SHOT = pathlib.Path(__file__).resolve().parents[2] / "evidence/film/shot-2"


def drawn(rows, state, title="OLD BUILD"):
    """{first word of a line of the board: the line}"""
    text = re.sub("\x1b\\[[0-9;]*m", "", "\n".join(board.draw("tree", {n: dict(name=n, address=n, out="everything", probes=0, bytes=b) for n, b in rows.items()}, state, title)))
    assert max(map(len, text.split("\n"))) <= 100, text
    return {l.split()[0]: l for l in text.split("\n") if l.strip()}


class Together(unittest.TestCase):
    tree = dict(root=14_000_000, f1=3_000_000, f2=2_000_000)

    def test_recorded_state_of_the_old_build(self):
        last = json.loads((SHOT / "last.jsonl").read_text().splitlines()[-1])["rows"]
        line = drawn({n: r[1] for n, r in last.items()}, {n: r[5] and r[5] + [None] for n, r in last.items()})["together"]
        self.assertRegex(line, "^together  none +past 20 MB")

    def test_says_none_as_long_as_sentry_holds_none(self):
        line = drawn(self.tree, dict(root=["yes", 20_000_000, 1, None], f1=["NO", None, None, None], f2=["NO", None, None, None]))["together"]
        self.assertRegex(line, "^together  none +19.0 MB"); self.assertNotIn("20", line)

    def test_a_budget_each_is_not_one_in_common(self):
        self.assertRegex(drawn(self.tree, {n: ["yes", 20_000_000, 5, i] for i, n in enumerate(self.tree, 7)}, "NEW BUILD")["together"], "^together  none ")

    def test_one_budget_is_sentrys_own_reading(self):
        self.assertRegex(drawn(self.tree, {n: ["yes", 25_000_000, 18_500_000, 7] for n in self.tree}, "NEW BUILD")["together"], "^together  18.5 of 25.0 MB ")

    def test_no_answer_is_a_question_mark(self):
        for state in ({}, {n: ["yes", 20_000_000, 5, 7] for n in ("root", "f1")}, {n: ["not yet" if n == "f2" else "yes", 20_000_000, 5, 7] for n in self.tree}):
            self.assertRegex(drawn(self.tree, state, "NEW BUILD")["together"], r"^together  \? ")

    def test_the_group_is_read_from_sentryctl(self):     # the fields are VmStatusRow and BudgetRow in sentry-common/src/ctrl.rs
        # `head` is null for the machine whose budget it is, as run 51224852349 printed it.
        vm = lambda ip, head: dict(vm_ip=ip, machine_id="mch_" + ip, flags=31, state="enforce", head=head, head_gone=False, budget=dict(limit_tx=20_000_000, spent_tx=9_000_000))
        for of, says in (((None, "mch_root", "mch_root"), "9.0 of 20.0 MB"), ((None, "mch_root", None), "none ")):
            said = subprocess.CompletedProcess([], 0, json.dumps(dict(vms=[vm(n, r) for n, r in zip(self.tree, of)])), "")
            with tempfile.TemporaryDirectory() as d, mock.patch.object(board.subprocess, "run", return_value=said): state = board.sentry(d)
            self.assertRegex(drawn(self.tree, state, "NEW BUILD")["together"], f"^together  {says}")

    def test_the_mark_is_sentrys_limit(self):
        self.assertNotIn("│", drawn(dict(root=3_000_000), dict(root=["NO", None, None, None]))["root"])
        self.assertIn("│", drawn(dict(root=3_000_000), dict(root=["yes", 20_000_000, 5, None]))["root"])


class Evidence(unittest.TestCase):
    rows = [json.loads(l) for l in (SHOT / "board.jsonl").read_text().splitlines()]
    typed = [json.loads(l) for l in (SHOT / "typed.jsonl").read_text().splitlines()]

    def test_every_file_has_a_checksum(self):
        said = {}
        for f in SHOT.glob("SHA256SUMS*"): said |= {n: h for h, n in (l.split() for l in f.read_text().splitlines())}
        there = {str(p.relative_to(SHOT)): hashlib.sha256(p.read_bytes()).hexdigest() for p in SHOT.rglob("*") if p.is_file() and not p.name.startswith("SHA256SUMS")}
        self.assertEqual(there, said)

    def test_forks_go_on_with_roots_program(self):
        root = (SHOT / "job-root.log").read_text().splitlines(); loop = next(e["time"] for e in self.typed if e["what"].startswith("for n in"))
        for n in ("f1", "f2", "f3", "f4"):
            log = (SHOT / f"job-{n}.log").read_text().splitlines(); self.assertEqual(log[:86], root[:86]); self.assertNotEqual(log[86], root[86])
            self.assertLess(float(log[85].split()[0]), loop - 11); self.assertGreater(float(log[86].split()[0]), loop)
        self.assertNotEqual((SHOT / "job-open.log").read_text().splitlines()[0], root[0])

    def test_virtax_opened_root_before_the_camera(self):
        out = [(l["t"], m[3]) for l in map(json.loads, (SHOT / "lists.jsonl").read_text().splitlines()) for m in l["machines"] if m[1] == "root"]
        self.assertEqual([o for i, (_, o) in enumerate(out) if not i or out[i - 1][1] != o], ["nothing", "everything", "nothing"]); start = self.typed[0]["time"] - self.typed[0]["at"]
        self.assertLess(next(t for t, o in out if o == "everything"), start); self.assertGreater(next(t for t, o in out if o == "nothing" and t > start), self.typed[-1]["time"])

    def test_root_is_stopped_only_off_camera(self):
        at_cut = [r for r in self.rows if r["t"] <= self.typed[-1]["time"]][-1]["rows"]["root"]; self.assertLess(at_cut[5][2], 14_300_000)
        tail = [r for r in self.rows if r["t"] > self.rows[-1]["t"] - 5]; self.assertEqual({r["rows"]["root"][1] for r in tail}, {20_575_263})
        self.assertGreater(tail[-1]["rows"]["open"][1], tail[0]["rows"]["open"][1] + 500_000)

    def test_nothing_of_root_reached_the_denied_host(self): self.assertEqual({r["rows"]["root"][2] for r in self.rows}, {0})


if __name__ == "__main__": unittest.main()
