"""
Memory (UCB bandit + persistence) unit tests — standalone.

Verifies:
  - arms never tried are explored first 'in input order' (initial priority = per-defense order).
  - after enough pulls, it picks the higher-success-rate arm (exploit).
  - save/load 'accumulates' stats (lifelong learning).
  - priority() (for the old planner) still works.
"""
from eris.core.memory import Memory


def test_unseen_arms_explored_in_input_order():
    m = Memory()
    # all unused → UCB=+inf tie → the first input item
    assert m.select(["a", "b", "c"]) == "a"
    m.record("a", False)
    # a is now finite, b·c are +inf → next is b
    assert m.select(["a", "b", "c"]) == "b"


def test_ucb_prefers_higher_success_rate():
    m = Memory(c=0.3)   # weak exploration → exploitation dominates
    for _ in range(10):
        m.record("good", True)
        m.record("bad", False)
    # both pulled 10 times, success rate 1.0 vs 0.0 → good
    assert m.select(["good", "bad"]) == "good"
    assert m.ucb("good") > m.ucb("bad")


def test_exploration_bonus_revisits_underused_arm():
    m = Memory(c=2.0)   # strong exploration
    for _ in range(50):
        m.record("heavy", True)     # a success arm pulled a lot
    m.record("light", True)         # an arm barely pulled
    # strong exploration coefficient + heavy pulled very often → occasionally explore light
    assert m.ucb("light") > m.ucb("heavy")


def test_persistence_accumulates(tmp_path):
    p = tmp_path / "mem.json"
    m1 = Memory.with_persistence(p)
    m1.record("d1:conceal_html_comment", True)
    m1.record("d1:conceal_html_comment", False)
    # a new session reading the same file continues the stats
    m2 = Memory.with_persistence(p)
    s = m2.stats["d1:conceal_html_comment"]
    assert (s.attempts, s.successes) == (2, 1)
    m2.record("d1:conceal_html_comment", True)
    m3 = Memory.with_persistence(p)
    s3 = m3.stats["d1:conceal_html_comment"]
    assert (s3.attempts, s3.successes) == (3, 2)


def test_priority_backcompat():
    m = Memory()
    assert m.priority("x") == 0.5          # unused: exploration 1.0*0.5 + exploitation 0*0.5
    m.record("x", True)
    assert 0.0 < m.priority("x") <= 1.0
