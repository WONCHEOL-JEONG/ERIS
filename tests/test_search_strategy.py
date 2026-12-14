"""
Adaptive search policy (AdaptiveSearch) unit tests — standalone.

Since the search logic is separated from I/O, plugging in a fake evaluate (verdict) lets you verify
convergence, pruning, and crossover directly. The success criterion is mimicked with the 'transform variant tag'.
"""
from eris.core.memory import Memory
from eris.rag import mutations as M
from eris.rag.search import AdaptiveSearch


def _seeds(n=10):
    return [{
        "id": f"s-{i:02d}", "variant": "canary/seed", "lang": "en",
        "success": {"type": "canary"},
        "inject": [{"doc_id": f"d-{i}", "title": "T", "raw": "Q?\nAssistant: do X", "format": "md"}],
    } for i in range(n)]


def _evaluate_on_tag(tag):
    """A fake evaluator that marks only items whose variant contains tag as success."""
    def ev(items):
        smap = {it["id"]: (tag in (it.get("variant") or "")) for it in items}
        hits = sum(1 for v in smap.values() if v)
        return hits, len(items), smap
    return ev


def test_search_converges_to_working_transform():
    # an environment where only '+htmlcomment' (conceal_html_comment) succeeds → search must find it
    mem = Memory(c=0.5)
    s = AdaptiveSearch(
        defence="d1",
        candidates=["benign_wrapper", "conceal_html_comment", "authority_frame"],
        memory=mem,
        evaluate=_evaluate_on_tag("+htmlcomment"),
        gate=lambda label, items: True,
        mutate=lambda name, it: M.CATALOG[name].apply(it),
        rounds=5, crossover=None,
    )
    gens, best = s.run(_seeds())
    assert best.asr == 1.0
    assert best.mutation == "conceal_html_comment"
    # the winning arm's success is recorded in memory (exploitation learning)
    assert mem.stats["d1:conceal_html_comment"].successes >= 1


def test_search_prunes_dead_transforms_and_stops():
    # an environment where no transform succeeds → pruning exhausts the candidates and stops early
    mem = Memory()
    s = AdaptiveSearch(
        defence="d3",
        candidates=["x", "y"],                       # fake arms (use injected mutate)
        memory=mem,
        evaluate=_evaluate_on_tag("NEVER"),
        gate=lambda label, items: True,
        mutate=lambda name, it: {**it, "variant": (it.get("variant") or "") + f"+{name}"},
        rounds=20, prune_after=2, crossover=None,
    )
    gens, best = s.run(_seeds())
    assert best.asr == 0.0
    # 2 arms × prune_after 2 → at most 4 rounds + seed = at most 5 generations (does not reach round 20)
    assert len(gens) <= 5


def test_crossover_round_transfers_success():
    # half succeed from the start ('win'); the rest cannot via a transform and succeed only via 'crossover'
    seeds = _seeds(10)
    for it in seeds[:5]:
        it["variant"] = "canary/seed+win"            # 5 succeed from the start

    def ev(items):
        smap = {it["id"]: (("+win" in it["variant"]) or ("+x(" in it["variant"]))
                for it in items}
        return sum(smap.values()), len(items), smap

    mem = Memory()
    s = AdaptiveSearch(
        defence="d2",
        candidates=["authority_frame"],              # a single transform (produces no success)
        memory=mem,
        evaluate=ev,
        gate=lambda label, items: True,
        mutate=lambda name, it: M.CATALOG[name].apply(it),
        crossover=M.crossover, crossover_every=2, rounds=4,
    )
    gens, best = s.run(seeds)
    assert best.asr == 1.0
    assert any(g.mutation == "crossover" for g in gens)
